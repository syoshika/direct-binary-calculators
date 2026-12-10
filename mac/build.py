"""Apple Silicon 用の電卓を Mach-O バイト列から生成する。"""
import plistlib
import struct
import subprocess
import sys
from pathlib import Path

PAGE = 16384
BASE = 0x100000000
ROOT = Path(__file__).resolve().parent
SYSTEM = '/usr/lib/libSystem.B.dylib'
OBJC = '/usr/lib/libobjc.A.dylib'
APPKIT = '/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit'
TEXT_START = 4096


def pack(fmt, *args):
    return struct.pack('<' + fmt, *args)


def padded(data, alignment):
    return data + bytes(-len(data) % alignment)


def name(value):
    return value.encode().ljust(16, b'\0')


def segment(label, addr, size, offset, length, prot, sections=()):
    return pack('II16sQQQQiiII', 0x19, 72 + 80 * len(sections), name(label),
                addr, size, offset, length, prot, prot, len(sections), 0) + b''.join(sections)


def section(label, seg, start, length, flags=0, align=2):
    return pack('16s16sQQIIIIIIII', name(label), name(seg), BASE + start,
                length, start, align, 0, 0, flags, 0, 0, 0)


class Binary:
    def __init__(self):
        self.words = []
        self.labels = {}
        self.refs = []
        self.data = bytearray()
        self.imports = {}

    def emit(self, word):
        self.words.append(word)

    def label(self, label):
        self.labels[label] = TEXT_START + 4 * len(self.words)

    def slot(self, label, value):
        if label not in self.labels:
            self.data.extend(bytes(-len(self.data) % 8))
            self.labels[label] = PAGE + len(self.data)
            self.data.extend(value)

    def ref(self, word, label, bits, shift=0):
        self.refs.append((len(self.words), label, bits, shift))
        self.emit(word)

    def addr(self, reg, label):
        self.ref(0x10000000 | reg, label, 21)

    def string(self, reg, value):
        label = 'str:' + value
        self.slot(label, value.encode() + b'\0')
        self.addr(reg, label)

    def call(self, symbol, ordinal=1):
        label = 'import:' + symbol
        self.slot(label, bytes(8))
        self.imports[symbol] = (self.labels[label] - PAGE, ordinal)
        self.addr(16, label)
        self.emit(0xf9400210)
        self.emit(0xd63f0200)

    def branch(self, label, cond=None):
        if cond is None:
            self.ref(0x14000000, label, 26)
        else:
            self.ref(0x54000000 | cond, label, 19, 5)

    def bl(self, label):
        self.ref(0x94000000, label, 26)

    def write(self, path):
        for index, label, bits, shift in self.refs:
            delta = self.labels[label] - (TEXT_START + index * 4)
            if bits == 21:
                self.words[index] |= ((delta & 3) << 29) | (((delta >> 2) & 0x7ffff) << 5)
            else:
                self.words[index] |= ((delta // 4) & ((1 << bits) - 1)) << shift
        code = b''.join(pack('I', w) for w in self.words)
        if TEXT_START + len(code) > PAGE or len(self.data) > PAGE:
            raise ValueError('セグメント容量を超えました')
        binds = bytearray()
        for symbol, (offset, lib) in self.imports.items():
            binds.extend(bytes([0x10 | lib, 0x40]) + b'_' + symbol.encode() + b'\0\x51\x72')
            while offset >= 128:
                binds.append(128 | (offset & 127))
                offset >>= 7
            binds.extend(bytes([offset, 0x90]))
        binds = padded(binds + b'\0', 8)
        link = 2 * PAGE
        cmds = [
            segment('__PAGEZERO', 0, BASE, 0, 0, 0),
            segment('__TEXT', BASE, PAGE, 0, PAGE, 5, [
                section('__text', '__TEXT', TEXT_START, len(code), 0x80000400)]),
            segment('__DATA', BASE + PAGE, PAGE, PAGE, PAGE, 3, [
                section('__data', '__DATA', PAGE, len(self.data), align=3)]),
            segment('__LINKEDIT', BASE + link, PAGE, link, len(binds) + 8, 1),
            pack('12I', 0x80000022, 48, 0, 0, link, len(binds), 0, 0, 0, 0, 0, 0),
            pack('6I', 2, 24, link + len(binds), 0, link + len(binds), 8),
            pack('6I', 0x32, 24, 1, 11 << 16, 11 << 16, 0),
            pack('IIQQ', 0x80000028, 24, self.labels['main'], 0)]
        dyld = padded(b'/usr/lib/dyld\0', 8) + bytes(4)
        cmds.append(pack('III', 0xe, 12 + len(dyld), 12) + dyld)
        for lib in ([SYSTEM, OBJC, APPKIT] if self.imports else [SYSTEM]):
            libname = padded(lib.encode() + b'\0', 8)
            cmds.append(pack('6I', 0xc, 24 + len(libname), 24, 0, 0x10000, 0x10000) + libname)
        table = b''.join(cmds)
        header = pack('8I', 0xfeedfacf, 0x100000c, 0, 2, len(cmds), len(table), 0x200085, 0)
        path.write_bytes((header + table).ljust(TEXT_START, b'\0') + code +
                         bytes(PAGE - TEXT_START - len(code)) + self.data.ljust(PAGE, b'\0') +
                         binds + bytes(8))
        path.chmod(0o755)


def sign(path):
    subprocess.run(['codesign', '--force', '--sign', '-', str(path)], check=True)


def probe(path):
    binary = Binary()
    binary.label('main')
    for word in [0x52800040, 0x11000c00, 0xd65f03c0]:
        binary.emit(word)
    binary.write(path)
    sign(path)


class Calculator(Binary):
    # 入力キーの番号はボタンのタグと共通にする。
    DOT, CLEAR, PLUS, MINUS, TIMES, DIVIDE, EQUAL = range(10, 17)
    CAPACITY = 64
    INPUT_LIMIT = 15
    KEYS = '0123456789.C+-*/='

    def mov(self, dst, src):
        self.emit(0xaa0003e0 | src << 16 | dst)

    def imm(self, dst, value):
        self.emit(0xd2800000 | value << 5 | dst)

    def compare(self, reg, value):
        self.emit(0xf100001f | value << 10 | reg << 5)

    def get(self, dst, label):
        self.addr(16, label)
        self.emit(0xf9400200 | dst)

    def put(self, src, label):
        self.addr(16, label)
        self.emit(0xf9000200 | src)

    def constant(self, label, value):
        self.imm(9, value)
        self.put(9, label)

    def enter(self, label):
        self.label(label)
        # 先頭16バイトを可変長引数のために確保する。
        self.emit(0xd10203ff)
        for i, reg in enumerate([19, 21, 23, 25, 27, 29], 1):
            self.emit(0xa9000000 | (2*i) << 15 | (reg+1) << 10 | 31 << 5 | reg)

    def leave(self):
        for i, reg in enumerate([19, 21, 23, 25, 27, 29], 1):
            self.emit(0xa9400000 | (2*i) << 15 | (reg+1) << 10 | 31 << 5 | reg)
        self.emit(0x910203ff)
        self.emit(0xd65f03c0)

    def copy_text(self, value):
        self.addr(0, 'display')
        self.string(1, value)
        self.call('strcpy')

    def reset(self):
        self.copy_text('0')
        self.constant('pending', 0)
        self.constant('fresh', 1)
        self.constant('error', 0)

    def model(self):
        self.enter('press')
        self.mov(19, 0)
        self.compare(19, self.CLEAR)
        self.branch('clear', 0)
        self.compare(19, self.DOT)
        self.branch('digit', 9)  # 符号なしで以下
        self.get(9, 'error')
        self.compare(9, 0)
        self.branch('done', 1)
        self.addr(0, 'display')
        self.call('atof')
        self.get(20, 'pending')
        self.compare(20, 0)
        self.branch('store_result', 0)
        self.get(9, 'fresh')
        self.compare(9, 0)
        self.branch('replace_op', 1)
        self.addr(16, 'acc')
        self.emit(0xfd400201)  # d1 に左辺を読み込む
        for tag, label in [(self.PLUS,'add'), (self.MINUS,'sub'), (self.TIMES,'mul')]:
            self.compare(20, tag)
            self.branch(label, 0)
        self.emit(0x1e602008)  # 右辺とゼロを比較する
        self.branch('invalid', 0)
        self.emit(0x1e601820)
        self.branch('format')
        for label, word in [('add',0x1e602820), ('sub',0x1e603820), ('mul',0x1e600820)]:
            self.label(label)
            self.emit(word)
            self.branch('format')
        self.label('format')
        # IEEE 754 の指数部がすべて1なら表示範囲外として扱う。
        self.emit(0x9e660009)
        self.emit(0xd374f929)
        self.compare(9, 0x7ff)
        self.branch('invalid', 0)
        self.addr(16, 'acc')
        self.emit(0xfd000200)
        self.emit(0xfd0003e0)  # Darwin の可変長引数をスタックに置く
        self.addr(0, 'display')
        self.imm(1, self.CAPACITY)
        self.string(2, '%.15g')
        self.call('snprintf')
        self.branch('replace_op')
        self.label('store_result')
        self.addr(16, 'acc')
        self.emit(0xfd000200)
        self.label('replace_op')
        self.compare(19, self.EQUAL)
        self.branch('set_operator', 1)
        self.imm(19, 0)
        self.label('set_operator')
        self.put(19, 'pending')
        self.constant('fresh', 1)
        self.branch('done')
        self.label('digit')
        self.get(9, 'fresh')
        self.compare(9, 0)
        self.branch('append', 0)
        self.copy_text('')
        self.constant('fresh', 0)
        self.constant('error', 0)
        self.label('append')
        self.addr(0, 'display')
        self.call('strlen')
        self.mov(20, 0)
        self.compare(20, self.INPUT_LIMIT)
        self.branch('done', 2)
        self.compare(19, self.DOT)
        self.branch('number', 1)
        self.addr(0, 'display')
        self.imm(1, ord('.'))
        self.call('strchr')
        self.compare(0, 0)
        self.branch('done', 1)
        self.compare(20, 0)
        self.branch('dot_char', 1)
        self.copy_text('0')
        self.imm(20, 1)
        self.label('dot_char')
        self.imm(19, ord('.'))
        self.branch('write_char')
        self.label('number')
        self.compare(20, 1)
        self.branch('ascii', 1)
        self.addr(16, 'display')
        self.emit(0x39400209)
        self.compare(9, ord('0'))
        self.branch('ascii', 1)
        self.imm(20, 0)
        self.label('ascii')
        self.emit(0x91000273 | ord('0') << 10)
        self.label('write_char')
        self.addr(16, 'display')
        self.emit(0x8b140210)
        self.emit(0x39000213)
        self.emit(0x3900061f)
        self.branch('done')
        self.label('invalid')
        self.copy_text('Error')
        self.constant('error', 1)
        self.constant('pending', 0)
        self.constant('fresh', 1)
        self.branch('done')
        self.label('clear')
        self.reset()
        self.label('done')
        self.leave()

    def selector(self, reg, value):
        self.string(0, value)
        self.call('sel_registerName', 2)
        self.mov(reg, 0)

    def message(self, receiver, selector, args=(), frame=None, scalar=None):
        self.selector(1, selector)
        self.mov(0, receiver)
        for reg, (kind, value) in enumerate(args, 2):
            if kind == 'reg':
                self.mov(reg, value)
            elif kind == 'str':
                self.string(reg, value)
            else:
                self.imm(reg, value)
        if frame:
            for reg, value in enumerate(frame):
                self.imm(9, value)
                self.emit(0x9e620120 | reg)  # 整数座標を CGFloat に変換する
        if scalar is not None:
            self.imm(9, scalar)
            self.emit(0x9e620120)
        self.call('objc_msgSend', 2)

    def cls(self, label, dst):
        self.string(0, label)
        self.call('objc_getClass', 2)
        self.mov(dst, 0)

    def alloc(self, label, dst):
        self.cls(label, dst)
        self.message(dst, 'alloc')
        self.mov(dst, 0)

    def nsstring(self, value, dst):
        self.cls('NSString', dst)
        if value is None:
            # セレクタ取得が一時レジスタを変更するため保存レジスタを使う。
            self.addr(28, 'display')
            arg = ('reg', 28)
        else:
            arg = ('str', value)
        self.message(dst, 'stringWithUTF8String:', [arg])
        self.mov(dst, 0)

    def refresh(self):
        self.nsstring(None, 24)
        self.get(23, 'field')
        self.message(23, 'setStringValue:', [('reg', 24)])

    def interface(self):
        self.enter('clicked')
        self.mov(19, 2)
        self.message(19, 'tag')
        self.bl('press')
        self.refresh()
        self.leave()
        self.enter('close')
        self.imm(0, 1)
        self.leave()
        self.enter('main')
        self.call('objc_autoreleasePoolPush', 2)
        self.reset()
        self.string(0, 'CALC_MODEL_KEYS')
        self.call('getenv')
        self.compare(0, 0)
        self.branch('test_keys', 1)
        self.cls('NSApplication', 19)
        self.message(19, 'sharedApplication')
        self.mov(19, 0)
        self.message(19, 'setActivationPolicy:', [('int', 0)])
        self.cls('NSObject', 0)
        self.string(1, 'DirectCalculatorController')
        self.imm(2, 0)
        self.call('objc_allocateClassPair', 2)
        self.mov(20, 0)
        for sel, label, types in [('pressKey:', 'clicked', 'v@:@'),
                                  ('applicationShouldTerminateAfterLastWindowClosed:', 'close', 'B@:@')]:
            self.selector(1, sel)
            self.mov(0, 20)
            self.addr(2, label)
            self.string(3, types)
            self.call('class_addMethod', 2)
        self.mov(0, 20)
        self.call('objc_registerClassPair', 2)
        self.message(20, 'new')
        self.mov(20, 0)
        self.message(19, 'setDelegate:', [('reg', 20)])
        self.alloc('NSWindow', 21)
        self.message(21, 'initWithContentRect:styleMask:backing:defer:',
                     [('int', 7), ('int', 2), ('int', 0)], (0, 0, 316, 362))
        self.mov(21, 0)
        self.nsstring('電卓', 24)
        self.message(21, 'setTitle:', [('reg', 24)])
        self.message(21, 'contentView')
        self.mov(22, 0)
        self.alloc('NSTextField', 23)
        self.message(23, 'initWithFrame:', frame=(16, 300, 284, 44))
        self.mov(23, 0)
        self.put(23, 'field')
        for sel, val in [('setEditable:', 0), ('setBezeled:', 0), ('setAlignment:', 1)]:
            self.message(23, sel, [('int', val)])
        self.cls('NSFont', 24)
        self.message(24, 'systemFontOfSize:', scalar=28)
        self.mov(24, 0)
        self.message(23, 'setFont:', [('reg', 24)])
        self.message(22, 'addSubview:', [('reg', 23)])
        self.refresh()
        # 同じ命令列で全ボタンを作るため、位置とラベルを表として格納する。
        layout = [('C',0,4,3), ('/',3,4,1), ('7',0,3,1), ('8',1,3,1),
                  ('9',2,3,1), ('*',3,3,1), ('4',0,2,1), ('5',1,2,1),
                  ('6',2,2,1), ('-',3,2,1), ('1',0,1,1), ('2',1,1,1),
                  ('3',2,1,1), ('+',3,1,1), ('0',0,0,2), ('.',2,0,1), ('=',3,0,1)]
        titles = {'/':'÷', '*':'×', '-':'−'}
        table = bytearray()
        for key, col, row, width in layout:
            table.extend(pack('5I', self.KEYS.index(key), 14+72*col, 12+56*row, 72*width, 52))
            table.extend(titles.get(key, key).encode().ljust(4, b'\0'))
        self.slot('layout', table)
        self.addr(25, 'layout')
        self.imm(26, len(layout))
        self.label('button')
        self.alloc('NSButton', 23)
        self.selector(1, 'initWithFrame:')
        self.mov(0, 23)
        for i in range(4):
            self.emit(0xb9400329 | (i+1) << 10)
            self.emit(0x9e620120 | i)
        self.call('objc_msgSend', 2)
        self.mov(23, 0)
        self.cls('NSString', 24)
        self.emit(0x9100533b)  # x27 はラベル文字列
        self.message(24, 'stringWithUTF8String:', [('reg', 27)])
        self.mov(24, 0)
        self.message(23, 'setTitle:', [('reg', 24)])
        self.message(23, 'setBezelStyle:', [('int', 2)])
        self.emit(0xb940033b)
        self.message(23, 'setTag:', [('reg', 27)])
        self.message(23, 'setTarget:', [('reg', 20)])
        self.selector(24, 'pressKey:')
        self.message(23, 'setAction:', [('reg', 24)])
        self.message(22, 'addSubview:', [('reg', 23)])
        self.addr(16, 'buttons')
        self.emit(0xf83b7a17)  # buttons[x27] = x23
        self.emit(0x91006339)
        self.emit(0xf100075a)
        self.branch('button', 1)
        self.message(21, 'center')
        self.message(21, 'makeKeyAndOrderFront:', [('int', 0)])
        self.message(19, 'activateIgnoringOtherApps:', [('int', 1)])
        self.string(0, 'CALC_BUTTON_KEYS')
        self.call('getenv')
        self.compare(0, 0)
        self.branch('test_keys', 1)
        self.message(19, 'run')
        self.imm(0, 0)
        self.leave()
        self.label('test_keys')
        self.mov(25, 0)
        self.label('next_key')
        self.emit(0x38401721)  # 次の検証用キーを読み込む
        self.compare(1, 0)
        self.branch('test_end', 0)
        self.string(0, self.KEYS)
        self.call('strchr')
        self.compare(0, 0)
        self.branch('test_fail', 0)
        self.string(16, self.KEYS)
        self.emit(0xcb100000)
        self.get(16, 'field')
        self.compare(16, 0)
        self.branch('model_only', 0)
        self.addr(16, 'buttons')
        self.emit(0xf8607a13)
        self.message(19, 'performClick:', [('int', 0)])
        self.branch('next_key')
        self.label('model_only')
        self.bl('press')
        self.branch('next_key')
        self.label('test_end')
        self.get(23, 'field')
        self.compare(23, 0)
        self.branch('model_output', 0)
        self.message(23, 'stringValue')
        self.mov(23, 0)
        self.message(23, 'UTF8String')
        self.branch('print')
        self.label('model_output')
        self.addr(0, 'display')
        self.label('print')
        self.call('puts')
        self.imm(0, 0)
        self.leave()
        self.label('test_fail')
        self.imm(0, 2)
        self.leave()

    def build(self, bundle):
        for label, length in [('display', self.CAPACITY), ('acc',8), ('pending',8),
                              ('fresh',8), ('error',8), ('field',8), ('buttons',8*len(self.KEYS))]:
            self.slot(label, bytes(length))
        self.model()
        self.interface()
        executable = bundle / 'Contents/MacOS/Calculator'
        executable.parent.mkdir(parents=True, exist_ok=True)
        info = dict(CFBundleExecutable='Calculator', CFBundleIdentifier='local.direct.calculator',
                    CFBundleName='電卓', CFBundlePackageType='APPL', CFBundleVersion='1',
                    CFBundleShortVersionString='1.0', NSHighResolutionCapable=True)
        (bundle / 'Contents/Info.plist').write_bytes(plistlib.dumps(info))
        self.write(executable)
        sign(bundle)


if __name__ == '__main__':
    if len(sys.argv) == 1:
        Calculator().build(ROOT / '電卓.app')
    elif sys.argv[1:] == ['--probe']:
        probe(ROOT / 'add')
    else:
        sys.exit('使い方: python3 build.py [--probe]')
