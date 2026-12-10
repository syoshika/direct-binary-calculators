import ctypes as c
from ctypes import wintypes as w
from pathlib import Path
import subprocess
import time

u = c.windll.user32
enum = c.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
u.GetDlgItem.argtypes = [w.HWND, c.c_int]
u.GetDlgItem.restype = w.HWND
u.SendMessageW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]
u.GetWindowTextW.argtypes = [w.HWND, w.LPWSTR, c.c_int]
import sys
for exe in map(Path, sys.argv[1:]):
    p = subprocess.Popen([exe])
    windows = []
    @enum
    def visit(hwnd, unused):
        pid = w.DWORD()
        u.GetWindowThreadProcessId(w.HWND(hwnd), c.byref(pid))
        if pid.value == p.pid:
            windows.append(hwnd)
        return True
    try:
        for _ in range(250):
            u.EnumWindows(visit, 0)
            if windows or p.poll() is not None:
                break
            time.sleep(.04)
        assert windows, p.poll()
        hwnd = windows[0]
        def display():
            buf = c.create_unicode_buffer(128)
            u.GetWindowTextW(u.GetDlgItem(hwnd, 100), buf, 128)
            return buf.value
        assert display() == '0'
        if exe.stem != 'smoke':
            keys = dict(zip('+-*/=C', range(20,26)))
            keys.update({str(i):10+i for i in range(10)})
            for sequence, expected in [('12+34=','46'),('C3-8=','-5'),('/2=','-2'),('C7*6=','42'),('C9/0=','Error'),('C8+2=','10'),('C2147483647+1=','Error'),('C2147483648','Error'),('C50000*50000=','Error'),('C2+3*4=','20'),('C8+-3=','5')]:
                for key in sequence:
                    button = u.GetDlgItem(hwnd, keys[key])
                    assert button
                    u.SendMessageW(button, 0xf5, 0, 0)
                assert display() == expected, (sequence,display(),expected)
                print(sequence,expected)
        u.SendMessageW(hwnd, 0x10, 0, 0)
        assert p.wait(3) == 0
        print(exe.stem.encode('ascii', 'backslashreplace').decode(), 'OK')
    finally:
        if p.poll() is None:
            p.kill()
