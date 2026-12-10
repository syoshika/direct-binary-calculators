# Writes an x64 PE directly. No compiler, assembler, linker or SDK is needed.
param([string]$Path = (Join-Path $PSScriptRoot (([char]0x96fb).ToString()+[char]0x5353+'.exe')), [switch]$Smoke)
$ErrorActionPreference='Stop'
$labels=@{}
$fixups=@()
$b=[Collections.Generic.List[byte]]::new()
$base=0x2000
function mark($name){ $labels[$name]=$base+$b.Count }
function raw([byte[]]$bytes){ $b.AddRange($bytes) }
function u16($v){ raw ([BitConverter]::GetBytes([uint16]$v)) }
function u32($v){ raw ([BitConverter]::GetBytes([uint32]$v)) }
function hex($s){ foreach($x in $s.Split(' ',[StringSplitOptions]::RemoveEmptyEntries)){ $b.Add([Convert]::ToByte($x,16)) } }
function pad($n){ while($b.Count % $n){$b.Add(0)} }
function wide($s){raw ([Text.Encoding]::Unicode.GetBytes($s+[char]0))}
function ascii($s){raw ([Text.Encoding]::ASCII.GetBytes($s+[char]0))}
function ref32($name,[bool]$relative=$false){
    $script:fixups+=,@($b,$b.Count,$name,$(if($relative){$base+$b.Count+4}else{0}))
    u32 0
}
function ins($opcode,$target){hex $opcode; ref32 $target $true}
function api($name){ins 'ff 15' $name}
function item($id,$class,$caption,$x,$y,$w,$h,$style){
    pad 4; u32 $style; u32 0
    foreach($v in @($x,$y,$w,$h,$id)){u16 $v}
    u16 65535; u16 $class; wide $caption; u16 0
}
$data=$b
mark 'dialog'
u32 0x80c800c0L; u32 0; u16 $(if($Smoke){1}else{18})
foreach($v in @(0,0,170,152)){u16 $v}
u16 0; u16 0; wide (-join [char[]](0x96fb,0x5353)); u16 10; wide 'Segoe UI'
item 100 0x82 '0' 7 7 156 15 0x50000002
if(!$Smoke){
    $keys=@('7','8','9',[char]247,'4','5','6',[char]215,'1','2','3','-','0','C','=','+')
    $ids=@(17,18,19,23,14,15,16,22,11,12,13,21,10,25,24,20)
    for($i=0;$i -lt 16;$i++){
        item $ids[$i] 0x80 ([string]$keys[$i]) (7+40*($i%4)) (25+26*[math]::Floor($i/4)) 36 22 0x50010000
    }
    item 101 0x82 '32-bit integer' 7 131 156 12 0x50000000
}
pad 4
foreach($n in 'value','acc','pending','fresh','failed'){mark $n; u32 0}
mark 'buffer'; raw ([byte[]]::new(64))
mark 'format'; wide '%d'
mark 'error'; wide 'Error'
pad 8
$imports=[ordered]@{kernel32=@('GetModuleHandleW','ExitProcess');user32=@('DialogBoxIndirectParamW','EndDialog','SetDlgItemTextW','wsprintfW')}
mark 'imports'
foreach($dll in $imports.Keys){ref32 "lookup$dll";u32 0;u32 0;ref32 "dll$dll";ref32 "iat$dll"}
raw ([byte[]]::new(20))
foreach($dll in $imports.Keys){
    mark "dll$dll";ascii "$dll.dll"
    foreach($fn in $imports[$dll]){pad 2;mark "name$fn";u16 0;ascii $fn}
    foreach($kind in 'lookup','iat'){
        pad 8;mark "$kind$dll"
        foreach($fn in $imports[$dll]){if($kind -eq 'iat'){mark $fn};ref32 "name$fn";u32 0}
        raw ([byte[]]::new(8))
    }
}
# entry point: open the modal dialog, then return its status to Windows.
$base=0x1000
$b=[Collections.Generic.List[byte]]::new();$code=$b
hex '48 83 ec 28 31 c9';api 'GetModuleHandleW'
hex '48 89 c1';ins '48 8d 15' 'dialog';hex '45 31 c0';ins '4c 8d 0d' 'callback'
hex '48 c7 44 24 20 00 00 00 00';api 'DialogBoxIndirectParamW';hex '89 c1';api 'ExitProcess'
# Dialog procedure. RBX holds the window handle and ESI holds the button ID.
mark 'callback';hex '53 56 48 83 ec 28 48 89 cb 81 fa 10 00 00 00';ins '0f 84' 'close'
hex '81 fa 11 01 00 00';ins '0f 85' 'ignore'
hex '41 0f b7 f0 83 fe 02';ins '0f 84' 'close'
hex '83 fe 19';ins '0f 84' 'clear'
ins '8b 05' 'failed';hex '85 c0';ins '0f 85' 'ignore'
hex '83 fe 0a';ins '0f 82' 'ignore';hex '83 fe 18';ins '0f 87' 'ignore'
hex '83 fe 14';ins '0f 83' 'operator'
# Digit entry with signed overflow checks.
ins '8b 05' 'fresh';hex '85 c0';ins '0f 85' 'firstDigit';ins '8b 05' 'value'
hex '6b c0 0a';ins '0f 80' 'bad';ins 'e9' 'addDigit'
mark 'firstDigit';hex '31 c0';ins '89 05' 'fresh'
mark 'addDigit';hex '83 ee 0a 01 f0';ins '0f 80' 'bad';ins 'e9' 'show'
# Operators evaluate left to right. A second operator replaces a pending one.
mark 'operator';ins '8b 05' 'pending';hex '85 c0';ins '0f 84' 'useValue'
ins '8b 0d' 'fresh';hex '85 c9';ins '0f 84' 'evaluate'
hex '83 fe 18';ins '0f 85' 'replaceOp'
mark 'evaluate';hex '89 c1';ins '8b 05' 'acc';ins '44 8b 05' 'value'
foreach($pair in @(@(20,'sum'),@(21,'sub'),@(22,'mul'))){hex '83 f9';$b.Add([byte]$pair[0]);ins '0f 84' $pair[1]}
hex '45 85 c0';ins '0f 84' 'bad';hex '3d 00 00 00 80';ins '0f 85' 'divide'
hex '41 83 f8 ff';ins '0f 84' 'bad'
mark 'divide';hex '99 41 f7 f8';ins 'e9' 'saveResult'
foreach($pair in @(@('sum','44 01 c0'),@('sub','44 29 c0'),@('mul','41 0f af c0'))){mark $pair[0];hex $pair[1];ins '0f 80' 'bad';ins 'e9' 'saveResult'}
mark 'useValue';ins '8b 05' 'value'
mark 'saveResult';ins '89 05' 'acc'
mark 'replaceOp';hex '83 fe 18';ins '0f 85' 'storeOp';hex '31 f6'
mark 'storeOp';ins '89 35' 'pending';hex 'b8 01 00 00 00';ins '89 05' 'fresh';ins '8b 05' 'acc';ins 'e9' 'show'
mark 'clear';hex '31 c0';foreach($n in 'acc','pending','fresh','failed'){ins '89 05' $n}
mark 'show';ins '89 05' 'value';hex '41 89 c0';ins '48 8d 15' 'format';ins '48 8d 0d' 'buffer';api 'wsprintfW';ins '4c 8d 05' 'buffer';ins 'e9' 'display'
mark 'bad';hex 'b8 01 00 00 00';ins '89 05' 'failed';ins '4c 8d 05' 'error'
mark 'display';hex '48 89 d9 ba 64 00 00 00';api 'SetDlgItemTextW';ins 'e9' 'handled'
mark 'close';hex '48 89 d9 31 d2';api 'EndDialog'
mark 'handled';hex 'b8 01 00 00 00';ins 'e9' 'return'
mark 'ignore';hex '31 c0'
mark 'return';hex '48 83 c4 28 5e 5b c3'
foreach($f in $fixups){
    if(!$labels.ContainsKey($f[2])){throw "Unknown symbol $($f[2])"}
    $bytes=[BitConverter]::GetBytes([int]($labels[$f[2]]-$f[3]))
    for($i=0;$i -lt 4;$i++){$f[0][$f[1]+$i]=$bytes[$i]}
}
# PE32+ headers and two sections, with separate execute and write permissions.
$codeLength=$code.Count;$dataLength=$data.Count
if($codeLength -gt 4096 -or $dataLength -gt 4096){throw 'Section exceeds reserved space'}
$b=$code;pad 512;$b=$data;pad 512
$b=[Collections.Generic.List[byte]]::new()
hex '4d 5a';raw ([byte[]]::new(58));u32 64
hex '50 45 00 00';u16 0x8664;u16 2;u32 0;u32 0;u32 0;u16 240;u16 0x23
u16 0x20b;u16 0;u32 $code.Count;u32 $data.Count;u32 0;u32 4096;u32 4096
raw ([BitConverter]::GetBytes([long]0x140000000));u32 4096;u32 512
u16 6;u16 0;u32 0;u16 6;u16 0;u32 0;u32 12288;u32 512;u32 0;u16 2;u16 0x100
foreach($size in @(1048576,4096,1048576,4096)){raw ([BitConverter]::GetBytes([long]$size))}
u32 0;u32 16;u32 0;u32 0;u32 $labels['imports'];u32 60;raw ([byte[]]::new(112))
function section($name,$length,$rva,$rawSize,$offset,$flags){
    raw ([Text.Encoding]::ASCII.GetBytes($name.PadRight(8,[char]0)));u32 $length;u32 $rva;u32 $rawSize;u32 $offset
    u32 0;u32 0;u32 0;u32 $flags
}
section '.text' $codeLength 4096 $code.Count 512 0x60000020
section '.data' $dataLength 8192 $data.Count (512+$code.Count) 0xc0000040L
pad 512;raw $code.ToArray();raw $data.ToArray()
[IO.File]::WriteAllBytes($Path,$b.ToArray())
