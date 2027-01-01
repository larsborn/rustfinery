"""
Generates per-pass differential test vectors for the PowerShell passes `Ps1ConstantFolding`
(`deobfuscation/folding.py`), `Ps1ReflectionMembers` (`reflection.py`), `Ps1SecureStringDecryptor`
(`securestring.py`) and `Ps1TypeSystemSimplifications` (`typenames.py`), which
`tests/scripts_ps1_pass_folding.rs` compares against `src/scripts/ps1/deobfuscation/{folding,
reflection,securestring,typenames}.rs`.

For every snippet and every pass, the snippet is parsed, a `Ps1ModelCache(ast, options)` is built,
ONE object of the pass is run once over the tree exactly as the pipeline runs it (`t = Cls();
t.models = cache; t.options = options; t.visit(ast)`), and the record holds `changed` and
`Ps1Synthesizer().convert(ast)`, or the name of the exception the run raised.

Snippets:

- every string constant of the matching Python tests (both as written and `inspect.cleandoc`ed);
- own snippets (below), including SecureString exports built here with PyCryptodome;
- the trees each pass actually meets inside the full pipeline: the test snippets and a sample of
  the `dps1` unit inputs (`conformance/vectors/extra/dps1*.jsonl`) are deobfuscated with every pass
  of this file hooked, and the synthesized tree in front of each visit is kept (stage `collect`,
  cached in `temp/ps1/folding/states.jsonl`).

usage: scripts_ps1_pass_folding_vectors.py [collect] [generate]
"""
from __future__ import annotations

import ast
import base64
import inspect
import json
import sys
import threading

from pathlib import Path

sys.path.insert(0, r'refinery')

from Cryptodome.Cipher import AES  # noqa: E402
from Cryptodome.Util.Padding import pad  # noqa: E402

from refinery.lib.scripts.ps1.analysis import Ps1ModelCache  # noqa: E402
from refinery.lib.scripts.ps1.deobfuscation import deobfuscate  # noqa: E402
from refinery.lib.scripts.ps1.deobfuscation.folding import Ps1ConstantFolding  # noqa: E402
from refinery.lib.scripts.ps1.deobfuscation.reflection import Ps1ReflectionMembers  # noqa: E402
from refinery.lib.scripts.ps1.deobfuscation.securestring import Ps1SecureStringDecryptor  # noqa: E402
from refinery.lib.scripts.ps1.deobfuscation.typenames import Ps1TypeSystemSimplifications  # noqa: E402
from refinery.lib.scripts.ps1.options import Ps1DeobfuscationOptions  # noqa: E402
from refinery.lib.scripts.ps1.parser import Ps1Parser  # noqa: E402
from refinery.lib.scripts.ps1.synth import Ps1Synthesizer  # noqa: E402

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parent
TESTS = Path(r'test\lib\scripts\ps1\deobfuscation')
STATES = ROOT / 'temp' / 'ps1' / 'folding' / 'states.jsonl'

PASSES = {
    'folding'      : Ps1ConstantFolding,
    'reflection'   : Ps1ReflectionMembers,
    'securestring' : Ps1SecureStringDecryptor,
    'typenames'    : Ps1TypeSystemSimplifications,
}

OWN_TESTS = [
    'test_folding.py',
    'fold_expectations.py',
    'test_typenames.py',
    'test_value_domain.py',
    'test_securestring.py',
    'test_reflection.py',
    'test_open_world_cast_folding.py',
    'test_fold_census.py',
    'test_member_read_trust_flow.py',
]

#: The option sets a snippet is run under: (preserve_bare_output, trust_eval, preserve_environment).
VARIANTS = [
    (False, False, False),
    (True, True, True),
]

MAX_DPS1 = 2500
MAX_TEXT = 4000

HEADER = '76492d1116743f0423413b16050a5345'


def export(plain: bytes, key: bytes, iv: bytes = bytes(range(16)), *, padded=True, field_sep='|') -> str:
    """
    The text `ConvertFrom-SecureString -Key` writes for the UTF-16LE code units `plain`.
    """
    data = pad(plain, 16) if padded else plain
    ciphertext = AES.new(key, AES.MODE_CBC, iv).encrypt(data)
    inner = F'2{field_sep}{base64.b64encode(iv).decode()}{field_sep}{ciphertext.hex()}'
    return HEADER + base64.b64encode(inner.encode('utf-16le')).decode()


def securestring_snippets() -> list[str]:
    k16 = bytes(range(1, 17))
    k24 = bytes(range(1, 25))
    k32 = bytes(range(1, 33))
    out = []

    def pipe(text, key_spelling, tail=''):
        out.append(F"$s = '{text}' | ConvertTo-SecureString {key_spelling}{tail}")

    pw = 'pw'.encode('utf-16le')
    pipe(export(pw, k16), '-Key (1..16)')
    pipe(export(pw, k16), '-Key (16..1)')
    pipe(export(pw, bytes(range(16, 0, -1))), '-Key (16..1)')
    pipe(export(pw, k24), '-Key (1..24)')
    pipe(export(pw, k32), '-Key (1..32)')
    pipe(export(pw, k32), '-k (1..32)')
    pipe(export(pw, k32), '-ke (1..32)')
    pipe(export(pw, k32), '-KEY:(1..32)')
    pipe(export(pw, k16), '-Key 1..16')
    pipe(export(pw, k16), '-Key @(1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16)')
    pipe(export(pw, k16), '-Key ([byte[]](1..16))')
    pipe(export(pw, k16), '-Key (0..15)')
    pipe(export(pw, bytes(range(240, 256))), '-Key (240..255)')
    pipe(export(pw, k16), '-Key (250..265)')
    pipe(export(pw, k16), '-Key (-1..14)')
    pipe(export(pw, k16), '-Key (1..15)')
    pipe(export(pw, k16), '-Key $k')
    pipe(export(pw, k16), '-SecureKey $k')
    pipe(export(pw, k16), '')
    for plain in ['', 'a', 'hello world', 'Pw\u04161', 'x' * 40, "it's", '\U0001F600', 'tab\there', 'line\nbreak']:
        pipe(export(plain.encode('utf-16le', 'surrogatepass'), k16), '-Key (1..16)')
    pipe(export(b'\x00\xd8', k16), '-Key (1..16)')
    pipe(export(b'\x00\xdc\x41\x00', k16), '-Key (1..16)')
    pipe(export(b'abc', k16), '-Key (1..16)')
    pipe(export(b'abcdefghijklmnop', k16, padded=False), '-Key (1..16)')
    pipe(export(pw, k16, field_sep=':'), '-Key (1..16)')
    good = export(pw, k16)
    pipe(good[:-4], '-Key (1..16)')
    pipe(good + '=', '-Key (1..16)')
    pipe(good.rstrip('='), '-Key (1..16)')
    pipe(good[:40], '-Key (1..16)')
    pipe('76492d1116743f0423413b16050a5345', '-Key (1..16)')
    pipe('not base64!', '-Key (1..16)')
    pipe('', '-Key (1..16)')
    pipe(good.replace('76492d', '76492e'), '-Key (1..16)')
    out.append(F"'{good}' | ConvertTo-SecureString -Key (1..16) | Write-Host")
    out.append(F"'{good}' | ConvertTo-SecureString -Key (1..16) -Force")
    out.append(F"'{good}' | convertto-securestring -Key (1..16)")
    out.append(F"'{good}' | & ConvertTo-SecureString -Key (1..16)")
    out.append(F"'{good}' | Microsoft.PowerShell.Security\\ConvertTo-SecureString -Key (1..16)")
    out.append(F"Set-Alias ConvertTo-SecureString Write-Host; '{good}' | ConvertTo-SecureString -Key (1..16)")
    out.append(F"'{good}', '{good}' | ConvertTo-SecureString -Key (1..16)")
    out.append(F'"{good}" | ConvertTo-SecureString -Key (1..16)')
    out.append(F"'{good}' | ConvertTo-SecureString -Key (1..16) 2>$null")
    out.append(F"'{good}' | ConvertTo-SecureString -Key (1..16); '{export(b'q\\x00', k32)}' | ConvertTo-SecureString -Key (1..32)")
    return out


OWN = [
    "'abc'.Length; 'abc'.Count; (1,2,3).Count; @().Count; $null.Count; ([char]65).Length; (1).Rank",
    "@(1,2,3)[0]; @(1,2,3)[-1]; @(1,2,3)[0,2]; @(1,2,3)[0,0]; @(1,2,3)[5]; 'hello'[1]; 'hello'[1,2]; 'hello'[-9]",
    "@{a=1; b=2}['A']; @{a=1}[[char]97]; @{1='x'}['1']; @{a=(Start-Process calc)}['b']",
    "1..5; 5..1; 1..20; (1..3)..4; $a..3; [int]'x'..3",
    "-join ('a','b'); ('a','b') -join '-'; 'a,b' -split ','; 'a,b,c' -split ',', 2; 'aXb' -csplit 'x'",
    "'abc' -replace 'b','x'; 'abc' -creplace 'B','x'; 'abc' -ireplace 'B','x'; $x -replace [char]98, 'y'",
    "'{0}{1}' -f 'a','b'; '{0:X}' -f 255; '{0' -f 1; '{1}' -f 1",
    "'abc'.ToUpper(); 'abc'.Substring(1); 'abc'.Substring([char]1); 'a,b;c'.Split(',;'); 'abc'.Split([char]98); 'a9b'.Split(57)",
    "'abc'.ToCharArray(); 'abc'.Replace('b','x'); 'abc'.IndexOf('c'); 'abc'.StartsWith('a'); 'abc'.Contains('z')",
    "(5).ToString(); (1.5).ToString(); ([char]65).ToUpper(); 'x'.NoSuchMethod(); 'abc'.Insert(1, 'z')",
    "[Convert]::ToInt32('FF', 16); [Convert]::ToInt32('FFFFFFFF', 16); [Convert]::ToByte('FF', 16); [Convert]::ToInt32(' 5 ')",
    "[Convert]::ToInt32('0x10'); [Convert]::ToInt32('7.5'); [Convert]::ToInt64(5); [Convert]::ToInt32(2.5); [Convert]::ToInt32('101', 2)",
    "[Convert]::ToChar(65); [Convert]::ToChar(1.5); [Convert]::ToChar(70000); [Convert]::FromBase64String('aGk=')",
    "[Text.Encoding]::UTF8.GetString([byte[]](104,105)); [System.Text.Encoding]::Unicode.GetString(@(104,0,105,0))",
    "[string]::Concat('a','b'); [String]::Join('-', @('a','b')); [string]::Join(',', 1, 2)",
    "[regex]::Replace('abc','b','x'); [regex]::Replace('abc','B','x','IgnoreCase'); [regex]::Replace('abc','b','x', 64)",
    "[regex]::Matches('a1b2','\\d') | %{ $_.Value }; [regex]::Match('a1b2','\\d').Value; [regex]::Matches('abc','z').Value",
    "-join [regex]::Matches('a1b2','\\d'); [regex]::Matches('a1b2','\\d', 'RightToLeft').Value; [regex]::Matches('aa', 'a', 4)",
    "[BitConverter]::ToString([byte[]](1,2,255)); [BitConverter]::ToString([byte[]](1,2), 1); [BitConverter]::ToString([byte[]](1,2), 2)",
    "[Environment]::GetEnvironmentVariable('windir'); [Environment]::GetEnvironmentVariable('nope'); $env:windir = 'x'; [Environment]::GetEnvironmentVariable('WINDIR')",
    "1 + 2; 2147483647 + 1; 0xFFFFFFFF -bxor 0x5A; 'a' + 'b'; 'a' * 3; 'a' * 5000; @(1) + 'a'; (1,2) + (5,6); @(1,2) + [char]65",
    "'x' + $y; $env:a + 'x'; $y + 'x'; ($x + 'a') + 'b'; 'a' + $env:b",
    "1 -eq 1; 'a' -eq 'A'; 'a' -ceq 'A'; 5 -gt 3; 'abc' -like 'a*'; 'abc' -match 'b'; $x -match [char]98",
    "1 -is [int]; 'a' -isnot [string]; $x -is [int]; 1 -is 'int'",
    "-5; +'3'; -bnot 0; -not $true; !0; -'x'",
    "'abc'.pstypenames; (1).PSTypeNames; 'abc'.NoSuch; Set-StrictMode -Version 2; 'abc'.NoSuch; $null.Count",
    "$a = 'x'.Length; function f { 'abc'.Count }; Update-TypeData -TypeName System.String -MemberType NoteProperty -MemberName Foo -Value 1; 'a'.Foo",
    "$x = [Text.Encoding].GetProperty('UTF8').GetValue($Null); $y = [Text.Encoding].GetProperty('utf8').GetValue($Null)",
    "$x = [Convert].GetMethod('FromBase64String', [type[]]@([string])).Invoke($Null, @('aGk='))",
    "$x = [Math].GetMethod('Abs', [type[]]@([int])).Invoke($Null, @(5)); $y = [Math].GetMethod('Max', [type[]]@([int], [int])).Invoke($Null, @(1, 2))",
    "$x = [Console].GetMethod('WriteLine', [type[]]@([string])).Invoke($Null, @('hi')); $p = [Environment].GetProperty('MachineName').GetValue($null)",
    "('abc' | Get-Member)[0].Name; ('abc' | gm -MemberType Method)[1].Name; ($x | Get-Member)[0].Name; ([int]5 | Get-Member)[0].Name",
    "'GetCmdlets'.Name; $x.name; 'abc'.length; 'abc'.substring(1); [string]::join(',', @('a')); [Math]::abs(-1)",
    "$s = 'abc'; $s.length; $s.ToUpper.Invoke(); $h = @{}; $h.Keys.Invoke(); [Math]::Abs.Invoke(-1); 'x'.Trim.Invoke()",
    "function Get-Member { 1 }; ('abc' | Get-Member)[0].Name",
    "Set-Alias gm Write-Host; ('abc' | gm)[0].Name",
]


def test_strings(names: list[str]) -> list[str]:
    seen: set[str] = set()
    found: list[str] = []

    def add(text: str):
        if not text.strip() or len(text) > MAX_TEXT or text in seen:
            return
        seen.add(text)
        found.append(text)

    for name in names:
        path = TESTS / name
        if not path.exists():
            continue
        tree = ast.parse(path.read_text(encoding='utf8'))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                add(node.value)
                add(inspect.cleandoc(node.value))
    return found


def dps1_inputs() -> list[str]:
    seen: set[str] = set()
    found: list[str] = []
    for path in sorted((ROOT / 'conformance' / 'vectors' / 'extra').glob('dps1*.jsonl')):
        with path.open(encoding='utf8') as fd:
            for line in fd:
                record = json.loads(line)
                data = record.get('input')
                if not isinstance(data, str) or not data.startswith('t:'):
                    continue
                if record.get('argv'):
                    continue
                text = data[2:]
                if len(text) > MAX_TEXT or text in seen:
                    continue
                seen.add(text)
                found.append(text)
    step = max(1, len(found) // MAX_DPS1)
    return found[::step][:MAX_DPS1]


def parse(text: str):
    try:
        return Ps1Parser(text).parse()
    except Exception:
        return None


def on_big_stack(work):
    sys.setrecursionlimit(10000)
    threading.stack_size(0x0C800000)
    result = []
    thread = threading.Thread(target=lambda: result.append(work()))
    thread.start()
    thread.join()
    return result[0] if result else None


def collect():
    """
    Run the full pipeline over the test snippets and a sample of the unit inputs and keep the tree
    each pass of this file meets, synthesized, together with the options of the run.
    """
    states: dict[tuple, None] = {}
    originals = {}

    def hook(name, cls):
        original = cls.visit

        def visit(self, node):
            if getattr(self, '_hooked_entry', False):
                return original(self, node)
            try:
                text = Ps1Synthesizer().convert(node)
            except RecursionError:
                text = None
            if text is not None and len(text) <= MAX_TEXT:
                o = self.options
                flags = (o.preserve_bare_output, o.trust_eval, o.preserve_environment) if o else (False, False, False)
                states[(name, flags, text)] = None
            self._hooked_entry = True
            try:
                return original(self, node)
            finally:
                self._hooked_entry = False

        originals[cls] = original
        cls.visit = visit

    for name, cls in PASSES.items():
        hook(name, cls)
    sources = test_strings(sorted(p.name for p in TESTS.glob('*.py'))) + dps1_inputs()
    for k, source in enumerate(sources):
        if k % 200 == 0:
            print(F'collect {k}/{len(sources)} states={len(states)}', file=sys.stderr)
        tree = parse(source)
        if tree is None:
            continue
        try:
            deobfuscate(tree)
        except BaseException as e:
            if isinstance(e, KeyboardInterrupt):
                raise
    for cls, original in originals.items():
        cls.visit = original
    STATES.parent.mkdir(parents=True, exist_ok=True)
    with STATES.open('w', encoding='utf8') as fd:
        for name, flags, text in states:
            fd.write(json.dumps({'pass': name, 'options': list(flags), 'source': text}) + '\n')


def run_pass(cls, source: str, flags):
    tree = parse(source)
    if tree is None:
        return None
    options = Ps1DeobfuscationOptions(
        preserve_bare_output=flags[0], trust_eval=flags[1], preserve_environment=flags[2])
    t = cls()
    t.models = Ps1ModelCache(tree, options)
    t.options = options
    try:
        before = Ps1Synthesizer().convert(tree)
    except RecursionError:
        before = None
    try:
        t.visit(tree)
    except RecursionError:
        return {'error': 'RecursionError'}
    except Exception as e:
        return {'error': type(e).__name__}
    try:
        output = Ps1Synthesizer().convert(tree)
    except RecursionError:
        return {'error': 'RecursionError(synth)'}
    if output == before:
        return {'changed': bool(t.changed), 'same': True}
    return {'changed': bool(t.changed), 'output': output}


def generate():
    jobs: dict[str, dict[tuple, None]] = {name: {} for name in PASSES}
    own = OWN + securestring_snippets() + test_strings(OWN_TESTS)
    for name in PASSES:
        for source in own:
            for flags in VARIANTS:
                jobs[name][(flags, source)] = None
    if STATES.exists():
        with STATES.open(encoding='utf8') as fd:
            for line in fd:
                record = json.loads(line)
                jobs[record['pass']][(tuple(record['options']), record['source'])] = None
    for name, cls in PASSES.items():
        out = HERE / 'core' / F'scripts_ps1_pass_{name}.jsonl'
        count = 0
        with out.open('w', encoding='utf8', newline='\n') as fd:
            for k, (flags, source) in enumerate(jobs[name]):
                if k % 500 == 0:
                    print(F'{name} {k}/{len(jobs[name])}', file=sys.stderr)
                result = run_pass(cls, source, flags)
                if result is None:
                    continue
                record = {'source': source, 'options': list(flags), **result}
                fd.write(json.dumps(record, ensure_ascii=False) + '\n')
                count += 1
        print(F'{name}: {count} vectors -> {out}', file=sys.stderr)


#: Nested shapes whose depth the recursion limit bounds: a function of the depth to the snippet.
SHAPES = {
    'sum'     : lambda n: '1' + ' + 1' * n,
    'concat'  : lambda n: "'a'" + " + 'b'" * n,
    'member'  : lambda n: '$x' + '.Length' * n,
    'invoke'  : lambda n: "'a'" + '.ToString()' * n,
    'parens'  : lambda n: '(' * n + '1' + ')' * n,
    'unary'   : lambda n: '-' * n + '1',
    'index'   : lambda n: "'abc'" + '[0]' * n,
    'pipe'    : lambda n: '$(' * n + "'x' | Write-Host" + ')' * n,
    'block'   : lambda n: '{' * n + '1' + '}' * n,
    'getmeth' : lambda n: "[Convert].GetMethod('FromBase64String', [type[]]@([string])).Invoke($Null, @(" * n + "'aGk='" + '))' * n,
}


def calibrate():
    """
    For every pass and shape, the depth at which the run first raises `RecursionError`, found by a
    binary search, and the rows on both sides of it (`scripts_ps1_pass_<name>_calib.jsonl`).
    """
    flags = (False, False, False)
    for name, cls in PASSES.items():
        rows = []
        for shape, make in SHAPES.items():
            def fails(n):
                result = run_pass(cls, make(n), flags)
                return result is None or result.get('error') == 'RecursionError'
            lo, hi = 1, 1
            while not fails(hi) and hi < 20000:
                lo, hi = hi, hi * 2
            if not fails(hi):
                continue
            while hi - lo > 1:
                mid = (lo + hi) // 2
                if fails(mid):
                    hi = mid
                else:
                    lo = mid
            for n in (lo - 1, lo, hi, hi + 1):
                source = make(n)
                result = run_pass(cls, source, flags)
                if result is None:
                    continue
                rows.append({'source': source, 'options': list(flags), **result})
            print(F'{name} {shape}: limit {hi}', file=sys.stderr)
        out = HERE / 'core' / F'scripts_ps1_pass_{name}_calib.jsonl'
        with out.open('w', encoding='utf8', newline='\n') as fd:
            for row in rows:
                fd.write(json.dumps(row, ensure_ascii=False) + '\n')


if __name__ == '__main__':
    stages = sys.argv[1:] or ['collect', 'generate']
    if 'calibrate' in stages:
        on_big_stack(calibrate)
    if 'collect' in stages:
        on_big_stack(collect)
    if 'generate' in stages:
        on_big_stack(generate)
