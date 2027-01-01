"""
Fourth set of benign stand-ins for published pipelines; registers into the lists of
`published_inputs2.py` (imported at the end of `published_inputs3.py`). Same conventions as there.

This set covers the pipelines found in the third web search (`temp/pipelines/web_more.jsonl`) and
the catalogued pipelines that the earlier sets left undriven. Where a stand-in needs a writer
for a container format that the standard library lacks, the writers that the format agents built
for their unit corpora are reused from `temp/` (the same practice as `inno_vectors.py` and
`installer_vectors.py`):

- `temp/office/vba/make_corpus.py` (VBA projects in Word documents),
- `temp/office/doc/mkmsi2.py` (MSI databases: string pool, column catalog, table streams),
- `temp/installers/pyi/gen.py` (PyInstaller CArchive and PYZ),
- `temp/installers/nuitka/gen.py` (Nuitka onefile payloads),
- `temp/inno/corpus/synthetic/` (synthetic Inno Setup installers written by the Inno agents).

Tools of this machine that write stand-ins: the C# compiler of the .NET Framework, `javac`/`java`
(a Java serialization stream), `Aut2exe` (a compiled AutoIt script). Their outputs are checked
with `no_personal` and kept in `temp/pipelines/cache` so that re-recording gives the same bytes.

Units that the publications call by a former name are mapped the way the refinery CHANGELOG
documents the rename: `cfmt` -> `pf` (0.6.x), `xtvba` -> `vbamc`, `peslice` -> `vsnip` (0.3.11,
"In their place, the cross-format units vsnip and vsect can now be used"); the variable `offset`
that `rex` once set is now `start`.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import struct
import subprocess
import sys
import zlib

from pathlib import Path

from published_formats import build_pe64
from published_inputs import cached, junk, ref, tiny_pe, zipped
from published_inputs2 import BASE, by_id, ef_files, emit_files, no_personal, undriven
from published_inputs3 import dotnet_assembly, ungarble
from published_pe import build_pe

TEMP = BASE / 'temp'


def _module(name: str, path: Path):
    """
    Imports a corpus writer of another agent from `temp/` by path.
    """
    if name in sys.modules:
        return sys.modules[name]
    folder = str(path.parent)
    if folder not in sys.path:
        sys.path.insert(0, folder)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def rename(old: str, new: str):
    """
    A rewrite that replaces the command word of every stage called `old` by `new`.
    """
    def rewrite(stages):
        return [[new, *s[1:]] if s[0] == old else s for s in stages]
    return rewrite


def chain(*rewrites):
    def rewrite(stages):
        for r in rewrites:
            stages = r(stages)
        return stages
    return rewrite


def replace_tokens(mapping: dict[str, str]):
    """
    A rewrite that replaces whole tokens (shell variables of a script, renamed variables).
    """
    def rewrite(stages):
        return [[mapping.get(t, t) for t in s] for s in stages]
    return rewrite


def replace_stage(word: str, new: list[list[str]]):
    """
    A rewrite that replaces the stage whose command word is `word` by the given stages; frame
    brackets at the end of the replaced stage are kept on the last new stage.
    """
    def rewrite(stages):
        out = []
        for s in stages:
            if s[0] == word:
                brackets = [t for t in s[1:] if t and not t.strip('[]')]
                out.extend(new[:-1])
                out.append([*new[-1], *brackets])
            else:
                out.append(s)
        return out
    return rewrite


# =================================================================================================
# New publications (temp/pipelines/web_more.jsonl)
# -------------------------------------------------------------------------------------------------
# utkonos: BinjaDump snippets emulated with vstack

def binjadump():
    """
    Three code snippets as BinjaDump writes them (raw x64 code of one function each). Every snippet
    writes three separate stack buffers; the third holds the decoded string, cut by a NUL and by
    the byte 0x86 that the publication terminates on.
    """
    def snippet(strings: list[bytes]) -> bytes:
        code = bytearray(b'\x48\x81\xEC\x00\x01\x00\x00')  # sub rsp, 0x100
        for base, text in zip((0x00, 0x40, 0x80), strings):
            for k, c in enumerate(text):
                code += b'\xC6\x84\x24' + struct.pack('<I', base + k) + bytes([c])  # mov byte [rsp+d32], c
        code += b'\x48\x81\xC4\x00\x01\x00\x00'
        return bytes(code)
    return {
        'binjadump_1.dat': snippet([b'first buffer', b'second buffer', b'harmless.example.net\0pad']),
        'binjadump_2.dat': snippet([b'alpha one', b'beta two', b'/harmless/path\x86trailer']),
        'binjadump_3.dat': snippet([b'one', b'another', b'HarmlessMutexName']),
    }


_BJ = binjadump()
by_id('pa0f26f4e12', files=_BJ, rewrite=emit_files(_BJ, 'binjadump*.dat', sorted(_BJ)),
      note='the shell glob binjadump*.dat expands to three snippet stand-ins (sorted by name)')


# -------------------------------------------------------------------------------------------------
# jershmagersh/ungarble scripts/vstack.sh: $1 sample file, $2 start address, $3 stop address

_UNGARBLE_VARS = replace_tokens({'$2': '0x0046286a', '-s=$3': '-s=0x00462af2', '$1': 'sample.bin'})


def ungarble_script():
    return {'sample/$1': ungarble()['sample.bin']}


def stop_as_range(stages):
    # vstack has no -s (stop) option any more; the stop address is written as A:END
    out = []
    for s in stages:
        if s[0] == 'vstack':
            stop = next((t[3:] for t in s if t.startswith('-s=')), None)
            if stop is not None:
                s = [t for t in s if not t.startswith('-s=')]
                s[-1] = F'{s[-1]}:{stop}'
        out.append(s)
    return out


for _pid in ('pc5b178c6dc', 'p21b9210761', 'p6426caa624'):
    by_id(_pid, files=ungarble_script, rewrite=_UNGARBLE_VARS,
          note='the script variables are set: $1 the Go sample stand-in, $2 0x0046286a, $3 0x00462af2 (as in the '
               'Ungarble post)')
for _pid in ('p21b9210761', 'p6426caa624'):
    by_id(_pid, files=ungarble_script, rewrite=chain(_UNGARBLE_VARS, stop_as_range),
          note='variant: vstack of this refinery version has no -s option; the stop address is given as '
               '0x0046286a:0x00462af2')


# -------------------------------------------------------------------------------------------------
# @rattle on infosec.exchange: a script with a base64 batch stage, a .NET stage with a resource

_RATTLE_K1 = base64.b64decode('N5z0evLls1IlJYbnQ+51fNQmS8rswU+z5y6cm7uxMnc=')
_RATTLE_K2 = base64.b64decode('2sVIBdI/CCWkFLf82Gu5StnXRgQ8OADre428BwFIbLQ=')


def _xor(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[k % len(key)] for k, b in enumerate(data))


def rattle_stage0():
    stage1 = rattle_stage1()['stage1.exe']
    inner = base64.b64encode(_xor(zlib.compress(stage1), _RATTLE_K1)).decode()
    batch = ('@echo off\r\nset harm=pow\r\nset less=ershell\r\nset v=-nop -w hidden\r\n'
             F'%harm%%less% %v% -c "$d=\'{inner}\'; Write-Output harmless"\r\nexit /b\r\n')
    outer = base64.b64encode(batch.encode()).decode()
    script = F'// harmless stand-in loader\nvar a = "{outer}";\nvar b = "short";\nWScript.Echo(b);\n'
    return {'stage0.txt': script.encode()}


def rattle_stage1():
    def build():
        payload = _xor(zlib.compress(tiny_pe()), _RATTLE_K2)
        import tempfile
        csc = 'C:/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        with tempfile.TemporaryDirectory(dir=BASE / 'temp' / 'pipelines') as folder:
            folder = Path(folder)
            (folder / 'payload.exe').write_bytes(payload)
            (folder / 'a.cs').write_text(
                'using System;\nclass Harmless {\n    static void Main() { Console.WriteLine("harmless stage one"); }\n}\n',
                encoding='utf8')
            subprocess.run([csc, '/nologo', '/optimize+', '/debug-', F'/resource:{folder / "payload.exe"},payload.exe',
                            F'/out:{folder / "a.exe"}', str(folder / 'a.cs')], check=True, capture_output=True)
            return no_personal((folder / 'a.exe').read_bytes())
    return {'stage1.exe': cached('dotnet_rattle_stage1.exe', build)}


by_id('p2c7924a338', files=rattle_stage0,
      note='a JScript stand-in whose largest base64 string is a batch script that starts PowerShell')
by_id('p5e5e1cd831', files=rattle_stage0,
      note='the batch script holds a second base64 string: the .NET stage-one stand-in, zlib-compressed and XOR-encrypted '
           'with the published key')
by_id('p6d81e39991', files=rattle_stage1,
      note='a .NET assembly compiled with csc that embeds the managed resource payload.exe: a PE stand-in, '
           'zlib-compressed and XOR-encrypted with the published key')


# -------------------------------------------------------------------------------------------------
# binref/refinery pull request 50: a ZIP with a Java-serialized nested HashMap

JAVA_SOURCE = '''import java.io.*;
import java.util.*;
public class Listeners {
    public static void main(String[] args) throws Exception {
        HashMap<String, Object> inner = new HashMap<>();
        inner.put("host", "listener.example.net");
        inner.put("port", Integer.valueOf(8443));
        HashMap<String, Object> second = new HashMap<>();
        second.put("host", "192.0.2.44");
        second.put("port", Integer.valueOf(80));
        HashMap<String, Object> outer = new HashMap<>();
        outer.put("https", inner);
        outer.put("http", second);
        outer.put("name", "harmless listeners");
        ObjectOutputStream out = new ObjectOutputStream(new FileOutputStream(args[0]));
        out.writeObject(outer);
        out.close();
    }
}
'''


def java_listeners() -> bytes:
    def build():
        import os
        import tempfile
        with tempfile.TemporaryDirectory(dir=BASE / 'temp' / 'pipelines') as folder:
            folder = Path(folder)
            (folder / 'Listeners.java').write_text(JAVA_SOURCE, encoding='utf8')
            subprocess.run(['javac', 'Listeners.java'], cwd=folder, check=True, capture_output=True)
            env = dict(os.environ, JAVA_TOOL_OPTIONS='')
            subprocess.run(['java', '-cp', str(folder), 'Listeners', str(folder / 'listeners.ser')], check=True,
                           capture_output=True, env=env)
            return no_personal((folder / 'listeners.ser').read_bytes())
    return cached('java_listeners.ser', build)


def listeners_zip():
    return {'listeners.zip': zipped({'listeners.ser': java_listeners()})}


by_id('p7074c4cb79', rewrite=ef_files(listeners_zip),
      note='ef replaced by emit of the stand-in (the pipeline does not read the path variable); a ZIP holding a Java '
           'serialization stream (written by java.io.ObjectOutputStream from the Java program in published_inputs4) '
           'of a HashMap with two nested HashMaps')


# =================================================================================================
# Pipelines that the earlier sets left undriven
# -------------------------------------------------------------------------------------------------
# former unit names

def kpot():
    plain = b'kernel32.dl'
    enc = bytes(b ^ 0xB4 for b in plain)
    data = junk(0xA5C, 91) + enc + b'\xB4' * 5 + junk(0x40, 92)
    return {'67f8302a2fd28d15f62d6d20d748bfe350334e5353cbdef112bd1f8231b5599d':
            build_pe([('.text', b'\xC3' * 16), ('.data', data)])}


def peslice_to_vsnip(stages):
    out = []
    for s in stages:
        if s[0] == 'peslice':
            s = ['vsnip', F'{s[1]}:{s[3]}']
        out.append(s)
    return out


by_id('p337388aea2', files=kpot, rewrite=peslice_to_vsnip,
      note='peslice (removed in 0.3.11, replaced by vsnip) is mapped: `peslice 0x00402a5c -t 11` -> '
           '`vsnip 0x00402a5c:11`; a PE stand-in with an XOR-encrypted string at 0x00402a5c')


def vba_document(body: str) -> bytes:
    corpus = _module('make_corpus', TEMP / 'office' / 'vba' / 'make_corpus.py')
    module = corpus.std_module('Module1', body=body)
    return corpus.doc(corpus.project('Project', modules=[corpus.doc_module(), module]))


MALDOC_VBA = ('Sub Harmless()\r\n    Dim s As String\r\n    s = "aGFybWxlc3MgdGVzdCBzdHJpbmc="\r\n'
              '    s = s & Chr(72) & Chr(105)\r\n    Debug.Print s\r\nEnd Sub\r\n')


def obfuscated_doc():
    return {'file': vba_document(MALDOC_VBA)}


by_id('pb5262bf1c9', files=obfuscated_doc, rewrite=chain(rename('emit.exe', 'emit'), rename('xtvba', 'vbamc')),
      note='xtvba was renamed to vbamc (CHANGELOG); a Word document stand-in with a VBA project (written by '
           'temp/office/vba/make_corpus.py) whose Module1 holds harmless code')
by_id('pb5262bf1c9', files=obfuscated_doc, rewrite=chain(rename('emit.exe', 'emit'), rename('xtvba', 'vbamc'),
                                                       replace_tokens({'Macros/VBA/Module1': 'Project/Module1'})),
      note='variant: vbamc names a module by project and module name (Project/Module1), not by the stream path '
           'Macros/VBA/Module1 that xtvba used; as published, the pattern selects nothing')
by_id('pe115aabaf1', files=lambda: {'ee103f8d64cd8fa884ff6a041db2f7aa403c502f54e26337c606044c2f205394': vba_document(MALDOC_VBA)},
      note='a Word document stand-in with a VBA project (written by temp/office/vba/make_corpus.py)')


def risepro():
    """
    Stack strings as MSVC writes them: `mov dword [ebp-d8], imm32` (C7 45 d8 imm32) and
    `mov dword [ebp-d32], imm32` (C7 85 d32 imm32). The immediates of one function are encrypted with
    the running key S = -101, -100, ... (alu -s "0-101" --inc "B^S").
    """
    def function(text: bytes, long: bool) -> bytes:
        text = text + b'\0' * (-len(text) % 4)
        enc = bytes(b ^ ((k - 101) & 0xFF) for k, b in enumerate(text))
        code = bytearray(b'\x55\x8B\xEC\x83\xEC\x60')
        for k in range(0, len(enc), 4):
            if long:
                code += b'\xC7\x85' + struct.pack('<i', -0x100 + k) + enc[k:k + 4]
            else:
                code += b'\xC7\x45' + bytes([(0xA0 + k) & 0xFF]) + enc[k:k + 4]
        code += b'\x8B\xE5\x5D\xC3' + b'\xCC' * 12
        return bytes(code)
    blob = junk(0x40, 93) + function(b'harmless\\config\\"value".ini', False) + junk(0x30, 94) \
        + function(b'Software\\Harmless\\Settings', True) + junk(0x40, 95)
    return {'sample': blob}


by_id('p2071138e2a', files=risepro, rewrite=chain(
    rename('cfmt', 'pf'), replace_tokens({'offset': 'start'})),
    note='cfmt was renamed to pf and the rex variable offset is now called start (CHANGELOG); the stand-in holds two '
         'functions whose stack-string immediates are encrypted with the running key the pipeline decrypts with. As '
         'published, the shell turns `resub \\\\ \\\\` into the regular expression consisting of one backslash, '
         'which Python rejects')
by_id('p2071138e2a', files=risepro, rewrite=chain(
    rename('cfmt', 'pf'), replace_tokens({'offset': 'start'}),
    lambda st: [['resub', '\\\\', '\\\\\\\\'] if s[0] == 'resub' and s[1] == '\\' else s for s in st]),
    note='variant: cfmt -> pf, offset -> start, and the first resub written as it is meant (a literal backslash '
         'doubled: regular expression \\\\, replacement \\\\\\\\)')


# -------------------------------------------------------------------------------------------------
# local scripts inside a frame: the script is replaced by a refinery stage that produces what the
# script would produce for the stand-in (`emit` of its output, or a refinery cipher in place of
# a custom cipher); the note of every vector says which.

def authenticator():
    key = b'harmless-solve-key-2025'
    plain = b'harmless_authenticator_stand_in_flag'
    nonce = 0
    while True:
        enc = ref(F'rc4 h:{(key + bytes([nonce])).hex()}', plain)
        if 0 not in enc:
            break
        nonce += 1
    key = key + bytes([nonce])
    data = junk(0x180, 96) + enc + b'\0' + junk(0x40, 97)
    pe = build_pe64([('.text', b'\xC3' * 16), ('.data', data)], rvas={'.data': 0x97000})
    return {'FlareAuthenticator.exe': pe, 'key': key}


by_id('p1a8e65da35', files=authenticator, rewrite=replace_stage('./solve', [['emit', 'h:' + authenticator()['key'].hex()]]),
      note='the local tool ./solve is replaced by `emit` of the key it would print for the stand-in; a PE64 stand-in '
           'with an RC4-encrypted, NUL-terminated string at 0x140097180')


def ntfsm():
    text = b'harmless state machine password: hunter2-harmless\n'
    key = hashlib.sha256(text).digest()
    iv = bytes(range(0x30, 0x40))
    enc = ref(F'aes -R --iv h:{iv.hex()} h:{key.hex()}', b'harmless ntfsm flag stand-in @flare-on.example')
    blob = iv + enc
    code = bytearray(b'\x48\x81\xEC\x00\x02\x00\x00')  # sub rsp, 0x200
    for k in range(0, len(blob), 8):
        code += b'\x48\xB8' + blob[k:k + 8]  # mov rax, imm64
        code += b'\x48\x89\x84\x24' + struct.pack('<I', 0x40 + k)  # mov [rsp+0x40+k], rax
    code += b'\x48\x81\xC4\x00\x02\x00\x00'
    text_section = b'\xCC' * 0x6CF + bytes(code) + b'\xC3'
    pe = build_pe64([('.s0', b'\xC3' * 16), ('.text', text_section)], rvas={'.text': 0xB000})
    return {'ntfsm.exe': pe, 'text': text}


by_id('pe79f13b1f4', files=ntfsm, rewrite=replace_stage('./parse', [['emit', 'h:' + ntfsm()['text'].hex()]]),
      note='the local tool ./parse is replaced by `emit` of the text it would print; a PE64 stand-in whose code at RVA '
           '0xb6cf writes IV and AES ciphertext to the stack (the key is the SHA-256 of the text)')


def d3crypt():
    from published_inputs2 import flareon2023
    xk = bytes(range(0x41, 0x61))
    ck = bytes(range(0x90, 0xB0))
    plain = b'harmless very important file, decrypted by the stand-in keys. ' * 3
    enc = ref(F'xor h:{xk.hex()} | chacha h:{ck.hex()}', plain)
    return {**flareon2023(), 'very_important_file.d3crypt_m3': enc, 'keys': (xk, ck)}


by_id('pd63a1a9370', files=lambda: {k: v for k, v in d3crypt().items() if k != 'keys'},
      rewrite=replace_stage('./crack.py', [['emit', *('h:' + k.hex() for k in d3crypt()['keys']),
                                             'h:' + d3crypt()['very_important_file.d3crypt_m3'].hex()]]),
      note='the local script ./crack.py is replaced by `emit` of the two keys it would print (XOR key, ChaCha key) '
           'followed by the file it passes on; the file stand-in is encrypted with them')


def dc5_stage2():
    key = bytes.fromhex('95fba3d2') + bytes(range(0x61, 0x6D))
    plain = b'harmless stage three stand-in, decrypted by the replacement cipher. ' * 2
    payload = ref(F'rc4 h:{key.hex()}', plain)
    body = key + junk(8, 98) + payload
    return {'stage2.bin': junk(64, 71) + body}


by_id('pfd933b5ecc', files=dc5_stage2, rewrite=replace_stage('./dc5.py', [['rc4', 'var:key']]),
      note='the custom cipher of the local script ./dc5.py is replaced by `rc4 var:key`; the stand-in payload is '
           'RC4-encrypted with the 16 bytes that struct reads as key')


def flaresay_full():
    data = bytearray(b'\xCC' * 0xF00)
    data[0x3DD:0x3DD + 40] = b'0123456789abcdef0123456789abcdef01234567'
    data[0xEA0:0xEA0 + 0x54] = junk(0x54, 73)
    return {'FlareSay.exe': build_pe([('.text', b'\xC3' * 16), ('.data', bytes(data))], virtual_sizes={'.text': 0x7000})}


by_id('p4dcbf08b6b', files=flaresay_full, rewrite=replace_stage('./flafla.py', [['xor', 'var:key']]),
      note='the local script ./flafla.py is replaced by `xor var:key`; a PE stand-in with the game data at file offset '
           '0x9DD and 0x54 bytes at 0x408ea0')


def flare9_traffic():
    from published_inputs import flare9_traffic as f
    return f()


by_id('p36ff29193b', files=flare9_traffic, rewrite=replace_stage('./moon.py', [['nop']]),
      note='the local script ./moon.py inside its frame is replaced by nop (the stand-in traffic needs no further '
           'decoding); the capture of published_inputs.flare9_traffic')


def xray_dotnet():
    from published_inputs3 import dcrat_dotnet
    return dcrat_dotnet()['dc.rat']


by_id('p2d3015078c', input=xray_dotnet, rewrite=lambda st: [['dnstr']],
      note='segment after r.msdqt (the writeup\'s own tool, not a unit): dnstr on a .NET assembly stand-in')


# -------------------------------------------------------------------------------------------------
# Flare-On 10 HVM: eight RC4-wrapped code blocks in a resource; the eighth, emulated, writes a key
# and data to the stack

def stack_writer(buffers: list[tuple[int, bytes]]) -> bytes:
    """
    x64 code that writes each buffer to [rsp+offset] with `mov rax, imm64; mov [rsp+d32], rax`; the
    emulation ends at the end of the code (no ret).
    """
    code = bytearray(b'\x48\x81\xEC\x00\x04\x00\x00')
    for offset, data in buffers:
        data = data + b'\x90' * (-len(data) % 8)
        for k in range(0, len(data), 8):
            code += b'\x48\xB8' + data[k:k + 8] + b'\x48\x89\x84\x24' + struct.pack('<I', offset + k)
    code += b'\x48\x81\xC4\x00\x04\x00\x00'
    return bytes(code)


def hvm_blocks(final_code: bytes) -> bytes:
    out = bytearray(junk(0x40, 100))
    for j in range(8):
        key = bytes([0x11 * (j + 1) & 0xFF]) * 4 + b'HVM' + bytes([0x30 + j])
        code = final_code if j == 7 else stack_writer([(0x40, b'decoy block %d harmless' % j)])
        enc = ref(F'rc4 h:{key.hex()}', code)
        assert bytes.fromhex('49B8') not in enc
        out += b'\x49\xB8' + key + b'\x41\xB9' + struct.pack('<I', j) + b'\xE4\x03' + enc
        out += b'\x49\xB8' + bytes(8) + b'\x41\xB9' + struct.pack('<I', j) + b'\xE6\x03' + junk(16, 101 + j)
    return bytes(out)


HVM_KEY16 = bytes(range(0x80, 0x90))


def hvm_xor():
    flag = b'harmless_hvm_block_flag@flare-on.example'
    data = _xor(flag + b'\0', HVM_KEY16)
    assert 0 not in data
    code = stack_writer([(0x40, HVM_KEY16), (0x100, data)])
    return {'hvm.exe': build_pe([('.text', b'\xC3' * 16)], resources={10: {133: {1033: hvm_blocks(code)}}})}


by_id('pd5262dfc66', files=hvm_xor,
      note='a PE stand-in whose resource holds eight RC4-wrapped code blocks; the eighth writes a 16-byte key and the '
           'XOR-encrypted flag to two stack buffers')


def hvm_dc12():
    # the flag and key of published_inputs3.hvm_flag
    final = b'zBYpTBUWJvf9MUH4KtcYv7sdUVUPcjOCiU5G5i63bb+LLBZsAmEk9YlNMplv5SiN'
    target = base64.b64decode(final)
    stream = ref('emit salsa[rep[16]:FLAR]:rep[64]:H:00')
    x = bytes((0x41 + j) if target[j] ^ stream[j] != 0x41 + j else (0x61 + j) for j in range(48))
    k = bytes(t ^ s ^ y for t, s, y in zip(target, stream, x))
    assert 0 not in k and 0 not in x
    code = stack_writer([(0x40, k), (0x200, x)])
    flag = b'harmless_hvm_stand_in_flag_for_tests_ok!!'
    enc = _xor(flag, final)
    pe = build_pe64([('.text', b'\xC3' * 16), ('.data', b'\0' * 0x4B0 + enc)], rvas={'.data': 0x14000},
               resources={10: {133: {1033: hvm_blocks(code)}}})
    return {'hvm.exe': pe}


by_id('p0fbc765244', files=hvm_dc12, rewrite=replace_stage('dc12', [['xor', 'salsa[rep[16]:FLAR]:rep[64]:H:00']]),
      note='dc12 (a unit that the notebook defines itself, not part of refinery) is replaced by `xor` with the same key '
           'argument; a PE64 stand-in with the eight code blocks in a resource and the encrypted flag at 0x1400144b0')


# -------------------------------------------------------------------------------------------------
# Flare-On 10 aimbot: five nested shellcode layers at fixed offsets

def aimbot_chain():
    """
    Built from the inside out: layer n+1 is encrypted and placed at offset 42+X of layer n, where
    snip -l 42+X:N takes it (peek -W42 passes the data on unchanged). The outermost layer
    (0x4470 bytes, a whole number of AES blocks, the last four bytes valid PKCS#7 padding) is
    AES-encrypted at 0x62FE7340 of a DLL stand-in.
    """
    def layer(size: int, seed: int, tag: bytes) -> bytearray:
        data = bytearray(junk(size, seed))
        data[:len(tag)] = tag
        return data
    sc5 = layer(0xDA8, 110, b'harmless shellcode layer five: the configuration is fine\0')
    sc4 = layer(0x1BCC, 111, b'harmless layer four')
    sc4[42 + 0xD4B:42 + 0xD4B + 0xDA8] = ref('xor h:70563412', bytes(sc5))
    sc3 = layer(0x2BA8, 112, b'harmless layer three')
    sc3[42 + 0xFB1:42 + 0xFB1 + 0x1BCC] = ref('rc4 s:recentWalletFiles', bytes(sc4))
    sc2 = layer(0x3B19, 113, b'harmless layer two')
    sc2[42 + 0xF06:42 + 0xF06 + 0x2BA8] = ref('rc4 h:53514C69746520666F726D6174203300', bytes(sc3))
    sc1 = layer(0x4470, 114, b'harmless layer one')
    sc1[42 + 0x929:42 + 0x929 + 0x3B19] = ref('rc4 h:22496E7374616C6C436F6E6669675374', bytes(sc2))
    assert 42 + 0x929 + 0x3B19 == 0x446C
    sc1[-4:] = b'\4\4\4\4'
    enc = ref('aes -R -r h:2276657273696F6E223A2022362E3230', bytes(sc1))
    data = bytearray(junk(0x340, 115)) + enc + junk(0x40, 116)
    sections = [('.text', b'\xC3' * 16), ('.s2', b'\0' * 16), ('.s3', b'\0' * 16), ('.s4', b'\0' * 16),
                ('.s5', b'\0' * 16), ('.s6', b'\0' * 16), ('.data', bytes(data))]
    from published_pe import section_rva
    assert section_rva(sections, '.data') == 0x7000
    return {'aimbot.dll': build_pe(sections, imagebase=0x62FE0000, dll=True)}


by_id('p1e601a86e0', files=aimbot_chain,
      note='a DLL stand-in with five nested layers: AES, three RC4 keys and XOR as published, each layer at the offset '
           'the next snip takes')


# -------------------------------------------------------------------------------------------------
# Flare-On 10 (exploit document notebook) yak.dll: a ROT47 resource with a self-referential
# separator; the largest piece, decoded with the key piece, is a reversed ROT47 PE

def rot47(data: bytes) -> bytes:
    return bytes(((b + 14) % 94) + 33 if 32 < b < 127 else b for b in data)


def yak():
    sep = b'QZX'
    key = b'harmless-yak-key'
    pe = tiny_pe()
    target = rot47(pe)[::-1]
    size = len(target)
    # invert `alu 7+B@N@A@k v:key` position by position: run it on constant inputs of the same size
    k = len(key)
    table = [dict() for _ in range(size)]
    for v in range(256):
        out = ref(F'emit h:{(bytes([v]) * size).hex()} [| put k {k} | alu 7+B@N@A@k h:{key.hex()} ]')
        for j, o in enumerate(out):
            table[j][o] = v
    piece = bytes(table[j][t] for j, t in enumerate(target))
    small = b'harmless small piece'
    rest = key + sep + small + sep + piece
    assert sep not in piece and sep not in key  # rex matches . across line breaks (DOTALL)
    text = sep + b'1337' + sep + rest
    return {'yak.dll': build_pe([('.text', b'\xC3' * 16)], resources={10: {101: {1033: rot47(text)}}}, dll=True)}


by_id('p197d422989', files=yak,
      note='a DLL stand-in whose only resource is ROT47 text: separator, digits, separator, then the key piece, a small '
           'piece and the largest piece, which the published alu expression decodes to a reversed ROT47 PE')


# -------------------------------------------------------------------------------------------------
# Flare-On 11 (sshd): a shared object with the encrypted shellcode at virtual address 0x23960

def elf_shared(segment_vaddr: int, segment: bytes, offset: int = 0x1000) -> bytes:
    """
    A 64-bit ELF shared object (ET_DYN) with one PT_LOAD segment that maps file offset `offset`
    to `segment_vaddr`, plus the section headers of a .text section covering the segment.
    """
    eh, ph, sh = 64, 56, 64
    names = b'\0.text\0.shstrtab\0'
    shoff = offset + len(segment) + len(names)
    shoff += -shoff % 8
    header = b'\x7fELF' + bytes([2, 1, 1, 0]) + bytes(8)
    header += struct.pack('<HHIQQQIHHHHHH', 3, 0x3E, 1, segment_vaddr, eh, shoff, 0, eh, ph, 1, sh, 3, 2)
    phdr = struct.pack('<IIQQQQQQ', 1, 5, offset, segment_vaddr, segment_vaddr, len(segment), len(segment), 0x1000)
    body = (header + phdr).ljust(offset, b'\0') + segment + names
    body = body.ljust(shoff, b'\0')
    null = bytes(sh)
    text = struct.pack('<IIQQQQIIQQ', 1, 1, 6, segment_vaddr, offset, len(segment), 0, 0, 16, 0)
    strtab = struct.pack('<IIQQQQIIQQ', 7, 3, 0, 0, offset + len(segment), len(names), 0, 0, 1, 0)
    return body + null + text + strtab


def liblzma():
    from published_inputs2 import sshd_core
    core = sshd_core()
    marker = core.index(bytes.fromhex('487A40C5'))
    key, nonce = core[marker + 4:marker + 36], core[marker + 36:marker + 48]
    shellcode = stack_writer([(0x40, b'harmless shellcode stand-in for the sshd backdoor')]).ljust(0xF96, b'\x90')
    enc = ref(F'chacha20 h:{key.hex()} h:{nonce.hex()}', shellcode)
    segment = junk(0x960, 120) + enc + junk(0x100, 121)
    return {'liblzma.so.5.4.1': elf_shared(0x23000, segment), 'sshd.core.93794.0.0.11.1725917676': core}


by_id('p244e7387de', files=liblzma,
      note='an ELF shared-object stand-in (one PT_LOAD segment at 0x23000) with ChaCha20-encrypted code at 0x23960; '
           'the key and nonce follow the marker 487A40C5 in the core-dump stand-in of published_inputs2.sshd_core')


# -------------------------------------------------------------------------------------------------
# Flare-On 10 (src.zip): flag characters brute-forced against a CRC32

def crc_zip():
    """
    Every .cfg stand-in yields 8 characters (offset 81) and a dword x (offset 0); the pipeline forms
    the 21 characters  s + '_' + le(x^0x4203120C) + le(x^0x1715151E) + le(x^0x15040232)  and then
    brute-forces three more characters c such that crc32(s_21 + c + '@') = 0xa5561586. The stand-in
    is searched for (CRC32 is affine over GF(2) for inputs of equal length) so that exactly the
    published target is met.
    """
    import itertools
    import random
    charset = b'_$@abcdefghijklmnopqrstuvwxyz0123456789'
    consts = [0x4203120C, 0x1715151E, 0x15040232]
    x = 0
    for byte in range(4):
        shift = 8 * byte
        for v in range(256):
            if all(((v ^ (c >> shift)) & 0xFF) in charset for c in consts):
                x |= v << shift
                break
        else:
            raise ValueError('no dword for this charset')
    tail = b'_' + b''.join(struct.pack('<I', x ^ c) for c in consts)
    suffixes = {}
    zero_p = bytes(21)
    base = zlib.crc32(bytes(25))
    for c in itertools.product(charset, repeat=3):
        s = bytes(c) + b'@'
        suffixes.setdefault(zlib.crc32(zero_p + s), s)
    rng = random.Random(10)
    target = 0xa5561586
    while True:
        head = bytes(rng.choice(charset) for _ in range(8))
        prefix = head + tail
        want = target ^ zlib.crc32(prefix + bytes(4)) ^ base
        if want in suffixes:
            break
    cfg = bytearray(junk(120, 122))
    cfg[0:4] = struct.pack('<I', x)
    cfg[81:89] = head
    return {'src.zip': zipped({'harmless.cfg': bytes(cfg), 'readme.txt': b'harmless\n'}),
            'flag': prefix + suffixes[want]}


by_id('pc74015e2fe', files=lambda: {'src.zip': crc_zip()['src.zip']},
      note='a ZIP stand-in with one .cfg whose dword and characters are chosen so that one of the 59319 brute-forced '
           'completions meets the published CRC32 a5561586')


# -------------------------------------------------------------------------------------------------
# Flare-On 10 (mbransom): a two-byte Blowfish key part brute-forced against a known plaintext

def mbransom():
    b = b'HRMLSS'
    a = bytes(v ^ 0x55 for v in b)
    k = b'\x13\x37'
    key = a + k + b + bytes(v ^ 0x55 for v in k)
    enc = ref(F'blowfish -R -r h:{key.hex()}', b'TestHarm')
    # the image ends right after the six key bytes: `c:0x9FC:0xA02` copies from 0x9FC to the end
    data = bytearray(junk(0xA02, 123))
    data[0x9F4:0x9FC] = enc
    data[0x9FC:0xA02] = b
    return {'mbransom.bin': bytes(data)}


by_id('pacfc7b5d46', files=mbransom,
      note='a disk-image stand-in with eight Blowfish-encrypted bytes at 0x9F4 and the six key bytes at 0x9FC; one of '
           'the 65536 brute-forced keys decrypts them to text that contains Test; the final pf {key:h!} then fails as '
           'recorded in temp/bugs/published2.md (1)')


# -------------------------------------------------------------------------------------------------
# Flare-On 10 (y0da): emulation yields a table of offsets into code.bin; each offset starts a gadget

Y0DA_GADGETS = [
    '4889C8 4831D2 C3',            # mov rax, rcx; xor rdx, rdx; ret
    '48FFC0 4883C001 C3',          # inc rax; add rax, 1; ret
    '4801D0 4829C2 90 C3',         # add rax, rdx; sub rdx, rax; nop; ret
    '4885C0 7402 EB00 90 C3',      # test rax, rax; je; jmp; nop; ret
]


def y0da_code():
    code = bytearray()
    offsets = []
    for g in Y0DA_GADGETS:
        offsets.append(len(code))
        code += bytes.fromhex(g.replace(' ', ''))
        code += b'\xCC' * (-len(code) % 0x20)
    return bytes(code) + b'\xCC' * 0x40, offsets


def y0da_table():
    code, offsets = y0da_code()
    table = b''.join(struct.pack('<Q', k) for k in offsets)
    writer = stack_writer([(0x80, table)])
    text = b'\xCC' * 0x361 + writer + b'\xC3'
    pe = build_pe64([('.s0', b'\xC3' * 16), ('.text', text)], imagebase=0x180000000, rvas={'.text': 0x1D000}, dll=True)
    return {'y0da.exe': pe, 'code.bin': code}


def read_code_bin(stages):
    code = y0da_table()['code.bin']
    out = []
    for s in stages:
        if s[0] == 'emit' and s[1:2] == ['read[k:64]:code.bin']:
            out.append(['emit', 'h:' + code.hex()])
            out.append(['snip', '-l', 'k:64'])
        else:
            out.append(s)
    return out


by_id('p31781f4b2b', files=lambda: {'y0da.exe': y0da_table()['y0da.exe']}, rewrite=read_code_bin,
      note='a PE64 DLL stand-in whose code at 0x18001d361 writes a table of four offsets to the stack; the multibin '
           'read[k:64]:code.bin reads a file from disk and is replaced by `emit` of the code.bin stand-in (four x64 '
           'gadgets) followed by `snip -l k:64`')


# -------------------------------------------------------------------------------------------------
# PyInstaller executables (CArchive writer of temp/installers/pyi/gen.py); the marshalled code
# comes from the Python 3.10 of this machine, the version that the CArchive cookie names

def _pyigen():
    return _module('pyigen_published', TEMP / 'installers' / 'pyi' / 'gen.py')


def code310(source: str, name: str) -> bytes:
    def build():
        return subprocess.run(
            ['py', '-3.10', '-I', '-c', 'import marshal,sys; sys.stdout.buffer.write(marshal.dumps(compile('
             'sys.stdin.buffer.read().decode(), sys.argv[1], "exec")))', name],
            input=source.encode(), capture_output=True, check=True).stdout
    return cached(F'py310_{hashlib.sha256((name + source).encode()).hexdigest()[:12]}.marshal', build)


def pyinstaller(scripts: dict[str, str], binaries: dict[str, bytes] | None = None) -> bytes:
    g = _pyigen()
    entries = [dict(name='pyiboot01_bootstrap', type=b's', data=code310('import sys\n', 'pyiboot01_bootstrap.py'))]
    for name, source in scripts.items():
        entries.append(dict(name=name, type=b's', data=code310(source, F'{name}.py')))
    for name, data in (binaries or {}).items():
        entries.append(dict(name=name, type=b'b', data=data))
    entries.append(dict(name='PYZ-00.pyz', type=b'z', data=g.std_pyz(), compress=False))
    return no_personal(g.make_pe(overlay=g.carchive(entries, pyver=310, libname=b'python310.dll')))


FLARE9_IV = 'a7f580158c1f90bb16587586'
FLARE9_KEY = 'cb093aa4c55625dc47ad142d3b7a0f86'


def flare9_pyarmor():
    secret = ref(F'aes -R -r -m=gcm --iv=h:{FLARE9_IV} h:{FLARE9_KEY}', b'harmless_pyarmor_stand_in@flare-on.com')
    literal = b'A' * 64 + secret
    source = ('from pytransform import pyarmor_runtime\npyarmor_runtime()\n'
              F'__pyarmor__(__name__, __file__, {literal!r})\n')
    pyd = b'MZ harmless pytransform stand-in, not a library' + bytes(80)
    return {'11.exe': pyinstaller({'11': source}, {'pytransform.pyd': pyd})}


for _pid in ('pb8e28aaf82', 'pdb688be02f', 'p38bc7af05d', 'pe75fad00d9', 'pea36a4d76a'):
    by_id(_pid, files=flare9_pyarmor,
          note='a PyInstaller stand-in (CArchive appended to a PE, written by temp/installers/pyi/gen.py) with the script '
               '11 (Python 3.10 bytecode whose bytes constant is 64 filler bytes and AES-GCM ciphertext under the published '
               'key and IV) and a binary pytransform.pyd')


def revenge_layers():
    """
    The layers of the Huntress 2024 challenge: each loop round is rev, carve the base64, zlib.
    """
    def wrap(data: bytes, rounds: int) -> bytes:
        for _ in range(rounds):
            data = base64.b64encode(zlib.compress(data))[::-1]
        return data
    flag = b'flag{harmless_revenge_stand_in_0123456789}'
    printed = wrap(flag, 50)
    program = b'print(%r)\n' % printed.decode()
    intarray = ('[' + ', '.join(str(b) for b in program) + ']').encode()
    inner = wrap(intarray, 49)
    # no base64 padding at the end of the outer layer (non-base64 filler in front of the inner layer
    # ends up behind it after rev and is skipped by csd); snip 1: removes the marshal type code Z
    # that carve takes along in front of the string
    while len(zlib.compress(inner)) % 3:
        inner = b'!' + inner
    start = base64.b64encode(zlib.compress(inner))
    source = F'import zlib, base64\nDATA = {start[::-1].decode()!r}\nprint("harmless")\n'
    return {'./challenge': pyinstaller({'challenge': source})}, printed + b'\n'


by_id('p0d80391f4c', files=lambda: revenge_layers()[0], rewrite=lambda st: st[:10],
      note='segment before python3: a PyInstaller stand-in whose script challenge holds the reversed base64 of 50 '
           'zlib/base64 layers around an integer array (the Python source that python3 would run)')
by_id('p0d80391f4c', input=lambda: revenge_layers()[1], rewrite=lambda st: st[11:],
      note='segment after python3, on the text that the decoded Python program prints (50 more layers around a flag)')


# -------------------------------------------------------------------------------------------------
# MSI databases (writer of temp/office/doc/mkmsi2.py: string pool, column catalog, table streams)

def authenticode_pkcs7() -> bytes:
    """
    The PKCS#7 SignedData of the embedded Authenticode signature of a small system DLL (Microsoft
    certificates only).
    """
    path = Path('C:/Windows/System32/atl100.dll')
    pe = path.read_bytes()
    offset = struct.unpack_from('<I', pe, 0x3C)[0]
    magic = struct.unpack_from('<H', pe, offset + 24)[0]
    directory = offset + 24 + (96 if magic == 0x10B else 112) + 8 * 4
    start, size = struct.unpack_from('<II', pe, directory)
    length, _, kind = struct.unpack_from('<IHH', pe, start)
    assert kind == 2
    return no_personal(pe[start + 8:start + length])


def msi_database(signed: bool = True) -> bytes:
    def build():
        m2 = _module('mkmsi2', TEMP / 'office' / 'doc' / 'mkmsi2.py')
        m = m2.Msi()
        m2.standard(m, cab_name='#data.cab')
        cab = m2.build_cab([(b'\1\0', m2.mszip_blocks(m2.A + m2.B + m2.C))],
                           m2.cab_files([('f_a', m2.A), ('f_b', m2.B), ('f_c', m2.C)]))
        m.stream(m2.plain_name('data.cab'), cab)
        m.table('AI_ScheduledTasks', [('ScheduledTask', m2.S_KEY), ('Name', m2.S_LOC), ('Command', m2.S_NUL),
                                      ('Arguments', m2.S_NUL)], [
            ['HarmlessTask', 'Harmless Updater', '[APP]updater.exe', '--url http://update.example.com/check'],
            ['SecondTask', 'Harmless Cleanup', '[APP]cleanup.exe', '--host 192.0.2.50'],
        ])
        if signed:
            m.stream('\x05DigitalSignature', authenticode_pkcs7())
        return no_personal(m.build())
    return cached(F'msi_published_{int(signed)}.msi', build)


by_id('pa794feb00b', files=lambda: {'sample.msi': msi_database()},
      note='an MSI stand-in (written by temp/office/doc/mkmsi2.py) whose DigitalSignature stream is the PKCS#7 '
           'Authenticode signature taken from C:/Windows/System32/atl100.dll')
for _pid in ('pd123cbe582', 'pa09c4740b9', 'pe93d44ef7b'):
    by_id(_pid, files=lambda: {k: msi_database() for k in (
        '35857d1db3f83fe2c0ee0a3502276e7352beaa242d9a31573e639bf175379c81',
        'f0b6d6981e06c7be2e45650e5f6d39570c1ee640ccb157ddfe42ee23ad4d1cdb')},
        note='an MSI stand-in (written by temp/office/doc/mkmsi2.py) with the standard tables, an embedded cabinet, a '
             'table AI_ScheduledTasks and a DigitalSignature stream')
by_id('pe93d44ef7b', files=lambda: {'f0b6d6981e06c7be2e45650e5f6d39570c1ee640ccb157ddfe42ee23ad4d1cdb': msi_database()},
      rewrite=replace_tokens({'AI_ScheduledTasks.#0': 'AI_ScheduledTasks.0'}),
      note='variant: xtjson names list items by their index (AI_ScheduledTasks.0); the published path with #0 (the '
           'former notation) selects nothing')


# -------------------------------------------------------------------------------------------------
# compiled AutoIt script (Aut2exe of this machine, with all profile directories pointed at a
# neutral folder, because Aut2exe records the path of its temporary file in the script)

AUT2EXE = 'C:/Program Files (x86)/AutoIt3/Aut2Exe/Aut2exe.exe'


def compiled_autoit(source: str) -> bytes:
    def build():
        import os
        import tempfile
        with tempfile.TemporaryDirectory(dir=BASE / 'temp' / 'pipelines') as folder:
            folder = Path(folder)
            neutral = str(folder)
            env = dict(os.environ, TEMP=neutral, TMP=neutral, LOCALAPPDATA=neutral, APPDATA=neutral, USERPROFILE=neutral)
            (folder / 'calc.au3').write_text(source, encoding='utf8')
            subprocess.run([AUT2EXE, '/in', str(folder / 'calc.au3'), '/out', str(folder / 'calc.a3x')], env=env,
                           timeout=60, check=True)
            return no_personal((folder / 'calc.a3x').read_bytes())
    return cached(F'autoit_{hashlib.sha256(source.encode()).hexdigest()[:12]}.a3x', build)


def strange_calc():
    script = ('var harmless = "calc stand-in";\nfunction f(a, b) { return a + b; }\n'
              'WScript.Echo(f(harmless, " is fine"));\n').encode()
    encoded = ref('wshenc -R', script)
    blob = base64.b64encode(encoded).decode()
    source = F'Local $sData = "{blob}"\nLocal $sShort = "aGk="\nConsoleWrite($sShort & @CRLF)\n'
    return {'calc.exe': compiled_autoit(source)}


for _pid in ('p9400b2bf84', 'p4ddb54204c'):
    by_id(_pid, files=strange_calc,
          note='a compiled AutoIt script (EA06, Aut2exe output without the interpreter stub) whose longest string is the '
               'base64 of a JScript.Encode script (encoded with wshenc -R)')


# -------------------------------------------------------------------------------------------------
# Nuitka onefile executable (payload writer of temp/installers/nuitka/gen.py)

def flake():
    def build():
        gen = _module('nuitka_gen_published', TEMP / 'installers' / 'nuitka' / 'gen.py')
        pyigen = _pyigen()
        key = bytes((0x21 + 7 * k) & 0x7F | 0x20 for k in range(50))
        flag = b'harmless_nuitka_flag@flare-on.com!'
        assert len(flag) == 34
        inner = bytearray(0x916933 + 50)
        inner[:2] = b'MZ'
        inner[0x91680E:0x91680E + 34] = ref(F'rc4 h:{key.hex()}', flag)
        inner[0x916933:0x916933 + 50] = ref('xor H:1BBA8C1B', key)
        files = [('flake.exe', bytes(inner)), ('python312.dll', b'MZ harmless python dll stand-in'),
                 ('lib\harmless.pyd', b'MZ harmless extension stand-in')]
        payload = gen.archive(files, compressed=True, level=9)
        return no_personal(pyigen.make_pe(resources=[(10, 27, payload)]))
    return {'flake.exe': cached('nuitka_flake.exe', build)}


def flake_small():
    def build():
        gen = _module('nuitka_gen_published', TEMP / 'installers' / 'nuitka' / 'gen.py')
        files = [('flake.exe', tiny_pe()), ('python312.dll', b'MZ harmless python dll stand-in'),
                 ('lib\harmless.pyd', b'MZ harmless extension stand-in')]
        return no_personal(_pyigen().make_pe(resources=[(10, 27, gen.archive(files, compressed=True, level=9))]))
    return {'flake.exe': cached('nuitka_flake_small.exe', build)}


by_id('p61117dbd21', files=flake_small,
      note='a Nuitka onefile stand-in (PE with the zstd-compressed KAY payload as RCDATA resource) holding a small PE '
           'flake.exe and two other files')
by_id('p86840c6af1', files=flake,
      note='a Nuitka onefile stand-in (PE with the zstd-compressed KAY payload as RCDATA resource) holding a '
           '9.5 MB inner flake.exe that is zero except for the XOR-encoded RC4 key at 0x916933 and the RC4-encrypted '
           'flag at 0x91680E')


# -------------------------------------------------------------------------------------------------
# ISO 9660 image (writer of temp/arc2/xtiso/gen.py)

def pdf_iso():
    g = _module('xtiso_gen_published', TEMP / 'arc2' / 'xtiso' / 'gen.py')
    pe = tiny_pe() + b'harmless overlay that pestrip removes' * 4
    b = g.xtiso_Blocks(20)
    root = 18
    f1 = b.add(pe)
    # only the executable: pestrip rejects anything that is not a PE
    b.put(root, g.xtiso_dir([
        *g.xtiso_dots(root, g.XTISO_BS, root, g.XTISO_BS),
        g.xtiso_rec(f1, len(pe), b'43_85_73.EXE;1'),
    ]))
    b.put(16, g.xtiso_vd(1, g.xtiso_rec(root, g.XTISO_BS, b'\x00', 2)))
    b.put(17, g.xtiso_vd(255))
    return {'43_85_7369_PDF.ISO': b.image()}


by_id('pd054381e03', rewrite=chain(ef_files(pdf_iso), rename('xtiso.br', 'xtiso'), rename('peek.br', 'peek')),
      note='variant: the command words xtiso.br and peek.br (a local suffix of the poster, not a refinery name or '
           'prefix) are run as xtiso and peek; ef replaced by emit of an ISO 9660 stand-in (written with '
           'temp/arc2/xtiso/gen.py) that holds a PE with an overlay; the path variable is only read by dump (nop)')


# -------------------------------------------------------------------------------------------------
# Inno Setup installer: a synthetic installer of the Inno agents' corpus (Inno Setup 6.4.3, Unicode,
# three files and an embedded uninstaller), written byte by byte by temp/inno/writer

def inno_setup() -> bytes:
    path = TEMP / 'inno' / 'corpus' / 'synthetic' / 'versions' / 'ver-6.4.3u.exe'
    return cached('inno_ver-6.4.3u.exe', lambda: no_personal(path.read_bytes()))


_INNO_NOTE = ('a synthetic Inno Setup 6.4.3 installer from temp/inno/corpus/synthetic (written byte by byte by the Inno '
              'corpus writer in temp/inno/writer)')
for _pid, _name in (('p0dd2f33b29', 'db20473361892bef8a3516b7017ea414790edd12ba2ef1b41a7350375c31b4c4'),
                    ('p4441220bf5', 'something'), ('p8073be810e', 'something'),
                    ('p5fc3c9b09e', '87d4df6b36352a3396504fe2a7d542a7844e22b82d25e0ff674d892d9c53afa2'),
                    ('pfaf7add61d', 'cdbc92e0d280e54a66c347b0178d0b34a9ee8fc6c241ebfeb48bdcb31ddd774c')):
    by_id(_pid, files=lambda n=_name: {n: inno_setup()}, note=_INNO_NOTE)
for _pid in ('pbce1fca91b', 'p73d5c3679e'):
    by_id(_pid, rewrite=ef_files(lambda: {'sample': inno_setup()}),
          note=_INNO_NOTE + '; ef replaced by emit (the path variable is only read by dump, which becomes nop)')


# -------------------------------------------------------------------------------------------------
# The -h / --help action closes the output stream (issue 105, temp/bugs/published3.md 4): the
# reference raises (SystemExit in-process, ValueError on the command line), the Rust port prints the
# help text and exits. These two published pipelines only reach the help action, so they are driven
# as reference-bug cases and marked as known divergences in conformance/divergences.json.

by_id('p4e5c46076f', input=b'',
      note='reference-bug 105: `emit -h` triggers the help action, which the reference ends by raising; the port prints '
           'help and exits (temp/bugs/published3.md 4)')
by_id('pa64b485540', input=b'',
      note='reference-bug 105: the -H in `pemeta -tcH` triggers the help action before the input matters; `emit '
           'dlls/0000.dll` emits that literal as the benign input, the reference raises and the port prints help '
           '(temp/bugs/published3.md 4)')
