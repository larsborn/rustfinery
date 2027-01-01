"""
Third set of benign stand-ins for published pipelines; registers into the lists of
`published_inputs2.py` (imported at its end). Same conventions as there.
"""
from __future__ import annotations

import base64
import hashlib
import io
import struct
import subprocess
import zlib

from pathlib import Path

from published_formats import build_pe64, macho, ole, png
from published_inputs import TEXT, cached, ref, tiny_pe
from published_inputs2 import (
    BASE,
    by_id,
    ef_files,
    macho_strings,
    no_personal,
    segment,
    undriven,
    x64_stack_strings,
    x86_stack_strings,
)
from published_pe import build_pe, section_rva

by_id('p3a8191aef3', note='the emitted literal is the input')
by_id('pa027e35c83', note='the emitted literal (a base64 marshalled code object) is the input')


def checksum_xchacha():
    key = bytes(range(0x40, 0x60))
    key_hex = key.hex().encode()
    blob = base64.b64encode(bytes(b ^ b'FlareOn2024'[i % 11] for i, b in enumerate(key_hex)))
    plain = b''.join(b'harmless checksum flag stand-in line %05d\n' % k for k in range(0x2C52C // 42 + 2))[:0x2C52C]
    enc = ref(F'xchacha h:{key.hex()} h:{key[:24].hex()}', plain)
    rdata = b'\0' * 0xA10 + blob + b'\0' * 16
    data = b'\0' * 0xA80 + enc
    sections = [('.text', b'\xC3' * 16), ('.rdata', rdata), ('.data', data)]
    sizes = {'.text': 0xCF000, '.rdata': 0x9D000}
    assert section_rva(sections, '.data', sizes) == 0x16D000
    return {'checksum.exe': build_pe(sections, virtual_sizes=sizes)}


by_id('p2f445d28db', files=checksum_xchacha)


def vbc_stego():
    payload = b'MZ harmless loader stand-in, not a program at all. ' * 2
    blob = struct.pack('<I', len(payload)) + payload
    # bitsnip :3 reads the low three bits of every byte as the next three bits of a little-endian
    # bit stream
    value = int.from_bytes(blob, 'little')
    groups = [(value >> (3 * k)) & 7 for k in range((len(blob) * 8 + 2) // 3)]
    header = [3, 0x20, 0x40]  # b % 4 == 3, g and r even: three bits per byte
    body = [(0xA8 | g) for g in groups]
    data = bytes(header + body)
    data += bytes(-len(data) % 3)
    n = len(data) // 3
    w = 16
    h = (n + w - 1) // w
    data += bytes(3 * (w * h - n))
    # stego BGR reads the channels in the order B, G, R; the PNG stores R, G, B
    pixels = b''.join(bytes([data[3 * k + 2], data[3 * k + 1], data[3 * k]]) for k in range(w * h))
    image = png(w, h, pixels)
    return {'vbc.exe': build_pe([('.text', b'\xC3' * 16)], resources={'BBTREX': {1: {1033: image}}})}


for _pid in ('p75d49bc673', 'pdf4f42f716', 'p4b3cb0999e', 'pe6917fdac1'):
    by_id(_pid, files=vbc_stego, note='a PNG resource BBTREX whose low pixel bits hold a length-prefixed payload')


def aimbot():
    base = 0x62FE0000
    data = bytearray(0x3400)
    key = bytes.fromhex('A9F89964')
    # four pointers (struct -m reads the 32 bytes as four qwords) to four encrypted strings
    for j, plain in enumerate([b'harmless_aimbot_string.dll\0', b'second harmless\0', b'third\0', b'fourth harmless string\0']):
        enc = bytes(b ^ key[k % 4] for k, b in enumerate(plain))
        data[0x100 + 0x40 * j:0x100 + 0x40 * j + len(enc)] = enc
        struct.pack_into('<Q', data, 0x20 + 8 * j, base + 0x4100 + 0x40 * j)
    # the first AES block (all that vsnip takes) has to contain the word the pipeline filters for
    secret = b'decryption: fine {"version": "6.20", "harmless": 1}'.ljust(64, b' ')
    aes_key = b'"version": "6.20'
    data[0x3340:0x3340 + 64] = ref(F'aes -R -r h:{aes_key.hex()}', secret)
    sections = [('.text', b'\xC3' * 16), ('.s2', b'\0' * 16), ('.s3', b'\0' * 16), ('.data', bytes(data))]
    assert section_rva(sections, '.data') == 0x4000
    return {'aimbot.dll': build_pe(sections, imagebase=base, dll=True)}


by_id('p25942fb16a', files=aimbot)
by_id('p708744d0fe', files=aimbot)


def hvm_flag():
    key = b'zBYpTBUWJvf9MUH4KtcYv7sdUVUPcjOCiU5G5i63bb+LLBZsAmEk9YlNMplv5SiN'
    flag = b'harmless_hvm_stand_in_flag_for_tests_ok!!'
    assert len(flag) == 41
    enc = bytes(b ^ key[k % len(key)] for k, b in enumerate(flag))
    return {'hvm.exe': build_pe64([('.text', b'\xC3' * 16), ('.data', b'\0' * 0x4B0 + enc)], rvas={'.data': 0x14000})}


by_id('p6415fe859b', files=hvm_flag)


def lovely():
    strings = [b'harmless one', b'second harmless string', b'third']
    code = bytearray()
    data = bytearray()
    text_rva, data_rva = 0x1000, 0x3000
    for s in strings:
        here = len(code)
        target = data_rva + len(data)
        rel = target - (text_rva + here + 6 + 7)
        code += b'\x41\xB8' + struct.pack('<I', len(s)) + b'\x48\x8D\x15' + struct.pack('<i', rel)
        code += b'\x90' * 3
        data += s + b'\0'
    return {'Update.exe.malz': build_pe64([('.text', bytes(code)), ('.s2', b'\0'), ('.data', bytes(data))])}


by_id('p87533000c0', files=lovely)
by_id('p2008ce4632', files={'dump.dat': x64_stack_strings()})


def ungarble():
    code = bytearray(b'\x48\x83\xEC\x28')
    for k, c in enumerate(b'harmless go string\0'):
        code += b'\xC6\x44\x24' + bytes([k, c])
    stop = 0x462af2 - 0x46286a
    code += b'\x90' * (stop - len(code)) + b'\x48\x83\xC4\x28\xC3'
    return {'sample.bin': build_pe64([('.text', b'\xC3' * 16), ('.go', b'\xCC' * 0x86A + bytes(code))], imagebase=0x400000,
                                     rvas={'.go': 0x62000})}


by_id('p04f5bf4fae', files=ungarble)


def suspicious():
    from Crypto.PublicKey import RSA
    import random
    rng = random.Random(9)
    rsa = RSA.generate(1024, randfunc=lambda n: bytes(rng.getrandbits(8) for _ in range(n)))
    k = bytes(range(0x80, 0xA0))
    ctr = struct.pack('<Q', 1)
    nonce = bytes(range(0xA0, 0xA8))
    lines = b''.join(b'harmless line %d of the stand-in file\n' % j for j in range(8))
    enc = ref(F'chacha h:{k.hex()} h:{nonce.hex()} -x le:h:{ctr.hex()}', lines)
    m = int.from_bytes((k + ctr + nonce)[::-1], 'big')
    c = pow(m, rsa.d, rsa.n)
    hexes = [b'%064x' % 0x1234, b'%X' % rsa.n, b'%064x' % 0x5678, b'%0256x' % c]
    return {'SuspiciousFile.txt.Encrypted': enc + b'\n' + b'\n'.join(hexes) + b'\n'}


by_id('p11916cf45a', files=suspicious)
by_id('pca7832da80', files=suspicious)


def biff8_workbook(cells: list[tuple[int, int, float]]) -> bytes:
    """
    A minimal BIFF8 workbook stream: globals (BOF, CODEPAGE, BOUNDSHEET, EOF) and one sheet with
    NUMBER records.
    """
    def rec(kind: int, body: bytes) -> bytes:
        return struct.pack('<HH', kind, len(body)) + body
    name = b'Sheet1'
    bof_globals = rec(0x0809, struct.pack('<HHHHII', 0x0600, 0x0005, 0x0DBB, 0x07CC, 0, 0x06))
    sheet = rec(0x0809, struct.pack('<HHHHII', 0x0600, 0x0010, 0x0DBB, 0x07CC, 0, 0x06))
    sheet += rec(0x0200, struct.pack('<IIHHH', 0, 64, 0, 16, 0))
    for r, c, v in cells:
        sheet += rec(0x0203, struct.pack('<HHHd', r, c, 0x0F, v))
    sheet += rec(0x000A, b'')
    globals_tail = rec(0x0042, struct.pack('<H', 1200)) + rec(0x00E0, b'\0' * 20)
    boundsheet = rec(0x0085, struct.pack('<IBBBB', 0, 0, 0, len(name), 0) + name)
    offset = len(bof_globals) + len(globals_tail) + len(boundsheet) + 4
    boundsheet = rec(0x0085, struct.pack('<IBBBB', offset, 0, 0, len(name), 0) + name)
    out = bof_globals + globals_tail + boundsheet + rec(0x000A, b'')
    assert len(out) == offset
    return out + sheet


def eqn_doc():
    url = b'http://test.example.com/harmless.exe'
    code = bytearray(b'W' + b'\x55\x89\xE5\x83\xEC\x40')
    for k, c in enumerate(url + b'\0'):
        code += b'\xC6\x45' + bytes([(0x100 - 0x40 + k) & 0xFF, c])
    code += b'\xC9'
    native = struct.pack('<I', len(code) + 6) + b'\x02\x00' + bytes(code)
    inner = ole({'\x01Ole10Native': native, '\x01CompObj': b'\x01\x00\xfe\xff' + b'\0' * 24, '\x03ObjInfo': b'\0' * 6},
                clsid=bytes.fromhex('02CE020000000000C000000000000046'))
    workbook = biff8_workbook([(9, 5, 4.0), (10, 5, 2.0)])
    return {'eqn.doc': ole({'Workbook': workbook, 'MBD0001/\x01Ole': b'\x01\x00\x00\x02' + b'\0' * 16, 'MBD0001/ole': inner})}


for _pid in ('p587760510a', 'p6bf68c0837', 'pf556cc063c', 'pd60167c2e4', 'p06a97a3583', 'p77b83b85a4', 'p7b7c76e9f1', 'pf3d8d36d71',
             'pba317cb265', 'p423e4a03c5', 'p923993b05d', 'pf7caff403e'):
    by_id(_pid, files=eqn_doc, note='an unencrypted OLE workbook (officecrypt passes it through) with an embedded OLE object '
                                    'whose Ole10Native stream holds x86 code that builds a URL on the stack')


def issue33_ole():
    return ole({'\x05SummaryInformation': b'\xfe\xff' + b'\0' * 46, 'Binary.harmless': TEXT, '\x05DigitalSignature': b'',
                'Table.harmless': b'\0' * 40})


for _pid, _name in (('p8f4f5a1cc7', 'Projects/Malware/AdobePDFReader.msi'),
                    ('pbcba631fa7', 'f0b6d6981e06c7be2e45650e5f6d39570c1ee640ccb157ddfe42ee23ad4d1cdb.bin'),
                    ('p93ec8c3f0f', 'f0b6d6981e06c7be2e45650e5f6d39570c1ee640ccb157ddfe42ee23ad4d1cdb'),
                    ('p3aec071e4e', 'a00ae529a1ce4e2eb7f988ed5adaa07e653de3fe0c01bec9452aae71b935f63c'),
                    ('p4a0c35b38d', 'a00ae529a1ce4e2eb7f988ed5adaa07e653de3fe0c01bec9452aae71b935f63c')):
    by_id(_pid, files=lambda _name=_name: {_name: issue33_ole()}, note='an OLE compound file with MSI-like stream names (no MSI tables)')
undriven('pe93d44ef7b', 'needs an MSI database with real tables (string pool, column catalog, AI_ScheduledTasks); '
         'published_formats writes OLE containers but not MSI table encodings')


def macho_variants():
    base = macho_strings()
    return {
        'a64fa9f1c76457ecc58402142a8728ce34ccba378c17318b3340083eeb7acc67': base,
        '3e4bbd21756ae30c24ff7d6942656be024139f8180b7bddd4e5c62a9dfbd8c79': macho(
            [('__TEXT', 0x100000000, [('__text', b'\x1f\x20\x03\xd5' * 4)])], cputype=0x01000007, uuid=bytes(range(16, 32))),
        '6c121f2b2efa6592c2c22b29218157ec9e63f385e7a1d7425857d603ddef8c59': macho(
            [('__TEXT', 0x100000000, [('__text', b'\x90' * 16), ('__cstring', b'harmless\0')])], cputype=0x01000007),
        '38c9b858c32fcc6b484272a182ae6e7f911dea53a486396037d8f7956d2110be': base,
    }


for _pid in ('p120fb582a3', 'p4ee0ad8929', 'p6dfa53a374', 'pb30b2178f4', 'paf9c5cf38b'):
    by_id(_pid, rewrite=ef_files(macho_variants), note='ef replaced by emit of a Mach-O stand-in (published_formats.macho)')


def nsis_uninstaller():
    path = Path('C:/Program Files (x86)/AutoIt3/Uninstall.exe')
    return cached('nsis_uninstall.exe', lambda: no_personal(path.read_bytes()))


for _pid, _name in (('p681d6c5ea6', 'malware.exe'), ('pa17b93cb2c', 'malware.exe'), ('p3d381534a8', '1.exe'), ('pf755c445f2', '1.exe'),
                    ('p25d97206fb', '1.exe'), ('p0956372928', '1.exe'), ('p298aa47de0', '1.exe')):
    by_id(_pid, files=lambda _name=_name: {_name: nsis_uninstaller()},
          note='a benign NSIS installer present on this machine (the AutoIt3 uninstaller, 71 kB), copied once to temp/pipelines/cache')

for _pid in ('p0dd2f33b29', 'pbce1fca91b', 'p73d5c3679e', 'p4441220bf5', 'p8073be810e', 'p5fc3c9b09e', 'pfaf7add61d'):
    undriven(_pid, 'needs an Inno Setup installer; no benign Inno Setup installer exists on this machine (only uninstallers, '
             'which carry no setup data) and there is no writer for the versioned, LZMA-compressed Inno format')

for _pid in ('pb8e28aaf82', 'pdb688be02f', 'p38bc7af05d', 'pe75fad00d9', 'pea36a4d76a'):
    undriven(_pid, 'needs a PyInstaller executable with a PyArmor-protected script; PyInstaller is not installed and the '
             'stages after extraction decompile PyArmor/version-specific bytecode')

for _pid in ('p9400b2bf84', 'p4ddb54204c'):
    undriven(_pid, 'needs a compiled AutoIt script (EA06 format); not built: Aut2Exe is installed, but an executable it '
             'writes embeds the AutoIt interpreter (about 1 MB per vector)')


def x86_elf32(code: bytes, vaddr: int = 0x8049000) -> bytes:
    eh, ph = 52, 32
    offset = 0x1000
    header = b'\x7fELF' + bytes([1, 1, 1, 0]) + bytes(8)
    header += struct.pack('<HHIIIIIHHHHHH', 2, 3, 1, vaddr, eh, 0, 0, eh, ph, 1, 40, 0, 0)
    phdr = struct.pack('<IIIIIIII', 1, offset, vaddr, vaddr, len(code), len(code), 5, 0x1000)
    return (header + phdr).ljust(offset, b'\0') + code


by_id('p00d2d0456c', files={'stack_it.bin': x86_elf32(x86_stack_strings())})


def dotnet_assembly(name: str, source: str) -> bytes:
    """
    Compiles C# with the .NET Framework compiler of this machine (cached, since the output carries
    a fresh MVID and timestamp on every build).
    """
    def build() -> bytes:
        import tempfile
        csc = 'C:/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        with tempfile.TemporaryDirectory(dir=BASE / 'temp' / 'pipelines') as folder:
            src = Path(folder) / 'a.cs'
            out = Path(folder) / 'a.exe'
            src.write_text(source, encoding='utf8')
            subprocess.run([csc, '/nologo', '/optimize+', '/debug-', F'/out:{out}', str(src)], check=True, capture_output=True)
            return no_personal(out.read_bytes())
    return cached(F'dotnet_{name}_{hashlib.sha256(source.encode()).hexdigest()[:10]}.exe', build)


def byte_array(name: str, data: bytes) -> str:
    return F'    static readonly byte[] {name} = new byte[] {{ {", ".join(str(b) for b in data)} }};'


DCRAT_CS = ('using System;\nclass Harmless {\n'
            + byte_array('First', b'harmless field data one, long enough for an RVA field') + '\n'
            + byte_array('Second', b'second harmless field with other content') + '\n'
            + '    static void Main() { Console.WriteLine(First.Length + Second.Length); }\n}\n')


def koi_source() -> str:
    payload = base64.b64encode(b'MZ harmless koi payload stand-in ' * 40).decode()
    n = 4
    parts = [payload[j::n] for j in range(n)]
    assert len({len(p) for p in parts}) == 1
    fields = '\n'.join(F'    static string s{j} = "{p}";' for j, p in enumerate(parts))
    return ('using System;\nclass Koi {\n' + fields + '\n    static string t = "short harmless";\n'
            '    static void Main() { Console.WriteLine(s0 + s1 + s2 + s3 + t); }\n}\n')


def dcrat_dotnet():
    return {'dc.rat': dotnet_assembly('dcrat', DCRAT_CS), 'koi.exe': dotnet_assembly('koi', koi_source())}


by_id('p30805c0e76', files=dcrat_dotnet, note='a .NET assembly compiled with csc from C# with two static byte arrays')
by_id('p40dc228303', files=dcrat_dotnet, note='a .NET assembly compiled with csc from C# with four long string literals')
by_id('p4c089e1ded', files=dcrat_dotnet, note='a .NET assembly compiled with csc; its four long strings interleave a base64 payload')
by_id('pb126f107d4', files=dcrat_dotnet, rewrite=segment(0, 2), note='segment before the local script ./decrypt.py')
by_id('pb126f107d4', input=tiny_pe(), rewrite=segment(3), note='segment after ./decrypt.py, on a PE like its output')


def agenttesla():
    # dnfields lists the arrays of this assembly in the order F1, F2, F3, F0
    values = [b':Zone.Identifier', b'harmless@example.com', b'hunter2-harmless', b'smtp.example.com']
    arrays = []
    for k, v in enumerate(values):
        key, iv = bytes((k * 16 + j) & 0xFF for j in range(32)), bytes((0xF0 - j) & 0xFF for j in range(16))
        arrays.append(key + iv + ref(F'aes -R --iv h:{iv.hex()} h:{key.hex()}', v))
    fields = '\n'.join(byte_array(F'F{k}', a) for k, a in enumerate(arrays))
    source = ('using System;\nclass Harmless {\n' + fields
              + '\n    static void Main() { Console.WriteLine(F0.Length + F1.Length + F2.Length + F3.Length); }\n}\n')
    return {'fb47a566911905d37bdb464a08ca66b9078f18f10411ce019e9d5ab747571b40': dotnet_assembly('tesla', source)}


by_id('p99015269a4', files=agenttesla, note='a .NET assembly compiled with csc; each static byte array is key, IV and AES ciphertext')


def flare12_pdf():
    def build() -> bytes:
        import pikepdf
        pdf = pikepdf.new()
        image = png(4, 2, bytes(range(24)))
        for content in (image,):
            page = pdf.add_blank_page()
            page.obj.Contents = pdf.make_stream(content.hex().encode())
        buffer = io.BytesIO()
        pdf.save(buffer, static_id=True)
        return buffer.getvalue()
    return {'flag.pdf': cached('flare12.pdf', build)}


for _pid in ('p5121388e64', 'p312a7b9a4a', 'p31abe14dc1', 'p216694ef54', 'p23a812109d'):
    by_id(_pid, rewrite=ef_files(flare12_pdf), note='ef replaced by emit of a PDF made with pikepdf whose page contents are hex text of a PNG')


def flare12_exe():
    data = bytearray(0x1000)
    struct.pack_into('<10I', data, 0xBD0, *range(10))
    return {'10000.exe': build_pe([('.text', b'\xC3' * 16), ('.data', bytes(data))], virtual_sizes={'.text': 0xA9000})}


for _pid in ('p81045c8436', 'paaca93d568', 'pf54c92b151'):
    by_id(_pid, rewrite=ef_files(flare12_exe), note='ef replaced by emit of a PE stand-in')


def dragon_output():
    image = png(2, 2, bytes(range(12)))
    blob = zlib.compress(b'\0harmless\0' + image)
    rec = struct.pack('<II', len(blob) + 8, 0) + blob
    data = bytes(0xA8) + rec
    sections = [('.text', b'\xC3' * 16), ('.data', data)]
    sizes = {'.text': 0xB1000}
    assert section_rva(sections, '.data', sizes) == 0xB2000
    return build_pe(sections, virtual_sizes=sizes)


for _pid in ('pdfc47c9829', 'p0d76a772f1', 'p82f727b9b2', 'p842490775a'):
    by_id(_pid, input=dragon_output, rewrite=segment(2),
          note='segment after the local tool ./dragon, on a PE stand-in for the unpacked executable it writes')


def lz4_uncompressed_frame(data: bytes) -> bytes:
    from refinery.lib.thirdparty.xxhash import xxhash
    flags = 0x60  # version 01, independent blocks, no checksums
    bd = 0x40     # maximum block size 64 kB
    hc = (xxhash(bytes([flags, bd])).intdigest() >> 8) & 0xFF
    return b'\x04\x22\x4d\x18' + bytes([flags, bd, hc]) + struct.pack('<I', 0x80000000 | len(data)) + data + b'\0\0\0\0'


by_id('pe0f1e2cabe', input=lambda: lz4_uncompressed_frame(b'refinery ' * 9), rewrite=lambda st: st[-1:],
      note='the input is an LZ4 frame holding the data as one uncompressed block, written by published_inputs3 '
           '(the python lz4 module of the publication is not installed)')
by_id('p818c89c893', input=(b'addr1q9v2dgxfjrqxe83j26c3r6kz2j3h33wudrcffz45ccxmtv4rdth4me8nh4wvvwegenykqe9eu04ufl5sp0ddpkptx42snh9ecw\n'
                            b'addr1v9v2dgxfjrqxe83j26c3r6kz2j3h33wudrcffz45ccxmtvslukfqh\n'
                            b'addr_test1qpv2dgxfjrqxe83j26c3r6kz2j3h33wudrcffz45ccxmtv4rdth4me8nh4wvvwegenykqe9eu04ufl5sp0ddpkptx42sspce53\n'),
      rewrite=lambda st: st[1:], note='the input is what the printf of the publication outputs')


def crx_manifest():
    from published_inputs import issue41
    return issue41()['manifest.json']


by_id('pef025ae086', input=crx_manifest, rewrite=lambda st: st[1:-1],
      note='segment without crxid (not a unit of this refinery version); the input is a manifest stand-in')
by_id('p0369b9bf23', rewrite=segment(0, 3), note='segment before the local script ./dc12.py')
by_id('p0369b9bf23', input=bytes(range(48)), rewrite=segment(4), note='segment after ./dc12.py, on 48 bytes like its output')
undriven('pbf44057505', 'only `emit ntfsm.exe` precedes the local tool ./parse; nothing to drive')
undriven('pe79f13b1f4', 'the AES key of the frame is the SHA-256 of what the local tool ./parse prints; no refinery segment '
         'beyond emit can run without it')
undriven('p14e055e793', 'only `emit FlareAuthenticator.exe` precedes the local tool ./solve; nothing to drive')
undriven('p1a8e65da35', 'the RC4 key comes from the local tool ./solve; the refinery stages after it need that key')
undriven('pd63a1a9370', 'the keys come from the local script ./crack.py; the stages after it need them')
undriven('p0fbc765244', 'dc12 (a unit the notebook defines itself) sits in the middle of the frame')
undriven('p9fece8a884', 'only `emit flag.enc` precedes the local script ./y0dac0de.py; nothing to drive')
undriven('p93694c19fd', 'only `emit flag.bmp` precedes the local script ./topng; nothing to drive')
undriven('p36ff29193b', 'the key popped after the frame is computed from the output of the local script ./moon.py')
undriven('p2d3015078c', 'r.msdqt is not a refinery unit (the writeup uses its own tool); emit of the file alone remains')
undriven('p0d80391f4c', 'needs a PyInstaller executable (r.xtpyi) and pipes through python3 in the middle')
undriven('p337388aea2', 'peslice is the former name of vsnip with a different argument syntax (-t for the length); not a unit')
undriven('pb5262bf1c9', 'xtvba is the former name of the VBA extractor (now vbamc), not a unit of this refinery version')
undriven('p2071138e2a', 'the RisePro stand-in was not built: the stack-string decryption key of `alu -s "0-101" --inc` depends '
         'on offset arithmetic of the original sample; the last stage is cfmt (the former name of pf)')


# -------------------------------------------------------------------------------------------------
# `ef` pipelines that do not read the path variable: driven with emit of the fixture files (see
# published_fixtures.py for the fixture directories)

def tree() -> dict[str, bytes]:
    """
    A small directory tree for the `ef "**"` examples: text with indicators, a PE, binary data.
    """
    return {
        'notes.txt': b'contact admin@example.com, server 192.0.2.10:8080, see http://test.example.com/index.html\n',
        'sub/harmless.exe': tiny_pe(),
        'sub/data.bin': bytes(range(256)),
        'sub/deeper/readme.md': TEXT,
    }


def pngs() -> dict[str, bytes]:
    return {
        'a.png': png(2, 2, bytes(12)),
        'res/b.png': png(4, 4, bytes((k * 37) & 0xFF for k in range(48))),
        'res/raw/c.png': png(3, 1, bytes(range(9))),
    }


def encrypted_pngs() -> dict[str, bytes]:
    out = {}
    for k in range(2):
        image = png(2 + k, 2, bytes((j * 11 + k) & 0xFF for j in range(3 * 2 * (2 + k))))
        out[F'dc/res/raw/img{k}.png'] = ref('aes -R --iv=abcdefghijklmnop 4508305374508305', image)
    return out


def verilog() -> dict[str, bytes]:
    from published_inputs import flare11_output
    return {'data_mgr.v': flare11_output()['data_mgr.v'], 'other.v': b'module other;\nendmodule\n'}



for _pid, _files in (('p932dcec579', tree), ('pd432272135', tree), ('pc066cfe643', pngs), ('p65a74a0a30', encrypted_pngs),
                     ('p48ee1cdcfc', verilog)):
    by_id(_pid, rewrite=ef_files(_files), note='ef replaced by emit of the files of its fixture directory, sorted by name')


# -------------------------------------------------------------------------------------------------
# last batch

# A Hashtable {host, port, user} serialized by the .NET BinaryFormatter (made once with Windows
# PowerShell 5.1 on this machine; it contains only type names of mscorlib and the three values).
HASHTABLE = base64.b64decode(
    'AAEAAAD/////AQAAAAAAAAAEAQAAABxTeXN0ZW0uQ29sbGVjdGlvbnMuSGFzaHRhYmxlBwAAAApMb2FkRmFjdG9yB1ZlcnNpb24IQ29tcGFyZXIQSGFzaENvZG'
    'VQcm92aWRlcghIYXNoU2l6ZQRLZXlzBlZhbHVlcwAAAwMABQULCBxTeXN0ZW0uQ29sbGVjdGlvbnMuSUNvbXBhcmVyJFN5c3RlbS5Db2xsZWN0aW9ucy5JSGFz'
    'aENvZGVQcm92aWRlcgjsUTg/BAAAAAoKBwAAAAkCAAAACQMAAAAQAgAAAAMAAAAGBAAAAAR1c2VyBgUAAAAEcG9ydAYGAAAABGhvc3QQAwAAAAMAAAAGBwAAAA'
    'hoYXJtbGVzcwgIXBEAAAYIAAAAEHRlc3QuZXhhbXBsZS5jb20L')


def warzone_dnds():
    guid = b'7b2e5d3a-1c4f-4e8b-9a6d-0f1e2d3c4b5a'
    material = ref(F'pbkdf2 48 rep[8]:h:00', guid)
    key, iv = material[:32], material[32:]
    config = ref(F'aes -R --iv h:{iv.hex()} h:{key.hex()}', HASHTABLE)
    rdata = b'harmless\0' + guid + b'\0more harmless strings\0'
    return {'ee790d6f09c2292d457cbe92729937e06b3e21eb6b212bf2e32386ba7c2ff22c': build_pe(
        [('.text', b'\xC3' * 16), ('.rdata', rdata)], resources={10: {'CONFIG': {1033: config}}})}


by_id('pdbd0982bdd', files=warzone_dnds, note='a PE with a GUID string and an RCDATA resource: AES (key from PBKDF2 of the GUID) '
                                             'over a BinaryFormatter-serialized Hashtable')


def readme_officecrypt():
    url = b'http://test.example.com/harmless/payload.bin'
    code = bytearray(b'\xE9\x00\x00\x00\x00' + b'\x55\x89\xE5\x83\xEC\x40')
    for k, c in enumerate(url + b'\0'):
        code += b'\xC6\x45' + bytes([(0x100 - 0x40 + k) & 0xFF, c])
    code += b'\xC9'
    native = struct.pack('<I', len(code) + 6) + b'\x02\x00' + bytes(code)
    inner = ole({'\x01Ole10Native': native, '\x01CompObj': b'\x01\x00\xfe\xff' + b'\0' * 24})
    from published_inputs import zipped
    docx = zipped({'[Content_Types].xml': b'<?xml version="1.0"?><Types/>', 'word/document.xml': b'<w:document/>',
                   'word/embeddings/oleObject1.bin': inner})
    return {'e850f3849ea82980cf23844ad3caadf73856b2d5b0c4179847d82ce4016e80ee': docx}


by_id('pb7002c3a2c', files=readme_officecrypt, note='an unencrypted OOXML package (officecrypt passes it through) with an embedded '
                                                   'OLE object whose Ole10Native stream holds a jump and x86 code that builds a URL')


def readme_xlxtr():
    cells = [(r, c, float((r * 7 + c * 3) % 50 + 48)) for r in range(8, 16) for c in range(4, 16)]
    return {'81a1fca7a1fb97fe021a1f2cf0bf9011dd2e72a5864aad674f8fea4ef009417b': ole({'Workbook': biff8_workbook(cells)})}


by_id('p6a81e5d399', files=readme_xlxtr, note='an OLE workbook (BIFF8, written by published_inputs3.biff8_workbook) with numbers '
                                             'in the cells that the pipeline reads')


def flare11_capture2():
    from published_inputs import pcap_file, tcp_session
    secret = b'1234567890123456789012345678901234567890'
    digest = hashlib.sha512(ref('bigint', secret)).digest()
    k, n = digest[:32], digest[32:40]
    plain = base64.b64encode(b'harmless_capture_test@flare-on.com and more harmless text')
    head = bytes(range(0xC0))
    enc = ref(F'chacha h:{k.hex()} h:{n.hex()}', plain)
    stream = head + enc
    packets = tcp_session(('192.0.2.30', 50010), ('192.0.2.31', 31337), [(True, stream[:0x80]), (False, stream[0x80:])])
    return {'capture.pcapng': pcap_file(packets), 'secret': secret}


by_id('pa37df39d5f', files=flare11_capture2, note='`push secret` pushes the stand-in file secret (a decimal number)')


def chat_zip():
    from published_inputs import zipped
    from published_inputs2 import chat_log
    return {'chat_client': zipped({'chat_log.json': chat_log()['chat_log.json'], 'challenge/readme.txt': b'harmless challenge text\n',
                                   'chat/client.py': b'print("harmless chat client")\n'})}


for _pid in ('p9b8590950d', 'p9e3e356ea4', 'p4e5e7318e9'):
    by_id(_pid, files=chat_zip, note='a ZIP stand-in for the bundled chat client, holding the chat log and the named members')

for _pid in ('pd123cbe582', 'pa09c4740b9', 'pa794feb00b'):
    undriven(_pid, 'needs an MSI database: xtmsi reads the MSI tables (string pool, column catalog), which published_formats '
             'does not write; on a plain OLE stand-in it extracts nothing')
undriven('pe115aabaf1', 'needs a VBA project (dir stream, compressed module streams, PROJECT stream); there is no VBA project '
         'writer in published_formats')
undriven('p1e601a86e0', 'a chain of five decryptions at fixed offsets inside one 0x4470-byte blob; a stand-in that makes every '
         'snip/rc4/xor stage meaningful was not built')
undriven('pc74015e2fe', 'brute-forces flag characters against a CRC32 of the original challenge; no stand-in built')
undriven('p4dcbf08b6b', 'the local script ./flafla.py sits inside the frame, after the key derivation that needs the original '
         'game data; no refinery segment of its own')
undriven('p61117dbd21', 'xt exe unpacks a Nuitka onefile executable; there is no benign Nuitka build on this machine')
undriven('p86840c6af1', 'xt exe unpacks a Nuitka onefile executable; there is no benign Nuitka build on this machine')
undriven('pd5262dfc66', 'needs eight RC4-wrapped code blocks whose eighth, when emulated, leaves both the key and the data on '
         'the stack; not built')
undriven('p31781f4b2b', 'emulates a function of the original y0da.exe at 0x18001d361 and reads code.bin; not built')
undriven('p197d422989', 'decodes a resource with a self-referential separator scheme and expects a PE at the end; not built')
undriven('p9f32a5957f', 'cfmt is the former name of pf (not a unit of this refinery version); ef ** also depends on the directory')
for _pid in ('p690cab1c31', 'p39437e543a', 'pd09780e07b', 'p9326c25154'):
    undriven(_pid, 'the output contains the path variable that ef sets from the working directory; recorded in '
             'conformance/fixtures/published/vectors.jsonl with a fixture directory, which needs a harness that supports cwd')


def offset_to_start(stages):
    # rex names the match position `start`; the publication uses the former name `offset`
    return [[t.replace('(offset-0x400)', '(start-0x400)') for t in s] for s in stages]


by_id('p87533000c0', files=lovely, rewrite=offset_to_start,
      note='variant: the variable offset (former name) written as start, the name rex uses now')


import published_inputs4  # noqa: E402,F401  (registers the fourth set into DRIVES2/UNDRIVEN2)
