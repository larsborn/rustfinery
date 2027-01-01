"""
Second set of benign stand-ins for published pipelines (see `published_inputs.py` for the first).
`DRIVES2` is appended to `published_inputs.DRIVES`; `UNDRIVEN2` gives the precise reason for the
catalogued pipelines that stay undriven.

Conventions beyond those of `published_inputs.py`:
- pipelines are addressed by catalog id (`by_id`);
- `ef NAME` stages are driven by replacing `ef` with `emit` of the stand-in (a file name pattern
  becomes one literal per matching stand-in, sorted by name); this is equivalent as long as the
  pipeline does not read the `path` variable that `ef` sets, and the vector notes it;
- where a pipeline mixes in commands that are not refinery units (shell tools, local scripts),
  the refinery segments are driven alone, with a stand-in for what the foreign command would
  produce (`segment`);
- containers that the standard library cannot write come from `published_formats.py`.
"""
from __future__ import annotations

import base64
import fnmatch
import functools
import hashlib
import io
import json
import struct
import subprocess
import tarfile
import zlib

from pathlib import Path

from published_exec import Drive
from published_formats import (
    build_pe64,
    elf,
    macho,
    magtape,
    ole,
    png,
    shell_link,
    unix_compress,
    word_document,
)
from published_inputs import (
    TEXT,
    cached,
    junk,
    pcap_file,
    readme_remcos,
    ref,
    tcp_session,
    tiny_pe,
    zipped,
)
from published_pe import build_pe

BASE = Path(__file__).parent.parent.parent
CATALOG = {
    e['id']: e for e in (json.loads(line) for line in (BASE / 'conformance' / 'pipelines' / 'catalog.jsonl').read_text(
        encoding='utf8').splitlines() if line.strip())}

DRIVES2: list[Drive] = []
UNDRIVEN2: dict[str, str] = {}


def by_id(pid: str, **kwargs) -> Drive:
    entry = CATALOG[pid]
    drive = Drive(entry['source'], contains=entry['command'], **kwargs)
    DRIVES2.append(drive)
    return drive


def undriven(pid: str, reason: str):
    assert pid in CATALOG, pid
    UNDRIVEN2[pid] = reason


def ef_files(files_fn, rest=None, note: str = ''):
    """
    A rewrite that replaces every `ef` stage by `emit` of the stand-ins matching its patterns.
    """
    def rewrite(stages):
        files = files_fn() if callable(files_fn) else files_fn
        out = []
        for stage in stages:
            if stage[0] == 'ef':
                new = ['emit']
                for token in stage[1:]:
                    if token.startswith('-') or not token.strip('[]'):
                        new.append(token)
                        continue
                    pattern = token[3:] if token.startswith('**/') else token.replace('**', '*')
                    hits = sorted(k for k in files if fnmatch.fnmatchcase(k, pattern) or k == token)
                    assert hits, (token, list(files))
                    new.extend('h:' + files[h].hex() for h in hits)
                out.append(new)
            else:
                out.append(stage)
        return rest(out) if rest else out
    return rewrite


def segment(start: int, stop: int | None = None, keep: list[int] | None = None):
    """
    A rewrite that keeps only the stages [start:stop] (after the file substitution).
    """
    def rewrite(stages):
        return stages[start:stop]
    return rewrite


def emit_files(files: dict[str, bytes], token: str, names: list[str]):
    """
    A rewrite for `emit <glob>`: the glob token becomes one literal per stand-in.
    """
    def rewrite(stages):
        out = []
        for stage in stages:
            if stage[0] == 'emit' and token in stage:
                k = stage.index(token)
                stage = stage[:k] + ['h:' + files[n].hex() for n in names] + stage[k + 1:]
            out.append(stage)
        return out
    return rewrite


def cmd_output(argv: list[str], data: bytes) -> bytes:
    return subprocess.run(argv, input=data, capture_output=True, check=True).stdout


def no_personal(data: bytes) -> bytes:
    """
    Asserts that a stand-in produced by a tool of this machine does not carry the user or machine
    name (both are read from the environment, never written anywhere).
    """
    import os
    for name in {os.environ.get('USERNAME', ''), os.environ.get('COMPUTERNAME', '')} - {''}:
        for form in (name.encode(), name.encode('utf-16le')):
            assert form.lower() not in data.lower(), 'stand-in contains personal data'
    return data


# =================================================================================================
# README

def config_png() -> dict[str, bytes]:
    secret = b'config: host=test.example.com port=8080 user=harmless;' + b'.' * 10
    w, h = 8, 4
    assert len(secret) == 2 * w * h
    pixels = bytearray()
    for k in range(w * h):
        pixels += bytes([secret[2 * k], secret[2 * k + 1], (k * 37) & 0xFF])
    return {'config.png': png(w, h, bytes(pixels))}


by_id('p8631f895e1', files=config_png)


def payload_cmd() -> dict[str, bytes]:
    script = 'Write-Host "harmless"; Invoke-WebRequest -Uri https://test.example.com/update.txt'
    encoded = base64.b64encode(script.encode('utf-16le')).decode()
    return {'payload.cmd': F'@echo off\r\npowershell -NoProfile -EncodedCommand {encoded}\r\n'.encode()}


by_id('p0721a49a7e', files=payload_cmd, rewrite=segment(0, 2),
      note='segment before the non-unit ps1: emit payload.cmd | cmdarg')
by_id('p0721a49a7e', input=b'Write-Host "harmless"; Invoke-WebRequest -Uri https://test.example.com/update.txt; iwr https://update.contoso.com/a\n',
      rewrite=segment(3), note='segment after the non-unit ps1, on the PowerShell code that ps1 would show')


def ta551_document() -> bytes:
    url = 'http://test.example.com/harmless/image.jpg'
    js1 = F'var harmless = "test"; var target = "{url}"; WScript.Echo(target);'
    js2 = 'var second = "nothing to see here, only harmless text for the conformance suite";'
    sep = 'kZq7'
    parts = [base64.b64encode(js[::-1].encode()).decode() for js in (js1, js2)]
    assert all(sep not in p for p in parts)
    blob = sep.join(parts)
    html = (F'<html><body><div id="content">{blob}</div><script language="javascript">'
            F'var d = document.getElementById("content").innerHTML.split("{sep}");</script></body></html>')
    junk_pattern = 'Xw3pQ'
    obfuscated = junk_pattern.join(html[k:k + 3] for k in range(0, len(html), 3))
    prefix = junk(300, 51)
    text = 'Harmless document body. ' * 2
    return word_document(text, prefix=prefix + b'\0' + obfuscated.encode() + b'\0' + junk(100, 52))


def ta551_ole() -> dict[str, bytes]:
    import email.message
    from published_inputs import sevenzip_encrypted
    document = ta551_document()
    archive = cached('ta551_ole.zip', lambda: sevenzip_encrypted({'request.doc': document}, '12asdvm'))
    message = email.message.EmailMessage()
    message['From'] = 'sender@example.com'
    message['To'] = 'recipient@example.org'
    message['Subject'] = 'Request'
    message['Date'] = 'Wed, 01 Sep 2021 09:00:00 +0000'
    message['Message-ID'] = '<ta551-harmless@example.com>'
    message.set_content('Good morning,\n\nplease see the attached request.\nPassword: 12asdvm\n\nThank you\n')
    message.add_attachment(archive, maintype='application', subtype='zip', filename='request.zip')
    message.set_boundary('harmless-boundary')
    return {'2021-09-01-TA551-malspam-example.eml': bytes(message)}


for _pid in ('p665a6aef3b', 'p73cf1df077', 'p5e83fe3933', 'p6778698f5a', 'p136772e943', 'pd64bac90bc', 'p9e2599d14d',
             'p1ad53b1030', 'p16dcfbeef8', 'p1e3248562b'):
    by_id(_pid, files=ta551_ole, note='the Word document is an OLE file built by published_formats.word_document')


def xthtml_outer(stages):
    # The blog post predates the -o switch of xthtml: it selects the outer HTML with the path
    # suffix `.outer`, which the current xthtml reads as a plain path that matches nothing.
    return [['xthtml', '-o', 'html'] if s[:2] == ['xthtml', 'html.outer'] else s for s in stages]


for _pid in ('p136772e943', 'pd64bac90bc', 'p9e2599d14d', 'p1ad53b1030', 'p16dcfbeef8'):
    by_id(_pid, files=ta551_ole, rewrite=xthtml_outer,
          note='variant: `xthtml "html.outer"` (syntax of an older refinery) written as `xthtml -o html`')
by_id('p02929eeed8', files=ta551_ole, rewrite=lambda st: st[:-1],
      note='segment before xtvba (the former name of the VBA extractor, not a unit of this refinery version)')


def maldoc101() -> dict[str, bytes]:
    ps = ('$harmless = "test"; $client = New-Object Net.WebClient; '
          '$client.DownloadString("http://test.example.com/a.txt"); $u = "https://update.example.org/b";')
    encoded = base64.b64encode(ps.encode('utf-16le')).decode()
    command = F'powershell -w hidden -enc {encoded}'
    pattern = '2342772g3&*gs7712ffvs626fq'
    obfuscated = pattern.join(command[k:k + 4] for k in range(0, len(command), 4))
    stream = junk(200, 61) + b'\0' + obfuscated.encode() + b'\0' + junk(50, 62)
    return {'sample.bin': word_document('Harmless memo text.', extra={'Macros/roubhaol/i09/o': stream})}


for _pid in ('pee5bf1d421', 'p99dc563c4b', 'pe9229276e7', 'pca0faf322f'):
    by_id(_pid, files=maldoc101, note='OLE Word document with a form stream holding the obfuscated PowerShell command')


def readme_doctxt() -> dict[str, bytes]:
    js = 'var harmless = "test"; WScript.Echo("http://test.example.com/harmless");'
    payload = base64.b64encode(js[::-1].encode()).decode()[::-1]
    junk_pattern = 'qQ9z'
    text = 'Harmless invoice text.\r' + junk_pattern.join(payload[k:k + 5] for k in range(0, len(payload), 5)) + '\rEnd.'
    return {'ee103f8d64cd8fa884ff6a041db2f7aa403c502f54e26337c606044c2f205394': word_document(text)}


by_id('p403cfe3905', files=readme_doctxt)


def readme_js_zip() -> dict[str, bytes]:
    inner = 'var u = "http%3A%2F%2Ftest.example.com%2Fharmless%2Fpath%3Fq%3D1";'
    outer = 'var s = ' + json.dumps(json.dumps(inner)) + ';\r\nWScript.Echo(s);\r\n'
    return {'066aec7b106f669e587b10b3e3c6745f11f1c116f7728002f30c072bd42d6253': zipped({'JS': outer.encode(), 'readme.txt': TEXT})}


by_id('p16bdad07f1', files=readme_js_zip)


# =================================================================================================
# notebooks

NB5 = 'tutorials/notebooks/tbr-files.v0x05.flare.on.9.ipynb'
NB8 = 'tutorials/notebooks/tbr-files.v0x08.flare.on.10.ipynb'
NB9 = 'tutorials/notebooks/tbr-files.v0x09.exploit.document.ipynb'
NBA = 'tutorials/notebooks/tbr-files.v0x0a.flare.on.11.ipynb'
NBB = 'tutorials/notebooks/tbr-files.v0x0b.flare.on.12.ipynb'

by_id('pe200611668', files={'script.js': b'var harmless = 1;\nfunction f(x) { return x + 1; }\nWScript.Echo(f(harmless));\n'})


def darn_mice() -> dict[str, bytes]:
    from published_inputs import flare9_darn_mice
    return flare9_darn_mice()


by_id('pa4ff6f24d8', files=darn_mice)


def howdoes() -> dict[str, bytes]:
    from published_inputs import flare9_howdoes
    return flare9_howdoes()


by_id('p79c9f00a05', files=howdoes)


def rle_segments():
    from published_inputs import rle
    return rle()


by_id('pb87ab7b540', files=rle_segments, rewrite=segment(0, 3), note='segment before the local script ./rle.py')
by_id('pb87ab7b540', input=tiny_pe(), rewrite=segment(4),
      note='segment after ./rle.py, on a PE like the one the script decodes')


def pixelpoker():
    from published_inputs import flare9_pixelpoker
    return flare9_pixelpoker()


by_id('p2b707adee2', files=pixelpoker, rewrite=segment(0, 2), note='segment before the local script ./fixel.py')


def flare9_traffic():
    from published_inputs import flare9_traffic as f
    return f()


def moon_rewrite(stages):
    # drop the frame that holds ./moon.py: `[| ./moon.py -v ]` -> nothing; keep brackets balanced
    out = []
    for stage in stages:
        if stage[0] == './moon.py':
            continue
        out.append(stage)
    for k, stage in enumerate(out):
        if stage[0] == 'resplit' and stage[-1] == '[':
            out[k] = stage[:-1]
        if stage[0] == 'cca' and stage[-1] == ']':
            out[k] = stage[:-1]
    return out


by_id('p43f41c7e49', files=flare9_traffic, rewrite=moon_rewrite,
      note='the frame around the local script ./moon.py is removed, so cca appends to the resplit chunks directly')


def backdoor_section():
    sections = [(F'.s{k}', b'harmless section %d ' % k * (k + 1)) for k in range(3)]
    key = bytes.fromhex('944cee4d42583a53e81a7ea5c9dc2bb6b901213a0eb3286ca69d3f01ef84acbb')
    sections.append(('5aeb2b97', ref(F'rc4 h:{key.hex()}', b'BM harmless bitmap stand-in ' * 4)))
    return {'FlareOn.Backdoor.exe': build_pe(sections)}


by_id('p751b288d4d', files=backdoor_section, rewrite=segment(0, 3), note='segment before the local script ./topng')


def stage2_dc5():
    data = junk(64, 71)
    key = bytes(range(16))
    body = key + junk(8, 72) + b'harmless payload of stage two, encrypted by a custom cipher in the original'
    return {'stage2.bin': data + struct.pack('<I', 0xd2a3fb95) + body}


undriven('pfd933b5ecc', 'the custom cipher of the local script ./dc5.py sits in the middle of the frame, and the stages after it '
         'read fields of its output; there is no refinery segment longer than one struct before it')


def flaresay():
    from published_inputs import flare10_flaresay
    return flare10_flaresay()


def flaresay_vsnip():
    data = bytearray(b'\xCC' * 0xF00)
    data[0xEA0:0xEA0 + 0x54] = junk(0x54, 73)
    return {'FlareSay.exe': build_pe([('.text', b'\xC3' * 16), ('.data', bytes(data))], virtual_sizes={'.text': 0x7000})}


by_id('pb0543a40a7', files=flaresay_vsnip, rewrite=segment(0, 2), note='segment before the local script ./flafla.py')
by_id('pb0543a40a7', input='harmless flag text@flare-on.example'.encode('utf-16le'), rewrite=segment(3),
      note='segment after ./flafla.py, on UTF-16 text like its output')


def moogle_tape():
    from published_inputs import flare10_texts
    t = flare10_texts()
    return {'forth.tap': magtape([t['info.txt'], moogle_z()['moogle.Z']])}


def moogle_z():
    text = b'harmless moogle text, a forth program stand-in: : SQUARE DUP * ; 5 SQUARE . harmless harmless'
    return {'moogle.Z': unix_compress(text), 'moogle': text}


by_id('p4ce454b844', files=moogle_tape)
by_id('p46620be416', files=moogle_z)
by_id('pacd04a1615', files=moogle_z, rewrite=segment(0, 1), note='segment before the local script ./dasmf.py')
by_id('p4f47706d1b', input=struct.pack('<H', 12) + b'harmless key' + b'tail', rewrite=segment(2),
      note='segment after ./dasmf.py, on a length-prefixed buffer like its output')


def hda():
    code = bytes.fromhex('FA31C08ED88EC0BC007CFBB80300CD10BE207CAC08C07406B40ECD10EBF5F4EBFD') + b'harmless boot\0'
    mbr = code.ljust(0x1FE, b'\0') + b'\x55\xAA'
    plain = b'harmless ransom note stand-in: this disk is fine. ' * 160
    region = ref('rc4 Obfuscation12345', plain[:0x2000])
    img = mbr + region + junk(0x400, 74)
    return {'read[0x100]:hda.img': img[:0x100], 'read[0x2200]:hda.img': img[:0x2200]}


by_id('pa28b1f14a6', files=hda, note='read[0x100]:hda.img is replaced by the first 0x100 bytes of the stand-in image')
by_id('p3b7837230c', files=hda, note='read[0x2200]:hda.img is replaced by the first 0x2200 bytes of the stand-in image')
undriven('pacfc7b5d46', 'the pipeline brute-forces a two-byte Blowfish key part (65536 key schedules) and exceeds the 60 second '
         'limit of the recorder in Python')


def flareon2023():
    from Crypto.PublicKey import RSA
    import random
    rng = random.Random(2023)
    key = RSA.generate(1024, randfunc=lambda n: bytes(rng.getrandbits(8) for _ in range(n)))
    der = key.publickey().export_key('PEM')  # text: no NUL byte that terminate would stop at
    blob = bytes(b ^ ((k * 0x2D + 0x7B) & 0xFF) for k, b in enumerate(der)) + bytes(
        ((k * 0x2D + 0x7B) & 0xFF) for k in range(len(der), len(der) + 1))
    blob = blob.ljust(0x1C3, b'\xAA')
    sections = [('.text', b'\xC3' * 16), ('.data', b'\0' * 0x9B0 + blob)]
    return {'FLAREON_2023.exe': build_pe64(sections, rvas={'.data': 0x20F000})}


by_id('pe23b6c09ea', files=flareon2023)


def y0da_decoder():
    code = bytes.fromhex('4889C8 4831D2 48FFC0 4883C001 4801D0 4829C2 4885C0 7402 EB00 90 90 C3'.replace(' ', ''))
    return {'decoder.bin': code}


by_id('p4edc8849e2', files=y0da_decoder)


def mememaker():
    html = ('<!DOCTYPE html><html><head><title>harmless</title><script>var a=1;function f(b){return b+a}'
            'document.write(f(1));</script></head><body><p>harmless meme page</p>'
            '<script>console.log("second harmless script")</script></body></html>')
    return {'mememaker3000.html': html.encode()}


by_id('pf79b431f71', files=mememaker)


def sshd_core():
    k = bytes(range(0x20, 0x40))
    n = bytes(range(0x60, 0x6C))
    path = b'/root/certificate_authority_signing_key.txt'
    secret = b'harmless_core_test@flare-on.com is the stand-in secret.'.ljust(128, b'.')
    state = b'expand 32-byte K' + k + bytes(4) + n
    enc = ref(F'chacha h:{state.hex()}', secret)
    record = k + n + struct.pack('<I', len(path)) + path.ljust(256, b'\0') + enc
    record = record.ljust(48 + len(path) + 1 + 400, b'\0')
    marker = bytes.fromhex('487A40C5') + k + n
    core = junk(0x300, 75) + marker + junk(0x80, 76) + b'\0' * 7 + record + junk(0x100, 77)
    return core


def ssh_container():
    data = sshd_core()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, content in [('etc/harmless.conf', b'x=1\n'), ('var/lib/systemd/coredump/sshd.core.93794.0.0.11.1725917676', data)]:
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mtime = 1725917676
            archive.addfile(info, io.BytesIO(content))
    return {'ssh_container.tar': buffer.getvalue(), 'sshd.core.93794.0.0.11.1725917676': data}


by_id('pa5b2d7c527', files=ssh_container)
by_id('pea3f0e5a73', files=ssh_container)
by_id('pf8bd8caaf6', files=ssh_container)
undriven('p244e7387de', 'vsnip addresses a virtual address of liblzma.so.5.4.1, an ELF shared object; the stand-in would need an '
         'ELF writer with section/segment mapping that vsnip resolves, which published_formats does not provide')


def chimera():
    import marshal
    key = b'harmless rc4 key'
    hidden = bytes(b ^ ((42 + k) & 0xFF) for k, b in enumerate(key))
    secret = ref(F'rc4 h:{key.hex()}', b'harmless_chimera_test@flare-on.com')
    stage2 = compile(F'k = {hidden!r}\nc = {secret!r}\nprint("harmless stage two")\n', 'stage2', 'exec')
    inner = base64.b85encode(zlib.compress(marshal.dumps(stage2)))
    code = compile(F'data = {inner!r}\nkey = "harmless"\nprint(len(data))\n', 'stage1', 'exec')
    blob = zlib.compress(marshal.dumps(code))
    escaped = ''.join(F'\\x{b:02x}' for b in blob)
    return {'project_chimera.py': F'# harmless\nimport zlib, marshal\nencoded = b"{escaped}"\nexec(marshal.loads(zlib.decompress(encoded)))\n'.encode()}


for _pid in ('p6b3e057af5', 'pc494901f90', 'p11d13b19ca', 'p5d7f6566ed'):
    by_id(_pid, files=chimera, note='marshalled code objects of the oracle Python version')


def chat_log():
    p = 0xA151DE1D76F12318FE16E8CD1C1678FD3B0A752ECA163A7261A7E2510184BBE9
    e = 0x10001
    rows = []
    for k, text in enumerate([b'hello harmless', b'how are you', b'fine, thanks', b'test message 4', b'five', b'six harmless', b'seven', b'eight']):
        ks = bytes((j * 13 + k) & 0xFF for j in range(32))
        padded = text.ljust(0x20, b'\0')
        ct = bytes(a ^ b for a, b in zip(padded, ks))
        rows.append({'conversation_time': 1700000000 + k, 'plaintext': text.decode(), 'ciphertext': ct.hex()})
    m = int.from_bytes(b'harmless RSA test message', 'big')
    c = pow(m, e, p)
    rows.append({'conversation_time': 1700000008, 'cipher': c.to_bytes(32, 'little').hex()})
    return {'chat_log.json': json.dumps(rows, indent=1).encode()}


for _pid in ('p048c24e8b9', 'p86948d25b4', 'p9357451fca', 'p7bd8dce4c6'):
    by_id(_pid, files=chat_log, note='a JSON list of eight messages and an RSA ciphertext (item 8) made for these pipelines')

by_id('p3b907e9713', files={'chat_client': elf(b'\x90' * 32 + b'harmless chat client\0')})


def hopeanddreams():
    lut = bytes((k * 7 + 3) & 0xFF for k in range(256))
    return {'hopeanddreams.exe': build_pe64([('.text', b'\xC3' * 16), ('.data', b'\0' * 0x540 + lut)], rvas={'.data': 0x46A000})}


by_id('pa14cf6d4d9', files=hopeanddreams)


@functools.cache
def packets():
    lut = b'lut'
    uid = b'uid'

    def inverse_map(data: bytes) -> bytes:
        # `map lut range:256` sends l, u, t to 0, 1, 2; the stand-in avoids the bytes 0..2 and l, u, t
        assert not set(data) & {0, 1, 2, *lut}
        return data

    token_plain = b'\x10' * 10 + b'harmless-session-0001'
    stage = bytes(((b ^ 0x5A) + k + 1) & 0xFF for k, b in enumerate(token_plain))
    token = inverse_map(stage)
    first = b'GET /api HTTP/1.1\r\nHost: test.example.com\r\nAuthorization: Bearer ' + token.hex().encode() + b'\r\n\r\n'
    body_plain = json.dumps({'status': 'harmless', 'id': 1}).encode()
    body = bytes(((b ^ uid[k % 3]) + k + 1) & 0xFF for k, b in enumerate(body_plain))
    second = b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n' + inverse_map(body).hex().encode()
    key = bytes(a ^ b for a, b in zip(hashlib.sha256(uid).digest(), hashlib.sha256(b'peanut06').digest()))
    key2 = bytes(a ^ b for a, b in zip(hashlib.sha256(uid).digest(), hashlib.sha256(uid + b'06').digest()))
    key3 = bytes(a ^ b for a, b in zip(hashlib.sha256(uid).digest(), hashlib.sha256(b'miami06').digest()))
    iv = bytes(range(16))
    archive = cached('packets_inner.zip', lambda: __import__('published_inputs').sevenzip_encrypted(
        {'harmless.txt': TEXT}, 'TheBigM@n1942!'))

    def message(k, plain):
        return json.dumps({'d': ref(F'aes -R h:{k.hex()} --iv h:{iv.hex()}', plain).hex()}).encode()

    parts = [
        (True, message(key, json.dumps({'cmd': 'whoami', 'harmless': True}).encode())),
        (True, message(key2, json.dumps({'fc': base64.b64encode(b'harmless file').decode(), 'out': 'x' * 10}).encode())),
        (True, message(key2, json.dumps({'out': base64.b64encode(archive).decode()}).encode())),
        (True, message(key3, json.dumps({'fc': base64.b64encode(b'last harmless').decode()}).encode())),
    ]
    sessions = tcp_session(('192.0.2.50', 50000), ('198.51.100.60', 8080), [(True, first)])
    sessions += tcp_session(('192.0.2.50', 50001), ('198.51.100.60', 8080), [(False, second)])
    for j, (_, data) in enumerate(parts):
        sessions += tcp_session(('192.0.2.50', 50002 + j), ('198.51.100.60', 8080), [(True, data)])
    return {'packets.pcapng': pcap_file(sessions)}


for _pid in ('p8d37c0b005', 'pbde4fe1a0c', 'p0a608896a6', 'pc4a5b94f36', 'p8030c86cbc', 'pcdc81eee33', 'p2c497729f6',
             'p221d316364', 'p0b0aa58a56', 'pe2e0e87c68', 'p47b8fa2f4e'):
    by_id(_pid, files=packets, note='`lut` and `uid` are arguments of map/xor/aes, which read them as literal text; '
                                     'the stand-in traffic is encrypted for those literals')

undriven('pa64b485540', 'pemeta of this refinery version has no option -H; the reference prints its help text and exits '
         '(SystemExit 0), so there is no data output to record')


# =================================================================================================
# docstrings

def x86_stack_strings() -> bytes:
    code = bytearray(b'\x55\x89\xE5\x83\xEC\x20')
    for k, c in enumerate(b'calc.exe\0'):
        code += b'\xC6\x45' + bytes([(0x100 - 0x20 + k) & 0xFF, c])
    code += b'\x89\x45\xF0\xC9'  # no ret: the emulation ends at the end of the code
    return bytes(code)


by_id('p4f878cd44c', files={'shellcode': x86_stack_strings()})


# =================================================================================================
# GitHub issues / pull requests / discussions

by_id('paa84285bf5', input=b'harmless line\twith tab\nand "quotes" \\ backslash\x01\n')
undriven('p4e5c46076f', '`emit -h` prints the help text and exits (SystemExit 0); there is no data output to record')


def tar_files():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, content in [('yt-dlp/README.md', b'# harmless readme\n'), ('yt-dlp/yt_dlp/__init__.py', b'print("harmless")\n'),
                              ('yt-dlp/LICENSE', b'Unlicense\n')]:
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mtime = 1700000000
            archive.addfile(info, io.BytesIO(content))
    return {'yt-dlp.tar': buffer.getvalue()}


for _pid in ('pb4b5c326ca', 'pa8f7d01c8c', 'p579ba82c97'):
    by_id(_pid, files=tar_files)

by_id('pb995465f8e', files={'sample.exe': tiny_pe()})


def x64_stack_strings() -> bytes:
    code = bytearray(b'\x48\x83\xEC\x28')
    for k, c in enumerate(b'harmless.dll\0'):
        code += b'\xC6\x44\x24' + bytes([k, c])
    code += b'\x48\x83\xC4\x28'  # no ret: the emulation ends at the end of the code
    return bytes(code)


by_id('p1579d5ed7e', files={'40555657.dat': x64_stack_strings()})


def ipor_zip():
    link = shell_link('..\\..\\Windows\\System32\\cmd.exe', '/c echo harmless', icon='%SystemRoot%\\System32\\shell32.dll')
    return {'IPOR.zip': zipped({'IPOR.pdf.lnk': link, 'readme.txt': TEXT})}


by_id('pc99fc43042', files=ipor_zip)


def yosemite():
    w, h = 16, 8
    pixels = bytes(((x * 16) & 0xFF, (y * 32) & 0xFF, ((x + y) * 8) & 0xFF)[c] for y in range(h) for x in range(w) for c in range(3))
    return {'yosemite.png': png(w, h, pixels)}


for _pid in ('p8810040143', 'pd23e0150ea', 'p508fed8134'):
    by_id(_pid, files=yosemite)

by_id('pceee4dc211', files={'CHANGELOG.md': b'# Changelog\n\n## Version 0.1\n- harmless entry\n'})

by_id('p09c6818a95', rewrite=lambda st: [[s[1], *s[2:]] for s in st[:-1]],
      note='the PowerShell function run is dropped from every stage and the trailing 2ps is not a unit')
by_id('p64ce0f312f', rewrite=lambda st: [[s[1], *s[2:]] for s in st[:-1]],
      note='the PowerShell function run is dropped from every stage and the trailing 2ps is not a unit')


def cyberchef_zip():
    return zipped({'CyberChef.html': b'<html>harmless</html>', 'images/x.txt': b'harmless'})


def run_rewrite(stages):
    out = []
    for s in stages[:-1]:
        s = s[1:]
        if s[0] == 'emit':
            # PowerShell keeps the backslash of .\CyberChef_v9.32.3.zip; a POSIX split drops it
            s = ['emit', 'h:' + cyberchef_zip().hex()]
        out.append(s)
    out = [['nop', *[t for t in s[1:] if not t.strip('[]')]] if s[0] == 'dump' else s for s in out]
    return out


by_id('p8255296104', rewrite=run_rewrite, note='run dropped, 2ps dropped, the zip stand-in emitted, dump replaced by nop')


def remcos_run(stages):
    files = readme_remcos()
    out = []
    for s in stages[:-1]:
        s = s[1:]
        s = ['h:' + files[t].hex() if t in files else t for t in s]
        out.append(s)
    return out


by_id('p49d75e3ebc', rewrite=remcos_run, note='run dropped, 2ps dropped, the Remcos stand-in of README.md:280 emitted')


def zip_for_list():
    return {'e90b970c5e5ddf821d6f9f4d7d710d6dc01d59b517e8fb39da726803dc52b5ad': zipped({
        'harmless/a.txt': TEXT, 'harmless/b/c.bin': junk(100, 80), 'notes.md': b'# notes\n'})}


for _pid in ('pac10a5806f', 'p47aec163b2'):
    by_id(_pid, files=zip_for_list)


def morse_input():
    from refinery.units.encoding.morse import morse  # noqa: F401
    # backwards through `morse | pack | base 2 | b64`: the clipboard holds Morse code of decimal
    # byte values, which spell the binary digits of the base64 text
    target = base64.b64encode(b'harmless')
    bits = ''.join(F'{b:08b}' for b in target).encode()
    numbers = ' '.join(str(b) for b in bits).encode()
    return ref('morse -R', numbers)


by_id('p4bc2cbfaf8', input=morse_input, rewrite=lambda st: st[1:],
      note='emit without arguments reads the clipboard; the stand-in clipboard content is given on standard input')
by_id('p76df668396', input=morse_input, rewrite=lambda st: st[1:],
      note='emit without arguments reads the clipboard; the stand-in clipboard content is given on standard input')
undriven('pc5bcd7bc54', 'a placeholder pipeline from an issue comment (`do something`, `hl` are not units, the input is the word something)')


def elves():
    return {F'folder_full_of_elves/elf{k}': elf(b'\x90' * (8 + k) + b'harmless elf %d\0' % k) for k in range(3)}


by_id('p6f8f238a6a', rewrite=emit_files(elves(), 'folder_full_of_elves/*', sorted(elves())),
      note='the glob of emit is expanded to the stand-ins')
by_id('pa2944e97c2', input=b'zeta harmless\nalpha harmless\n')


def huntress_clip(kind):
    if kind == 'splunk':
        b64 = base64.b64encode(b'flag{harmless_splunk_test}').decode()
        text = ' '.join(str(b) for b in b'echo ' + b64.encode())
        return ('$x = @(' + text.replace(' ', ', ') + ')').encode()
    if kind == 'palimpsest':
        plain = bytes(b ^ 0x5D for b in b'flag{harmless_palimpsest}')
        ints = ', '.join(str(b) for b in plain)
        return b'junk ' + base64.b64encode(zlib.compress(F'$a = @({ints})'.encode())) + b' end'
    if kind == 'ping':
        return b'"102.108.97.103.123.104.97.114.109.108.101.115.115.125"'


by_id('p4712806b44', input=huntress_clip('splunk'), rewrite=lambda st: st[1:],
      note='emit without arguments reads the clipboard; the stand-in clipboard content is given on standard input')
by_id('pfdcbba9033', input=huntress_clip('palimpsest'), rewrite=lambda st: st[1:],
      note='emit without arguments reads the clipboard; the stand-in clipboard content is given on standard input')
by_id('p4a121bb4fd', input=huntress_clip('ping'), rewrite=lambda st: st[1:],
      note='emit without arguments reads the clipboard; the stand-in clipboard content is given on standard input')
by_id('p595129b54a', files={'Sysmon.evtx': b'ElfFile\0' + junk(100, 81) + 'harmless'.encode('utf-16le')
                             + base64.b64encode(b'flag{harmless_stream}') + junk(60, 82)})


def eepy():
    plain = b'flag{harmless_eepy_stand_in_value!!!}\0'
    return {'eepy.exe': build_pe64([('.text', b'\xC3' * 16), ('.rdata', b'\0' * 0x20 + bytes(b ^ 0xAA for b in plain))],
                                   rvas={'.rdata': 0x3000})}


by_id('p2472bdaa4d', files=eepy)
by_id('p2ba7010049', note='the emitted literal is the input')
by_id('p558429d1ed', files={'zulu': unix_compress(b'flag{harmless_zulu_test}\n')})
by_id('pab13a68c0c', note='the emitted literal is the input')
by_id('pd815d9b24c', note='the emitted literal is the input')


def tigerrat(tail: bool = False):
    key = bytes(range(0x30, 0x40))
    plain = b'MZ harmless inner payload stand-in ' * 30
    blob = base64.b64encode(bytes(b ^ key[k % 16] for k, b in enumerate(plain)))
    big = b'\x01\x02\x03\x04' + key + blob
    if tail:
        big = big.ljust(0x52279, b'\0') + b'harmless tail at the published offset: ' + b'\0' * 30
    pe = build_pe([('.text', b'\xC3' * 64), ('.data', big), ('.rdata', b'harmless')])
    return {'/Users/glesnewich/Projects/Malware/TA430/tiger_rat_packed.bin': pe}


for _pid in ('pc1604c4e02', 'p66a4d58eba'):
    by_id(_pid, files=tigerrat)
by_id('p0345b5e28c', files=lambda: tigerrat(True), note='the largest section is long enough for the published offset 0x52279')


def tiger_overlay():
    files = {F'packed{k}': build_pe([('.text', b'\xC3' * 16)]) + b'harmless overlay %d ' % k * 3 for k in range(2)}
    return files


by_id('p026afb2d1e', rewrite=emit_files(tiger_overlay(), '/Users/glesnewich/Projects/Malware/TA430/TigerRAT/Packed/*',
                                       sorted(tiger_overlay())), note='the glob of emit is expanded to two PE stand-ins with overlays')


def macho_strings():
    cstrings = b'\0'.join([b'harmless_string_one', b'-[functions get_comInfo]', b'get_comInfo harmless helper', b'short',
                           b'another harmless string of text']) + b'\0'
    linkedit = b'\0' * 16 + b'_harmless_symbol_name\0_bot_harmless_helper\0' + b'\0' * 8
    return macho([('__TEXT', 0x100000000, [('__text', b'\x1f\x20\x03\xd5' * 8), ('__cstring', cstrings)])], linkedit=linkedit)


by_id('p41cb219603', files={'b8a_intel_binary': macho_strings()})
by_id('p5e77659f86', files={'/Users/glesnewich/Projects/Malware/APT37/CloudMensis/b8a_intel_binary': macho_strings()},
      rewrite=segment(0, 2), note='segment before grep/sort/uniq')
by_id('p67cf881dd4', files={'/Users/glesnewich/Projects/Malware/APT37/CloudMensis/b8a_intel_binary': macho_strings()},
      rewrite=segment(0, 2), note='segment before grep/sort/uniq')
by_id('pb65e89cd32', files={'/Users/glesnewich/Projects/Malware/Dacls/SubMenu.nib': macho_strings()},
      rewrite=segment(0, 3), note='segment before sort')
by_id('pf279e59e9b', files={'/Users/glesnewich/Projects/Malware/Dacls/SubMenu.nib': macho_strings()})
by_id('p994f781470', files={'CosmicRust_arm64': macho_strings()})
by_id('p440d0ca6f3', files={'CosmicRust_arm64': macho_strings()}, rewrite=segment(0, 3), note='segment before grep/c++filt/sort')
by_id('p1b56429990', files={'macshare': macho_strings()})


def janicab():
    links = {F'link{k}.lnk': shell_link('..\\Windows\\System32\\cmd.exe', '/c echo harmless %d' % k,
                                         icon='C:\\Windows\\System32\\shell32.dll', working_dir='C:\\Windows') for k in range(2)}
    return links


by_id('p3d9340068f', rewrite=lambda st: emit_files(janicab(), '/Users/glesnewich/Projects/Malware/Janicab/*', sorted(janicab()))(st)[:-1],
      note='the glob of emit is expanded to two shell link stand-ins; segment before grep')
by_id('p50b8c26381', rewrite=lambda st: emit_files(janicab(), '/Users/glesnewich/Projects/Malware/Janicab/*', sorted(janicab()))(st)[:-1],
      note='the glob of emit is expanded to two shell link stand-ins; segment before grep')


def janicab_big():
    # printable filler keeps the vector small (text is recorded as is, binary data as hex)
    data = bytearray(b''.join(b'harmless filler line %06d\n' % k for k in range(0x631CE // 27 + 10))[:0x631CE + 200])
    data[0x410:0x410 + 40] = b'harmless marker at the published offset!'
    data[0x631CE:0x631CE + 40] = b'second harmless marker near the end ....'
    return {'/Users/glesnewich/Projects/Malware/Janicab/880607cc2da4c3213ea687dabd7707736a879cc5f2f1d4accf79821e4d24d870': bytes(data)}


by_id('pd898120d47', files=janicab_big)
by_id('p7ccd8a0136', files=janicab_big)


def skill_sample():
    key, iv = b'harmless key 16b', b'harmless iv 16by'
    plain = (TEXT * 120)[:0x4500 - 16]
    payload = ref(F'aes -R --iv h:{iv.hex()} h:{hashlib.sha256(key).hexdigest()}', plain)
    assert len(payload) == 0x4500
    head = b'\0' * 0x10 + key + iv
    return {'sample': build_pe64([('.hdr', head), ('.data', b'\0' * 0xB00 + payload)], imagebase=0x1FF000,
                                 rvas={'.hdr': 0x1000, '.data': 0x2AB000})}


by_id('p39c66244c3', files=skill_sample)
by_id('p00c119b7aa', files=skill_sample)

by_id('p9b6ad20aba', files={'chacha_encrypted_data': b'00112233445566778899aabbccddeeff'},
      note='the publication writes h:chacha_init_state as a placeholder for the key, which is not valid hex; the vector records the error')


def binja_shellcode():
    inner = build_pe([('.text', b'\xC3' * 16), ('.data', b'third harmless dll\0')], dll=True)
    middle = build_pe([('.text', b'\xC3' * 16), ('.data', b'second harmless dll\0' + inner)], dll=True)
    return {'binja-decrypted-shellcode.bin': junk(64, 84) + middle + junk(32, 85)}


by_id('p1cdc039f1d', files=binja_shellcode)
by_id('p9ca1a2d5be', files={'sample.bin': bytes(b ^ 0x41 for b in TEXT)})
by_id('p35142b6b76', files={'FILE': junk(40, 86) + b' ' + base64.b64encode(bytes(b ^ b'KEY'[k % 3] for k, b in enumerate(TEXT))) + b' '},
      note='KEY is the literal key as published')
by_id('pff72a67fde', files={'fw.bin': b'\x7fFW\0' + b'\0' * 60 + base64.b64encode(base64.b64encode(zlib.compress(TEXT * 2))) + b'\0' * 16})
by_id('pbc3e19dfea', files={'sample.bin': junk(32, 89) + b'see http://test.example.com/harmless/index.html and https://example.org/x ' + junk(8, 90)})


def maton_ls():
    return {'/bin/ls': elf(b'\x90' * 40 + b'harmless ls stand-in\0')}


by_id('pf2b0f55038', files=maton_ls, rewrite=ef_files(maton_ls), note='ef replaced by emit of an ELF stand-in')
by_id('p1b31e6fab2', files=maton_ls, rewrite=ef_files(maton_ls), note='ef replaced by emit of an ELF stand-in')


# =================================================================================================
# openssl and camellia (pull request 25, issue 24): the openssl output is computed with the OpenSSL
# of this machine and cached

MESSAGE = b'This is a secret message.\n'


def openssl_enc(args: list[str]) -> bytes:
    name = 'openssl_' + hashlib.sha256(' '.join(args).encode()).hexdigest()[:12]
    return cached(name, lambda: cmd_output(['openssl', 'enc', *args], MESSAGE))


def openssl_drive(pid: str):
    entry = CATALOG[pid]
    from published_parse import shell_stages
    stages, _ = shell_stages(entry['command'])
    names = [s[0] for s in stages]
    k = names.index('openssl')
    args = stages[k][2:]
    if names[1] == 'openssl':
        extra = ['-provider', 'legacy', '-provider', 'default'] if 'rc5' in ' '.join(args) else []
        data = openssl_enc([*args, *extra])
        by_id(pid, input=data, rewrite=lambda st: st[2:-1],
              note='the input is what `echo ... | openssl enc` outputs (computed with OpenSSL 3, legacy provider for RC5); xxd dropped')
    else:
        by_id(pid, input=MESSAGE, rewrite=lambda st: st[1:2],
              note='the refinery segment between echo and openssl: the input is the echoed line')


for _pid in ('peeeb717dd5', 'pdc9b94d598', 'pb7b1d06f0c', 'p39d16a98e3', 'p991d60244a', 'p02e18eaf09', 'p849659465b', 'p31b5ee698e',
             'pe77a666d03', 'p55a6b66f42', 'p18a42104ef', 'p80a9675615', 'p6e186e8456'):
    openssl_drive(_pid)


# =================================================================================================
# web sources (blogs, Mastodon)

def oxygen_smokedham():
    from published_inputs import smokedham
    py = smokedham()['py.txt']
    return py


def oxy_files():
    key = 'h:131d7b8d62eacefd4b8a21ce3f1fa672721d0dcafebcf1320f93c1919ce570e3'
    secure = cached('smokedham.secstr', lambda: ref(F'secstr -R {key}', 'Write-Host "harmless stage"'.encode('utf-16le')))
    stage2 = b'import base64\ndata = "' + secure + b'"\nprint("harmless")\n'
    layer = bytes(b ^ 23 for b in base64.b64encode(zlib.compress(stage2))[::-1]).hex()
    loader = F'import binascii\nkey = "abcdef0123"\nblob = "{layer}"\nexec(decode(blob))\n'
    pyc = compile(loader, 'loader.py', 'exec')
    import importlib.util
    import marshal
    compiled = importlib.util.MAGIC_NUMBER + b'\0' * 12 + marshal.dumps(pyc)
    return {'361f20f5843a9d609d42fc17f164eb44ed4f86ae3062e66e978c2c93890f65fd': loader.encode(), 'stage2': stage2,
            'compiled': compiled}


def oxy_pyc():
    files = oxy_files()
    return {'361f20f5843a9d609d42fc17f164eb44ed4f86ae3062e66e978c2c93890f65fd': files['compiled']}


OXY = {e['command']: pid for pid, e in CATALOG.items() if e['source'].startswith('https://oxygen28.github.io/')}
for _cmd, _pid in OXY.items():
    if '| pyc |' in _cmd:
        by_id(_pid, rewrite=ef_files(oxy_pyc), note='ef replaced by emit of a .pyc compiled by the oracle Python')
    else:
        by_id(_pid, rewrite=ef_files(oxy_files), note='ef replaced by emit of the decompiled loader / stage 2 stand-in')

CX = {e['command']: pid for pid, e in CATALOG.items() if e['source'].startswith('https://infosec.exchange/@cxiao/')}
for _cmd, _pid in CX.items():
    if _cmd.startswith('emit'):
        by_id(_pid, note='self-contained, driven as published')
    elif 'pemeta' in _cmd:
        by_id(_pid, rewrite=ef_files({'stripped/43_85_73.EXE': tiny_pe()}), note='ef replaced by emit of a PE stand-in')
    else:
        undriven(_pid, 'the published command words xtiso.br and peek.br are not unit names (a .br suffix), and there is no '
                 'writer for ISO 9660 images in published_formats; the same steps are covered by xtiso and pestrip vectors')


import published_inputs3  # noqa: E402,F401  (registers the third set into DRIVES2/UNDRIVEN2)
