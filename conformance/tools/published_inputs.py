"""
Benign stand-ins for the inputs of published pipelines, and the list of pipelines that are driven
with them (`DRIVES`, consumed by `published_exec.py`).

Every stand-in is constructed here from harmless content (text, fake configurations with
reserved example domains and documentation IP ranges, synthetic PE headers from
`published_pe.py`, archives made with the Python standard library). Where an obfuscation layer is
needed, it is applied with refinery's own units in the reverse direction (`ref`) or with the
standard library, so that the published pipeline undoes it. Nothing here is a real sample.
"""
from __future__ import annotations

import base64
import functools
import io
import struct
import zipfile
import zlib

from typing import Callable

from published_exec import Drive
from published_pe import build_pe, section_rva

from refinery.lib.loader import load_pipeline


def ref(command: str, data: bytes = b'') -> bytes:
    """
    Applies a refinery pipeline (given as a command line) to data, in-process.
    """
    load_pipeline.cache_clear()
    return bytes(data | load_pipeline(command) | bytearray)


def junk(n: int, seed: int = 1) -> bytes:
    """
    Deterministic filler bytes that do not look like text.
    """
    out = bytearray()
    x = seed
    while len(out) < n:
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        out.append((x >> 16) & 0xFF)
    return bytes(out)


def zipped(members: dict[str, bytes], compression=zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', compression) as archive:
        for name, data in members.items():
            info = zipfile.ZipInfo(name, date_time=(2021, 9, 1, 12, 0, 0))
            info.compress_type = compression
            archive.writestr(info, data)
    return buffer.getvalue()


TEXT = (
    b'This is a harmless test payload for the binary refinery conformance suite. '
    b'It contains nothing but text, a fake domain test.example.com and the address 192.0.2.10.\n'
)


@functools.cache
def tiny_pe() -> bytes:
    """
    A small PE with a code section, a data section with strings, and a version-less layout.
    """
    text = b'\x55\x8B\xEC\x33\xC0\x5D\xC3' + b'\xCC' * 9
    data = b'harmless string one\0http://test.example.com/index.html\0second harmless string\0'
    return build_pe([('.text', text), ('.data', data)])


# -------------------------------------------------------------------------------------------------
# README.md

def readme_packed() -> dict[str, bytes]:
    payload = base64.b64encode(TEXT * 4)
    decoy = base64.b64encode(b'short decoy')
    return {'packed.bin': junk(200) + b'\0' + decoy + b'\0' + junk(100, 2) + b'\0' + payload + b'\0' + junk(50, 3)}


def readme_file_exe() -> dict[str, bytes]:
    payload = base64.b64encode(TEXT * 3)
    pe = build_pe([('.text', b'\xC3' * 16), ('.rdata', b'AAAA\0' + payload + b'\0QUJD\0')])
    return {'file.exe': pe}


def readme_carve_zip() -> dict[str, bytes]:
    archive = zipped({'readme.txt': TEXT, 'file.dll': build_pe([('.text', b'\xC3' * 16)], dll=True)})
    return {'file.bin': junk(300) + archive + junk(77, 5)}


def readme_vsect() -> dict[str, bytes]:
    return {'file.exe': tiny_pe()}


def readme_remcos() -> dict[str, bytes]:
    key = b'notarealkey1234'
    config = b'test.example.com:4444:1|192.0.2.10:2404:0|\x1e\x1eRemcos-Fake\x1e\x1e1\x1e\x1e'
    blob = bytes([len(key)]) + key + ref(F'rc4 {key.decode()}', config)
    return {'c0019718c4d4538452affb97c70d16b7af3e4816d059010c277c4e579075c944': build_pe(
        [('.text', b'\xC3' * 16)], resources={10: {'SETTINGS': {1033: blob}}})}


def readme_warzone() -> dict[str, bytes]:
    key = b'0123456789abcdefghij0123456789abcdefghij0123456789'
    host = 'test.example.com'.encode('utf-16le')
    config = struct.pack('<I', len(host)) + host + struct.pack('<H', 5200) + b'\0' * 12
    bss = struct.pack('<I', len(key)) + key + ref(F'rc4 {key.decode()}', config)
    return {'4537fab9de768a668ab4e72ae2cce3169b7af2dd36a1723ddab09c04d31d61a5': build_pe(
        [('.text', b'\xC3' * 16), ('.bss', bss)])}


def readme_shellcode_loader() -> dict[str, bytes]:
    payload = b'\x90' * 8 + b'http://test.example.com/stage2.bin\0' + b'\x90' * 5
    seed = 0x1234
    encrypted = ref(F'xor -B2 rand[{seed}]:msvc', payload)
    blob = b'\x50\x60\x70\x80' + struct.pack('<LL', len(encrypted), seed) + encrypted
    return {'58ba30052d249805caae0107a0e2a5a3cb85f3000ba5479fafb7767e2a5a78f3': junk(64) + blob}


def readme_aes() -> dict[str, bytes]:
    iv = bytes(range(16))
    body = ref(F'aes -R --mode cbc --iv h:{iv.hex()} pbkdf2[32,s4lty]:swordfish', TEXT)
    return {'data': iv + body}


# -------------------------------------------------------------------------------------------------
# tutorials/notebooks

NB1 = 'tutorials/notebooks/tbr-files.v0x01.netwalker.dropper.ipynb'
NB2 = 'tutorials/notebooks/tbr-files.v0x02.amadey.loader.ipynb'
NB3 = 'tutorials/notebooks/tbr-files.v0x03.seduploader.ipynb'
NB4 = 'tutorials/notebooks/tbr-files.v0x04.run.length.encoding.ipynb'
NB5 = 'tutorials/notebooks/tbr-files.v0x05.flare.on.9.ipynb'
NB6 = 'tutorials/notebooks/tbr-files.v0x06.qakbot.decoder.ipynb'
NB7 = 'tutorials/notebooks/tbr-files.v0x07.dc.rat.ipynb'
NB8 = 'tutorials/notebooks/tbr-files.v0x08.flare.on.10.ipynb'
NB9 = 'tutorials/notebooks/tbr-files.v0x09.exploit.document.ipynb'
NBA = 'tutorials/notebooks/tbr-files.v0x0a.flare.on.11.ipynb'
NBB = 'tutorials/notebooks/tbr-files.v0x0b.flare.on.12.ipynb'


@functools.cache
def netwalker() -> dict[str, bytes]:
    key = b'K3yK3yK3y!'
    config = (
        b'{"mpk":"0000","mode":0,"spsz":15360,"thr":1500,"namesz":8,"idsz":6,"pers":true,'
        b'"onion1":"test.example.com","onion2":"example.org","lfile":"{id}-Readme.txt"}')
    blob = struct.pack('<I', len(key)) + key + ref(F'rc4 {key.decode()}', config)
    payload1 = build_pe([('.text', b'\x55\x8B\xEC\x5D\xC3' + b'\xCC' * 11), ('.data', b'first harmless loader string\0')])
    payload2 = build_pe(
        [('.text', b'\x55\x8B\xEC\x5D\xC3' + b'\xCC' * 11), ('.data', b'second harmless payload, printable text\0' * 3)],
        resources={10: {1337: {1033: blob}}})

    def array(name, data):
        return F'[Byte[]] ${name} = ' + ','.join(F'0x{b:02X}' for b in data)

    enc1 = bytes(b ^ 0x47 for b in payload1)
    enc2 = bytes(b ^ 0xB0 for b in payload2)
    script = '\r\n'.join([
        '$ErrorActionPreference = "SilentlyContinue"',
        array('a', enc1),
        array('b', enc2),
        '$x = 1, 2, 3',
        'Write-Host "harmless"',
    ])
    return {
        'nl.ps1': script.encode(),
        'payload.dll': payload2,
        'payload1.dll': payload1,
        'payload2.dll': payload2,
        'encrypted-0x47.bin': enc1,
        'encrypted-0xB0.bin': enc2,
    }


@functools.cache
def amadey() -> dict[str, bytes]:
    key32 = b'0768875d0dd576a718d85aa1d71d25c1'
    key = key32[1:] + b'\0'
    plain = [b'test.example.com', b'/index.php', b'update.example.net', b'Harmless String', b'192.0.2.17']
    encoded = []
    for p in plain:
        e = bytes((b + key[i % len(key)]) & 0xFF for i, b in enumerate(p))
        encoded.append(e.hex().upper().encode())
    rdata = b'\0'.join([b'harmless', key32, *encoded, b'end']) + b'\0'
    return {'a.bin': build_pe([('.text', b'\xC3' * 16), ('.rdata', rdata)])}


@functools.cache
def seduploader() -> dict[str, bytes]:
    key = bytes.fromhex('5f19362c533e6f1a0c6a202e34')

    def crypt(data):
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

    data = bytearray(0xD00)
    strings = {0xA00: b'SOFTWARE\\Harmless\\Key', 0xA40: b'harmless.dll', 0xA80: b'test.example.com'}
    for off, s in strings.items():
        data[off:off + len(s)] = crypt(s)
    data[0xB78:0xB78 + 13] = key
    hosts = [b'test.example.com', b'update.example.net', b'192.0.2.44', b'mail.example.org']
    for k, h in enumerate(hosts):
        data[0xBF0 + 44 * k:0xBF0 + 44 * (k + 1)] = crypt(h.ljust(44, b'\0'))
    code = bytearray(b'\x55\x8B\xEC')
    for off, s in strings.items():
        code += b'\x6A' + bytes([len(s)]) + b'\x68' + struct.pack('<I', 0x408000 + off) + b'\xE8\x00\x00\x00\x00'
    code += b'\xC7\x45\xF8\x0D\x00\x00\x00' + b'\x8B\xC1' + b'\xF7\x75\xF8' + b'\x8A\x82' + struct.pack('<I', 0x408B78) + b'\x32\x04\x0F'
    code += b'\xB8' + struct.pack('<I', 0x408BF0) + b'\x90\x90' + b'\x6A\x2C' + b'\x50' + b'\xE8\x00\x00\x00\x00'
    code += b'\x5D\xC3'
    sections = [('.text', bytes(code)), ('.data', bytes(data))]
    assert section_rva(sections, '.data', {'.text': 0x7000}) == 0x8000
    return {'a.bin': build_pe(sections, virtual_sizes={'.text': 0x7000})}


def rle() -> dict[str, bytes]:
    key = b'xpklfypkcqnziewsovbexkzafkhklmtk'
    payload = b'\x00\x05MZ\x90' + TEXT
    encoded = base64.b64encode(bytes(b ^ key[i % len(key)] for i, b in enumerate(payload)))
    return {'a.bin': b'var harmless = "' + encoded + b'";\nvar other = "QUJD";\n'}


@functools.cache
def qakbot(trailer: bytes = b'') -> dict[str, bytes]:
    import hashlib
    password = 'bUdiuy81gYguty@4frdRdpfko(eKmudeuMncueaN'
    c2 = b''.join(b'\x01' + bytes(ip) + struct.pack('>H', port) + b'\x00' for ip, port in [
        ((192, 0, 2, 1), 443), ((192, 0, 2, 77), 2222), ((198, 51, 100, 5), 995), ((203, 0, 113, 9), 80)])
    key2 = bytes(range(0x40, 0x54))
    enc = ref(F'rc4 h:{key2.hex()}', hashlib.sha1(c2).digest() + c2)
    rest = key2 + enc
    mid = hashlib.sha1(rest).digest() + rest
    outer = ref(F'rc4 sha1:{password}', mid)
    xkey = bytes((i * 7 + 3) & 0xFF for i in range(128))
    strings = b'\0'.join([b'harmless string', password.encode(), b'another harmless string', b'kernel32.dll']) + trailer
    table = bytes(b ^ xkey[i % len(xkey)] for i, b in enumerate(strings))
    data = bytearray(0x400)
    data[0x000:0x080] = xkey
    data[0x100:0x100 + len(table)] = table
    ka, da, dl = 0x10003000, 0x10003100, len(table)
    code = (b'\x55\x8B\xEC' + b'\x51\x68' + struct.pack('<I', ka) + b'\xBA' + struct.pack('<H', dl) + b'\x00\x00'
            + b'\xB9' + struct.pack('<I', da) + b'\xE8\x00\x00\x00\x00' + b'\x5D\xC3')
    sections = [('.text', code), ('.rdata', b'harmless\0'), ('.data', bytes(data))]
    assert section_rva(sections, '.data') == 0x3000
    pe = build_pe(sections, imagebase=0x10000000, dll=True,
                  resources={10: {'118': {1033: outer}, '3719': {1033: b'a decoy resource that is not encrypted with anything at all, just harmless text.'}}})
    return {'q.bot': pe}


def dcrat_payload() -> dict[str, bytes]:
    import json
    import random
    alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/='
    shuffled = list(alphabet)
    random.Random(7).shuffle(shuffled)
    table = dict(zip(alphabet, shuffled))
    config = json.dumps({'H1': 'test.example.com', 'H2': 'http://192.0.2.5/gate', 'T': 'harmless'}).encode()
    hidden = ''.join(table[c] for c in base64.b64encode(config).decode())

    def blob(text: bytes) -> bytes:
        return base64.b64encode(zlib.compress(text[::-1]))

    scrt = json.dumps({'SCRT': table}).encode()
    parts = [
        blob(hidden.encode()),
        blob(base64.b64encode(scrt)),
        blob(b'a harmless decoy text that is long enough to be carved' * 2),
        blob(b'small decoy'),
    ]
    return {'payload.bin': b'junk;' + b';'.join(parts) + b';end'}


# -------------------------------------------------------------------------------------------------
# packet captures

def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack(F'>{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _ip(src: str, dst: str, proto: int, payload: bytes, ident: int) -> bytes:
    s = bytes(int(x) for x in src.split('.'))
    d = bytes(int(x) for x in dst.split('.'))
    header = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), ident, 0x4000, 64, proto, 0, s, d)
    header = header[:10] + struct.pack('>H', _checksum(header)) + header[12:]
    return header + payload


def pcap_file(packets: list[bytes], start: int = 1625140800) -> bytes:
    """
    A classic little-endian pcap with Ethernet link layer; `packets` are IPv4 packets.
    """
    out = bytearray(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, 1))
    for k, packet in enumerate(packets):
        frame = b'\x02\x00\x00\x00\x00\x02' + b'\x02\x00\x00\x00\x00\x01' + b'\x08\x00' + packet
        out += struct.pack('<IIII', start + k, 1000 * k, len(frame), len(frame)) + frame
    return bytes(out)


def tcp_session(client: tuple[str, int], server: tuple[str, int], parts: list[tuple[bool, bytes]], mss: int = 1000) -> list[bytes]:
    """
    IPv4 packets of one TCP conversation with handshake and teardown. Each part is a pair
    (from_client, data); data longer than `mss` is split into several segments.
    """
    (ca, cp), (sa, sp) = client, server
    seq = {True: 1000, False: 5000}
    packets = []
    ident = [1]

    def segment(from_client: bool, flags: int, data: bytes = b''):
        src, sport, dst, dport = (ca, cp, sa, sp) if from_client else (sa, sp, ca, cp)
        ack = seq[not from_client] if flags & 0x10 else 0
        header = struct.pack('>HHIIBBHHH', sport, dport, seq[from_client], ack, 0x50, flags, 0xFFFF, 0, 0)
        packets.append(_ip(src, dst, 6, header + data, ident[0]))
        ident[0] += 1
        seq[from_client] += len(data) + (1 if flags & 0x03 else 0)

    segment(True, 0x02)
    segment(False, 0x12)
    segment(True, 0x10)
    for from_client, data in parts:
        for k in range(0, len(data), mss):
            segment(from_client, 0x18, data[k:k + mss])
        segment(not from_client, 0x10)
    segment(True, 0x11)
    segment(False, 0x11)
    segment(True, 0x10)
    return packets


def udp_packet(src: tuple[str, int], dst: tuple[str, int], data: bytes, ident: int = 7) -> bytes:
    header = struct.pack('>HHHH', src[1], dst[1], 8 + len(data), 0)
    return _ip(src[0], dst[0], 17, header + data, ident)


def dns_query(name: str, ident: int = 0x1234, answer: str | None = None) -> bytes:
    labels = b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\0'
    flags = 0x8180 if answer else 0x0100
    out = struct.pack('>HHHHHH', ident, flags, 1, 1 if answer else 0, 0, 0) + labels + struct.pack('>HH', 1, 1)
    if answer:
        out += b'\xC0\x0C' + struct.pack('>HHIH', 1, 1, 300, 4) + bytes(int(x) for x in answer.split('.'))
    return out


def http_capture() -> bytes:
    request = (b'GET /index.html HTTP/1.1\r\nHost: test.example.com\r\nUser-Agent: HarmlessAgent/1.0\r\n'
               b'Accept: */*\r\n\r\n')
    body = b'<html><body>harmless</body></html>'
    response = b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n%s' % (len(body), body)
    packets = tcp_session(('192.0.2.10', 49152), ('198.51.100.20', 80), [(True, request), (False, response)])
    dns = [
        udp_packet(('192.0.2.10', 53000), ('192.0.2.1', 53), dns_query('test.example.com')),
        udp_packet(('192.0.2.1', 53), ('192.0.2.10', 53000), dns_query('test.example.com', answer='198.51.100.20'), 8),
    ]
    return pcap_file(dns + packets)


def flare9_traffic() -> dict[str, bytes]:
    key = ref('emit u16[-R]:md5[-t]:u:FO911950')
    messages = [b'Harmless first message from the test suite', b'second message,\x2c\x00third,\x2c\x00fourth']
    parts = []
    for k, m in enumerate(messages):
        body = base64.b64encode(ref(F'rc4 h:{key.hex()}', m))
        parts.append((True, b'POST /%d HTTP/1.1\r\nHost: test.example.com\r\nUser-Agent: Mozilla/5.0 (Harmless %d)\r\n'
                      b'Content-Length: %d\r\n\r\n%s' % (k, k, len(body), body)))
        reply = base64.b64encode(ref(F'rc4 h:{key.hex()}', b'reply %d' % k))
        parts.append((False, b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s' % (len(reply), reply)))
    return {'traffic.pcapng': pcap_file(tcp_session(('192.0.2.10', 49200), ('198.51.100.7', 80), parts))}


def flare10_capture() -> dict[str, bytes]:
    k = bytes(range(32))
    n = bytes(range(32, 64))
    png = ref(F'hc256 h:{k.hex()} h:{n.hex()}', b'\x89PNG\r\n\x1a\n' + TEXT * 6)
    ps1 = ref(F'hc256 h:{k.hex()} h:{n.hex()}', b'Write-Host "harmless wallpaper script"\r\n' * 16)
    parts = [(True, k), (False, b'ok1'), (True, n), (False, b'ok2'), (True, png), (False, b'ok3'), (True, ps1), (False, b'ok4')]
    packets = tcp_session(('192.168.189.129', 51000), ('192.168.189.128', 8345), parts)
    other = tcp_session(('192.168.189.129', 51001), ('192.0.2.80', 80), [(True, b'unrelated'), (False, b'traffic')])
    return {'06_27_2023_capture.pcapng': pcap_file(packets + other)}


def flare11_capture() -> dict[str, bytes]:
    plain = bytes(range(0x60)) + b'harmless test payload...' * 4
    plain = plain[:0x30 * 4]
    data = bytes(b ^ (0x13, 0x37)[i % 2] for i, b in enumerate(plain))
    parts = [(True, data[:0x60]), (False, data[0x60:0x90]), (True, data[0x90:])]
    return {'capture.pcapng': pcap_file(tcp_session(('192.0.2.30', 50000), ('192.0.2.31', 31337), parts))}


# -------------------------------------------------------------------------------------------------
# v0x05 flare-on 9

def flare9_words() -> dict[str, bytes]:
    words = [F'harmless{k:02d}' for k in range(64)]
    return {'words.js': ('var words = [' + ', '.join(F'"{w}"' for w in words) + '];\n').encode()}


def dib(width: int, height: int, pixels: bytes) -> bytes:
    return struct.pack('<IiiHHIIiiII', 40, width, height, 1, 24, 0, len(pixels), 0, 0, 0, 0) + pixels


def flare9_pixelpoker() -> dict[str, bytes]:
    key = dib(8, 8, junk(192, 9))
    plain = dib(8, 8, bytes(range(192)))
    header, kbody = key[:0x40], key[0x40:]
    enc = plain[:0x40] + bytes(a ^ b for a, b in zip(plain[0x40:], kbody))
    del header
    pe = build_pe([('.text', b'\xC3' * 16)], resources={2: {1: {1033: key}, 2: {1033: enc}}, 129: {1: {1033: b'raw'}}})
    return {'PixelPoker.exe': pe}


def flare9_magic8() -> dict[str, bytes]:
    flag = b'harmless_magic_test@flare-on.example.net'
    ct = ref('rc4 LLURULDUL', flag + b'!')
    text = bytearray(b'\xCC' * 0xA62)
    pieces = [ct[k:k + 4] for k in range(0, len(ct), 4)]
    for piece in pieces:
        text += b'\xC7\x85\xF8\xFE\xFF\xFF' + piece.ljust(4, b'\0')
    text += b'\xC3' * 32
    return {'Magic8Ball.exe': build_pe([('.text', bytes(text))])}


def flare9_darn_mice() -> dict[str, bytes]:
    password = b'harmless_password_for_testing_12345'
    assert len(password) == 35
    flag = b'i_am_a_harmless_test_flag@flare-on.example!!'
    flag = flag.ljust(0x2D, b'!')
    ct = ref('rc4 pbkdf2[64,salty,0x800,SHA512]:' + password.decode(), flag)
    text = bytearray(b'\x90' * 0x25)
    for c in password:
        text += b'\xC6\x45\xD0' + bytes([(0xC3 - c) & 0xFF])
    text += b'\xC3' * 16
    sections = [('.text', bytes(text)), ('.data', ct + b'\0' * 3)]
    sizes = {'.text': 0x18000}
    assert section_rva(sections, '.data', sizes) == 0x19000
    return {'darn_mice.exe': build_pe(sections, virtual_sizes=sizes)}


def flare9_howdoes() -> dict[str, bytes]:
    k = b'K8bytes!'
    plain = b'nine_junk' + b'harmless_dll_flag@flare-on.example\0trailing'
    blob = k + bytes(32) + ref(F'rc4 {k.decode()}', plain)[:9] + ref(F'rc4 {k.decode()}', plain)
    sections = [('.text', b'\xC3' * 16), ('.data', blob)]
    sizes = {'.text': 0x14000}
    assert section_rva(sections, '.data', sizes) == 0x15000
    return {'HowDoesThisWork.dll': build_pe(sections, imagebase=0x10000000, dll=True, virtual_sizes=sizes)}


def flare9_backdoor() -> dict[str, bytes]:
    sections = [(F'.s{k}', b'harmless section %d ' % k * (k + 1)) for k in range(7)]
    return {'FlareOn.Backdoor.exe': build_pe(sections)}


def flare9_img() -> dict[str, bytes]:
    lyrics = b'\xa5\xd2 This is a harmless song\r\nwith two lines\r\n\xd3\xd4 and more text\r\n'
    # the published notebook cell spells the file name with a mangled combining umlaut: the
    # UTF-8 bytes of U+0308 read as CP1252 and encoded again
    return {'Nur getraÌˆumt.img': junk(100) + lyrics + junk(50, 4)}


# -------------------------------------------------------------------------------------------------
# v0x08 flare-on 10

def flare10_x() -> dict[str, bytes]:
    return {
        'X.exe': build_pe([('.text', b'\xC3' * 16), ('.data', b'contact: harmless@test.example.com\0')]),
        'X.dll': build_pe([('.text', b'\xC3' * 16), ('.data', b'second.person@example.org\0')], dll=True),
    }


def flare10_strings() -> dict[str, bytes]:
    xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n<resources>\n'
        '    <string name="app_name">Harmless</string>\n'
        '    <string name="w1">harmless value one</string>\n'
        '    <string name="iv">abcdefghijklmnop</string>\n'
        '    <string name="c2">https://test.example.com/</string>\n'
        '</resources>\n')
    return {'dc/res/values/strings.xml': xml.encode()}


def flare10_aimbot() -> dict[str, bytes]:
    names = [b'miner.exe', b'config.json', b'aimbot.dll']
    resources = {}
    for k, name in enumerate(names):
        plain = (b'H' * 42) + b'harmless resource content for ' + name + b'\n' * 5
        resources[k + 1] = {1033: ref('aes -R yummyvitamincjoy', plain)}
    return {'aimbot.exe': build_pe([('.text', b'\xC3' * 16)], resources={10: resources})}


def flare10_config() -> dict[str, bytes]:
    return {'config.json': b'{"host": "test.example.com", "port": "4444", "user": "harmless"}'}


def flare10_where() -> dict[str, bytes]:
    stage1 = ref('rc4 pad[256]:H:67C68F1EDAAD1260', b'MZ harmless stage one ' * 200)
    stage2 = ref('rc6 le:e:0xef0001ba -r -k 0x10', (b'harmless stage two!!' * 8)[:160])
    pe = build_pe([('.text', b'\xC3' * 16)], resources={2: {1: {0: stage1}, 2: {0: stage2}, 3: {0: b'\0' * 64}}})
    inner = ref('rc6 le:e:0xef0001ba -r -k 0x10', b'flag: harmless_test_flag@flare-on.com..'.ljust(48, b'.'))
    stage3 = junk(40) + b'\xEF\xBE\xAD\xBA' + inner + b'\xEF\xBE\xAD\xBA' + junk(20, 3)
    return {'where_am_i.exe': pe, 'stage3.bin': stage3}


def flare10_flaresay() -> dict[str, bytes]:
    return {'FlareSay.exe': junk(0x9DD) + b'0123456789abcdef0123456789abcdef01234567' + junk(0x400, 11)}


def flare10_texts() -> dict[str, bytes]:
    return {
        'mail.txt': b'Subject: harmless\r\n\r\n' + b'This is a long line of harmless text that is meant to be wrapped by termfit. ' * 4,
        'demo_conf.txt': base64.b64encode(bytes(
            b ^ bytes.fromhex('221191FF')[i % 4] for i, b in enumerate(b'{"harmless": true, "host": "test.example.com", "port": 80}'))),
        'wallpaper.ps1': b'Write-Host "harmless"\r\n',
        'info.txt': b'first paragraph of harmless text\n\nsecond paragraph with more harmless text that is a little longer\n\nthird',
        'moogle.Z': b'\x1f\x9d\x90' + junk(200, 12),
    }


def flare10_hda() -> dict[str, bytes]:
    plain = (b'harmless disk image text: harmless_test@flare-on.com and more ' * 2).ljust(128, b'.')
    return {'hda.img': ref('blowfish -R -r h:61d2e6e14a754adc3487b3b41f201f89', plain)}


def flare10_hvm() -> dict[str, bytes]:
    def block(k: bytes, code: bytes) -> bytes:
        enc = ref(F'rc4 h:{k.hex()}', code)
        return (b'\x49\xB8' + k + b'\x41\xB9' + struct.pack('<I', len(enc)) + b'\xE4\x03' + enc
                + b'\x49\xB8' + k + b'\x41\xB9' + struct.pack('<I', len(enc)) + b'\xE6\x03')
    resource = (b'\x90' * 8 + block(b'keyone!!', b'\x48\x31\xC0\xC3harmless one') + b'\xCC' * 4
                + block(b'keytwo!!', b'\x48\x31\xDB\xC3harmless two') + b'\x90' * 8)
    return {'hvm.exe': build_pe([('.text', b'\xC3' * 16)], resources={10: {133: {1033: resource}}})}


def flare10_y0da() -> dict[str, bytes]:
    jpeg = (b'\xFF\xD8\xFF\xE0' + junk(30) + b'\xFF\xE1\xAA\x3B' + b'A' * 0x40 + junk(20, 2)
            + b'\xFF\xE2\xA1\xC5' + b'B' * 0x1D0 + b'\xFF\xD9')
    pe = build_pe([('.text', b'\xC3' * 16)], resources={10: {1: {1033: ref('rc4 patience_y0u_must_h4v3', jpeg)}}})
    return {'y0da.exe': pe, 'out.jpg': jpeg}


# -------------------------------------------------------------------------------------------------
# v0x09 exploit document

def exploit_vbc() -> dict[str, bytes]:
    url = b'http://test.example.com/harmless.bin'
    hidden = bytes((b - 7) & 0xFF for b in url)
    data = b'harmless prefix ' + b'\x01\x02Nc' + hidden + b'\x03\x04Nc' + b' harmless suffix'
    pe = build_pe([('.text', b'\xC3' * 16), ('.data', data)])
    return {
        'vbc.exe': pe,
        'obi.bin': junk(256, 21),
        'yak.dll': build_pe([('.text', b'\xC3' * 16)], resources={10: {1: {1033: b'harmless'}}, 16: {1: {1033: b'v'}}}, dll=True),
    }


# -------------------------------------------------------------------------------------------------
# v0x0a flare-on 11

def flare11_texts() -> dict[str, bytes]:
    email = b'harmless_frog_test@flare-on.com'
    enc = bytes(b ^ 0x2A for b in email)
    literal = ''.join(F'\\x{b:02x}' for b in enc)
    frog = F'# harmless python file\ntitle = "Frog"\nsecret = "{literal}"\nprint(title)\n'.encode()
    readme = b'Welcome to the harmless test suite.\nThis line follows.\n'
    yara = b'rule harmless { strings: $a = "harmless" condition: $a }\n'
    return {'frog.py': frog, 'README.txt': readme, 'aray.yara': yara}


def flare11_checksum() -> dict[str, bytes]:
    key_hex = b'7e0d1d5c96a5c9b2f2ad6a8d1b4ee6f3'
    blob = base64.b64encode(bytes(b ^ b'FlareOn2024'[i % 11] for i, b in enumerate(key_hex)))
    if not blob.endswith(b'='):
        blob += b''
    data = b'\0' * 0xA10 + blob + b'\0' * 16
    sections = [('.text', b'\xC3' * 16), ('.rdata', data)]
    sizes = {'.text': 0xCF000}
    assert section_rva(sections, '.rdata', sizes) == 0xD0000
    return {'checksum.exe': build_pe(sections, virtual_sizes=sizes)}


def flare11_tar() -> dict[str, bytes]:
    import tarfile
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for k, (name, data) in enumerate([
            ('etc/harmless.conf', b'setting=1\n'),
            ('usr/bin/harmless', b'#!/bin/sh\necho harmless\n'),
            ('var/log/harmless.log', b'log line\n' * 3),
            ('root/notes.txt', b'nothing to see\n'),
            ('tmp/sshd.core', b'core' * 40),
            ('home/user/readme', b'readme\n'),
        ]):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 1725900000 + ((k * 7919) % 6) * 3600
            info.uname = info.gname = 'root'
            archive.addfile(info, io.BytesIO(data))
    return {'ssh_container.tar': buffer.getvalue()}


def flare11_output() -> dict[str, bytes]:
    k = bytes.fromhex('ba9fdcfe91b2')
    lines = []
    for text in [b'harmless_message_one@flare-on.com', b'second harmless message', b'third@example.org']:
        enc = bytes(b ^ k[i % len(k)] for i, b in enumerate(text[::-1]))[::-1]
        assert b'\n' not in enc and b'\r' not in enc
        lines.append(b'2024-09-01 12:00:00 message: ' + enc)
    verilog = F"module data_mgr;\n  localparam TEST_VAL = 48'h{k.hex()};\nendmodule\n".encode()
    return {'output': b'\n'.join(lines) + b'\n', 'data_mgr.v': verilog}


def flare11_fullspeed() -> dict[str, bytes]:
    plains = [b'c90102faa48f18b5eac1f76bb40a1b9fb0d841712bbe3e5576a7a56976c2baeca47809765283aa078583e1e65172a3fd',
              b'a079db08ea2470350c182487b50f7707dd46a58a1d160ff79297dcc9bfad6cfc96a81c4a97564118a40331fe0fc1327f']
    out = b'harmless strings\0'
    for p in plains:
        out += ref('alu -p(S*0xD+0x25) B@S', p).hex().upper().encode('utf-16le') + b'\0\0'
    return {'fullspeed.exe': out + b'more\0'}


def flare11_transaction() -> dict[str, bytes]:
    inner = bytes(b ^ b'FLAREON24'[i % 9] for i, b in enumerate(b'harmless_transaction@flare-on.com')).hex().encode()
    text = b'tx data: ' + base64.b64encode(inner) + b' end'
    return {'transaction': str(int.from_bytes(text, 'big')).encode()}


# -------------------------------------------------------------------------------------------------
# v0x0b flare-on 12

def flare12_texts() -> dict[str, bytes]:
    email = b'harmless_drill_test@flare-on.com'
    enc = ref('xor inc:0x41', email)
    literal = ''.join(F'\\x{b:02x}' for b in enc)
    drill = F'# harmless\nimport os\nflag = "{literal}"\nprint("drill")\n'.encode()
    chimera = b'# comment line\nimport zlib\n# another comment\nx = 1  \n   y = 2\nprint(x + y)\n'
    readme = b'First harmless line.\nSecond harmless line.\nThird.\n'
    return {'DrillBabyDrill.py': drill, 'project_chimera.py': chimera, 'README.txt': readme}


def flare12_10000() -> dict[str, bytes]:
    sections = [(F'.s{k}', b'harmless section %d ' % k * (3 * k + 1)) for k in range(6)]
    return {'10000.exe': build_pe(sections)}


# -------------------------------------------------------------------------------------------------
# docstrings in the refinery package

def doc_carve_sample() -> dict[str, bytes]:
    blobs = [base64.b64encode(TEXT * n) for n in (2, 3)]
    return {'sample': junk(64) + b' ' + blobs[0] + b' ' + base64.b64encode(b'short') + b' ' + blobs[1] + b' ' + junk(10, 2)}


def doc_loop() -> dict[str, bytes]:
    x = TEXT
    for _ in range(20):
        x = b'blob = "' + base64.b64encode(zlib.compress(x)) + b'";'
    return {'data': x}


def doc_phish() -> dict[str, bytes]:
    import email.message
    from pathlib import Path
    # ZipCrypto headers are random; the archive is made once with 7-Zip and then reused
    cache = Path(__file__).parent.parent.parent / 'temp' / 'pipelines' / 'cache' / 'invoice.zip'
    if not cache.exists():
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_bytes(_make_phish_zip())
    archive = cache.read_bytes()
    message = email.message.EmailMessage()
    message['From'] = 'sender@example.com'
    message['To'] = 'recipient@example.org'
    message['Subject'] = 'Harmless invoice'
    message['Date'] = 'Wed, 01 Sep 2021 12:00:00 +0000'
    message['Message-ID'] = '<harmless@example.com>'
    message.set_content('Hello,\n\nplease find the invoice attached.\nPassword: infected123\n\nRegards\n')
    message.add_attachment(archive, maintype='application', subtype='zip', filename='invoice.zip')
    message.set_boundary('harmless-boundary')
    return {'phish.eml': bytes(message)}


def _make_phish_zip() -> bytes:
    import os
    import subprocess
    import tempfile
    from pathlib import Path
    sevenzip = 'C:/Program Files/7-Zip/7z.exe'
    with tempfile.TemporaryDirectory(dir=Path(__file__).parent.parent.parent / 'temp' / 'pipelines') as folder:
        folder = Path(folder)
        (folder / 'invoice.exe').write_bytes(tiny_pe())
        (folder / 'notes.txt').write_bytes(TEXT)
        for path in folder.iterdir():
            os.utime(path, (1630497600, 1630497600))
        subprocess.run([sevenzip, 'a', '-tzip', '-mx=0', '-pinfected123', '-mem=ZipCrypto', str(folder / 'invoice.zip'),
                        str(folder / 'invoice.exe'), str(folder / 'notes.txt')], check=True, capture_output=True)
        return (folder / 'invoice.zip').read_bytes()


def network_input() -> bytes:
    return http_capture()


def cached(name: str, make: Callable[[], bytes]) -> bytes:
    """
    Stand-ins whose construction is randomized (ZipCrypto headers, SecureString IVs) are made once
    and kept in `temp/pipelines/cache`, so that the vectors stay stable when they are recorded
    again on this machine.
    """
    from pathlib import Path
    path = Path(__file__).parent.parent.parent / 'temp' / 'pipelines' / 'cache' / name
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(make())
    return path.read_bytes()


def sevenzip_encrypted(members: dict[str, bytes], password: str) -> bytes:
    import os
    import subprocess
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory(dir=Path(__file__).parent.parent.parent / 'temp' / 'pipelines') as folder:
        folder = Path(folder)
        names = []
        for name, data in members.items():
            (folder / name).write_bytes(data)
            os.utime(folder / name, (1630497600, 1630497600))
            names.append(str(folder / name))
        subprocess.run(['C:/Program Files/7-Zip/7z.exe', 'a', '-tzip', '-mx=5', F'-p{password}', '-mem=ZipCrypto',
                        str(folder / 'out.zip'), *names], check=True, capture_output=True)
        return (folder / 'out.zip').read_bytes()


# -------------------------------------------------------------------------------------------------
# web sources

TA551 = 'https://bin.re/blog/analysing-ta551-malspam-with-binary-refinery/'


def ta551() -> dict[str, bytes]:
    import email.message
    document = b'harmless stand-in for the Word document; it is plain text, not OLE\r\n' * 4
    archive = cached('ta551.zip', lambda: sevenzip_encrypted({'request.doc': document}, '12asdvm'))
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


SMOKEDHAM = 'https://rifteyy.org/report/unpacking-smokedham-with-binary-refinery'


def smokedham() -> dict[str, bytes]:
    key = 'h:131d7b8d62eacefd4b8a21ce3f1fa672721d0dcafebcf1320f93c1919ce570e3'
    secure = cached('smokedham.secstr', lambda: ref(F'secstr -R {key}', 'Write-Host "harmless stage"'.encode('utf-16le')))
    inner = b'import base64\ndata = "' + secure + b'"\nprint("harmless")\n'
    layer = base64.b64encode(zlib.compress(inner))[::-1]
    layer = bytes(b ^ 23 for b in layer).hex().encode()
    return {'py.txt': b'import binascii\nkey = "abcdef0123"\nblob = "' + layer + b'"\nexec(decode(blob))\n'}


LEGION = 'https://rifteyy.org/report/unpacking-legionloader-from-romulus-clickfix-campaign'


def legion() -> dict[str, bytes]:
    first = base64.b64encode(b'Write-Host "harmless first stage string"' * 3)
    second = base64.b64encode(b'second harmless payload string' * 2)
    stage1 = b'$a = "' + first + b'"\r\n$b = "' + second + b'"\r\n$c = "QUJD"\r\n'
    ints = ','.join(str((b - 0x15) & 0xFF) for b in stage1).encode()
    return {'ToolbarFloat2607.ibd': b'data = [' + ints + b'];\n', 'stage1_powershell.txt': stage1}


RECMOS = 'https://lsminusl.in/2025/03/18/recmos-rat-basic-analysis-using-binaryrefinery/'


def recmos() -> dict[str, bytes]:
    return {'recmosrat-chinese.bat': b'@e%abc%cho o%xyz%ff\r\nse%q%t harmless=1\r\nec%zz%ho %harmless%\r\n'}


ZERO2AUTO = 'https://medium.com/@0x747863/zero2automated-custom-sample-stage-1-6900d0a27f98'


def zero2auto() -> dict[str, bytes]:
    key = b'fifteen-byte-k!'
    resource = junk(12) + key + b'\x00' + ref(F'rc4 {key.decode()}', b'MZ harmless stage two ' * 4)
    return {'main_bin.bin': build_pe([('.text', b'\xC3' * 16)], resources={10: {101: {1033: resource}}})}


KPOT = 'https://blag.nullteilerfrei.de/2020/04/26/use-ghidra-to-decrypt-strings-of-kpotstealer-malware/'

HUNTRESS = 'https://github.com/alphillips-lab/Huntress2024/blob/main/challenges'


def huntress() -> dict[str, bytes]:
    flag = b'flag{harmless_rustline_test}\n'
    key = bytes.fromhex('B8F72FF695587745B08FDC8EE71ADF7E')
    based = ref('b65536 -R', base64.b64encode(zlib.compress(b'\x89PNG harmless')))
    nested = b'harmless'
    for _ in range(32):
        nested = base64.b64encode(nested)
    return {
        'flag.txt': bytes(b ^ key[i % len(key)] for i, b in enumerate(b'junk\n' + flag)),
        'based.txt': based,
        'base64by32': nested,
        'base64by32.zip': zipped({'base64by32': nested}),
        'chal.ps1': b'$s = "' + base64.b64encode(zlib.compress(b'Write-Host "flag{harmless}"')) + b'"\r\n',
    }


SOP = 'https://github.com/gl0bal01/intel-codex/blob/main/Security/Analysis/sop-reverse-engineering.md'


def sop() -> dict[str, bytes]:
    return {
        'malware.exe': tiny_pe(),
        'encoded.bin': bytes(b ^ 0x42 for b in TEXT),
        'packed.exe': junk(100) + tiny_pe() + junk(30, 2),
        'data.bin': bytes(b ^ 0x13 for b in zlib.compress(b'see http://test.example.com/harmless for details')),
    }


def skill_files() -> dict[str, bytes]:
    iv, key = bytes(range(16)), bytes(range(32, 64))
    body = ref(F'aes -R --iv=h:{iv.hex()} h:{key.hex()}', TEXT)
    return {
        'malware.exe': readme_remcos()['c0019718c4d4538452affb97c70d16b7af3e4816d059010c277c4e579075c944'],
        'data.bin': junk(20) + b'MAGIC' + iv + key + body,
        'file.exe': tiny_pe(),
        'file.bin': readme_packed()['packed.bin'],
        'text.md': b'Released on 2021-09-01 and updated 2022-03-04T10:00:00.\n',
    }


def issue57() -> dict[str, bytes]:
    data = b'hello'
    for _ in range(21):
        data = base64.b64encode(data)[::-1]
    return {'data': data}


def issue41() -> dict[str, bytes]:
    key = base64.b64encode(junk(160, 41)).decode()
    return {'manifest.json': ('{"name": "Harmless", "key": "' + key + '", "version": "1.0"}').encode()}


def testdata_readme() -> dict[str, bytes]:
    name = 'ee790d6f09c2292d457cbe92729937e06b3e21eb6b212bf2e32386ba7c2ff22c.enc'
    return {name: ref('aes -R --mode=cbc --iv h:00000000000000000000000000000000 REFINERYTESTDATA', TEXT)}


def flare12_aplib() -> dict[str, bytes]:
    resources = {k: {1033: ref('aplib -R', b'MZ harmless dll %d ' % k * 20)} for k in range(1, 6)}
    return {'10000.exe': build_pe([('.text', b'\xC3' * 16)], resources={10: resources})}


def web_drives() -> list[Drive]:
    import json
    from pathlib import Path
    catalog = [json.loads(line) for line in (Path(__file__).parent.parent / 'pipelines' / 'catalog.jsonl').read_text(
        encoding='utf8').splitlines() if line.strip()]
    drives = []

    def add(source_prefix: str, files, exclude=(), require=()):
        for entry in catalog:
            if not entry['source'].startswith(source_prefix):
                continue
            if any(x in entry['command'] for x in exclude):
                continue
            if require and not any(x in entry['command'] for x in require):
                continue
            drives.append(Drive(entry['source'], contains=entry['command'], files=files))

    add(TA551, ta551, exclude=('xtdoc', 'doctxt', 'xtvba'))
    add(SMOKEDHAM, smokedham)
    add(LEGION, legion)
    add(RECMOS, recmos, require=('recmosrat',))
    add(ZERO2AUTO, zero2auto)
    add(HUNTRESS, huntress, require=('flag.txt', 'based.txt', 'base64by32', 'chal.ps1'))
    add('https://github.com/unremarkable-io/huntress2024-writeups', huntress, require=('based.txt', 'base64by32', 'chal.ps1'))
    add(SOP, sop)
    add('https://github.com/binref/agent/', skill_files, require=('malware.exe', 'data.bin', 'file.exe', 'file.bin', 'text.md'))
    add('https://github.com/binref/refinery/issues/57', issue57)
    add('https://github.com/binref/refinery/pull/41#', issue41)
    add('https://github.com/binref/refinery-test-data', testdata_readme)
    add('https://github.com/binref/refinery/issues/15#issuecomment-1126805274', netwalker)
    add('https://github.com/binref/refinery/blob/master/CHANGELOG.md', None, require=('pcap',))
    return drives


DRIVES = [
    Drive('README.md:217'),
    Drive('README.md:227'),
    Drive('README.md:231', files=readme_packed),
    Drive('README.md:241'),
    Drive('README.md:249', files=readme_file_exe),
    Drive('README.md:253', files=readme_carve_zip),
    Drive('README.md:257', files=readme_vsect),
    Drive('README.md:269'),
    Drive('README.md:273', files=readme_packed and (lambda: {'file.bin': readme_packed()['packed.bin']})),
    Drive('README.md:280', files=readme_remcos),
    Drive('README.md:310', files=readme_warzone),
    Drive('README.md:316', files=readme_shellcode_loader),
    Drive('README.md:347', files=readme_aes),
    Drive('README.md:356'),
    *(Drive(F'{NB1}#cell{c}', files=netwalker) for c in (5, 7, 9, 11, 14, 16, 18, 20, 21, 23, 26, 30, 32, 35, 38, 40, 42, 44)),
    *(Drive(F'{NB2}#cell{c}', files=amadey) for c in (4, 8, 10, 13)),
    *(Drive(F'{NB3}#cell{c}', files=seduploader) for c in (4, 6, 8, 11, 14, 17)),
    *(Drive(F'{NB4}#cell{c}', files=rle) for c in (4, 6)),
    *(Drive(F'{NB6}#cell{c}', files=qakbot) for c in (3, 5, 7, 9, 12, 14)),
    Drive(F'{NB6}#cell3', files=lambda: qakbot(b'\0'),
          note='variant: the decoded string table ends in a NUL, so resplit yields a trailing empty chunk'),
    Drive(F'{NB7}#cell13', files=dcrat_payload),
    Drive(F'{NB5}#cell7', files=flare9_words),
    *(Drive(F'{NB5}#cell{c}', files=flare9_pixelpoker) for c in (11, 13)),
    Drive(F'{NB5}#cell28', files=flare9_magic8),
    *(Drive(F'{NB5}#cell{c}', files=flare9_darn_mice) for c in (35, 37, 39)),
    *(Drive(F'{NB5}#cell{c}', files=flare9_traffic) for c in (44, 46)),
    Drive(F'{NB5}#cell61', files=flare9_howdoes),
    Drive(F'{NB5}#cell74', files=flare9_backdoor),
    Drive(F'{NB5}#cell87', files=flare9_img),
    Drive(F'{NB8}#cell5', files=flare10_x),
    Drive(F'{NB8}#cell13', files=flare10_strings),
    Drive(F'{NB8}#cell25', files=flare10_aimbot),
    Drive(F'{NB8}#cell30', files=flare10_config),
    *(Drive(F'{NB8}#cell{c}', files=flare10_where) for c in (43, 45, 46, 52)),
    *(Drive(F'{NB8}#cell{c}', files=flare10_flaresay) for c in (57, 59)),
    *(Drive(F'{NB8}#cell{c}', files=flare10_texts) for c in (69, 73, 82, 101, 105)),
    *(Drive(F'{NB8}#cell{c}', files=flare10_capture) for c in (79, 81)),
    Drive(F'{NB8}#cell95', files=flare10_hda),
    *(Drive(F'{NB8}#cell{c}', files=flare10_hvm) for c in (124, 126)),
    *(Drive(F'{NB8}#cell{c}', files=flare10_y0da) for c in (145, 147)),
    *(Drive(F'{NB9}#cell{c}', files=exploit_vbc) for c in (29, 39, 44, 47)),
    *(Drive(F'{NBA}#cell{c}', files=flare11_texts) for c in (4, 6, 8, 21)),
    *(Drive(F'{NBA}#cell{c}', files=flare11_checksum) for c in (12, 14)),
    *(Drive(F'{NBA}#cell{c}', files=flare11_tar) for c in (35, 37)),
    *(Drive(F'{NBA}#cell{c}', files=flare11_output) for c in (53, 55, 57, 59)),
    *(Drive(F'{NBA}#cell{c}', files=flare11_capture) for c in (64, 68, 70)),
    Drive(F'{NBA}#cell66', files=flare11_fullspeed),
    Drive(F'{NBA}#cell85', files=flare11_transaction),
    *(Drive(F'{NBB}#cell{c}', files=flare12_texts) for c in (4, 6, 8, 13)),
    Drive(F'{NBB}#cell135', files=flare12_10000),
    *(Drive(F'refinery/lib/frame.py:{n}') for n in (14, 31, 51, 60, 64, 69, 78, 89, 102, 108, 269)),
    *(Drive(F'refinery/lib/meta.py:{n}') for n in (34, 47, 49)),
    Drive('refinery/lib/meta.py:64', files=doc_carve_sample),
    Drive('refinery/lib/meta.py:96', files=doc_phish),
    Drive('refinery/lib/meta.py:96', files=doc_phish, shell='cmd',
          note='variant: under a POSIX shell the unquoted \\s and \\w lose their backslashes; CMD keeps them'),
    Drive('refinery/lib/argformats.py:10'),
    Drive('refinery/lib/argformats.py:32'),
    Drive('refinery/units/meta/loop.py:17', files=doc_loop),
    Drive('refinery/units/meta/push.py:16'),
    Drive('refinery/units/formats/network/__init__.py:16', contains='tcp', input=network_input),
    Drive('refinery/units/formats/network/__init__.py:16', contains='udp', input=network_input),
    Drive('refinery/units/formats/network/dns.py:43', input=network_input),
    Drive('refinery/units/formats/network/http.py:57', input=network_input),
    Drive(F'{NBB}#cell137', files=flare12_aplib),
]

DRIVES.extend(web_drives())

# The published `emit h:11 | stretch 96 | zl -R | decompress` depends on the exact bytes that the
# compressor produces, which differ between implementations; this variant fixes the compressed
# bytes to what Python's zlib produces, so that `decompress` is compared on the same input.
DRIVES.append(Drive(
    'https://github.com/maton369/Python_Binary/blob/main/chapter5/0.ipynb',
    contains='emit h:11 | stretch 96 | zl -R | decompress | peek -W 16',
    rewrite=lambda stages: [['emit', 'h:1314a42d0000'], *stages[3:]],
    note='variant: the output of `emit h:11 | stretch 96 | zl -R` in Python (h:1314a42d0000) is emitted directly'))
for _drive in DRIVES:
    if _drive.source == 'https://github.com/binref/refinery/blob/master/CHANGELOG.md' and 'pcap' in (_drive.contains or ''):
        _drive.input = network_input

UNDRIVEN: dict[str, str] = {}

# second set of stand-ins (published_inputs2.py), appended after everything above is defined
from published_inputs2 import DRIVES2, UNDRIVEN2  # noqa: E402

DRIVES.extend(DRIVES2)
UNDRIVEN.update(UNDRIVEN2)
