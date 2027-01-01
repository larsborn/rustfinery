"""
Differential vectors for `Ps1IexInlining` (`refinery.lib.scripts.ps1.deobfuscation.iexinline`),
compared by `tests/scripts_ps1_pass_iexinline.rs` against `src/scripts/ps1/deobfuscation/iexinline.rs`.

Two files:

- `conformance/core/scripts_ps1_pass_iexinline.jsonl`: the pass, through the harness
  `scripts_ps1_pass_deobcore_common.py` (parse, one `Ps1ModelCache`, one run of the pass as the
  pipeline runs it, the record of `changed` and the synthesized tree, or the exception). Snippets:
  the string constants of the Python tests, a sample of the `dps1` corpus, and own snippets.
- `conformance/core/scripts_ps1_iex_inflate.jsonl`: the two decompressors the pass emulates
  `DeflateStream` and `GZipStream` with, `zlib.decompress(data, -15)` and `gzip.decompress(data)`,
  on byte strings built here (valid streams of every block type and size class, truncations, bit
  flips, trailing data, every gzip header flag, multi-member files, bad checks), as hex with the
  output or `null` where Python raises. The pass catches every exception, so success or failure
  and the output are all that is observable.

A file of complete PowerShell decoder chains (`iex` over a base64 deflate stream) written here was
locked by the virus scanner of this machine, so the chains are not part of the pass vectors beyond
the constants of the Python tests; the byte level is covered by the second file instead.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import re
import struct
import sys
import zlib

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scripts_ps1_pass_deobcore_common import DEOB_TESTS, HERE, generate  # noqa: E402

from refinery.lib.scripts.ps1.deobfuscation.iexinline import Ps1IexInlining  # noqa: E402
from refinery.lib.scripts.ps1.options import Ps1DeobfuscationOptions  # noqa: E402


def raw_deflate(data: bytes, level: int = 9, strategy: int = zlib.Z_DEFAULT_STRATEGY) -> bytes:
    c = zlib.compressobj(level, zlib.DEFLATED, -15, 9, strategy)
    return c.compress(data) + c.flush()


class Bits:
    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.n = 0

    def put(self, value: int, count: int):
        for k in range(count):
            self.acc |= ((value >> k) & 1) << self.n
            self.n += 1
            if self.n == 8:
                self.out.append(self.acc)
                self.acc = 0
                self.n = 0

    def put_rev(self, code: int, count: int):
        for k in range(count - 1, -1, -1):
            self.put((code >> k) & 1, 1)

    def done(self) -> bytes:
        if self.n:
            self.out.append(self.acc)
        return bytes(self.out)


def fixed_literal(bits: Bits, symbol: int):
    if symbol < 144:
        bits.put_rev(0x30 + symbol, 8)
    elif symbol < 256:
        bits.put_rev(0x190 + symbol - 144, 9)
    elif symbol < 280:
        bits.put_rev(symbol - 256, 7)
    else:
        bits.put_rev(0xC0 + symbol - 280, 8)


def fixed_match(text: bytes, distance: int, length_symbol: int = 257) -> bytes:
    """
    A fixed-Huffman stream: *text* as literals, then a match (length 3 by default) at *distance*.
    """
    bits = Bits()
    bits.put(1, 1)
    bits.put(1, 2)
    for b in text:
        fixed_literal(bits, b)
    fixed_literal(bits, length_symbol)
    if distance <= 4:
        bits.put_rev(distance - 1, 5)
    else:
        d = distance - 1
        nb = d.bit_length() - 2
        code = 2 * nb + 2 + ((d >> nb) & 1)
        bits.put_rev(code, 5)
        bits.put(d & ((1 << nb) - 1), nb)
    fixed_literal(bits, 256)
    return bits.done()


def fixed_symbols(symbols: list[int], final: bool = True) -> bytes:
    bits = Bits()
    bits.put(1 if final else 0, 1)
    bits.put(1, 2)
    for s in symbols:
        fixed_literal(bits, s)
    return bits.done()


def gzip_member(data: bytes, flags: int = 0, extra: bytes = b'', name: bytes = b'', comment: bytes = b'',
                hcrc: bytes = b'\0\0', method: int = 8, crc: int | None = None, size: int | None = None) -> bytes:
    head = bytes([0x1F, 0x8B, method, flags]) + b'\0\0\0\0' + b'\0\xff'
    if flags & 4:
        head += struct.pack('<H', len(extra)) + extra
    if flags & 8:
        head += name
    if flags & 16:
        head += comment
    if flags & 2:
        head += hcrc
    if crc is None:
        crc = zlib.crc32(data)
    if size is None:
        size = len(data)
    return head + raw_deflate(data) + struct.pack('<II', crc & 0xFFFFFFFF, size & 0xFFFFFFFF)


def mutations(payload: bytes) -> list[bytes]:
    out = []
    for cut in sorted({0, 1, 2, 3, len(payload) // 3, len(payload) // 2, len(payload) - 9, len(payload) - 8,
                       len(payload) - 5, len(payload) - 4, len(payload) - 1}):
        if 0 <= cut < len(payload):
            out.append(payload[:cut])
    for at in range(0, len(payload), max(1, len(payload) // 13)):
        for mask in (0x01, 0x10, 0x80, 0xFF):
            bad = bytearray(payload)
            bad[at] ^= mask
            out.append(bytes(bad))
    out.append(payload + b'trailing garbage')
    out.append(payload + b'\0\0\0')
    out.append(payload + payload)
    return out


def inflate_inputs() -> list[tuple[str, bytes]]:
    texts = [
        b'',
        b'a',
        b"Write-Host 'decompressed payload'",
        bytes(range(256)) * 3,
        b'abcabcabcabcabcabcabcabcabcabc' * 40,
        b''.join(struct.pack('<I', (k * 2654435761) & 0xFFFFFFFF) for k in range(3000)),
    ]
    rows: list[tuple[str, bytes]] = []
    for text in texts:
        for level in (0, 1, 6, 9):
            rows.append(('deflate', raw_deflate(text, level)))
        for strategy in (zlib.Z_FIXED, zlib.Z_HUFFMAN_ONLY, zlib.Z_RLE, zlib.Z_FILTERED):
            rows.append(('deflate', raw_deflate(text, 9, strategy)))
        rows.append(('gzip', gzip.compress(text)))
        rows.append(('gzip', gzip.compress(text, compresslevel=0)))
        rows.append(('deflate', gzip.compress(text)))
        rows.append(('gzip', raw_deflate(text)))
        rows.append(('deflate', zlib.compress(text)))
    for kind, payload in [
        ('deflate', raw_deflate(texts[2])),
        ('deflate', raw_deflate(texts[3], 1)),
        ('deflate', raw_deflate(texts[2], 0)),
        ('deflate', raw_deflate(texts[5], 6)),
        ('gzip', gzip.compress(texts[2])),
        ('gzip', gzip.compress(texts[4])),
    ]:
        for mutated in mutations(payload):
            rows.append((kind, mutated))
    # Output sizes around the blocks CPython collects output in (16 KiB, 32 KiB, 64 KiB, 256 KiB).
    for size in (16383, 16384, 16385, 32767, 32768, 32769, 65536, 98304, 300000):
        rows.append(('deflate', raw_deflate(b'a' * size)))
        rows.append(('deflate', raw_deflate(b'a' * size, 0)))
        rows.append(('gzip', gzip.compress(b'b' * size)))
    # Hand-made streams.
    rows += [
        ('deflate', b'\x03\x00'),
        ('deflate', b'\x02\x00'),
        ('deflate', b'\x07'),
        ('deflate', b'\x06'),
        ('deflate', b'\x01\x05\x00\xfa\xffhello'),
        ('deflate', b'\x01\x05\x00\xfb\xffhello'),
        ('deflate', b'\x01\x05\x00\xfb\xffhell'),
        ('deflate', b'\x00\x05\x00\xfa\xff'),
        ('deflate', b'\x00\x00\x00\xff\xff\x03\x00'),
        ('deflate', b'\x00\x00\x00\xff\xff'),
        ('deflate', b'\x01\x00\x00\xff\xff'),
        ('deflate', fixed_symbols([0x61, 0x62, 256])),
        ('deflate', fixed_symbols([0x61, 286, 256])),
        ('deflate', fixed_symbols([0x61, 287, 256])),
        ('deflate', fixed_symbols([0x61, 0x62], final=True)),
        ('deflate', fixed_symbols([0x61, 256], final=False)),
        ('deflate', fixed_symbols([0x61, 256], final=False) + b'\x03\x00'),
        ('deflate', b'\x05\xe0\x81\x91\x24\xcb\xb2\x2c\x49\xe2\x0f\x2e\x8b\x9a\x47\x56\x9f\xfb\xfe\xec\xd2\xff\x1f'),
        ('deflate', b'\x05\x00\x00'),
        ('deflate', b'\xed\xc0\x01\x01\x00\x00\x00\x40\x20\xff\x57\x1b\x42\x2c\x4f'),
    ]
    for distance in (1, 2, 12, 13, 14, 30, 31, 100, 32768):
        rows.append(('deflate', fixed_match(b'Write-Host ab', distance)))
    rows.append(('deflate', fixed_match(b'', 1)))
    rows.append(('deflate', fixed_match(b'x', 1, 285)))
    rows.append(('deflate', fixed_match(b'x' * 40000, 32768)))
    rows.append(('deflate', fixed_match(b'x' * 40000, 32768, 284)))
    rows.append(('deflate', fixed_match(b'x' * 10, 11)))
    # Gzip headers and trailers.
    code = texts[2]
    members = [
        gzip_member(code),
        gzip_member(code, flags=8, name=b'name.ps1\0'),
        gzip_member(code, flags=8, name=b'unterminated'),
        gzip_member(code, flags=16, comment=b'a comment\0'),
        gzip_member(code, flags=4, extra=b'xyzw'),
        gzip_member(code, flags=4, extra=b''),
        gzip_member(code, flags=2, hcrc=b'\x12\x34'),
        gzip_member(code, flags=1),
        gzip_member(code, flags=0xE0),
        gzip_member(code, flags=0xFF, extra=b'', name=b'n\0', comment=b'c\0'),
        gzip_member(code, method=7),
        gzip_member(code, method=0),
        gzip_member(code, crc=0),
        gzip_member(code, size=0),
        gzip_member(code, size=len(code) + (1 << 32)),
        gzip_member(code) + gzip_member(b'second member'),
        gzip_member(code) + gzip_member(b'second member', flags=8, name=b'x\0'),
        gzip_member(code) + b'\0' * 7,
        gzip_member(code) + b'\0' * 7 + b'\x1f',
        gzip_member(code) + b'\x1f',
        gzip_member(code) + b'\x1f\x8b',
        gzip_member(code) + b'\x1f\x8b\x08\x00',
        gzip_member(code) + b'garbage',
        gzip_member(code)[:5],
        gzip_member(code)[:9],
        gzip_member(code)[:10],
        gzip_member(code)[:11],
        gzip_member(code, flags=4, extra=b'xyzw')[:11],
        gzip_member(code, flags=4, extra=b'xyzw')[:13],
        gzip_member(code, flags=2)[:11],
        b'\x1f',
        b'\x1f\x8b',
        b'\x00\x1f\x8b',
        b'\x1f\x8c' + gzip_member(code)[2:],
        gzip.compress(b''),
        gzip.compress(b'') + gzip.compress(code),
        b'',
    ]
    for m in members:
        rows.append(('gzip', m))
    return rows


def write_inflate_vectors():
    rows = []
    for kind, data in inflate_inputs():
        try:
            if kind == 'gzip':
                out = gzip.decompress(data)
            else:
                out = zlib.decompress(data, -15)
        except Exception:
            out = None
        if out is None:
            rendered = None
        elif len(out) <= 2048:
            rendered = out.hex()
        else:
            rendered = {'len': len(out), 'sha256': hashlib.sha256(out).hexdigest()}
        rows.append({'kind': kind, 'data': data.hex(), 'out': rendered})
    path = HERE / 'core' / 'scripts_ps1_iex_inflate.jsonl'
    with open(path, 'w', encoding='utf8', newline='\n') as fd:
        for row in rows:
            fd.write(json.dumps(row) + '\n')
    ok = sum(1 for r in rows if r['out'] is not None)
    print(F'{path.name}: {len(rows)} rows, {ok} decompress')


def own_snippets() -> list[str]:
    return [
        "iex 'Write-Host hi'",
        "Invoke-Expression -Command 'Write-Host hi'",
        "iex -c 'Write-Host hi'",
        "iex -Command:'Write-Host hi'",
        "'Write-Host hi' | iex",
        "'Write-Host hi' | Invoke-Expression -Verbose",
        "'Write-Host hi' | iex -c",
        "$a = 'Write-Host hi' | iex",
        "$a = '1 + 2' | iex",
        "$a = 'Write-Host a; Write-Host b' | iex",
        "$x = iex '1 + 2'",
        "$x = iex '[int]''a'''",
        "$x = Invoke-Expression ('5')",
        "$x = Invoke-Expression (iex '''1''')",
        "iex 'param($a) Write-Host $a'",
        "iex 'using namespace System; Write-Host a'",
        "iex 'return 5'",
        "iex '& { return 5 }'",
        "iex 'function f { return 5 }; f'",
        "iex 'trap { return } Write-Host a'",
        "iex ''",
        "iex '# just a comment'",
        "iex '<# block #>'",
        "iex '  '",
        "iex '# c' > out.txt",
        "if ($true) { iex '# nothing' }",
        "$null = iex '# nothing'",
        "iex 'Write-Host (unterminated'",
        "iex 'iex ''Write-Host nested'''",
        "function iex { 'mine' }\niex 'Write-Host hi'",
        "Set-Alias iex Write-Host\niex 'Write-Host hi'",
        "iex 'function ForEach-Object { }'\n'x' | %{ 'Write-Host hi' } | iex",
        "'x' | %{ 'Write-Host hi' } | iex",
        "'x' | %{ $_ + ' + 1' } | iex",
        "'1' | %{ $_ } | %{ $_ + '+1' } | iex",
        "'x' | ForEach-Object { 'Write-Host ' + $_ } | iex",
        "'x' | %{ 'a'; 'b' } | iex",
        "iex 'Set-Alias icm Write-Host'\nicm -ScriptBlock { Write-Host x }",
        "&([scriptblock]::Create('Write-Host hi'))",
        "& ([scriptblock]::Create('Write-Host hi'))",
        "&([scriptblock]::Create('Write-Host $args'))",
        "&([scriptblock]::Create('Write-Host $MyInvocation'))",
        "[scriptblock]::Create('Write-Host $MyInvocation').Invoke()",
        "[scriptblock]::Create('Write-Host $args').Invoke()",
        "&([scriptblock]::Create('param($a) Write-Host $a'))",
        "[scriptblock]::Create('param($a) Write-Host $a').Invoke()",
        "&([scriptblock]::Create('begin { 1 } end { 2 }'))",
        "[scriptblock]::Create('begin { 1 } end { 2 }').Invoke()",
        "&([scriptblock]::Create('$x = 1'))",
        "&([scriptblock]::Create(''))",
        "&([scriptblock]::Create('using namespace System'))",
        "[scriptblock]::Create('Write-Host hi').Invoke()",
        "[scriptblock]::Create('Write-Host hi').InvokeReturnAsIs()",
        "[scriptblock]::Create('Write-Host hi').Invoke(1)",
        "[scriptblock]::Create('Write-Host hi', 2).Invoke()",
        "$y = [scriptblock]::Create('1 + 1').Invoke()",
        "$y = &([scriptblock]::Create('1 + 1'))",
        "$y = &([scriptblock]::Create('$z = 1'))",
        "$ExecutionContext.InvokeCommand.InvokeScript('Write-Host hello')",
        "$y = $ExecutionContext.InvokeCommand.InvokeScript('1+1')",
        "$ExecutionContext.InvokeCommand.InvokeScript('Write-' + 'Host hi')",
        "$ExecutionContext::InvokeCommand.InvokeScript('Write-Host hello')",
        "$ExecutionContext.InvokeCommand.InvokeScript('a', 'b')",
        "Invoke-Command -ScriptBlock { Write-Host hello }",
        "Invoke-Command { Write-Host hello }",
        "Invoke-Command -NoNewScope -ScriptBlock { $x = 1 }",
        "Invoke-Command -ScriptBlock { $x = 1 }",
        "Invoke-Command -ScriptBlock { }",
        "Invoke-Command -ScriptBlock { Write-Host hello } > out.txt",
        "icm { Write-Host a } -ArgumentList 1",
        "Write-Output (iex 'Write-Host hi')",
        "Write-Output (iex '1')",
        "Write-Output (iex '$x = 1')",
        "Write-Output ([scriptblock]::Create('1').Invoke())",
        "Write-Output (&([scriptblock]::Create('1')))",
        "Write-Output ($ExecutionContext.InvokeCommand.InvokeScript('1'))",
        "iex ([string]'Write-Host hi')",
        "iex $(\"Write-Host hi\")",
        "iex $(\"Write-Host hi\"; 2)",
        "iex (\"Write-Host\" + \" hi\")",
        "iex ('Write-' + 'Host ' + 'hi')",
        "iex ('a' + 1)",
        "iex @('Write-Host hi')",
        "iex 'Write-Host hi' 'extra'",
        "iex -NoSuch 'Write-Host hi'",
        "iex $code",
        "iex ([Text.Encoding]::ASCII.GetString([byte[]](87,114,105,116,101)))",
        "iex (New-Object IO.StreamReader('x')).ReadToEnd()",
        "iex ([IO.MemoryStream]'x').ReadToEnd()",
    ]


SELECT = re.compile(r'(?i)iex|invoke-expression|scriptblock|invokescript|invoke-command|\bicm\b')


def main():
    write_inflate_vectors()
    options = [
        Ps1DeobfuscationOptions(),
        Ps1DeobfuscationOptions(preserve_bare_output=True, trust_eval=True, preserve_environment=True),
    ]
    generate(
        'iexinline',
        Ps1IexInlining,
        [DEOB_TESTS / 'test_iexinline.py'],
        own_snippets(),
        lambda text: SELECT.search(text) is not None,
        800,
        options,
    )


if __name__ == '__main__':
    main()
