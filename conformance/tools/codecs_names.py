"""
Generates `src/pycodecs/names.bin`, the names of the Unicode characters that the escape
`\\N{...}` of the codec `unicode_escape` accepts, from the reference interpreter.

    oracle/.venv/Scripts/python.exe -I conformance/tools/codecs_names.py [NameAliases.txt]

CPython resolves `\\N{name}` with `_getcode` of `Modules/unicodedata.c`: the names of Hangul
syllables and of unified CJK ideographs are computed, every other name and every alias of
`NameAliases.txt` is looked up without regard to case. The names come from `unicodedata.name`
for every code point. The aliases cannot be listed through the interpreter, so they are read
from `NameAliases.txt` of the Unicode version of the interpreter (by default
`temp/codecs/ucd/NameAliases.txt`, from https://www.unicode.org/Public/<version>/ucd/), and each
one is kept only if the interpreter resolves it to the same character.

The file is an XZ stream of:

    b'UNN1'
    u32 number of ranges; per range u32 first code point, u32 count: the code points that have
        a name that is stored, in order
    the names of these code points, each followed by a line feed
    u32 number of aliases; per alias u32 code point, and then the aliases, each followed by a
        line feed
    u32 number of ranges of unified CJK ideographs; per range u32 first and last code point
    the short names of the Hangul jamo in the columns L (19), V (21) and T (28), each followed
        by a line feed
"""
import codecs
import lzma
import re
import struct
import sys
import unicodedata

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGET = ROOT / 'src' / 'pycodecs' / 'names.bin'


def resolves(name: str):
    try:
        text = codecs.decode(B'\\N{%s}' % name.encode('ascii'), 'unicode_escape')
    except UnicodeDecodeError:
        return None
    assert len(text) == 1
    return ord(text)


def jamo():
    """
    The short names of the jamo from which the names of the Hangul syllables are built, derived
    from these names under the assumption that the first syllable is GA (L = G, V = A, T empty)
    and checked against every syllable.
    """
    def syllable(cp):
        name = unicodedata.name(chr(cp))
        assert name.startswith('HANGUL SYLLABLE ')
        return name[16:]
    columns = (
        [syllable(0xAC00 + 588 * k)[:-1] for k in range(19)],
        [syllable(0xAC00 + 28 * k)[1:] for k in range(21)],
        [syllable(0xAC00 + k)[2:] for k in range(28)],
    )
    assert columns[0][0] == 'G' and columns[1][0] == 'A' and columns[2][0] == ''
    for cp in range(0xAC00, 0xD7A4):
        k = cp - 0xAC00
        assert syllable(cp) == columns[0][k // 588] + columns[1][k % 588 // 28] + columns[2][k % 28]
    return b''.join(name.encode('ascii') + b'\n' for column in columns for name in column)


def main():
    aliases_path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'temp' / 'codecs' / 'ucd' / 'NameAliases.txt'
    names = []
    ideographs = []
    for cp in range(0x110000):
        name = unicodedata.name(chr(cp), None)
        if name is None:
            continue
        if name.startswith('HANGUL SYLLABLE '):
            assert 0xAC00 <= cp <= 0xD7A3
            continue
        if name.startswith('CJK UNIFIED IDEOGRAPH-'):
            assert name == 'CJK UNIFIED IDEOGRAPH-%X' % cp
            if ideographs and ideographs[-1][1] == cp - 1:
                ideographs[-1][1] = cp
            else:
                ideographs.append([cp, cp])
            continue
        assert resolves(name) == cp, (hex(cp), name)
        names.append((cp, name))
    aliases = []
    version = unicodedata.unidata_version
    text = aliases_path.read_text(encoding='utf8')
    match = re.search(r'NameAliases-(\d+\.\d+\.\d+)\.txt', text)
    assert match and match.group(1) == version, F'{aliases_path} is not the file of Unicode {version}'
    for line in text.splitlines():
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        cp, alias, _ = line.split(';')
        cp = int(cp, 16)
        assert resolves(alias) == cp, (hex(cp), alias)
        aliases.append((cp, alias))
    ranges = []
    for cp, _ in names:
        if ranges and ranges[-1][0] + ranges[-1][1] == cp:
            ranges[-1][1] += 1
        else:
            ranges.append([cp, 1])
    out = bytearray(b'UNN1')
    out.extend(struct.pack('<I', len(ranges)))
    for first, count in ranges:
        out.extend(struct.pack('<II', first, count))
    for _, name in names:
        out.extend(name.encode('ascii') + b'\n')
    out.extend(struct.pack('<I', len(aliases)))
    for cp, _ in aliases:
        out.extend(struct.pack('<I', cp))
    for _, alias in aliases:
        out.extend(alias.encode('ascii') + b'\n')
    out.extend(struct.pack('<I', len(ideographs)))
    for first, last in ideographs:
        out.extend(struct.pack('<II', first, last))
    out.extend(jamo())
    packed = lzma.compress(bytes(out), preset=9 | lzma.PRESET_EXTREME)
    TARGET.write_bytes(packed)
    print(F'names.bin: {len(names)} names, {len(aliases)} aliases, {len(ideographs)} ranges of ideographs, '
        F'{len(out)} bytes, {len(packed)} compressed', file=sys.stderr)


if __name__ == '__main__':
    main()
