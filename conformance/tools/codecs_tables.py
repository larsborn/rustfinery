"""
Generates the mapping tables of the multi-byte codecs in `src/pycodecs/cjk.bin` from the codecs
of the reference interpreter. Nothing in the tables is typed by hand: every entry is what
CPython decodes or encodes.

    oracle/.venv/Scripts/python.exe -I conformance/tools/codecs_tables.py

The file is a zlib stream of:

    b'CJK1', u8 number of codecs, and per codec:
      u8 length, name (ASCII)
      u8 kind: 0 = stateless double-byte codec, 1 = the 94x94 set of an ISO-2022 codec
      u8 index of the base codec, 0xFF for none
      kind 0 only: 256 x u16, what a single byte decodes to; 0xFFFE marks a lead byte (the
        sequence is incomplete at the end of the input), 0xFFFF a byte that is illegal
      without a base: u16 number of rows; per row: u8 lead byte, u8 first and last trail byte,
        u16 per trail byte (0xFFFF: the pair is illegal and the error covers the lead byte only)
      with a base: u32 number of overrides; per override: u8 lead, u8 trail, u16 value. The
        pairs are those of the base codec with the overrides applied; for kind 1, the base is a
        Shift_JIS codec and a pair of the set is read at its Shift_JIS position.
      u32 number of encoder exceptions; per exception: u32 code point, u8 length, the bytes.
        The encoder maps a code point to the first sequence that decodes to it (single bytes
        first, then the pairs in the order of their bytes); an exception overrides that, and
        length 0 means that the code point cannot be encoded although a sequence decodes to it.
        For kind 1, a sequence of length 2 is a pair of the set and one of length 1 a byte of
        JIS X 0201 Roman.

All values are little-endian. The generator asserts every assumption that this model makes
about the codec, so that a change of the interpreter cannot silently produce wrong tables.
"""
import struct
import sys
import zlib

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGET = ROOT / 'src' / 'pycodecs' / 'cjk.bin'
ALIASES = ROOT / 'src' / 'pycodecs' / 'aliases.rs'

# The modules of `encodings` whose codecs `src/pycodecs` implements.
MODULES = ['cp932', 'shift_jis', 'iso2022_jp', 'gb2312', 'johab', 'utf_7']

# name, kind, base
CODECS = [
    ('cp932', 0, None),
    ('shift_jis', 0, 'cp932'),
    ('iso2022_jp', 1, 'shift_jis'),
    ('gb2312', 0, None),
    ('johab', 0, None),
]

LEAD = 0xFFFE
ILLEGAL = 0xFFFF


def sjis_position(c1, c2):
    """
    The Shift_JIS bytes of the JIS X 0208 row and cell, as the encoder of CPython computes
    them.
    """
    t2 = (0x5E if (c1 - 0x21) & 1 else 0) + (c2 - 0x21)
    t1 = (c1 - 0x21) >> 1
    return (t1 + 0x81 if t1 < 0x1F else t1 + 0xC1), (t2 + 0x40 if t2 < 0x3F else t2 + 0x41)


def dbcs_decoding(name):
    single = []
    for b in range(256):
        try:
            text = bytes([b]).decode(name)
        except UnicodeDecodeError as e:
            assert (e.start, e.end) == (0, 1), (name, b)
            if e.reason == 'incomplete multibyte sequence':
                single.append(LEAD)
            else:
                assert e.reason == 'illegal multibyte sequence'
                single.append(ILLEGAL)
        else:
            assert len(text) == 1 and ord(text) < LEAD, (name, b)
            single.append(ord(text))
    pairs = {}
    for lead in range(256):
        if single[lead] != LEAD:
            continue
        for trail in range(256):
            try:
                text = bytes([lead, trail]).decode(name)
            except UnicodeDecodeError as e:
                assert (e.start, e.end, e.reason) == (0, 1, 'illegal multibyte sequence'), (name, lead, trail)
            else:
                assert len(text) == 1 and ord(text) < LEAD, (name, lead, trail)
                pairs[lead, trail] = ord(text)
    return single, pairs


def iso2022_decoding(name):
    pairs = {}
    for c1 in range(256):
        for c2 in range(256):
            data = b'\x1b$B' + bytes([c1, c2])
            try:
                text = data.decode(name)
            except UnicodeDecodeError as e:
                if c1 < 0x20 or c1 >= 0x80:
                    continue
                assert (e.start, e.end, e.reason) == (3, 5, 'illegal multibyte sequence'), (c1, c2, e)
            else:
                if c1 < 0x20:
                    continue
                assert 0x20 <= c1 < 0x80 and len(text) == 1 and ord(text) < LEAD, (c1, c2)
                pairs[c1, c2] = ord(text)
    return None, pairs


def natural_inverse(single, pairs):
    natural = {}
    if single is not None:
        for b, v in enumerate(single):
            if v < LEAD:
                natural.setdefault(v, bytes([b]))
    for (lead, trail), v in sorted(pairs.items()):
        natural.setdefault(v, bytes([lead, trail]))
    return natural


def dbcs_encoding(name, natural):
    exceptions = []
    for cp in range(0x110000):
        try:
            encoded = chr(cp).encode(name)
        except UnicodeEncodeError as e:
            assert (e.start, e.end, e.reason) == (0, 1, 'illegal multibyte sequence'), (name, cp)
            encoded = b''
        if natural.get(cp, b'') != encoded:
            exceptions.append((cp, encoded))
    return exceptions


def iso2022_encoding(name, natural):
    exceptions = []
    for cp in range(0x110000):
        try:
            encoded = chr(cp).encode(name)
        except UnicodeEncodeError as e:
            assert cp >= 0x80
            assert (e.start, e.end, e.reason) == (0, 1, 'illegal multibyte sequence'), (name, cp)
            code = b''
        else:
            if cp < 0x80:
                assert encoded == bytes([cp])
                continue
            if encoded.startswith(b'\x1b$B'):
                assert len(encoded) == 8 and encoded.endswith(b'\x1b(B'), (cp, encoded)
                code = encoded[3:5]
            else:
                assert encoded.startswith(b'\x1b(J') and len(encoded) == 7 and encoded.endswith(b'\x1b(B'), (cp, encoded)
                code = encoded[3:4]
        if natural.get(cp, b'') != code:
            exceptions.append((cp, code))
    return exceptions


def write_aliases():
    """
    Writes the names under which `codecs.lookup` finds the codecs of `MODULES`: the keys of
    `encodings.aliases` and the names of the modules, with the name of the codec that the lookup
    returns.
    """
    import codecs
    import encodings.aliases
    entries = {}
    for key, module in encodings.aliases.aliases.items():
        if module in MODULES:
            entries[key] = (codecs.lookup(key).name, True)
    for module in MODULES:
        assert module not in entries
        entries[module] = (codecs.lookup(module).name, False)
    lines = [
        '//! Generated by conformance/tools/codecs_tables.py from the reference interpreter; do not edit.',
        '',
        '/// (normalized name, name of the codec, whether the name is a key of `encodings.aliases`)',
        'pub static ALIASES: &[(&str, &str, bool)] = &[',
    ]
    for key in sorted(entries):
        name, alias = entries[key]
        lines.append(F'    ("{key}", "{name}", {"true" if alias else "false"}),')
    lines.append('];')
    # `encodings.search_function` matches a dot of the name with an underscore of an alias, but
    # not with an underscore of a module name.
    import pkgutil
    import encodings
    modules = sorted(m.name for m in pkgutil.iter_modules(encodings.__path__)
        if '_' in m.name and m.name not in encodings.aliases.aliases)
    lines += [
        '',
        '/// The names of the modules of `encodings` that have an underscore and are no key of',
        '/// `encodings.aliases`: a dot in the name of an encoding does not match their underscore.',
        'pub static MODULES_WITH_UNDERSCORE: &[&str] = &[',
    ]
    lines += [F'    "{m}",' for m in modules]
    lines.append('];')
    ALIASES.write_text('\n'.join(lines) + '\n', encoding='utf8', newline='\n')


def main():
    write_aliases()
    out = bytearray(b'CJK1')
    out.append(len(CODECS))
    index = {}
    decoded = {}
    for name, kind, base in CODECS:
        out.append(len(name))
        out.extend(name.encode('ascii'))
        out.append(kind)
        out.append(0xFF if base is None else index[base])
        if kind == 0:
            single, pairs = dbcs_decoding(name)
            out.extend(struct.pack('<256H', *single))
        else:
            single, pairs = iso2022_decoding(name)
        if base is None:
            rows = {}
            for (lead, trail), v in pairs.items():
                rows.setdefault(lead, {})[trail] = v
            out.extend(struct.pack('<H', len(rows)))
            for lead in sorted(rows):
                row = rows[lead]
                lo, hi = min(row), max(row)
                out.extend(struct.pack('<BBB', lead, lo, hi))
                out.extend(struct.pack(F'<{hi - lo + 1}H', *(row.get(t, ILLEGAL) for t in range(lo, hi + 1))))
            size = F'{len(rows)} rows'
        else:
            _, base_pairs = decoded[base]
            if kind == 0:
                keys = [(a, b) for a in range(256) if single[a] == LEAD for b in range(256)]
                inherited = base_pairs
            else:
                keys = [(a, b) for a in range(0x20, 0x80) for b in range(256)]
                inherited = {
                    (a, b): base_pairs.get(sjis_position(a, b), ILLEGAL)
                    for a in range(0x21, 0x7F) for b in range(0x21, 0x7F)}
            overrides = [(a, b, pairs.get((a, b), ILLEGAL)) for a, b in keys
                if pairs.get((a, b), ILLEGAL) != inherited.get((a, b), ILLEGAL)]
            out.extend(struct.pack('<I', len(overrides)))
            for a, b, v in overrides:
                out.extend(struct.pack('<BBH', a, b, v))
            size = F'{len(overrides)} overrides of {base}'
        natural = natural_inverse(single, pairs)
        if kind == 0:
            exceptions = dbcs_encoding(name, natural)
        else:
            exceptions = iso2022_encoding(name, natural)
        out.extend(struct.pack('<I', len(exceptions)))
        for cp, encoded in exceptions:
            out.extend(struct.pack('<IB', cp, len(encoded)))
            out.extend(encoded)
        index[name] = len(index)
        decoded[name] = single, pairs
        print(F'{name}: {len(pairs)} pairs, {size}, {len(exceptions)} encoder exceptions', file=sys.stderr)
    packed = zlib.compress(bytes(out), 9)
    TARGET.parent.mkdir(parents=True, exist_ok=True)
    TARGET.write_bytes(packed)
    print(F'cjk.bin: {len(out)} bytes, {len(packed)} compressed', file=sys.stderr)


if __name__ == '__main__':
    main()
