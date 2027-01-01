"""
Differential vectors for `src/pycodecs` (the multi-byte codecs, UTF-7 and the Unicode names of
`\\N{...}`), computed by the codecs of the reference interpreter. `tests/codecs_cjk.rs` compares.

    oracle/.venv/Scripts/python.exe -I conformance/tools/codecs_vectors.py

Exhaustive classes of inputs have millions of members; their results are not stored one by one
but as a digest, which the test computes in the same way from its own results:

    digest = sha256 of the concatenation of serialize(result) + "\\n" over the inputs, in order,
             as 32 hexadecimal digits
    serialize(decoded text) = "T" + the code points in lowercase hexadecimal, separated by ","
    serialize(encoded bytes) = "B" + the bytes in lowercase hexadecimal
    serialize(error) = "E" + kind + ": " + str(exception), where the kind is Value for a
                       UnicodeError and Type for a TypeError

Files (JSON lines) in `conformance/core/`:

codecs_cjk_<codec>.jsonl
    {"codec", "errors", "prefix": hex, "digest"}
        decodes prefix + b for every byte b (the inputs of one byte and, with a prefix of one
        byte, of two bytes; longer prefixes put a decoder into a state first)
    {"codec", "errors", "prefix": hex, "alphabet": hex, "length": n, "digest"}
        decodes prefix + every sequence of n bytes of the alphabet, in lexicographic order
    {"codec", "errors", "each": [first, last], "digest"}
        encodes every code point of the range alone
    {"codec", "errors", "inputs": [hex, ...], "results": [...]}
        decodes seeded random byte sequences; a result is the list of code points or the error
        as "<Kind>: <message>"
    {"codec", "errors", "texts": [[code point, ...], ...], "results": [...]}
        encodes seeded random texts; a result is the hexadecimal bytes or the error
codecs_names.jsonl
    {"names": [[name, code point or null], ...]}: what `\\N{name}` resolves to
    {"ideographs": [first, last], "digest"}: `\\N{CJK UNIFIED IDEOGRAPH-%X}` and the same with
        lowercase digits for every code point of the range; a result is "T" + the code point in
        hexadecimal or "E" if the name is not found
    {"errors", "escapes": [hex, ...], "results": [...]}: codecs.decode(data, 'unicode_escape')
codecs_lookup.jsonl
    {"lookup": [[name, codecs.lookup(name).name or null, whether it is a charmap codec], ...]}
"""
import codecs
import hashlib
import itertools
import json
import random
import unicodedata

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / 'conformance' / 'core'

CODECS = ['cp932', 'shift_jis', 'iso2022_jp', 'gb2312', 'johab', 'utf-7']
HANDLERS = ['strict', 'ignore', 'replace', 'backslashreplace', 'xmlcharrefreplace', 'surrogateescape']
BATCH = 256


def error(e: Exception):
    if isinstance(e, UnicodeError):
        return F'Value: {e}'
    if isinstance(e, TypeError):
        return F'Type: {e}'
    raise e


def decode_result(data: bytes, codec: str, errors: str):
    try:
        return [ord(c) for c in codecs.decode(data, codec, errors)]
    except Exception as e:
        return error(e)


def encode_result(text: str, codec: str, errors: str):
    try:
        return codecs.encode(text, codec, errors).hex()
    except Exception as e:
        return error(e)


def serialize_decoded(result):
    if isinstance(result, str):
        return 'E' + result
    return 'T' + ','.join(F'{c:x}' for c in result)


def serialize_encoded(result):
    if result.startswith(('Value: ', 'Type: ')):
        return 'E' + result
    return 'B' + result


def digest(serialized):
    h = hashlib.sha256()
    for s in serialized:
        h.update(s.encode('utf8') + b'\n')
    return h.hexdigest()[:32]


def decode_class(codec, errors, prefix, alphabet=None, length=1):
    if alphabet is None:
        inputs = (prefix + bytes([b]) for b in range(256))
        line = {'codec': codec, 'errors': errors, 'prefix': prefix.hex()}
    else:
        inputs = (prefix + bytes(t) for t in itertools.product(alphabet, repeat=length))
        line = {'codec': codec, 'errors': errors, 'prefix': prefix.hex(), 'alphabet': bytes(alphabet).hex(), 'length': length}
    line['digest'] = digest(serialize_decoded(decode_result(data, codec, errors)) for data in inputs)
    return line


def random_bytes(rng: random.Random, alphabet, length):
    return bytes(rng.choice(alphabet) for _ in range(length))


def prefixes(codec):
    """
    The prefixes of the exhaustive classes: the empty one, every single byte (which gives every
    input of two bytes), and for ISO-2022-JP every escape with every continuation of two bytes
    and every mode with every pair.
    """
    result = [b''] + [bytes([a]) for a in range(256)]
    if codec == 'iso2022_jp':
        result += [b'\x1b' + bytes([a]) for a in range(256)]
        for mode in (b'\x1b$B', b'\x1b$@', b'\x1b$(B', b'\x1b&@\x1b$B', b'\x1b(J', b'\x1b$B\x1b(B', b'\x1b)J', b'\x1b$)B'):
            result.append(mode)
            result += [mode + bytes([a]) for a in range(256)]
    return result


def random_decode_inputs(codec, rng):
    inputs = []
    if codec == 'iso2022_jp':
        pieces = [b'$', b'(', b')', b'&', b'@', b'&@', b'.', b'B', b'J', b'A', b'I', b'D', b'\x1b', b'x', b'\n', b' ']
        for _ in range(600):
            inputs.append(b'\x1b' + b''.join(rng.choice(pieces) for _ in range(rng.randint(0, 18))))
        alphabet = list(b'\x1b\x1b\x1b$$(()&@BJ@AI\n\r\x0e\x0f !0\\~\x7f\x80\xa5\xff') + list(range(0x21, 0x7f))
        for _ in range(600):
            inputs.append(random_bytes(rng, alphabet, rng.randint(1, 24)))
        kanji = '日本語の文字列ｱｲｳ¥‾\\~'
        for _ in range(400):
            text = ''.join(rng.choice(kanji + 'abc\n') for _ in range(rng.randint(1, 12)))
            data = text.encode(codec, 'replace')
            cut = rng.randint(0, len(data))
            inputs.append(data[:cut] + random_bytes(rng, alphabet, 2) + data[cut:])
    elif codec == 'utf-7':
        alphabet = sorted(set(b'+-/AZaz09g !~\\\x00\x7f\x80\xff2D3'))
        base64 = list(b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/')
        for _ in range(800):
            inputs.append(b'+' + random_bytes(rng, base64, rng.randint(0, 12)) + random_bytes(rng, alphabet, rng.randint(0, 3)))
            inputs.append(random_bytes(rng, alphabet, rng.randint(1, 16)))
        for _ in range(400):
            text = ''.join(chr(rng.choice([0x41, 0x2B, 0x2D, 0x20, 0xE9, 0x20AC, 0xD83D, 0xDE00, 0x1F600, 0xDC80]))
                for _ in range(rng.randint(1, 8)))
            data = text.encode(codec)
            cut = rng.randint(0, len(data))
            inputs.append(data[:cut] + random_bytes(rng, alphabet, 1) + data[cut:])
    else:
        leads = [a for a in range(256)
            if str(decode_result(bytes([a]), codec, 'strict')).endswith('incomplete multibyte sequence')]
        alphabet = leads + list(range(256))
        for _ in range(2000):
            inputs.append(random_bytes(rng, alphabet, rng.randint(1, 16)))
    return inputs


def decode_lines(codec, rng):
    lines = []
    for errors in HANDLERS:
        for prefix in prefixes(codec):
            lines.append(decode_class(codec, errors, prefix))
    if codec == 'utf-7':
        alphabet = sorted(set(b'+-/AZaz09g !~\\\x00\x7f\x80\xff2D3'))
        for errors in HANDLERS:
            for a in alphabet:
                lines.append(decode_class(codec, errors, bytes([a]), alphabet, 2))
            lines.append(decode_class(codec, errors, b'+', b'AZ/-+\x80 '[:7], 6))
    inputs = random_decode_inputs(codec, rng)
    for errors in HANDLERS:
        for k in range(0, len(inputs), BATCH):
            batch = inputs[k:k + BATCH]
            lines.append({
                'codec': codec,
                'errors': errors,
                'inputs': [b.hex() for b in batch],
                'results': [decode_result(b, codec, errors) for b in batch],
            })
    return lines


def encode_lines(codec, rng):
    lines = []
    step = 0x10000
    for errors in HANDLERS:
        for first in range(0, 0x110000, step):
            last = first + step - 1
            results = (encode_result(chr(cp), codec, errors) for cp in range(first, last + 1))
            lines.append({'codec': codec, 'errors': errors, 'each': [first, last],
                'digest': digest(serialize_encoded(r) for r in results)})
    interesting = [0x00, 0x41, 0x5C, 0x7E, 0x7F, 0x80, 0xA0, 0xA5, 0xE9, 0x203E, 0x20AC, 0x3000, 0x3042, 0x65E5,
        0x672C, 0x8A9E, 0xFF61, 0xFF3C, 0xFF5E, 0x2225, 0x2016, 0x2212, 0xE000, 0xF8F0, 0xF8F3, 0xFFFD,
        0xD800, 0xDBFF, 0xDC00, 0xDC80, 0xDCFF, 0xDFFF, 0x1F600, 0x20000, 0x10FFFF, 0x2B, 0x2D, 0x20, 0x0A]
    encodable = []
    for cp in range(0x80, 0x10000):
        try:
            chr(cp).encode(codec)
        except UnicodeEncodeError:
            continue
        encodable.append(cp)
    texts = [[cp] for cp in interesting]
    for _ in range(1500):
        text = []
        for _ in range(rng.randint(1, 10)):
            r = rng.random()
            if r < 0.3:
                text.append(rng.choice(interesting))
            elif r < 0.6:
                text.append(rng.choice(encodable))
            elif r < 0.8:
                text.append(rng.randrange(0x20, 0x7F))
            else:
                text.append(rng.randrange(0x110000))
        texts.append(text)
    for errors in HANDLERS:
        for k in range(0, len(texts), BATCH):
            batch = texts[k:k + BATCH]
            lines.append({
                'codec': codec,
                'errors': errors,
                'texts': batch,
                'results': [encode_result(''.join(map(chr, t)), codec, errors) for t in batch],
            })
    return lines


def names_lines(rng):
    lines = []
    names = []
    for cp in range(0x110000):
        name = unicodedata.name(chr(cp), None)
        if name is not None and not name.startswith('CJK UNIFIED IDEOGRAPH-'):
            names.append(name)

    def resolve(name):
        try:
            text = codecs.decode(B'\\N{%s}' % name.encode('latin1'), 'unicode_escape')
        except UnicodeDecodeError:
            return None
        return ord(text)

    aliases = []
    aliases_path = ROOT / 'temp' / 'codecs' / 'ucd' / 'NameAliases.txt'
    for line in aliases_path.read_text(encoding='utf8').splitlines():
        line = line.split('#', 1)[0].strip()
        if line:
            aliases.append(line.split(';')[1])
    candidates = list(names) + aliases
    for name in rng.sample(names, 3000) + aliases:
        candidates.append(name.lower())
        candidates.append(''.join(c.lower() if rng.random() < 0.5 else c for c in name))
        candidates.append(name + ' ')
        candidates.append(name[:-1])
    candidates += ['HANGUL SYLLABLE ', 'HANGUL SYLLABLE GAX', 'HANGUL SYLLABLE GGGA', 'HANGUL SYLLABLE A',
        'HANGUL SYLLABLE YI', 'HANGUL SYLLABLE GAGG', 'HANGUL SYLLABLE KIYEOK', 'hangul syllable ga',
        'HANGUL SYLLABLE ga', 'CJK UNIFIED IDEOGRAPH-', 'CJK UNIFIED IDEOGRAPH-4E0', 'CJK UNIFIED IDEOGRAPH-04E00',
        'CJK UNIFIED IDEOGRAPH-4E000', 'CJK UNIFIED IDEOGRAPH-A000', 'cjk unified ideograph-4e00',
        'TANGUT IDEOGRAPH-17000', 'KEYCAP NUMBER SIGN', 'LATIN SMALL LETTER R WITH TILDE', 'TAMIL SYLLABLE KSSA',
        'LATIN CAPITAL LETTER A WITH MACRON AND GRAVE', 'NO-BREAK SPACE', 'NO BREAK SPACE', 'nbsp', 'NBSP',
        'BOM', 'bom', 'Line Feed', 'LINE FEED (LF)', 'NULL', 'NUL', 'SPACE', ' SPACE', 'SPACE\x00',
        'LATIN SMALL LETTER \xe4', 'LATIN SMALL LETTER A\x00']
    for k in range(0, len(candidates), 2048):
        batch = candidates[k:k + 2048]
        lines.append({'names': [[n, resolve(n)] for n in batch]})
    for first in range(0, 0x40000, 0x4000):
        last = first + 0x3FFF
        serialized = []
        for cp in range(first, last + 1):
            for name in ('CJK UNIFIED IDEOGRAPH-%X' % cp, 'CJK UNIFIED IDEOGRAPH-%x' % cp):
                r = resolve(name)
                serialized.append('E' if r is None else F'T{r:x}')
        lines.append({'ideographs': [first, last], 'digest': digest(serialized)})
    escapes = [b'\\N', b'\\N{', b'\\N{}', b'\\N{A', b'\\Nx', b'\\N{NOPE}xx', b'x\\N{BULLET}y', b'\\N{BULLET',
        b'\\N{}}', b'\\N{{}', b'\\N{SPACE}\\N{space}', b'\\N{\xff}', b'\\N{SPACE\x80}', b'\\\\N{SPACE}',
        b'\\N{HANGUL SYLLABLE GAG}', b'\\N{CJK UNIFIED IDEOGRAPH-9FFF}', b'\\N {SPACE}', b'a\\N{NUL}b\\N{',
        b'\\N{KEYCAP NUMBER SIGN}\\N{BYTE ORDER MARK}', b'\\N\\N{LF}', b'\\N{LATIN CAPITAL LETTER GHA}',
        b'\\N{\\N{SPACE}}', b'\xff\\N{', b'\\N{\xff\xfe}\xff']
    for _ in range(1000):
        name = rng.choice(names + aliases).encode('ascii')
        if rng.random() < 0.3:
            name = name.lower()
        piece = rng.choice([b'\\N{' + name + b'}', b'\\N{' + name, b'\\N' + name, b'\\N{}', b'\\N{' + name[:-1] + b'}'])
        escapes.append(rng.choice([b'', b'x', b'\\t', b'\x80']) + piece + rng.choice([b'', b'}', b'y', b'\\N']))
    for errors in HANDLERS:
        for k in range(0, len(escapes), BATCH):
            batch = escapes[k:k + BATCH]
            lines.append({
                'errors': errors,
                'escapes': [b.hex() for b in batch],
                'results': [decode_result(b, 'unicode_escape', errors) for b in batch],
            })
    return lines


def lookup_lines():
    """
    `codecs.lookup` for every key of `encodings.aliases` and every module of `encodings`, and for
    variants with other case and punctuation: the name of the codec, and whether it is a code
    page with a decoding table (a codec of `encodings.charmap`), or null if there is none.
    """
    import encodings
    import encodings.aliases
    import importlib
    import pkgutil
    keys = set(encodings.aliases.aliases) | {m.name for m in pkgutil.iter_modules(encodings.__path__)}
    names = set()
    for key in keys:
        names.update({key, key.upper(), key.replace('_', '-'), key.replace('_', '.'), key.replace('_', ' '),
            F' {key}-', key.replace('_', '..'), key.replace('_', '_-_')})
    tables = set()
    for module in pkgutil.iter_modules(encodings.__path__):
        try:
            if hasattr(importlib.import_module(F'encodings.{module.name}'), 'decoding_table'):
                tables.add(codecs.lookup(module.name).name)
        except ImportError:
            continue
    results = []
    for name in sorted(names):
        try:
            info = codecs.lookup(name)
        except LookupError:
            results.append([name, None, False])
            continue
        results.append([name, info.name, info.name in tables])
    return [{'lookup': results[k:k + 1024]} for k in range(0, len(results), 1024)]


def write(name, lines):
    path = CORE / name
    with path.open('w', encoding='utf8', newline='\n') as fd:
        for line in lines:
            fd.write(json.dumps(line, separators=(',', ':')) + '\n')
    size = path.stat().st_size
    assert size < 10_000_000, F'{name} has {size} bytes'
    print(F'{name}: {len(lines)} lines, {size} bytes')


def main():
    for codec in CODECS:
        rng = random.Random(F'codecs-{codec}')
        write(F'codecs_cjk_{codec.replace("-", "")}.jsonl', decode_lines(codec, rng) + encode_lines(codec, rng))
    write('codecs_names.jsonl', names_lines(random.Random('codecs-names')))
    write('codecs_lookup.jsonl', lookup_lines())


if __name__ == '__main__':
    main()
