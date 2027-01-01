"""
Records what the Python reference implementation does for the core modules that extractor units
are built on, as differential vectors for the tests in `tests/extract_core.rs`:

- `conformance/core/structures.jsonl`: scripted reads on `refinery.lib.structures.StructReader`
  and `StructReaderBits` over random data, with the result and the cursor after every step.
- `conformance/core/json.jsonl`: `refinery.lib.json.loads` followed by `dumps`, and the spelling
  of floats.
- `conformance/core/xml.jsonl`: the tree that `refinery.lib.xml.parse` builds, what
  `ElementTree.write` makes of it, and the output of the unit `ppxml`.

The inputs are chosen here (random with a fixed seed, and the inputs of the vectors of the units
xtjson and xtxml); every expectation is the output of the reference implementation.

usage: core_extract_vectors.py
"""
from __future__ import annotations

import io
import json
import random
import re
import struct

from pathlib import Path

from refinery.lib import json as libjson
from refinery.lib import xml as libxml
from refinery.lib.structures import EOF, LimitExceeded, MemoryFile, StructReader, StructReaderBits

ROOT = Path(__file__).parent.parent
CORE = ROOT / 'core'


def show(value):
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return 'f:' + struct.pack('>d', value).hex()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return 'h:' + bytes(value).hex()
    if isinstance(value, str):
        return 's:' + value
    if isinstance(value, (list, tuple)):
        return '[' + ','.join(show(v) for v in value) + ']'
    if value is None:
        return 'none'
    return 's:' + str(value)


def attempt(function):
    try:
        return show(function())
    except EOF as eof:
        return F'E:EOF:{eof.size}:{bytes(eof.rest).hex()}'
    except LimitExceeded as error:
        return F'E:Limit:{bytes(error.rest).hex()}'
    except ZeroDivisionError:
        return 'E:Value'
    except OverflowError:
        return 'E:Overflow'
    except StructReader.Unaligned:
        return 'E:Unaligned'
    except ValueError:
        return 'E:Value'


def reader_step(r: StructReader, op: str, arg):
    if op in ('u8', 'i8', 'u16', 'i16', 'u32', 'i32', 'u64', 'i64', 'f32', 'f64'):
        return attempt(getattr(r, op))
    if op in ('peek_u16', 'peek_u32', 'peek_u64', 'peek_i32'):
        return attempt(lambda: getattr(r, op[5:])(peek=True))
    if op == 'peek_u8':
        return attempt(lambda: r.u8(peek=True))
    if op == 'read':
        return attempt(lambda: r.read(arg))
    if op == 'read_exactly':
        return attempt(lambda: r.read_exactly(arg))
    if op == 'peek':
        return attempt(lambda: r.peek(arg))
    if op == 'readif':
        return attempt(lambda: r.readif(bytes.fromhex(arg)))
    if op == 'seek':
        return attempt(lambda: r.seek(*arg))
    if op in ('seekset', 'seekrel', 'seekend'):
        return attempt(lambda: getattr(r, op)(arg))
    if op == 'skip':
        return attempt(lambda: r.skip(arg))
    if op == 'eof':
        return show(r.eof)
    if op == 'remaining':
        return show(r.remaining_bytes)
    if op == 'byte_align':
        return attempt(lambda: r.byte_align(arg))
    if op == 'read_integer':
        return attempt(lambda: r.read_integer(arg))
    if op == 'read_signed_integer':
        return attempt(lambda: r.read_integer(arg, signed=True))
    if op == 'read_c_string':
        return attempt(r.read_c_string)
    if op == 'read_w_string':
        return attempt(r.read_w_string)
    if op == 'read_terminated_array':
        return attempt(lambda: r.read_terminated_array(bytes.fromhex(arg[0]), arg[1]))
    if op == 'read_length_prefixed':
        return attempt(lambda: r.read_length_prefixed(arg[0], block_size=arg[1]))
    if op == '7bit':
        return attempt(lambda: r.read_7bit_encoded_int(arg[0], arg[1]))
    if op == 'read_bit_field':
        return attempt(lambda: r.read_bit_field(*arg))
    if op == 'read_bits':
        return attempt(lambda: list(r.read_bits(arg)))
    if op == 'read_flags':
        return attempt(lambda: list(r.read_flags(arg[0], arg[1])))
    if op == 'read_guid':
        return attempt(lambda: str(r.read_guid()))
    if op == 'read_uuid':
        return attempt(lambda: str(r.read_uuid()))
    if op == 'read_bool_byte':
        return attempt(lambda: r.read_bool_byte(arg))
    if op == 'read_struct':
        return attempt(lambda: r.read_struct(arg))
    raise ValueError(op)


def bits_step(r: StructReaderBits, op: str, arg):
    if op == 'bits':
        return attempt(lambda: r.read_integer(arg))
    if op == 'signed':
        return attempt(lambda: r.read_integer(arg, signed=True))
    if op == 'peek_bits':
        return attempt(lambda: r.read_integer(arg, peek=True))
    if op == 'bit':
        return attempt(r.read_bit)
    if op == 'nibble':
        return attempt(r.read_nibble)
    if op == 'byte':
        return attempt(r.read_byte)
    if op == 'align':
        return attempt(lambda: r.byte_align(arg))
    if op == 'read_bytes':
        return attempt(lambda: r.read_bytes(arg))
    if op == 'read_exactly':
        return attempt(lambda: r.read_exactly(arg))
    if op == 'read':
        return attempt(lambda: r.read(arg))
    if op == 'seek':
        return attempt(lambda: r.seek(arg))
    if op == 'remaining_bits':
        return show(r.remaining_bits)
    raise ValueError(op)


def structures(rng: random.Random):
    specs = ['B', 'H', 'I', 'Q', 'b', 'h', 'i', 'q', '<H', '>I', '!Q', '=h', '2B', 'BHI', '3s', 'x2xB', '?', 'f', 'd',
             'e', '>e', 'a', 'u', 'w', 'g', 'k', '2a', 'B:HB', ':IB', 'Ha', '4sB', 'c', '2c', 'p', '5p', 'L', 'l',
             '<2H3B', '>hH', ':B:BB', 'H:']
    rows = []
    for case in range(400):
        length = rng.choice([0, 1, 2, 3, 5, 8, 16, 31, 64])
        kind = rng.random()
        if kind < 0.3:
            data = bytes(rng.choice(b'\0\0\0AB\x80\xff') for _ in range(length))
        elif kind < 0.5:
            data = 'héllo wörld'.encode('utf-16le')[:length] + bytes(4)
        else:
            data = rng.randbytes(length)
        bigendian = rng.random() < 0.4
        r = StructReader(memoryview(data), bigendian=bigendian)
        steps = []
        for _ in range(rng.randint(1, 12)):
            op = rng.choice([
                'u8', 'i8', 'u16', 'i16', 'u32', 'i32', 'u64', 'i64', 'f32', 'f64', 'peek_u8', 'peek_u16', 'peek_u32',
                'peek_u64', 'peek_i32', 'read', 'read', 'read_exactly', 'peek', 'readif', 'seek', 'seekset', 'seekrel',
                'seekend', 'skip', 'eof', 'remaining', 'byte_align', 'read_integer', 'read_signed_integer',
                'read_c_string', 'read_w_string', 'read_terminated_array', 'read_length_prefixed', '7bit',
                'read_bit_field', 'read_bits', 'read_flags', 'read_guid', 'read_uuid', 'read_bool_byte', 'read_struct',
            ])
            arg = None
            if op == 'read':
                arg = rng.choice([None, 0, 1, 2, 3, 7, 100])
            elif op in ('read_exactly', 'peek'):
                arg = rng.choice([0, 1, 2, 3, 7, 100])
            elif op == 'readif':
                arg = bytes(rng.choice([data[r.tell():r.tell() + 2], b'AB', b''])).hex()
            elif op == 'seek':
                arg = [rng.randint(-5, 40), rng.choice([0, 1, 2])]
            elif op in ('seekset', 'seekrel', 'seekend'):
                arg = rng.randint(-10, 40)
            elif op == 'skip':
                arg = rng.randint(0, 6)
            elif op == 'byte_align':
                arg = rng.choice([1, 2, 4, 8])
            elif op in ('read_integer', 'read_signed_integer'):
                arg = rng.choice([0, 8, 16, 24, 32, 40, 48, 56, 64, 12, 1])
            elif op == 'read_terminated_array':
                arg = [rng.choice(['00', '0000', 'ff', '4142']), rng.choice([1, 2])]
            elif op == 'read_length_prefixed':
                arg = [rng.choice([8, 16, 32]), rng.choice([1, 2])]
            elif op == '7bit':
                arg = [rng.choice([0, 7, 14, 32]), rng.choice([None, True, False])]
            elif op == 'read_bit_field':
                arg = rng.choice([[4, 4], [1, 7], [3, 5, 8], [12, 4], [16, 8, 8], [1, 2, 5, 24]])
            elif op == 'read_bits':
                arg = rng.choice([8, 16, 24])
            elif op == 'read_flags':
                arg = [rng.choice([8, 16]), rng.random() < 0.5]
            elif op == 'read_bool_byte':
                arg = rng.random() < 0.5
            elif op == 'read_struct':
                arg = rng.choice(specs)
            result = reader_step(r, op, arg)
            steps.append({'op': op, 'arg': arg, 'result': result, 'tell': r.tell()})
        rows.append({'kind': 'reader', 'data': data.hex(), 'bigendian': bigendian, 'steps': steps})
    for case in range(300):
        data = rng.randbytes(rng.choice([0, 1, 2, 3, 5, 9, 17]))
        bigendian = rng.random() < 0.5
        r = StructReaderBits(memoryview(data), bigendian=bigendian)
        steps = []
        for _ in range(rng.randint(1, 14)):
            op = rng.choice(['bits', 'bits', 'bits', 'signed', 'peek_bits', 'bit', 'nibble', 'byte', 'align',
                             'read_bytes', 'read_exactly', 'read', 'seek', 'remaining_bits'])
            arg = None
            if op in ('bits', 'peek_bits'):
                arg = rng.choice([0, 1, 2, 3, 5, 7, 8, 9, 13, 16, 17, 24, 31, 32, 33, 47, 57, 64])
            elif op == 'signed':
                arg = rng.choice([1, 2, 3, 5, 7, 8, 9, 13, 16, 17, 24, 31, 32, 33, 47, 57, 64])
            elif op == 'align':
                arg = rng.choice([1, 2, 4])
            elif op in ('read_bytes', 'read_exactly'):
                arg = rng.choice([0, 1, 2, 3, 8])
            elif op == 'read':
                arg = rng.choice([None, 0, 1, 2])
            elif op == 'seek':
                arg = rng.randint(0, 6)
            result = bits_step(r, op, arg)
            steps.append({'op': op, 'arg': arg, 'result': result, 'tell': r.tell(), 'nbits': r.bits_in_buffer})
        rows.append({'kind': 'bits', 'data': data.hex(), 'bigendian': bigendian, 'steps': steps})
    return rows


def memory_files(rng: random.Random):
    rows = []
    for case in range(200):
        limit = rng.choice([0, 0, 4, 9, 20])
        m = MemoryFile(bytearray(), maxlen=limit)
        steps = []
        for _ in range(rng.randint(1, 12)):
            op = rng.choice(['write', 'write', 'write', 'write_byte', 'replay', 'replay', 'seek', 'truncate', 'read'])
            arg = None
            if op == 'write':
                arg = rng.randbytes(rng.choice([0, 1, 2, 3, 5, 11])).hex()
                result = attempt(lambda: m.write(bytes.fromhex(arg)))
            elif op == 'write_byte':
                arg = rng.randrange(256)
                result = attempt(lambda: m.write_byte(arg))
            elif op == 'replay':
                arg = [rng.randint(0, 6), rng.randint(0, 9)]
                result = attempt(lambda: m.replay(*arg))
            elif op == 'seek':
                arg = [rng.randint(-3, 12), rng.choice([0, 1, 2])]
                result = attempt(lambda: m.seek(*arg))
            elif op == 'truncate':
                arg = rng.choice([None, 0, 1, 3, 30])
                result = attempt(lambda: m.truncate(arg))
            else:
                arg = rng.choice([None, 0, 2])
                result = attempt(lambda: m.read(arg))
            steps.append({'op': op, 'arg': arg, 'result': result, 'tell': m.tell(), 'value': bytes(m.getvalue()).hex()})
        rows.append({'kind': 'memory', 'limit': limit, 'steps': steps})
    return rows


def inputs_of(unit: str) -> list[bytes]:
    seen = {}
    for folder in ('extra', 'act'):
        path = ROOT / 'vectors' / folder / F'{unit}.jsonl'
        if not path.exists():
            continue
        with open(path, encoding='utf8') as stream:
            for line in stream:
                text = json.loads(line)['input']
                data = bytes.fromhex(text[2:]) if text.startswith('h:') else text[2:].encode('ascii')
                seen[data] = None
    return list(seen)


def jsons(rng: random.Random):
    rows = []
    documents = inputs_of('xtjson') + [
        b'[1, 2.5, 1e-7, 1e22, 1e16, 1e15, 123456789012345680000.0, 0.1, -0.0, 5e-324, 1.7976931348623157e308]',
        b'["\\u0000\\u001f\\"\\\\\\/\\u007f\\u0080\\u00ff\\u2028\\ud83d\\ude00\\t\\n\\r\\b\\f"]',
        b'{"a": {"b": [1, [2, []], {}]}, "c": []}', b'[1,]', b'{"a":1}x', b"['a']", b' [1] ', b'"\\ud83d"', b'"\xff"',
        b'1', b'nul', b'[1 2]', b'{"a" 1}', b'"a\nb"', b'[01]', b'[1.]', b'[.5]', b'[+1]', b'[1e5]', b'[-]', b'"\\x"',
        b'tru', b'[1]\x00', b'[1E+2, 1e-2, -1.5E3]', b'{"a":{"a":1,"b":2,"a":3}}', b'[1]//c', b'[-Infinity]', b'[-NaN]',
        b'\xff\xfe[\x001\x00]\x00', b'[1e5, 1E400, -1e400, 1.0e2]', b'\t\r\n [1]\x0c', b'{"a":1,}', b'[1.5e]', b'"\t"',
        b'[18446744073709551615, 18446744073709551616, -18446744073709551615, -18446744073709551616]', b'{1:2}',
        b'"\\u12"', b'"\\ud83d\\u0041"', b'"\\udc00"', b'[0.1e1]', b'-', b'[-0.0, -0]', b'"abc', b'[[[[[[]]]]]]',
        b'{"k": [true, false, null]}', b'"\\uD83D\\uDE00"', b'{"\\u00e9": "\\u00e9"}', b'[1e-5, 1e-6, 0.00001234, 1e21]',
        '["é世"]'.encode('utf-16-le'), '["é世"]'.encode('utf-32'), b'[9007199254740993, 1.0]',
        b'{"a": [], "b": {}, "c": [{}], "d": [[]]}', b'[1.0, 10.0, 100.0, 1e3, 12345678.9, 0.5]', b'[2E0, 2e+0, 2e-0]',
    ]
    for document in documents:
        row = {'kind': 'document', 'input': document.hex(), 'pretty': None, 'minified': None}
        try:
            parsed = libjson.loads(document)
            row['pretty'] = bytes(libjson.dumps(parsed, pretty=True)).hex()
            row['minified'] = bytes(libjson.dumps(parsed, pretty=False)).hex()
        except Exception as error:
            row['error'] = type(error).__name__
        rows.append(row)
    floats = [0.0, -0.0, 1.0, 1e15, 1e16, 1e17, 1e-4, 1e-5, 1e-6, 1e-7, 123456.789, 5e-324, 1.7976931348623157e308,
              2.2250738585072014e-308, 0.1 + 0.2, 1 / 3, 1e21, 1e22, 1e23, 9007199254740992.0, 123456789012345680.0]
    for _ in range(3000):
        value = struct.unpack('>d', rng.randbytes(8))[0]
        if value == value and value not in (float('inf'), float('-inf')):
            floats.append(value)
    for _ in range(1500):
        floats.append(rng.choice([1, -1]) * rng.random() * 10 ** rng.randint(-30, 30))
        floats.append(float(rng.randint(0, 10 ** rng.randint(1, 22))))
        floats.append(round(rng.random() * 10 ** rng.randint(-8, 8), rng.randint(0, 6)))
    texts = [bytes(libjson.dumps(value, pretty=False)).decode('ascii') for value in floats]
    rows.append({'kind': 'floats', 'bits': [struct.pack('>d', value).hex() for value in floats], 'texts': texts})
    table = {'a': {'b': [1, 'x', [True, None]], 'c': 1.5}, 'd': list(range(17)), 'e': []}
    rows.append({
        'kind': 'flattened', 'input': json.dumps(table),
        'rows': [[key, json.dumps(value)] for key, value in libjson.flattened(table)]})
    return rows


def tree(node: libxml.XMLNode):
    source = node.source
    return {
        't': node.tag,
        'i': node.index,
        'a': [[key, value] for key, value in node.attributes.items()],
        'x': source.text,
        'l': source.tail,
        'n': node.content,
        'c': [tree(child) for child in node.children],
    }


def xmls():
    from refinery.units.sinks.ppxml import ppxml
    rows = []
    random_id = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
    for document in inputs_of('xtxml') + inputs_of('ppxml'):
        if len(document) > 3000:
            continue
        row = {'kind': 'xml', 'input': document.hex()}
        try:
            root = libxml.parse(document)
        except Exception as error:
            row['error'] = type(error).__name__
        else:
            row['tree'] = tree(root)
            stream = io.BytesIO()
            root.write(stream)
            row['write'] = stream.getvalue().hex()
            if random_id.search(json.dumps(row)):
                # A reference to an entity that is not declared becomes a random identifier.
                continue
        row['pretty'] = bytes(document | ppxml() | bytes).hex()
        row['pretty2x'] = bytes(document | ppxml(indent=2, header=True) | bytes).hex()
        if random_id.search(bytes.fromhex(row['pretty']).decode('latin1')):
            continue
        rows.append(row)
    return rows


def paths(rng: random.Random):
    from refinery.units.formats import PathPattern, number_repeated_names
    rows = []
    names = [
        'readme.txt', 'README.TXT', 'folder/readme.txt', 'folder/sub/Data.JSON', 'a', 'b', 'abc', 'a.b', 'a-b', 'a/b',
        'a]b', 'a[b', 'a^b', 'a!b', 'a&b', 'a|b', 'a~b', 'x.tar.gz', '', ' ', 'a\nb', 'weird (1) {x} +$.txt', '0', '9',
        'A', 'Z', 'aZ', 'a\\b', '-', 'a.3.b', 'Äpfel.txt', 'äpfel.txt', 'grüße', '世界.bin',
    ]
    wildcards = [
        '*', '**', '?', '??', 'a*', '*a', '*.txt', '*/*', 'a?b', '[a-c]', '[!a-c]', '[]]', '[!]]', 'a[]]b', '[a-]',
        '[-a]', '[z-a]', '[a-c-e]', '[&&]', '[a&&b]', '[~~]', '[||]', '[', 'a[', '[[]', '[^a]', '[!^a]', 'a[b', '[!]',
        '[]', '[a', 'readme.txt', 'README.txt', 'folder/*', '*.JSON', '*data*', 'weird (1) {x} +$.txt', 'weird*',
        'a.b', 'a\\b', '[0-9]', '[!0-9]', '[a-zA-Z]', '*[.]*', '?*?', 'a**b', '*a*b*', '[a-a]', '[b-a]c', '[a-b-]',
        '[--a]', '[+--]', '[\\]', '[a\\-z]', 'äpfel*', 'Ä*', '?pfel.txt', 'gr??e', '*界*', ' ', '',
    ]
    regexes = ['.*', 'a', '^a', 'a$', '[a-c]+', 'README', '(?i:readme)', R'\.txt$', 'a.b', R'\d', R'\w+/\w+', '(a|b)c?',
               'x{2}', '', '.', R'\S+\.tar\.gz', 'folder/.*n$']
    for regex, patterns in ((False, wildcards), (True, regexes)):
        for query in patterns:
            pattern = PathPattern(query, regex)
            checks = [
                ''.join('1' if pattern.check(name, fuzzy, ignorecase) else '0' for name in names)
                for fuzzy in (0, 1, 2) for ignorecase in (False, True)
            ]
            rows.append({'kind': 'pattern', 'query': query, 'regex': regex, 'names': names, 'checks': checks})
    for _ in range(200):
        pool = rng.choice([['a', 'b', 'a/1', 'a/2', 'a/1/1', 'c'], ['x', 'x.1', 'x.2', 'y'], ['', '/1', '1']])
        given = [rng.choice(pool) for _ in range(rng.randint(0, 8))]
        separator = rng.choice(['/', '.', ''])
        rows.append({'kind': 'numbering', 'names': given, 'separator': separator,
                     'numbered': number_repeated_names(given, separator)})
    return rows


def save(name: str, rows: list[dict]):
    CORE.mkdir(parents=True, exist_ok=True)
    with open(CORE / F'{name}.jsonl', 'w', encoding='utf8', newline='\n') as out:
        for row in rows:
            out.write(json.dumps(row))
            out.write('\n')
    print(F'{name}: {len(rows)} vectors')


def main():
    rng = random.Random(0x5EED)
    save('structures', structures(rng) + memory_files(rng))
    save('json', jsons(rng))
    save('xml', xmls())
    save('paths', paths(rng))


if __name__ == '__main__':
    main()
