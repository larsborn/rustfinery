"""
Builds the inputs for the conformance vectors of the extractor units and writes them as question
files for `ask.py`. The inputs are authentic: they are produced by the Python standard library
(json, gzip, tarfile, zipfile, plistlib, csv), by msgpack, and by the bsdtar that ships with
Windows; nothing is taken from the Python test data store. Only the inputs are chosen here, the
expected outputs always come from the reference implementation:

    oracle/.venv/Scripts/python.exe -I conformance/tools/extract_vectors.py temp/extract/questions
    for f in temp/extract/questions/*.jsonl; do
        oracle/.venv/Scripts/python.exe -I conformance/tools/ask.py $f
    done

usage: extract_vectors.py <output directory> [unit ...]
"""
from __future__ import annotations

import gzip
import io
import json
import struct
import subprocess
import sys
import tempfile

from pathlib import Path

MTIME = 1700000000
LIMIT = 0x10000


class Questions:
    def __init__(self, unit: str):
        self.unit = unit
        self.rows: list[dict] = []

    def ask(self, data: bytes, *argv: str, meta: dict | None = None):
        if len(data) > LIMIT:
            raise ValueError(F'input of {len(data)} bytes for {self.unit} is too large')
        row = {'unit': self.unit, 'argv': list(argv), 'input': 'h:' + data.hex()}
        if meta:
            row['meta'] = meta
        self.rows.append(row)

    def variants(self, data: bytes, *argvs: str):
        """
        Asks for the data with each of the given command lines; a command line is one string that
        is split at spaces.
        """
        for argv in argvs:
            self.ask(data, *argv.split())

    def damaged(self, data: bytes, *argv: str):
        """
        Asks for truncated and corrupted variants of the data.
        """
        n = len(data)
        for cut in sorted({0, 1, 2, 3, 4, 7, 8, n // 4, n // 2, n - n // 4, n - 9, n - 4, n - 1}):
            if 0 <= cut < n:
                self.ask(data[:cut], *argv)
        for position in sorted({0, 1, 3, n // 3, n // 2, n - n // 3, n - 5, n - 2}):
            if 0 <= position < n:
                flipped = bytearray(data)
                flipped[position] ^= 0x5A
                self.ask(bytes(flipped), *argv)
        self.ask(data + b'trailing garbage', *argv)
        self.ask(data + bytes(7), *argv)

    def save(self, folder: Path):
        with open(folder / F'{self.unit}.jsonl', 'w', encoding='utf8', newline='\n') as out:
            for row in self.rows:
                out.write(json.dumps(row, sort_keys=True))
                out.write('\n')
        print(F'{self.unit}: {len(self.rows)} questions')


PATH_OPTIONS = [
    '', '-l', '-d', '-j', '-r', '-e', '-z', '-zz', '-P name', '-P name -l', '-P name -d', '-P size',
]

GENERATORS = {}


def generator(function):
    GENERATORS[function.__name__] = function
    return function


def bsdtar(*arguments: str, files: dict[str, bytes]) -> bytes:
    """
    Creates an archive from the given files with the tar program of Windows, which is bsdtar.
    """
    with tempfile.TemporaryDirectory() as root:
        base = Path(root) / 'in'
        for name, content in files.items():
            path = base / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            import os
            os.utime(path, (MTIME, MTIME))
        out = Path(root) / 'archive'
        names = sorted({name.split('/')[0] for name in files})
        subprocess.run(
            ['C:/Windows/System32/tar.exe', *arguments, '-cf', str(out), '-C', str(base), *names], check=True)
        return out.read_bytes()


FILES = {
    'readme.txt': b'The quick brown fox jumps over the lazy dog.\n',
    'empty.bin': b'',
    'folder/zeros.bin': bytes(300),
    'folder/sub/Data.JSON': b'{"key": [1, 2, 3]}',
    'folder/sub/data.txt': b'second file\r\n' * 20,
}


@generator
def xtjson(q: Questions):
    doc = {
        's': 'text', 'n': 1, 'f': 1.5, 'b': True, 'z': None, 'a': [1, 'two', [3, 4], {'five': 5}], 'o': {},
        'e': [], 'nested': {'deep': {'deeper': {'value': 'x' * 20, 'Value': 'y'}}}, 'unicode': 'gr\u00fc\u00dfe \u4e16\u754c',
        'big': 2 ** 70, 'neg': -1e-7, 'dotted.key': {'a.b': 1}, '': 'empty key', 'path/with/slash': 0,
        'latin': '\u00e9\u00e8', 'exp': 1e22, 'small': 1e-5,
    }
    data = json.dumps(doc).encode('utf8')
    q.variants(data, *PATH_OPTIONS)
    q.variants(
        data, 's', 'S', 'nested', 'nested.*', 'nested.deep.deeper.value', 'nested.deep.deeper.Value', 'VALUE',
        'value', '*.deep', 'a.?', 'a.[0-1]', 'a.[!0]', 'deep', '-z deep', '-zz deep', '-e deep', '-r a\\.\\d',
        '-r ^a', '-r (', 's n f', 's s', '-x a* -x nested*', '-x s', 'a* -x a.3*', '-l -x *.*', 'nomatch',
        '-e nomatch', 'a.2 -l', '*key', 'dotted.key.a.b', 'big', 'neg', 'unicode', 'latin', 'o', 'e', 'z', 'b',
        'exp', 'small', '-r -x \\d', 'a*  -zz', '-j a.0', '[', 'a.[', '-l -r .{5}',
    )
    q.ask(data, '-j', meta={'path': {'s': 'root.item'}})
    q.ask(data, '-j', 's', meta={'path': {'b': 'h:' + b'some/dir'.hex()}})
    q.ask(data, '-j', '-P', 'name', 's', meta={'name': {'s': 'custom'}, 'path': {'s': 'unused'}})
    q.ask(data, '-d', 's', meta={'path': {'s': 'kept'}})
    q.ask(data, '-j', 's', meta={'path': {'s': '..'}})
    q.ask(data, '-j', 's', meta={'path': {'i': '7'}})
    for text in [
        b'[1, 2, [3, [4, [5]]]]', b'"just a string"', b'42', b'null', b'[]', b'{}', b'', b'{"a": 1,}', b'{"a": 1} x',
        b'{"a": {"a": {"a": 1}}, "A": 2}', b'{"a": 1, "a": 2, "b": 3}', b'[NaN, Infinity, -Infinity, 1e400]',
        b'\xef\xbb\xbf{"bom": true}', b'{"k": "\\ud83d\\ude00", "l": "\\ud800"}', b'{"a": [{"n": "x"}, {"n": "x"}]}',
        b'{"a.b": 1, "a": {"b": 2}}', b'{"x": 1, "X": 2, "y": {"Z": 3}}', b'{" ": 1, "..": 2, ".": 3, "...": 4}',
        b'  {"ws": 1}  \n', '{"k": "\u00ff\u0100"}'.encode('utf8'), '{"k": "caf\u00e9"}'.encode('latin1'),
        '{"k": 1}'.encode('utf-16'), b'{"f": [1.0, 0.1, 1e16, 1e-6, 123456789.125, -0.0, 1E5, 5e-324]}',
        b'{"a": {"b": {"c": {}}}}', b'[[], [[]], {}]', b'{"a": "x", "a/1": "y"}',
    ]:
        q.variants(text, '', '-l')
    q.ask(b'{"a": 1, "A": 2, "b": {"C": 3}}', 'a')
    q.ask(b'{"a": 1, "A": 2, "b": {"C": 3}}', 'b.c')
    q.ask(b'{"a": 1, "A": 2, "b": {"C": 3}}', '-z', 'c')
    q.ask(b'{"Key": 1}', 'key')
    q.ask(b'{"Key": 1}', '-z', 'key')
    q.ask(b'{"Key": 1}', '-zz', 'key')
    q.ask(b'{"Key": 1}', '-e', 'KEY')
    q.ask('{"\u00c4pfel": 1}'.encode('utf8'), '\u00e4pfel')
    q.ask(b'{"a": {"x": 1}, "a": {"y": 2}}', '-l')
    q.ask(b'{"n": [{"a": 1}, {"a": 2}]}', 'n.?.a')
    q.ask(b'{"k": 1}', 'x' * 0x1000)
    q.ask(b'{"k": 1}', '-x', 'x' * 0x1000)


@generator
def msgpack(q: Questions):
    import msgpack as mp
    samples = [
        {'a': 1, 'b': [1, 2, 3], 'c': {'d': None, 'e': True, 'f': 1.5}},
        [1, -1, 127, 128, 255, 256, 65535, 65536, 2 ** 32, 2 ** 63, 2 ** 64 - 1, -32, -33, -128, -129, -2 ** 15 - 1, -2 ** 63],
        'text \u00e4\u4e16', 5, None, True, [], {}, 1e-7, [1e22, 1e-5, 0.1, float('inf'), float('nan')],
        'x' * 40, 'y' * 300, list(range(20)), {str(k): k for k in range(20)}, [[[[[]]]]],
        {'bytes key': 1},
    ]
    for sample in samples:
        packed = mp.packb(sample)
        q.ask(packed)
        q.ask(json.dumps(sample).encode('utf8'), '-R')
    q.ask(mp.packb(1) + mp.packb('two'))
    q.ask(mp.packb(1) + mp.packb('two') + mp.packb([3]))
    q.ask(mp.packb(1) + mp.packb('two') + mp.packb([3]), '-L')
    q.ask(mp.packb({'a': 1}) + b'\xc1')
    q.ask(mp.packb(b'binary'))
    q.ask(mp.packb([1, b'binary']))
    q.ask(mp.packb({b'key': 1}, use_bin_type=True))
    q.ask(mp.packb({b'key': 1, 'key': 2}, use_bin_type=True))
    q.ask(mp.packb({1: 2}))
    q.ask(mp.packb(mp.ExtType(5, b'ext')))
    q.ask(mp.packb(mp.Timestamp(1700000000, 5)))
    q.ask(mp.packb(1.5, use_single_float=True))
    q.ask(b'\x82\xa1a\x01\xa1a\x02')
    q.ask(b'\xa2\xff\xfe')
    q.ask(b'')
    q.damaged(mp.packb(samples[0]))
    for text in [b'1, 2, 3', b'{"a": 1} {"b": 2}', b'', b'"s"', b'nope', b'[18446744073709551616]', b'[-9223372036854775809]',
                 b'[1.0, 1, -0.0]', b'{"a": {"b": [null, true, false]}}', b'"' + b'z' * 40000 + b'"']:
        q.ask(text, '-R')


@generator
def cbor(q: Questions):
    # The examples of RFC 8949, appendix A.
    rfc = '''
        00 01 0a 17 1818 1819 1864 1903e8 1a000f4240 1b000000e8d4a51000 1bffffffffffffffff c249010000000000000000
        3bffffffffffffffff c349010000000000000000 20 29 3863 3903e7 f90000 f98000 f93c00 fb3ff199999999999a f93e00
        f97bff fa47c35000 fa7f7fffff fb7e37e43c8800759c f90001 f90400 f9c400 fbc010666666666666 f97c00 f97e00 f9fc00
        fa7f800000 fa7fc00000 faff800000 fb7ff0000000000000 fb7ff8000000000000 fbfff0000000000000 f4 f5 f6 f7 f0 f818
        f8ff c074323031332d30332d32315432303a30343a30305a c11a514b67b0 c1fb41d452d9ec200000 d74401020304 d818456449455446
        d82076687474703a2f2f7777772e6578616d706c652e636f6d 40 4401020304 60 6161 6449455446 62225c 62c3bc 63e6b0b4
        64f0908591 80 83010203 8301820203820405 98190102030405060708090a0b0c0d0e0f101112131415161718181819 a0 a201020304
        a26161016162820203 826161a161626163 a56161614161626142616361436164614461656145 5f42010243030405ff
        7f657374726561646d696e67ff 9fff 9f018202039f0405ffff 9f01820203820405ff 83018202039f0405ff 83019f0203ff820405
        9f0102030405060708090a0b0c0d0e0f101112131415161718181819ff bf61610161629f0203ffff 826161bf61626163ff
        bf6346756ef563416d7421ff
    '''.split()
    for example in rfc:
        q.ask(bytes.fromhex(example))
    table = bytes.fromhex('a26161016162820203')
    binary = bytes.fromhex('a3616143010203626262' + '4161' + '4142' + '8241ff40')
    q.variants(binary, '', '-a', '-e hex', '-e b64', '-d sha256', '-d md5', '-e nosuch', '-a -e hex', '-e hex -d md5')
    q.damaged(table)
    for odd in [
        'a2010203 04', 'a201020102', 'a2f501 0102', 'a2 fb3ff0000000000000 01 01 02', 'a1 8101 02', 'a1 a0 02', 'ff',
        '81ff', 'a1ff01', 'a101ff', '5f6161ff', '7f4161ff', '7ff97e00ff', '1c', '5c', 'fc', '9f', 'bf01', 'c2 6161',
        'c3 40', 'c2 40', 'a1 4161 4162', 'a2 6161 01 4161 02', 'a2 01 02 6131 03',
        '62ff00', 'a1 f6 01', 'a1 f97e00 01', 'd9d9f7 01', '3b7fffffffffffffff', '00 01',
        '81' * 300 + '00', '81' * 1200 + '00',
    ]:
        q.ask(bytes.fromhex(odd.replace(' ', '')))


@generator
def xtgz(q: Questions):
    def member(content: bytes, name: str = '', mtime: int = MTIME, **kw) -> bytes:
        stream = io.BytesIO()
        with gzip.GzipFile(filename=name, mode='wb', fileobj=stream, mtime=mtime, **kw) as out:
            out.write(content)
        return stream.getvalue()
    text = b'The quick brown fox jumps over the lazy dog. ' * 4
    named = member(text, 'fox.txt')
    q.variants(named, *PATH_OPTIONS, 'fox.txt', '*.txt', 'nomatch', '-D when', '-D when -l', '-p pw')
    q.ask(named, '-j', meta={'path': {'s': 'dir/archive.gz'}})
    plain = member(text)
    for meta in [
        {'s': 'archive.txt.gz'}, {'s': 'dir\\archive.TGZ'}, {'s': 'archive.gz'}, {'s': 'archive'}, {'s': '.gz'},
        {'s': 'a.b/c.d.gz'}, {'s': 'x/./y//z.tgz'}, {'b': 'h:' + b'bytes.gz'.hex()}, {'i': '5'}, {'s': 'archive.gz.'},
        {'s': 'archive.zip'}, {'s': '/abs/file.gz'},
    ]:
        q.ask(plain, meta={'path': meta})
    q.ask(plain, '-P', 'name', meta={'name': {'s': 'custom.gz'}, 'path': {'s': 'other.gz'}})
    q.ask(plain, '-j', meta={'path': {'s': 'dir/archive.gz'}})
    q.ask(member(text, 'zero.txt', mtime=0))
    q.ask(member(b'', 'empty'))
    q.ask(member(text, 'dir/in/name.txt'))
    q.ask(member(text, 'a') + member(b'second member', 'b'))
    q.ask(named + bytes(16))
    q.ask(named + b'garbage')
    q.ask(named + bytes(3) + member(b'third', 'c'))
    q.ask(bsdtar('-z', files={'one.txt': b'tar content'}))
    with_extra = bytearray(member(text, 'extra.txt'))
    with_extra[3] |= 4
    with_extra[10:10] = struct.pack('<H', 5) + b'EXTRA'
    q.ask(bytes(with_extra))
    comment = bytearray(member(text, 'c.txt'))
    comment[3] |= 16
    at = comment.index(b'c.txt\0') + 6
    comment[at:at] = b'a comment\0'
    q.ask(bytes(comment))
    q.damaged(named)


@generator
def xtcpio(q: Questions):
    archive = bsdtar('--format=newc', files=FILES)
    q.variants(archive, *PATH_OPTIONS, '*.txt', 'folder/*', 'zeros.bin', '-D when', 'DATA.json', 'data.json', '-l *sub*')
    q.ask(archive, '-j', meta={'path': {'s': 'initrd.cpio'}})
    q.damaged(archive, '-l')
    q.ask(bsdtar('--format=newc', files={'single.txt': b'x'}))
    q.ask(bsdtar('--format=odc', files={'single.txt': b'x'}))
    q.ask(bsdtar('--format=cpio', files={'single.txt': b'x'}))


@generator
def xtmagtape(q: Questions):
    def record(*chunks: bytes) -> bytes:
        out = bytearray()
        for chunk in chunks:
            head = struct.pack('<I', len(chunk))
            out += head + chunk + (b'\0' if len(chunk) % 2 else b'') + head
        return bytes(out + bytes(4))
    tape = record(b'first chunk ', b'second') + record(b'file two') + record(b'odd') + bytes(4)
    q.ask(tape)
    q.ask(record(b'only') + bytes(4))
    q.ask(record(b'only'))
    q.ask(record(b'a') + record(b'b'))
    q.ask(b'')
    q.ask(bytes(8))
    q.ask(bytes(3))
    marked = bytearray(record(b'marked!!') + bytes(4))
    marked[3] = 0x80
    marked[15] = 0x80
    q.ask(bytes(marked))
    odd = bytearray(record(b'odd'))
    odd[7] = 0x55
    q.ask(bytes(odd))
    q.damaged(tape)


@generator
def xtxml(q: Questions):
    import plistlib
    import xml.dom.minidom
    import xml.etree.ElementTree as et

    root = et.Element('catalog', {'xmlns:x': 'urn:example', 'version': '1.0'})
    for k, (name, title) in enumerate([('alpha', 'First Book'), ('beta', 'Second: Book'), ('gamma', 'Third/Book')]):
        book = et.SubElement(root, 'book', {'id': F'bk{k:03d}', 'name': name, 'lang': 'en'})
        et.SubElement(book, 'title').text = title
        et.SubElement(book, 'x:price', {'currency': 'EUR'}).text = str(10 + k)
        notes = et.SubElement(book, 'notes')
        for line in ('one', 'two & three', '<four>'):
            et.SubElement(notes, 'note').text = line
    et.SubElement(root, 'empty')
    et.SubElement(root, 'mixed').text = 'text before '
    root[-1].append(et.Element('b'))
    root[-1][0].text = 'bold'
    root[-1][0].tail = ' text after €'
    plain = et.tostring(root)
    declared = et.tostring(root, encoding='utf-8', xml_declaration=True)
    pretty = xml.dom.minidom.parseString(plain).toprettyxml(indent='  ').encode('utf8')
    q.variants(plain, *PATH_OPTIONS)
    q.variants(
        plain, 'catalog', 'catalog/*', 'catalog/alpha', 'alpha', 'title', '*/title', '-z title', 'catalog/*/title',
        'mixed', 'mixed/b', 'empty', 'notes', 'note', '*.note', '-l note', '-r \\d\\.note', 'BOOK', 'catalog/Alpha',
        '-f {name}', '-f {name} -l', '-f {tag} -l', '-f {0} -l', '-f {0}.{lang} -l', '-f {id}/{name} -l',
        '-f {nope} -l', '-f {} -l', '-f x -l', '-f {currency} -l', '-l -x *title*', '-j catalog/empty',
    )
    q.variants(declared, '', '-l')
    q.variants(pretty, '', '-l', 'catalog/alpha/notes')
    q.ask(plain, '-j', '-l', meta={'path': {'s': 'file.xml'}})
    q.ask(plain, '-f', '{name}{extra}', '-l', meta={'extra': {'s': '!'}})
    q.ask(plain, '-f', '{name}', '-l', meta={'name': {'s': 'frommeta'}})
    listing = plistlib.dumps({'a': [1, 2.5, True, 'x'], 'b': {'c': b'bytes', 'd': 'e'}})
    q.variants(listing, '', '-l')
    latin = et.tostring(root, encoding='iso-8859-1', xml_declaration=True)
    q.variants(latin, '-l', 'mixed')
    q.variants(et.tostring(root, encoding='utf-16', xml_declaration=True), '-l', 'mixed')
    q.damaged(plain, '-l')
    documents = [
        b'<a>x&nbsp;y<b k="1&nbsp;2">t</b>tail<c/></a>', b'<a><b><c>1</c></b>tail</a>', b'<a><b><c>1</c></b>  </a>',
        b'<r><i name="one two">1</i><i name="x:y">2</i></r>', b'<r><i id="ab" name="one">1</i><i id="cd" name="two">2</i></r>',
        b'<r><i size="12">1</i><i size="34">2</i></r>', b'<r><i a-b="12" path="p">1</i></r>', b'<r><i id="ab">1</i></r>',
        b'<?xml version="1.0" encoding="latin1"?><r>caf\xc3\xa9</r>', b'<?xml version="1.0" encoding="latin1"?><r>caf\xe9</r>',
        b'<?xml version="1.0" encoding="utf-8"?><r>caf\xe9</r>', b'<?xml version="1.0" encoding="windows-1252"?><r>\x80</r>',
        b'<?xml version="1.0" encoding="ascii"?><r>caf\xc3\xa9</r>', b'<?xml version="1.0" encoding=\'latin1\'?><r>caf\xe9</r>',
        b'<r xmlns:n="u"><n:i>1</n:i><n:i>2</n:i></r>', b'<!DOCTYPE r [<!ENTITY e "v">]><r>&e;</r>',
        b'<!DOCTYPE r SYSTEM "r.dtd"><r>1</r>', b'<!DOCTYPE r [<!ELEMENT r ANY>]><r>1</r>', b'<r>\xe2\x82\xac<i>1</i></r>',
        b'<r><![CDATA[<raw> & data]]><i/></r>', b'<r><!-- comment --><i>1</i><?pi data?></r>', b'  \n<r>padded</r>\n\n',
        b'\xef\xbb\xbf<r>bom</r>', b'<r>&#65;&#x42;&amp;&lt;&gt;&quot;&apos;</r>', b'<r a="&#10;x&#9;y\nz" b=\'q"q\'>1<i/></r>',
        b'<r><i>1</i><i>2</i><j>3</j><i>4</i></r>', b'<r><i/><i/><i/></r>', b'<r><a k="same"/><a k="same"/></r>',
        b'<r><a k="x1"/><a k="x2"/><b k="x3"/></r>', b'<r><a k="x1" longer="y1"/><a k="x2" longer="y2"/></r>',
        b'<r><a k="a b" kk="ab"/><a k="c d" kk="cd"/></r>', b'<r><a k="x"/><a k="yy"/></r>', b'<r><a k="[1]"/><a k="[2]"/></r>',
        b'<r><a k="a.b"/><a k="a . c"/></r>', b'<r><a k="p/q"/><a k="p\\r"/></r>', b'<r><a k="' + b'z' * 70 + b'1"/><a k="zz"/></r>',
        b'<r>text<i>1</i>tail<i>2</i>end</r>', b'<r>\r\nline\rtwo<i/>\r\n</r>', b'<r>&#13;<i/></r>', b'<R><I>upper</I></R>',
        b'<a.b><c-d>1</c-d><e_f>2</e_f></a.b>', b'<r><x y="1">t</x></r>', b'<r>' + b'<n>' * 30 + b'deep' + b'</n>' * 30 + b'</r>',
        b'', b'   ', b'plain text', b'<r>', b'<r></s>', b'<r/><s/>', b'<r a=1/>', b'<r a="1" a="2"/>', b'x<r/>', b'<r/>x',
        b'<r>&#0;</r>', b'<r>&unterminated</r>', b'<r><i></r></i>', b'<?xml version="1.0"?>', b'<r>]]></r>', b'<r>\x01</r>',
        b'<r a="<"/>', b'<r><!-- a -- b --></r>', b' <?xml version="1.0"?><r/>', b'<r><?xml version="1.0"?></r>', b'<1r/>',
        b'<r/><!-- after -->', b'<r/>\n<?pi?>\n', b'<?xml version="1.0" encoding="nonsense"?><r/>', b'<r a = "1"   b="2" />',
        b'<r a="1"b="2"/>', b'<r>&amp</r>', b'<r>&#xZZ;</r>', b'<r>a&unknown;b</r>', b'<r>\xff</r>',
        b'<r>' + b'<n>' * 495 + b'</n>' * 495 + b'</r>', b'<r>' + b'<n>' * 496 + b'</n>' * 496 + b'</r>',
    ]
    for document in documents:
        q.variants(document, '', '-l')
    for document in documents[:8]:
        q.variants(document, '-f {id} -l', '-f {tag} -l', '-f {0}-{name} -l')


@generator
def xtasar(q: Questions):
    def asar(directory: dict | bytes, body: bytes) -> bytes:
        text = directory if isinstance(directory, bytes) else json.dumps(directory, separators=(',', ':')).encode()
        padded = text + bytes(-len(text) % 4)
        return struct.pack('<IIII', 4, len(padded) + 8, len(padded) + 4, len(text)) + padded + body
    body = b'console.log(1);\n{"name":"app"}PNGDATA-binary\x00\x01'
    directory = {'files': {
        'main.js': {'size': 16, 'offset': '0'},
        'package.json': {'size': 14, 'offset': '16'},
        'assets': {'files': {'icon.png': {'size': 16, 'offset': '30', 'executable': True}, 'empty': {'files': {}}}},
        'link': {'link': 'main.js'},
    }}
    archive = asar(directory, body)
    q.variants(archive, *PATH_OPTIONS, '*.js', 'assets/*', 'icon.png', 'MAIN.JS', '-D when')
    q.ask(archive, '-j', meta={'path': {'s': 'app.asar'}})
    q.damaged(archive, '-l')
    for odd in [
        {'files': {'a': {'size': '3', 'offset': 0}}}, {'files': {'a': {'size': 3.9, 'offset': 1.2}}},
        {'files': {'a': {'size': None, 'offset': '0'}}}, {'files': {'a': {'size': 'x', 'offset': '0'}}},
        {'files': {'a': {'size': 3, 'offset': -5}}}, {'files': {'a': {'size': 1000, 'offset': '2'}}},
        {'files': {'a': {'size': -2, 'offset': '5'}}}, {'files': {'a': {'size': 3, 'offset': [1]}}},
        {'files': {'a': 5}}, {'files': [1, 2]}, {'size': 3, 'offset': '0', 'files': {'a': {'size': 3, 'offset': '0'}}},
        {'files': {'a': {'size': True, 'offset': ' 1_0 '}}}, {'files': {'a': {'size': 3}}}, {},
        {'files': {'a/b': {'size': 3, 'offset': '0'}, 'a': {'files': {'b': {'size': 2, 'offset': '3'}}}}},
        {'files': {'d': {'files': {'x': {'size': 1, 'offset': '0'}}, 'size': 4, 'offset': '1'}}},
    ]:
        q.ask(asar(odd, body), '-l')
        q.ask(asar(odd, body))
    q.ask(asar(b'[1, 2]', body))
    q.ask(asar(b'{"files": {"a": {"size": 3, "offset": "0"', body))
    q.ask(asar(b'no brace at all', body))
    q.ask(struct.pack('<IIII', 4, 4, 0, 0) + b'{"files":{"a":{"size":1,"offset":"0"}}}x')
    q.ask(struct.pack('<IIII', 5, 40, 0, 0) + b'{"files":{}}')


@generator
def xt(q: Questions):
    import sqlite3
    import tarfile
    import zipfile

    def zipped(**kw) -> bytes:
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w', **kw) as archive:
            for name, content in FILES.items():
                info = zipfile.ZipInfo(name, (2023, 11, 14, 22, 13, 20))
                info.compress_type = kw.get('compression', zipfile.ZIP_STORED)
                archive.writestr(info, content)
        return stream.getvalue()

    def tarred(mode: str) -> bytes:
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode=mode) as archive:
            for name, content in FILES.items():
                info = tarfile.TarInfo(name)
                info.size = len(content)
                info.mtime = MTIME
                archive.addfile(info, io.BytesIO(content))
        return stream.getvalue()

    stream = io.BytesIO()
    with gzip.GzipFile(filename='inner.txt', mode='wb', fileobj=stream, mtime=MTIME) as out:
        out.write(b'gzip content')
    gz = stream.getvalue()
    document = json.dumps({'a': {'b': [1, 2]}, 'c': 'text'}).encode()
    markup = b'<?xml version="1.0"?><root><item name="one">1</item><item name="two">2</item></root>'
    page = b'<!DOCTYPE html><html><head><title>T</title></head><body><p>one</p><script>var x = 1;</script></body></html>'
    with tempfile.TemporaryDirectory() as root:
        path = Path(root) / 'db.sqlite'
        with sqlite3.connect(path) as db:
            db.execute('create table t (a, b)')
            db.execute('insert into t values (1, 2)')
        db.close()
        database = path.read_bytes()
    samples = {
        'zip': zipped(), 'zip-deflate': zipped(compression=zipfile.ZIP_DEFLATED), 'tar': tarred('w'),
        'tar.gz': tarred('w:gz'), 'gz': gz, 'cpio': bsdtar('--format=newc', files=FILES), 'json': document,
        'xml': markup, 'html': page, 'sqlite': database, 'text': b'just some text without any structure\n',
        'empty': b'', 'binary': bytes(range(256)), 'json-list': b'[1, 2, 3]', 'json-scalar': b'42',
        'rtf': b'{\\rtf1\\ansi hello}', 'pdf': b'%PDF-1.4\n%%EOF', 'mz': b'MZ' + bytes(200),
        'zip-prefixed': b'#!/bin/sh\nexit\n' + zipped(), 'xml-fragment': b'<a><b>1</b><b>2</b></a>',
        'two-zips': zipped() + zipped(), 'gz-of-json': gzip.compress(document, mtime=MTIME),
    }
    for data in samples.values():
        q.variants(data, '', '-l')
    for name in ('zip', 'gz', 'cpio', 'json', 'xml', 'html'):
        q.variants(samples[name], '*.txt', '-l *b*', '-j', '-d', '-r .*', '-P name', '-D when', '-p secret', 'nomatch', '-L')
    q.ask(samples['gz'], meta={'path': {'s': 'archive.tar.gz'}})
    q.ask(samples['json'], '-j', meta={'path': {'s': 'dir/doc.json'}})
    q.ask(samples['zip'], '-j', meta={'path': {'s': 'dir/archive.zip'}})
    q.damaged(samples['zip'], '-l')
    q.damaged(samples['gz'], '-l')
    q.damaged(samples['json'], '-l')


def main():
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    for name in sys.argv[2:] or GENERATORS:
        q = Questions(name)
        GENERATORS[name](q)
        q.save(folder)


if __name__ == '__main__':
    main()
