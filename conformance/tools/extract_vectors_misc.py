"""
Builds the inputs for the conformance vectors of the units csv, plist and hexload and writes them
as question files for `ask.py`. The inputs are authentic: they are produced by the Python standard
library (csv, plistlib, json) and by the hex dump tools of this machine (xxd and od of Git Bash,
Format-Hex of PowerShell, certutil); nothing is taken from the Python test data store. Only the
inputs are chosen here, the expected outputs always come from the reference implementation:

    oracle/.venv/Scripts/python.exe -I conformance/tools/extract_vectors_misc.py temp/extract-misc/questions
    for f in temp/extract-misc/questions/*.jsonl; do
        oracle/.venv/Scripts/python.exe -I conformance/tools/ask.py $f
    done

usage: extract_vectors_misc.py <output directory> [unit ...]
"""
from __future__ import annotations

import csv as csvlib
import datetime
import io
import json
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile

from pathlib import Path

LIMIT = 0x10000
BS = bytes([0x5C])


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


GENERATORS = {}


def generator(function):
    GENERATORS[function.__name__] = function
    return function


def table(rows, **dialect) -> bytes:
    """
    Writes rows with the csv module of the standard library.
    """
    out = io.StringIO(newline='')
    writer = csvlib.writer(out, **dialect)
    for row in rows:
        writer.writerow(row)
    return out.getvalue().encode('utf8')


DATES = [
    '2024-01-02 10:11:12', '2024-01-02T10:11:12', '2024-01-02 10:11', '2024-01-02T10:11:12.123456',
    '2024-01-02 10:11:12.5', '2024-01-02T10:11:12Z', '2024-01-02T10:11:12+02:00', '2024-01-02 10:11:12 UTC',
    '20240102T101112', '20240102T1011', '20240102T101112Z', '20240102T1011+02:00', '2024-01-02T10+02:00',
    '20240102T10-0530', '20240102T1011-05:30', '20240102T101112.5', '20240102T101112,25', '20240102T10:11:12',
    '2024-W01-1T10:00:00', '2024-W01T10:00:00', '2024W011T10:00:00', '2024W01T10:00:00', '2024-W53-1T10:00:00',
    '2020-W53-7T10:00:00', '2020-W54-1T10:00:00', '2024-W01-0T10:00:00', '2024-W01-8T10:00:00', '2024-W00-1T10:00:00',
    '9999-W52-7T10:00:00', '0001-W01-1T10:00:00', '2024-W01-1 10:00', '2024-W01-0000:00:00', '2024-W01-12 00:00',
    '2024W0110T10:00:00', '2024W01123456T0000', '2024W01 10:00:00.5', '2024W011010 00:00',
    '2024-01-02x10:11:12', '2024-01-02_10:11:12', '2024-01-02-10:11:12', '2024-01-02110:11:12',
    '2024-01-02 10:11:12', '2024-01-02  10:11:12', ' 2024-01-02 10:11:1', '2024-01-02 10 11 12',
    '2024-01-02T24:00:00', '2024-01-02T23:59:60', '2024-01-02T23:60:00', '2024-02-30T10:00:00', '2024-02-29T10:00:00',
    '2023-02-29T10:00:00', '2024-13-01T10:00:00', '2024-00-10T10:00:00', '2024-01-00T10:00:00', '0000-01-01T00:00:00',
    '0001-01-01T00:00:00', '9999-12-31T23:59:59', '2024-001T10:00:00', '2024001T10:00:00x', '2024-01-02T10:11:1',
    '2024-01-02T10:1', '2024-01-02T1011', '2024-01-02T101112', '2024-01-02T10:1112', '2024-01-02T1011:12',
    '2024-01-02T10:11:', '2024-01-02T10:', '2024-01-02T10:+02', '2024-01-02T10:11:12:5', '2024-01-02T10:11:12.',
    '2024-01-02T10:11:12,', '2024-01-02T10.5+01', '2024-01-02T10+01:30', '2024-01-02T10-23:59', '2024-01-02T10+24:00',
    '2024-01-02T10+99:00', '2024-01-02T10+00:00', '2024-01-02T10-00:00', '2024-01-02T10+0000', '2024-01-02T10Z0000',
    '2024-01-02T10:11Z', '2024-01-02T10:11z', '2024-01-02T10:11ZZ', '2024-01-02T10+', '2024-01-02T10+1',
    '2024-01-02T10+01:', '2024-01-02T10+01.5', '20240102T10+01:02:03', '20240102T10+0102030', '20240102T+01:00:00',
    '20240102T10+00:00:01', '20240102T10-00:00:01', '20240102T10+00:00.5', '20240102T1+01:00:00',
    '20240102 101112.123456', '20240102 101112.1234567', '20240102 10.123456789', '2024010210:11:12', '202401021011121',
    '2024-01-02\u00e910:11:12', '2024-01-02\u4e1610:11:12', '2024-01-02\U0001f60010:11:12', '\u00e9024-01-02 10:11:12',
    '2024-01-02 10:11:\u0661\u0662', '2024-1-2 10:11:12ab', '24-01-02 10:11:12 x', '2024/01/02 10:11:12',
    '02.01.2024 10:11:12', '2024-01-02 10:11:12 trailing', '2024-01-02 10:11:12 +0200', '2024-01-02 10:11:12 extra more',
    '2024-01-02T10:11:12+02:00:30', '1234567890123456', '12345678901234567890', 'abcdefghijklmnopqrst',
    '2024-01-02T10:11:12x', '2024-01-02 10:11:12Z', '2024-01-02 10:11:12-', '2024-01-0210:11:12', '2024-01-02TT10:11:1',
    '2024-01-02 10:11:12 12', '2024W01-1T10:00:00', '2024-W011T10:00:00', '2024-W01-1-10:00:00', '2024-W01-110:00:00',
]


@generator
def csv(q: Questions):
    people = [
        ['Name', 'Role', 'Age', 'Joined'],
        ['Alice', 'Director', '51', '2019-03-04 08:30:00'],
        ['Henry', 'Manager, deputy', '047', '2020-11-30T17:45:10'],
        ['Sally', 'Programmer "senior"', '33', ''],
        ['Morty', 'multi\nline\r\nrole', '0', '2021-02-29 00:00:00'],
    ]
    data = table(people)
    q.variants(data, '', '-p', '-q " -d ,', "-q '", '-d ;', '-d , -p', '-q x', '-d a', '-q "" -d ,,', '-q ab', '-d ab',
               '-q , -d ,', '-q s:', '-d s:', '-q h:20', '-d h:20', '-q h:0a', '-d h:0a', '-q h:0d', '-d h:0d', '-q h:00',
               '-d h:00', '-q h:c3a9', '-d h:c3a9', '-q h:ff', '-d h:ff', '-d h:09', '-q h:e4b896 -d h:f09f9880')
    for dialect in [
        dict(delimiter=';'), dict(delimiter='\t'), dict(quotechar="'"), dict(delimiter='|', quotechar='^'),
        dict(quoting=csvlib.QUOTE_ALL), dict(quoting=csvlib.QUOTE_NONNUMERIC), dict(lineterminator='\n'),
        dict(lineterminator='\r'), dict(quoting=csvlib.QUOTE_NONE, escapechar='\\'), dict(doublequote=False, escapechar='\\'),
        dict(delimiter=' '), dict(delimiter='\u00e9', quotechar='\u4e16'), dict(quoting=csvlib.QUOTE_ALL, lineterminator='\n'),
    ]:
        encoded = table(people, **dialect)
        argv = []
        if 'delimiter' in dialect:
            argv += ['-d', 'h:' + dialect['delimiter'].encode('utf8').hex()]
        if 'quotechar' in dialect:
            argv += ['-q', 'h:' + dialect['quotechar'].encode('utf8').hex()]
        q.ask(encoded, *argv)
        q.ask(encoded)
    q.ask(table([['k', 'date']] + [[str(k), date] for k, date in enumerate(DATES)]))
    q.ask(table([['k', 'date']] + [[str(k), date] for k, date in enumerate(DATES)]), '-p')
    for date in DATES:
        q.ask(table([['d'], [date]]))
    numbers = [
        '0', '1', '00', '01', '10', '-1', '+1', '1.5', '1e5', ' 1', '1 ', '1_000', '123456789012345678901234567890',
        '18446744073709551615', '18446744073709551616', '9223372036854775808', '\u0661\u0662\u0663', '\u00b2', '1\u00b2',
        '\u0660\u0661', '\uff11\uff12', '\u2460', '\u00bd', '\U0001d7ce\U0001d7cf', '\u0967\u0968', '12\u0663', '\u0e51',
        '\u3007', '\u4e00', '\u2070', '\u2081', '\U0001f101', '\u1369', '9' * 4300, '9' * 4301, '9' * 20, '', 'x', '0x10',
        '१२३', '٠', '1٠',
    ]
    q.ask(table([['n', 'value']] + [[str(k), number] for k, number in enumerate(numbers) if len(number) < 100
                 and number not in ('\u00b2', '1\u00b2', '\u2460', '\u2070', '\u2081', '\U0001f101', '\u1369')]))
    for number in numbers:
        q.ask(table([['n'], [number]]))
    ragged = [['a', 'b', 'c'], ['1'], ['1', '2'], ['1', '2', '3'], ['1', '2', '3', '4'], [], ['', '', '']]
    q.variants(table(ragged), '', '-p')
    q.ask(table([['a', 'b', 'a', 'b', 'c'], ['1', '2', '3', '4', '5'], ['x', 'y']]))
    q.ask(table([['', '', 'x'], ['1', '2', '3']]))
    q.ask(table([[], ['1', '2', '3']]))
    q.ask(table([['gr\u00fc\u00dfe', '\u4e16\u754c', '\U0001f600'], ['\u00e4', '\u00f6', '\u00fc'], ['\ufeff', '\u2028', '\x85']]))
    q.ask('\ufeffa,b\r\n1,2\r\n'.encode('utf8'))
    q.ask('a,b\r\n1,2\r\n'.encode('utf-16'))
    q.ask('a,b\r\ncaf\u00e9,2\r\n'.encode('latin1'))
    for text in [
        b'', b'\n', b'\r', b'\r\n', b'\n\n', b' ', b' \n', b'a', b'a\n', b'a,b', b'a,b\n', b'a,b\n1,2', b'a,b\n1,2\n',
        b'a,b\r1,2\r', b'a,b\r\n1,2\r\n', b'a,b\n\r1,2', b'a,b\r\r\n1,2', b'a,b\n\n1,2\n\n', b'a,b\n\n\n', b'a,b\n,\n',
        b'a,b\n1,2\n\n3,4', b'a,b\n 1, 2\n', b'a,b\n1 ,2 \n', b'a , b\n1,2\n', b' a,  b\n  1,   2\n', b'a,b\n" 1", "2"\n',
        b'a,b\n"1" ,"2" \n', b'a,b\n"1"x,"2""y\n', b'a,b\n"1""x","""2"""\n', b'a,b\n"1,2\n3",4\n', b'a,b\n"1\r\n2",3\n',
        b'a,b\n"1\r2",3\n', b'a,b\n"1\n\n\n2",3\n', b'a,b\n"unterminated', b'a,b\n"unterminated\n', b'a,b\n1,"unterminated\nmore\n',
        b'a,b\n"', b'a,b\n""', b'a,b\n"""', b'a,b\n""""', b'a,b\n1,"', b'a,b\n1,""', b'"a,b', b'"a","b"\n"1","2"', b'"a\nb",c\n1,2',
        b'a,b\nx"y,z"w\n', b'a,b\nx"y"z,"w"v"u"\n', b'a,b\n"x"y"z",w\n', b'a,b\n"x" "y",w\n', b'a,b\n "x",\t"y"\n',
        b'a,b\n\t1,\t2\n', b'a,b\n1,2,\n', b'a,b\n,,\n', b'a,b\n,\n,\n', b'a,b,\n1,2,3\n', b',\n1,2\n', b'a,a\n1,2\n',
        b'a,b\n1\x002,3\n', b'a\x00,b\n1,2\n', b'a,b\n\x00\n', b'a,b\n1,2\x1a', b'a,b\n1;2\n', b'a;b\n1;2\n', b'a\tb\n1\t2\n',
        b'a,b\n\xff,2\n', b'a,b\n1,2\n\xc3', b'a,b\n1,2\n\xc3\n3,4', b'a,b\n1,2\n\xed\xa0\x80,4', b'\xff', b'a,b\xff',
        b"a,b\n'1,2',3\n", b"a,b\n'1''2',3\n", b'a,b\n1,2\x0b3,4\n', b'a,b\n1,2\x0c3,4\n', b'a,b\n1,2\x1c3,4\n',
        'a,b\n1,2\u20283,4\n'.encode('utf8'), 'a,b\n1,2\x853,4\n'.encode('utf8'), b'a,b\n1,2\r\r\r3,4\n', b'a,b\n"1"\r"2",3',
        b'a,b\n"1"\n', b'a,b\n"1"', b'a,b\n"1",', b'a,b\n"1", ', b'a,b\n"1",  \n', b'a,b\n  \n', b'a,b\n  ,  \n', b'a,b\n   "1"\n',
        b'true,false,null\ntrue,false,null\n', b'a,b\n1.0,1e3\n-5,+5\n', b'a,b\n{"x":1},[1]\n', b'a,b\n\\n,\\"\n',
        b'k\n2024-01-02 10:11:12\n', b'k\n"2024-01-02 10:11:12"\n', b'k\n 2024-01-02 10:11:12\n',
    ]:
        q.ask(text)
    q.ask(b'a;b\n"1;2";3\n', '-d', ';')
    q.ask(b"a,b\n'1,2','3''4'\n", '-q', "'")
    q.ask(b"a,b\n'1,2','3''4'\n\"5\",6\n")
    q.ask(b'a b\n1 2\n  3   4\n', '-d', 'h:20')
    q.ask(b'a b\n1 2\n', '-q', 'h:20')
    q.ask(b'a,b\nx1,2x,3\n', '-q', 'x')
    q.ask(b'a,b\n1,2\n', '-q', ',', '-d', '"')
    q.ask('a\u00e9b\n1\u00e92\n\u4e16x\u00e9y\u4e16\u00e93\n'.encode('utf8'), '-d', 'h:c3a9', '-q', 'h:e4b896')
    # The text wrapper decodes the input in chunks of 8192 bytes.
    row = b'aaaa,bbbb\n'
    base = b'k1,k2\n' + row * 1700
    for position in [10, 8180, 8191, 8192, 8193, 8200, 16383, 16384, 16390, len(base) - 1]:
        broken = bytearray(base)
        broken[position] = 0xFF
        q.ask(bytes(broken))
    q.ask(b'k1,k2\n' + row * 818 + b'aaaa,bb\r\xff')
    q.ask(b'k1,k2\n' + row * 818 + b'aaaa,b\r\xff')
    q.ask(b'k1,k2\n' + row * 818 + b'aaaa,\r\n\xff')
    q.ask(b'k1,k2\n' + row * 818 + b'aaaa\r\nb\xff')
    q.ask(b'k1,k2\n' + row * 818 + b'aaaa,\xc3\xa9\nx,y\n\xff')
    q.ask(b'k1,k2\n' + row * 818 + b'aaaa,\xc3\nx,y\n')
    q.ask(b'k1,k2\n' + row * 818 + b'aaa,\xf0\x9f\x98\x80\nx,y\n\xff')
    q.ask(b'k1,k2\n' + row * 817 + b'"aaa,bbbb\n' + row * 100 + b'\xff')
    q.ask(b'k1,k2\n' + row * 818 + b'aaaaa\r' + b'\nx,y\n')
    q.ask(b'k1,k2\n' + row * 818 + b'aaaaa\r' + b'x,y\n')
    q.ask(b'k1,k2\n' + row * 818 + b'aaaaa\r' + b'\r\nx,y\n')
    q.ask(b'k1,k2\n' + row * 818 + b'aaaa\r\n' + b'x,y\n')
    q.ask(b'k\n' + b'"' + b'x' * 60000 + b'"\n1\n')
    q.ask(b'k\n' + b'"' + b'line\n' * 12000 + b'"\n1\n')
    q.ask(b'k\n' + b'1\n' * 30000)
    q.damaged(data)
    # reverse
    documents = [
        [{'Name': 'Alice', 'Role': 'Director'}, {'Name': 'Henry', 'Role': 'Manager'}],
        {'Alice': 'Director', 'Henry': 'Manager'},
        [['a', 'b'], ['1', '2'], ['x, y', 'q"q', 'new\nline', 'cr\rhere', ' lead', 'trail ', '', "it's"]],
        [['']], [[]], [[], []], [['', '']], [], {}, [{}], [{}, {}], [{'a': 1}, {}], [{}, {'a': 1}],
        [{'a': 1, 'b': 2}, {'b': 3, 'c': 4}, {'d': 5, 'a': 6}],
        [{'s': 'text', 'n': 1, 'f': 1.5, 't': True, 'F': False, 'z': None, 'l': [1, 'two', None, True, 2.5, [], {}],
          'd': {'k': 'v', 'n': [1], 'q': "it's", 'dq': 'say "hi"', 'both': '\'"', 'nl': 'a\nb\t\\', 'u': '\u00e9\u4e16\x7f\x00\x1f\xa0\xad'},
          'e': '', 'big': 2 ** 70, 'neg': -1e-7, 'exp': 1e22, 'small': 1e-5, 'i': 1.0, 'zero': -0.0, 'huge': 10 ** 30}],
        [{'a': float('nan'), 'b': float('inf'), 'c': float('-inf')}],
        [{'a': 'x,y', 'b': 'q"q', 'c': 'n\nl', 'd': 'c\rr', 'e': ' sp ', 'f': "'", 'g': 'a;b', 'h': '\t'}],
        [{'a,b': 1, 'c"d': 2, 'e\nf': 3, '': 4, ' ': 5}],
        [['a', 'b'], {'a': 1}], [{'a': 1}, ['a', 'b']], [['a', 1]], [[1, 2]], [['a'], 'b'], ['ab'], [''], ['', ''], ['a', {'a': 1}],
        [1], [None], [1.5], [True], [[['a']]], [[None]], [{'a': 1}, 1], [{'a': 1}, None], [{'a': 1}, 'a'], [{'a': 1}, []],
        [{'a': 1}, ['b']], [{'a': 1}, [1]], [[], {'a': 1}], [[], 1], [[1], {}], [{}, [1]], [[], ''], [{}, ''],
        1, 'text', None, True, 1.5, {'a': {'b': 1}}, {'a': [1, 2]}, {'': ''}, {'Name': 'x', 'Value': 'y'},
        {'k': None, 'l': True, 'm': 1.0, 'n': 'x,y'}, [['\u00e9', '\u4e16\U0001f600']], [{'\u00e9': '\u4e16'}],
        [[' ', '  ']], [['a b', 'c']], [{'x': [1.0, -0.0, 1e16, 1e-5, 123456789.125, 1e100]}],
        [{'x': {'a': {'b': {'c': [[]]}}}}], [{'x': ['\'', '"', '\'"', '\\', '\n', '\u00e9', '\x80', '\u2028', '\ud7ff', '\ue000']}],
    ]
    for document in documents:
        q.ask(json.dumps(document).encode('utf8'), '-R')
    for document in documents[:6] + documents[14:17]:
        q.variants(json.dumps(document).encode('utf8'), '-R -d ;', "-R -q '", '-R -q x -d a', '-R -q ab', '-R -d ,,', '-R -q , -d ,',
                   '-R -d h:20', '-R -q h:20', '-R -q h:c3a9 -d h:e4b896', '-R -p')
    for text in [
        b'', b'\n', b' ', b'[', b'nope', b'{"a": 1}\n{"b": 2}', b'{"a": 1}\r\n{"b": 2}\r\n', b'{"a": 1}\n\n{"b": 2}',
        b'["a","b"]\n["c","d"]', b'["a","b"]\r["c"]', b'1\n2', b'"a"\n"b"', b'{"a": 1}\n[', b'{"a":1}{"b":2}',
        b'[{"a": "\\ud800"}]', b'[["\\ud800"]]', b'[["\\ud83d\\ude00"]]', b'[{"x": ["\\ud800"]}]', b'[{"\\ud800": 1}]',
        b'[["a"], {"a": "\\ud800"}]', b'[["\\udfff"], 1]', b'[{"a": 1e400}]', b'[{"a": 123456789012345678901234567890}]',
        b'[{"a": 1, "a": 2}]', b'{"a": 1, "a": 2}', b'\xef\xbb\xbf[["bom"]]', b'[["a"]] trailing', b'[{"a": NaN}]',
        '[["a"]]'.encode('utf-16'), b'{"a": 1}\x0b{"b": 2}', b'{"a": 1}\x0c{"b": 2}', b'[["x"]]\n', b'\n[["x"]]',
        b'[["a\\u0000b"]]', b'[{"a": [true, false, null]}]', b'[{"a": {"t": true, "n": null}}]', b'[{"a":"b"},{"a":"c"}]\n[1]',
    ]:
        q.ask(text, '-R')


XML_HEAD = (
    b'<?xml version="1.0" encoding="UTF-8"?>\n'
    b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
)


def xml(body: str | bytes, head: bytes = XML_HEAD) -> bytes:
    if isinstance(body, str):
        body = body.encode('utf8')
    return head + b'<plist version="1.0">' + body + b'</plist>'


def bplist(objects: list[bytes], top: int = 0, offset_size: int | None = None, ref_size: int = 1,
           count: int | None = None, table: int | None = None) -> bytes:
    """
    Assembles a binary property list from encoded objects.
    """
    out = bytearray(b'bplist00')
    offsets = []
    for item in objects:
        offsets.append(len(out))
        out += item
    start = len(out)
    if offset_size is None:
        offset_size = 1 if start < 0x100 else 2
    for offset in offsets:
        out += (offset % (1 << (8 * offset_size))).to_bytes(offset_size, 'big') if offset_size else b''
    out += struct.pack('>6xBBQQQ', offset_size, ref_size, len(objects) if count is None else count, top,
                       start if table is None else table)
    return bytes(out)


@generator
def plist(q: Questions):
    stamp = datetime.datetime(2023, 11, 14, 22, 13, 20)
    samples = [
        {'key': 'value', 'number': 42},
        {'items': ['a', 'b', 'c'], 'flag': True, 'other': False, 'real': 1.5, 'data': b'\x00\x01binary\xff', 'date': stamp},
        {'nested': {'deep': {'deeper': {'list': [1, [2, [3, [4]]], {}], 'empty': [], 'text': ''}}}},
        {'unicode': 'gr\u00fc\u00dfe \u4e16\u754c \U0001f600', 'latin': '\u00e9\u00e8', 'k\u00e9y': 'v', 'ascii': 'plain'},
        {'ints': [0, 1, -1, 127, 128, 255, 256, 65535, 65536, 2 ** 31, 2 ** 32 - 1, 2 ** 32, 2 ** 63 - 1, -2 ** 63, -2 ** 31, -129]},
        {'big': 2 ** 63, 'bigger': 2 ** 64 - 1},
        {'floats': [0.0, -0.0, 1.0, 0.1, 1e22, 1e-7, 1e16, 123456789.125, 5e-324, 1.7976931348623157e308, -2.5]},
        {'dates': [datetime.datetime(2001, 1, 1), datetime.datetime(1970, 1, 1), datetime.datetime(2038, 1, 19, 3, 14, 8),
                   datetime.datetime(1, 1, 1), datetime.datetime(9999, 12, 31, 23, 59, 59), datetime.datetime(2000, 12, 31, 23, 59, 59),
                   datetime.datetime(2024, 2, 29, 12, 0, 0, 500000), datetime.datetime(1999, 12, 31, 23, 59, 59, 999999)]},
        {'bytes': [b'', b'a', b'\x00' * 14, b'\xff' * 15, b'x' * 16, bytes(range(256)), b'y' * 300]},
        {'strings': ['', 'a', 'x' * 14, 'x' * 15, 'x' * 16, 'y' * 255, 'z' * 256, '\u00e9' * 15, '\u4e16' * 300, 'tab\tnew\nline', '<&>"\'']},
        {'dedup': ['same', 'same', 1, 1, 1.0, True, b'same', b'same', [1], [1], {'a': 1}, {'a': 1}]},
        {'b': 1, 'a': 2, 'C': 3, 'B': 4, '\u00e9': 5, '': 6, 'aa': 7, 'a b': 8},
        [], {}, 'just a string', 42, -1, 1.5, True, False, b'data', stamp, [1, 2, 3], [[]], [{}], {'a': []},
        list(range(300)), {F'key{k:03}': k for k in range(300)}, ['x' * 70] * 3, [str(k) for k in range(2500)],
    ]
    for sample in samples:
        for fmt in (plistlib.FMT_XML, plistlib.FMT_BINARY):
            q.ask(plistlib.dumps(sample, fmt=fmt))
        q.ask(plistlib.dumps(sample, fmt=plistlib.FMT_BINARY, sort_keys=False))
    rich = samples[1]
    for fmt in (plistlib.FMT_XML, plistlib.FMT_BINARY):
        encoded = plistlib.dumps(rich, fmt=fmt)
        # The option -d alone is not asked for: it always fails in the reference implementation, and the port
        # deliberately shows the digest instead, see the defect of JSONEncoderUnit in PYTHON_BUGS.md.
        q.variants(encoded, '-a', '-e hex', '-e b64', '-e nosuch', '-a -e hex', '-e hex -d md5')
        q.damaged(encoded)
    q.damaged(plistlib.dumps(samples[2], fmt=plistlib.FMT_BINARY))
    for sample in [plistlib.UID(5), {'uid': plistlib.UID(5)}, [plistlib.UID(0), plistlib.UID(255), plistlib.UID(256), plistlib.UID(2 ** 32),
                   plistlib.UID(2 ** 64 - 1)], {'a': [plistlib.UID(1)]}]:
        q.ask(plistlib.dumps(sample, fmt=plistlib.FMT_BINARY))

    def nest(depth: int, dictionary: bool = False):
        item = 'x'
        for _ in range(depth):
            item = {'k': item} if dictionary else [item]
        return item
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(100000)
    for depth in (20, 100):
        q.ask(plistlib.dumps(nest(depth), fmt=plistlib.FMT_BINARY))
        q.ask(plistlib.dumps(nest(depth, True), fmt=plistlib.FMT_XML))
    sys.setrecursionlimit(limit)
    q.ask(xml('<array>' * 1001 + '</array>' * 1001))
    q.ask(xml('<array>' * 1200 + '</array>' * 1200))
    q.ask(bplist([b'\xa1' + struct.pack('>H', k + 1) for k in range(1200)] + [b'\x09'], ref_size=2))

    # XML documents that plistlib does not write
    for body in [
        '', '<dict/>', '<array/>', '<string/>', '<true/>', '<false/>', '<integer>5</integer>', '<real>1.5</real>', '<data/>',
        '<date>2024-01-02T10:11:12Z</date>', '<string>a</string><string>b</string>', '<dict><key>a</key></dict>',
        '<dict><key>a</key><string>1</string><key>a</key><string>2</string><key>b</key><true/></dict>',
        '<dict><string>novalue</string></dict>', '<dict><key>a</key><key>b</key><true/></dict>', '<key>a</key>', '<key>a</key><true/>',
        '<dict><key></key><true/></dict>', '<dict><key></key><key>b</key><true/></dict>', '<dict><key></key></dict>',
        '<dict><key/><true/><key/><false/></dict>', '<array><key>a</key></array>', '<array><key>a</key><true/></array>',
        '<array><dict><key>a</key><array><true/></array></dict></array>', '<dict><key>a</key><dict><true/></dict></dict>',
        '<unknown/>', '<unknown>text</unknown>', '<array><unknown><true/></unknown></array>', '<string>a<x/>b</string>',
        '<string>a<x>c</x>d</string>', '<string>a<true/>b</string>', '<array><string>a<true/>b</string></array>',
        '<array>text<true/>more</array>', 'text<true/>', '<string> spaced \n text </string>', '<string>&lt;&amp;&gt;&quot;&apos;&#65;&#x42;</string>',
        '<string><![CDATA[<raw> & ]]></string>', '<string>a<!-- comment -->b</string>', '<string>a<?pi x?>b</string>',
        '<string>&nbsp;</string>', '<string>&#0;</string>', '<string>&#xD800;</string>', '<string attr="x">a</string>',
        '<String>a</String>', '<TRUE/>', '<plist><true/></plist>', '<array><array><array/></array></array>',
        '<integer></integer>', '<integer> 5 </integer>', '<integer>+5</integer>', '<integer>-5</integer>', '<integer>0x10</integer>',
        '<integer>0X1f</integer>', '<integer>-0x10</integer>', '<integer>0x</integer>', '<integer>0x_1</integer>', '<integer>1_000</integer>',
        '<integer>1__0</integer>', '<integer>_1</integer>', '<integer>0b11</integer>', '<integer>0o17</integer>', '<integer>010</integer>',
        '<integer>0x 10</integer>', '<integer> 0x10</integer>', '<integer>0x10 </integer>', '<integer>0x-10</integer>', '<integer>0x+10</integer>',
        '<integer>1.0</integer>', '<integer>1e3</integer>', '<integer>\u0661\u0662</integer>', '<integer>0x\u0661</integer>',
        '<integer>18446744073709551615</integer>', '<integer>18446744073709551616</integer>', '<integer>-9223372036854775809</integer>',
        '<integer>340282366920938463463374607431768211456</integer>', '<integer>0xffffffffffffffffffffffff</integer>',
        '<integer>' + '9' * 4300 + '</integer>', '<integer>' + '9' * 4301 + '</integer>', '<integer>0x' + 'f' * 5000 + '</integer>',
        '<integer>5<x/></integer>', '<integer>5<x/>6</integer>', '<integer>\u00a05\u2003</integer>', '<integer>0xG</integer>',
        '<real></real>', '<real> 1.5 </real>', '<real>1</real>', '<real>1e400</real>', '<real>-1e-400</real>', '<real>nan</real>',
        '<real>NaN</real>', '<real>inf</real>', '<real>-Infinity</real>', '<real>+inf</real>', '<real>1_0.5</real>', '<real>1_.5</real>',
        '<real>.5</real>', '<real>5.</real>', '<real>1e5</real>', '<real>1E+5</real>', '<real>0x10</real>', '<real>1,5</real>', '<real>1.5f</real>',
        '<real>\u0661.\u0665</real>', '<real>infinit</real>', '<real>- 1</real>', '<real>--1</real>', '<real>1e</real>', '<real>.</real>',
        '<real>1e22</real>', '<real>0.1</real>', '<real>-0.0</real>', '<real>1e16</real>', '<real>1e-7</real>', '<real>nan(1)</real>',
        '<data>aGVsbG8=</data>', '<data>aGVsbG8</data>', '<data>aGVs bG8=\n</data>', '<data>aGVsbG8==</data>', '<data>a</data>',
        '<data>aG</data>', '<data>aGV</data>', '<data>aGVs</data>', '<data>=</data>', '<data>====</data>', '<data>aGVsbG8=aGVsbG8=</data>',
        '<data>aG=Vs</data>', '<data>a=GVs</data>', '<data>!!aGVs!!bG8=</data>', '<data>\u00e9aGVs</data>', '<data>aGVsbA==x</data>',
        '<data>aGVsbA=x=</data>', '<data>aGVsbA=</data>', '<data>aGVsb===</data>', '<data>a===</data>', '<data>ab==cd==</data>',
        '<data>YQ==YQ==</data>', '<data>YWJj\tZGVm\r\n</data>', '<data>-_-_</data>', '<data>+/+/</data>', '<data>YR==</data>', '<data>YWI=YWI</data>',
        '<date></date>', '<date>2024</date>', '<date>2024Z</date>', '<date>2024-01Z</date>', '<date>2024-01-02Z</date>',
        '<date>2024-01-02T10Z</date>', '<date>2024-01-02T10:11Z</date>', '<date>2024-01-02T10:11:12Z</date>', '<date>2024-01-02T10:11:12</date>',
        '<date>2024-01-02T10:11:12Zjunk</date>', '<date> 2024-01-02T10:11:12Z</date>', '<date>2024-13-02T10:11:12Z</date>',
        '<date>2024-02-30T10:11:12Z</date>', '<date>2024-01-02T24:11:12Z</date>', '<date>2024-01-02T10:60:12Z</date>',
        '<date>2024-01-02T10:11:60Z</date>', '<date>0000-01-02T10:11:12Z</date>', '<date>0001-01-01T00:00:00Z</date>',
        '<date>9999-12-31T23:59:59Z</date>', '<date>2024-01-02 10:11:12Z</date>', '<date>2024-1-2T10:11:12Z</date>',
        '<date>\u0662\u0660\u0662\u0664-01-02T10:11:12Z</date>', '<date>2024-01-02T10:11:12.5Z</date>', '<date>2024-01-02T10:11:12+00:00</date>',
        '<date>20240102T101112Z</date>', '<date>2024-01-02T10:11:1Z</date>', '<date>2024-01-0Z</date>', '<date>2024-01-02TZ</date>',
        '<true>text</true>', '<false><true/></false>', '<dict><key>a</key><true/></dict><dict><key>b</key><true/></dict>',
        '<array><dict><key>a</key><integer>1</integer></dict><dict><key>a</key><integer>2</integer></dict></array>',
        '<dict><key>a<b/>c</key><true/></dict>', '<dict><key>k</key>text<true/></dict>', '<dict><key>a</key><unknown/><true/></dict>',
        '<dict><key>a</key><plist><true/></plist></dict>', '<array><plist/></array>', '<dict><key>1</key><true/><key>01</key><false/></dict>',
        '<dict>', '<dict></array>', '<string>unclosed', '<true/></plist><true/>', '<string>\x00</string>', '<string>\x01</string>',
        '<string>\u0085\u2028</string>', '<string>a\r\nb\rc\nd</string>', '<string>\ufffe</string>', '<string>\uffff</string>',
        '<string>]]></string>', '<string>a &amp;amp; b</string>', '<string>&#13;&#10;&#9;</string>', '<string>&#1114111;</string>',
        '<string>&#1114112;</string>', '<string>&amp</string>', '<string>&;</string>', '<string>a < b</string>', '<string>a > b</string>',
        '<ns:string xmlns:ns="urn:x">a</ns:string>', '<string xmlns="urn:x">a</string>', '<x:string>a</x:string>',
        '<dict><key>d</key><date>2024-01-02T10:11:12Z</date><key>b</key><data>AAEC/w==</data><key>big</key><integer>18446744073709551616</integer></dict>',
    ]:
        q.ask(xml(body))
    for document in [
        b'<plist><true/></plist>', b'<plist version="1.0"><string>a</string></plist>', b'<?xml version="1.0"?><true/>', b'<true/>',
        b'<string>a</string>', b' <plist><true/></plist>', b'\n<?xml version="1.0"?><plist><true/></plist>', b'<?xml?><plist><true/></plist>',
        b'<?xml version="1.0"?>', b'<?xml version="1.0"?><plist>', b'<plist/>', b'<plist></plist>', b'<plist>text</plist>', b'<plistx><true/></plistx>',
        b'<?xmlx?><true/>', b'<?xml version="1.1"?><plist><true/></plist>', b'<?xml version="1.0" encoding="latin-1"?><plist><string>\xe9</string></plist>',
        b'<?xml version="1.0" encoding="utf-8"?><plist><string>\xe9</string></plist>', b'<?xml version="1.0" encoding="us-ascii"?><plist><string>\xe9</string></plist>',
        b'<?xml version="1.0" encoding="nosuch"?><plist><string>a</string></plist>', b'<?xml version="1.0" encoding="utf-16"?><plist><string>a</string></plist>',
        b'\xef\xbb\xbf<?xml version="1.0"?><plist><string>bom</string></plist>', b'\xef\xbb\xbf<plist><string>bom</string></plist>',
        b'\xef\xbb\xbf<true/>', b'\xef\xbb\xbf <plist><true/></plist>',
        '<?xml version="1.0" encoding="utf-16"?><plist><string>caf\u00e9</string></plist>'.encode('utf-16'),
        '<?xml version="1.0"?><plist><string>caf\u00e9</string></plist>'.encode('utf-16'),
        '<plist><string>caf\u00e9</string></plist>'.encode('utf-16'),
        b'\xfe\xff' + '<plist><string>caf\u00e9</string></plist>'.encode('utf-16-be'),
        b'\xfe\xff' + '<?xml version="1.0" encoding="utf-16"?><plist><string>caf\u00e9</string></plist>'.encode('utf-16-be'),
        '<plist><string>nobom</string></plist>'.encode('utf-16-le'), '<?xml version="1.0"?><plist><true/></plist>'.encode('utf-16-be'),
        '<plist><string>a</string></plist>'.encode('utf-32'), b'\xff\xfe<true/>', b'\xff\xfe' + '<true/>'.encode('utf-16-le'),
        XML_HEAD + b'<plist version="1.0"><true/></plist>\n', XML_HEAD + b'<plist version="1.0"><true/></plist>\n<!-- c -->\n',
        XML_HEAD + b'<plist version="1.0"><true/></plist><plist><false/></plist>', XML_HEAD + b'<plist version="1.0"><true/></plist>junk',
        XML_HEAD + b'<!-- c --><plist version="1.0"><true/></plist>', XML_HEAD.replace(b'\n', b'\r\n') + b'<plist version="1.0">\r\n<true/>\r\n</plist>\r\n',
        b'<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY e "x">]><plist><string>&e;</string></plist>',
        b'<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY e "x">]><plist><string>a</string></plist>',
        b'<?xml version="1.0"?><!DOCTYPE plist [<!ELEMENT plist ANY>]><plist><string>a</string></plist>',
        b'<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY % p "x">]><plist><string>a</string></plist>',
        b'<?xml version="1.0"?><!DOCTYPE plist SYSTEM "x.dtd"><plist><string>&undefined;</string></plist>',
        b'<?xml version="1.0" standalone="yes"?><plist><string>&undefined;</string></plist>',
        b'bplist00', b'bplist01' + bytes(40), b'bplist0' + bytes(40), b'Bplist00' + bytes(40), b'', b'x', b'{"json": true}', b'<', b'<?xm',
        b'<?xml', b'<plist', b'<plist>', b'<plis><true/></plis>', bytes(64), b'bplist00' + bytes(23), b'bplist00' + bytes(24), b'bplist00' + bytes(32),
    ]:
        q.ask(document)

    # encodings and document type declarations
    for document in [
        b'<?xml version="1.0" encoding="latin-1"?><plist><string>\xc3\xa9</string></plist>',
        b'<?xml version="1.0" encoding="iso-8859-1"?><plist><string>\xc3\xa9\xe9</string></plist>',
        b'<?xml version="1.0" encoding="ISO-8859-1"?><plist><string>caf\xc3\xa9</string></plist>',
        b'<?xml version="1.0" encoding="windows-1252"?><plist><string>\x80\xc3\xa9</string></plist>',
        b'<?xml version="1.0" encoding="us-ascii"?><plist><string>\xc3\xa9</string></plist>',
        b'<?xml version="1.0" encoding="US-ASCII"?><plist><string>plain</string></plist>',
        b'<?xml version="1.0" encoding="UTF-16"?><plist><string>plain</string></plist>',
        b'<?xml version="1.0" encoding="utf-8"?><plist><string>\xc3\xa9</string></plist>',
        b'<?xml version="1.0" encoding=\'latin-1\'?><plist><string>\xc3\xa9</string></plist>',
        b'\xef\xbb\xbf<?xml version="1.0" encoding="latin-1"?><plist><string>\xc3\xa9</string></plist>',
        '<?xml version="1.0" encoding="utf-8"?><plist><string>café</string></plist>'.encode('utf-16'),
        '<?xml version="1.0" encoding="latin-1"?><plist><string>café</string></plist>'.encode('utf-16'),
        # The reference implementation reads other single-byte encodings with the codecs of Python; the XML parser of
        # the port has no tables for them, and these vectors stay pending.
        b'<?xml version="1.0" encoding="koi8-r"?><plist><string>\xc1\xc2</string></plist>',
        b'<?xml version="1.0" encoding="cp437"?><plist><string>\x80\x81</string></plist>',
        b'<?xml version="1.0" encoding="shift_jis"?><plist><string>\x83\x41</string></plist>',
        b'<?xml version="1.0" encoding="utf-8"?><plist><string>\xed\xa0\x80</string></plist>',
        b'<?xml version="1.0" encoding="utf-8"?><plist><string>\xf4\x90\x80\x80</string></plist>',
        b'<?xml version="1.0" encoding="utf-8"?><plist><string>\xc0\x80</string></plist>',
        b'<plist><string>\xe9</string></plist>',
        b'<plist><string>&undefined;</string></plist>',
        b'<!DOCTYPE plist><plist><string>&undefined;</string></plist>',
        b'<!DOCTYPE plist []><plist><string>&undefined;</string></plist>',
        b'<!DOCTYPE plist SYSTEM "x"><plist><string>a&undefined;b</string></plist>',
        b'<!DOCTYPE plist SYSTEM \'x\'><plist><string>a&undefined;b</string></plist>',
        b'<!DOCTYPE plist PUBLIC "p" "x"><plist><string>a&undefined;b</string></plist>',
        b'<!DOCTYPE plist PUBLIC "p"><plist><string>a&undefined;b</string></plist>',
        b'<!DOCTYPE other SYSTEM "x"><plist><string>a&undefined;b</string></plist>',
        b'<!DOCTYPE plist SYSTEM "x" []><plist><string>a&undefined;b</string></plist>',
        b'<!DOCTYPE plist\nSYSTEM\n"x"><plist><string>a&undefined;b</string></plist>',
        b'<!DOCTYPE plist [<!ELEMENT plist ANY>]><plist><string>a&undefined;b</string></plist>',
        b'<!DOCTYPE plist [%pe;]><plist><string>a&undefined;b</string></plist>',
        b'<?xml version="1.0" standalone="yes"?><!DOCTYPE plist SYSTEM "x"><plist><string>a&undefined;b</string></plist>',
        b'<?xml version="1.0" standalone=\'yes\'?><!DOCTYPE plist SYSTEM "x"><plist><string>a&undefined;b</string></plist>',
        b'<?xml version="1.0" standalone="no"?><!DOCTYPE plist SYSTEM "x"><plist><string>a&undefined;b</string></plist>',
        b'<?xml version="1.0" standalone="no"?><plist><string>a&undefined;b</string></plist>',
        b'<!DOCTYPE plist SYSTEM "x"><plist><string a="&undefined;">a</string></plist>',
        b'<plist><string a="&undefined;">a</string></plist>',
        b'<!DOCTYPE plist SYSTEM "x"><plist><dict><key>&k;</key><string>&v;&amp;</string><key>&k2;</key><integer>&n;5</integer></dict></plist>',
        b'<!DOCTYPE plist SYSTEM "x"><plist><integer>&n;</integer></plist>',
        b'<!DOCTYPE plist SYSTEM "x"><plist><string>&lt;&undefined;&gt;&#65;</string></plist>',
        b'<!-- SYSTEM --><plist><string>a&undefined;b</string></plist>',
        b'<?pi <!DOCTYPE plist SYSTEM "x">?><plist><string>a&undefined;b</string></plist>',
        '<!DOCTYPE plist SYSTEM "x"><plist><string>a&undefined;b</string></plist>'.encode('utf-16'),
        '<plist><string>a&undefined;b</string></plist>'.encode('utf-16'),
        XML_HEAD + b'<plist version="1.0"><string>&nbsp;&copy;&#169;</string></plist>',
    ]:
        q.ask(document)

    # binary documents that plistlib does not write
    def size(n: int) -> bytes:
        return bytes([0x10 | (n.bit_length() > 8)]) + n.to_bytes(2 if n > 255 else 1, 'big')
    true = b'\x09'
    for objects, options in [
        ([b'\x00'], {}), ([b'\x08'], {}), ([b'\x09'], {}), ([b'\x0f'], {}), ([b'\x01'], {}), ([b'\x0a'], {}), ([b'\x0c'], {}), ([b'\x0e'], {}),
        ([b'\x10\x7f'], {}), ([b'\x10\xff'], {}), ([b'\x11\xff\xff'], {}), ([b'\x12\xff\xff\xff\xff'], {}), ([b'\x13' + b'\xff' * 8], {}),
        ([b'\x13\x80' + bytes(7)], {}), ([b'\x14' + bytes(8) + b'\xff' * 8], {}), ([b'\x14' + b'\xff' * 16], {}), ([b'\x14\x7f' + b'\xff' * 15], {}),
        ([b'\x14\x80' + bytes(15)], {}), ([b'\x15' + b'\x01' * 32], {}), ([b'\x15' + b'\xff' * 32], {}), ([b'\x16' + b'\x01' * 64], {}),
        ([b'\x18' + b'\x01' * 20], {}), ([b'\x1f' + b'\x01' * 20], {}), ([b'\x13\x01\x02'], {}), ([b'\x13'], {}), ([b'\x17' + b'\x05' * 128], {}),
        ([b'\x22' + struct.pack('>f', 1.5)], {}), ([b'\x23' + struct.pack('>d', 1.5)], {}), ([b'\x23' + struct.pack('>d', float('nan'))], {}),
        ([b'\x23' + struct.pack('>d', float('inf'))], {}), ([b'\x23' + struct.pack('>d', float('-inf'))], {}), ([b'\x22' + struct.pack('>f', 0.1)], {}),
        ([b'\x22' + struct.pack('>f', float('nan'))], {}), ([b'\x20\x00'], {}), ([b'\x21\x00\x00'], {}), ([b'\x24' + bytes(16)], {}), ([b'\x22\x00'], {}),
        ([b'\x23\x00'], {}), ([b'\x23' + struct.pack('>d', 1e22)], {}), ([b'\x23' + struct.pack('>d', -0.0)], {}),
        *[([b'\x33' + struct.pack('>d', value)], {}) for value in (
            0.0, 1.0, -1.0, 0.5, -0.5, 0.9999994, 0.9999995, 0.9999996, 1.4999995, -0.0000005, -0.0000004, -0.0000006, 86399.9999995, 86400.0,
            -86400.0, 721692800.0, 1e9, -1e9, 1e10, 2.5e11, 2.524608e11, 252423993599.0, 252423993599.5, 252423993600.0, -63113904000.0,
            -63113904000.5, -63113904001.0, 1e12, -1e12, 1e15, 1e18, 1e300, float('inf'), float('-inf'), float('nan'), 1e-7, 5e-324, 0.1, 1234567.891,
            8.64e13, 8.6399999e13, 86399999999999.0, 86400000000000.0, -86399999913600.0, 0.0000005, 0.0000015, 0.0000025, 2.0000005, 3.9999995,
        )],
        ([b'\x30' + bytes(8)], {}), ([b'\x32' + bytes(8)], {}), ([b'\x33\x00'], {}),
        ([b'\x40'], {}), ([b'\x41a'], {}), ([b'\x4e' + b'a' * 14], {}), ([b'\x4f\x10\x0f' + b'a' * 15], {}), ([b'\x4f\x11\x00\x0f' + b'a' * 15], {}),
        ([b'\x4f\x12\x00\x00\x00\x03abc'], {}), ([b'\x4f\x13' + bytes(7) + b'\x03abc'], {}), ([b'\x4f\x14\x03abc'], {}), ([b'\x4f\xf0\x03abc'], {}),
        ([b'\x4f\x1f' + bytes(7) + b'\x03abc'], {}), ([b'\x4f\x00\x03abc'], {}), ([b'\x4f\x01\x00\x03abc'], {}), ([b'\x4f\x13' + b'\xff' * 8 + b'abc'], {}),
        ([b'\x45abc'], {}), ([b'\x4f'], {}), ([b'\x4f\x10'], {}), ([b'\x4f\x11\x00'], {}), ([b'\x4f\x10\xf0abc'], {}),
        ([b'\x50'], {}), ([b'\x53abc'], {}), ([b'\x53ab\xe9'], {}), ([b'\x53ab\x80'], {}), ([b'\x53a\x00c'], {}), ([b'\x55abc'], {}),
        ([b'\x5f\x10\x10' + b'a' * 16], {}), ([b'\x60'], {}), ([b'\x62\x00a\x4e\x16'], {}), ([b'\x62\xd8\x3d\xde\x00'], {}), ([b'\x61\xd8\x3d'], {}),
        ([b'\x61\xdc\x00'], {}), ([b'\x62\xde\x00\xd8\x3d'], {}), ([b'\x62\x00a'], {}), ([b'\x61\xff\xfe'], {}), ([b'\x61\xfe\xff'], {}), ([b'\x61\x00\x00'], {}),
        ([b'\x6f\x10\x02\x00a\x00b'], {}), ([b'\x70'], {}), ([b'\x71a'], {}),
        ([b'\x80\x05'], {}), ([b'\x81\x01\x00'], {}), ([b'\x83\x00\x00\x00\x05'], {}), ([b'\x87' + b'\xff' * 8], {}), ([b'\x88' + bytes(8) + b'\x01'], {}),
        ([b'\x88\x01' + bytes(8)], {}), ([b'\x8f' + bytes(15) + b'\x07'], {}), ([b'\x8f' + bytes(7) + b'\x01' + bytes(8)], {}), ([b'\x82\x01\x02\x03'], {}),
        ([b'\x80'], {}), ([b'\x81\x05'], {}), ([b'\x90'], {}),
        ([b'\xa0'], {}), ([b'\xa1\x01', true], {}), ([b'\xa2\x01\x01', true], {}), ([b'\xa1\x00'], {}), ([b'\xa2\x01\x00', true], {}),
        ([b'\xa1\x01', b'\xa1\x00'], {}), ([b'\xa1\x01', b'\xa1\x02', b'\xa1\x00'], {}), ([b'\xa1\x05', true], {}), ([b'\xa1'], {}), ([b'\xa2\x01'], {}),
        ([b'\xa2\x01\x01', b'\xa2\x02\x02', b'\xa2\x03\x03', true], {}), ([b'\xa2\x01\x02', b'\xa1\x02', b'\x53abc'], {}),
        ([b'\xaf\x10\x02\x01\x01', true], {}), ([b'\xb0'], {}), ([b'\xb1\x01', true], {}), ([b'\xc0'], {}), ([b'\xc1\x01', true], {}),
        ([b'\xd0'], {}), ([b'\xd1\x01\x02', b'\x51k', true], {}), ([b'\xd1\x01', b'\x51k', true], {}), ([b'\xd1\x01\x09', b'\x51k', true], {}),
        ([b'\xd1\x00\x01', true], {}), ([b'\xd1\x01\x00', b'\x51k'], {}), ([b'\xd1\x01\x02', b'\xa0', true], {}), ([b'\xd1\x01\x02', b'\xd0', true], {}),
        ([b'\xd2\x01\x01\x02\x03', b'\x51k', true, b'\x08'], {}), ([b'\xd2\x01\x02\x03\x03', b'\x51k', b'\x51k', true], {}),
        ([b'\xd2\x01\x02\x03\x04', b'\x51k', b'\x51k', true, b'\x08'], {}), ([b'\xd2\x01\x02\x03\x04', b'\x51a', b'\x51k', true, b'\x08'], {}),
        ([b'\xd3\x01\x02\x03\x04\x04\x04', b'\x10\x01', b'\x09', b'\x23' + struct.pack('>d', 1.0), b'\x51v'], {}),
        ([b'\xd3\x01\x02\x03\x04\x05\x06', b'\x10\x01', b'\x51\x31', b'\x23' + struct.pack('>d', 1.0), b'\x51a', b'\x51b', b'\x51c'], {}),
        ([b'\xd3\x01\x02\x03\x04\x04\x04', b'\x23' + struct.pack('>d', 0.0), b'\x23' + struct.pack('>d', -0.0), b'\x10\x00', b'\x51v'], {}),
        ([b'\xd3\x01\x01\x02\x03\x03\x03', b'\x23' + struct.pack('>d', float('nan')), b'\x23' + struct.pack('>d', float('nan')), b'\x51v'], {}),
        ([b'\xd8' + bytes(range(1, 9)) + b'\x09' * 8, b'\x00', b'\x08', b'\x09', b'\x10\x05', b'\x23' + struct.pack('>d', 2.5), b'\x42ab',
          b'\x33' + struct.pack('>d', 0.0), b'\x80\x07', true], {}),
        ([b'\xd4\x01\x02\x03\x04\x05\x05\x05\x05', b'\x33' + struct.pack('>d', 1.25), b'\x33' + struct.pack('>d', 1.5), b'\x33' + struct.pack('>d', 1.25),
          b'\x33' + struct.pack('>d', 2.0), b'\x51v'], {}),
        ([b'\xd2\x01\x02\x03\x03', b'\x80\x07', b'\x10\x07', b'\x51v'], {}), ([b'\xd2\x01\x02\x03\x03', b'\x80\x07', b'\x81\x00\x07', b'\x51v'], {}),
        ([b'\xd2\x01\x02\x03\x03', b'\x42ab', b'\x52ab', b'\x51v'], {}), ([b'\xd2\x01\x02\x03\x03', b'\x40', b'\x0f', b'\x51v'], {}),
        ([b'\xd2\x01\x02\x03\x03', b'\x52ab', b'\x62\x00a\x00b', b'\x51v'], {}), ([b'\xd2\x01\x02\x03\x03', b'\x10\x01', b'\x14' + bytes(15) + b'\x01', b'\x51v'], {}),
        ([b'\xd2\x01\x02\x03\x03', b'\x51\x31', b'\x10\x01', b'\x51v'], {}), ([b'\xd2\x01\x02\x03\x03', b'\x54None', b'\x00', b'\x51v'], {}),
        ([b'\xd1\x01\x02', b'\x15' + b'\x01' * 32, b'\x51v'], {}), ([b'\xd1\x01\x02', b'\x23' + struct.pack('>d', 1e22), b'\x51v'], {}),
        ([b'\xd1\x01\x00', b'\x51k'], {}), ([b'\xd1\x00\x01', b'\x51k'], {}), ([b'\xa2\x01\x01', b'\xa2\x02\x02', b'\x80\x01'], {}),
        ([b'\xe0'], {}), ([b'\xf0'], {}), ([b'\xff'], {}),
        ([true, b'\x08'], {'top': 1}), ([true], {'top': 1}), ([true], {'top': 2 ** 64 - 1}), ([true], {'count': 0}), ([true], {'count': 2}),
        ([true], {'count': 2 ** 64 - 1}), ([true], {'count': 2 ** 63}), ([true], {'table': 0}), ([true], {'table': 8}), ([true], {'table': 1000}),
        ([true], {'table': 2 ** 63 - 1}), ([true], {'table': 2 ** 63}), ([true], {'table': 2 ** 64 - 1}), ([true], {'offset_size': 0}),
        ([true], {'offset_size': 2}), ([true], {'offset_size': 3}), ([true], {'offset_size': 4}), ([true], {'offset_size': 5}), ([true], {'offset_size': 8}),
        ([true], {'offset_size': 16}), ([true], {'offset_size': 255}), ([b'\xa1\x01', true], {'ref_size': 0}), ([b'\xa1\x00\x01', true], {'ref_size': 2}),
        ([b'\xa1\x00\x00\x01', true], {'ref_size': 3}), ([b'\xa1\x00\x00\x00\x01', true], {'ref_size': 4}), ([b'\xa1' + bytes(7) + b'\x01', true], {'ref_size': 8}),
        ([b'\xa1' + bytes(8) + b'\x01', true], {'ref_size': 9}), ([b'\xa1\x01', true], {'ref_size': 2}), ([b'\xa0'], {'ref_size': 0}), ([b'\xd0'], {'ref_size': 0}),
        ([b'\xa0'], {'ref_size': 3}), ([b'\xa0'], {'ref_size': 255}), ([], {}), ([], {'count': 1}), ([], {'top': 0, 'count': 0, 'offset_size': 0}),
    ]:
        q.ask(bplist(objects, **options))
    shifted = bytearray(bplist([true, b'\x08'], top=1))
    shifted[9] = 0x53
    q.ask(bytes(shifted))
    q.ask(bplist([true]) + b'trailing')
    q.ask(bplist([true])[:-1])
    q.ask(bplist([true], offset_size=2)[:8] + bytes(2000) + bplist([true], offset_size=2)[8:])
    # an offset that points into the trailer, and one behind the end
    for offset in (9, 10, 11, 20, 41, 42, 43, 100):
        q.ask(b'bplist00' + b'\x13' + bytes([offset]) + struct.pack('>6xBBQQQ', 1, 1, 1, 0, 9))
    q.ask(b'bplist00' + b'\x4f\x10\x40' + b'\x09' + struct.pack('>6xBBQQQ', 1, 1, 1, 0, 11))

    # reverse
    documents = [
        {'key': 'value', 'num': 123}, {'b': 1, 'a': 2, 'C': 3, 'B': 4, '\u00e9': 5, '': 6, 'aa': 7, 'a b': 8, '\u4e16': 9, '\U0001f600': 10},
        [], {}, 'text', '', 0, 1, -1, 1.5, True, False, None, [None], {'a': None}, [None, None], [True, 1, 1.0, '1', False, 0, 0.0, '0', -0.0],
        [0.0, -0.0], [-0.0, 0.0], [1, 1, 'a', 'a', 1.5, 1.5, [1], [1], {'a': 1}, {'a': 1}, [], [], {}, {}, True, True, None],
        [0, 255, 256, 65535, 65536, 2 ** 32 - 1, 2 ** 32, 2 ** 63 - 1, 2 ** 63, 2 ** 64 - 1, -1, -255, -2 ** 31, -2 ** 63],
        [2 ** 64], [-2 ** 63 - 1], [10 ** 30], {'deep': 2 ** 64}, [1e22, 1e-7, 0.1, 123456789.125, 5e-324, 1.7976931348623157e308],
        [float('nan')], [float('inf'), float('-inf')], [float('nan'), float('nan')], ['x' * 14, 'x' * 15, 'y' * 255, 'z' * 256, 'w' * 70],
        ['\u00e9', '\u00e9' * 15, '\u4e16' * 14, '\U0001f600', 'a\u00e9', '\x7f', '\x80', '\x00', 'tab\t'], ['\U0001f600' * 8],
        {'nested': {'deep': {'deeper': {'list': [1, [2, [3, [4]]], {}], 'empty': [], 'text': ''}}}}, {'a': 'a', 'b': 'a', 'c': ['a', 'b', 'c']},
        {'a': {'a': {'a': 'a'}}}, [[[[[]]]]], [[], [[]], {}], {'k': [{'k': [{'k': 'k'}]}]}, list(range(20)), list(range(300)),
        {F'key{k:03}': k for k in range(300)}, [str(k) for k in range(300)], [[k] for k in range(260)], ['x' * 100] * 5 + ['y' * 100] * 5,
        [str(k) * 30 for k in range(400)], {'z': 1, 'y': {'b': 2, 'a': 3}, 'x': [{'d': 4, 'c': 5}]}, {'a': 1, 'A': 2, 'aa': 3, 'Aa': 4, 'aA': 5, '_': 6, '1': 7},
        {'\u00e9': 1, 'e': 2, 'f': 3, '\u00c9': 4, 'z': 5, '\uffff': 6, '\U00010000': 7, '\ue000': 8},
    ]
    for document in documents:
        q.ask(json.dumps(document).encode('utf8'), '-R')
    for text in [
        b'', b' ', b'[', b'nope', b'{"a": 1} x', b'1 2', b'"\\ud800"', b'["\\ud800"]', b'{"\\ud800": 1}', b'"\\ud83d\\ude00"', b'[1e400]', b'[-1e400]',
        b'[NaN, NaN]', b'[Infinity]', b'{"a": 1, "a": 2, "b": 3}', b'\xef\xbb\xbf{"bom": true}', b'[1.0, 1, 1.00, 1e0, 10e-1]', b'[0.1, 0.10]',
        b'[-0, 0, -0.0, 0.0]', b'[0.0, -0, -0.0]', b'[18446744073709551615, 18446744073709551616]', b'[-9223372036854775808]', b'[-9223372036854775809]',
        b'[9223372036854775807, 9223372036854775808]', '{"k": 1}'.encode('utf-16'), b'  {"ws": 1}  \n', b'{"\\ud800": 1, "a": 2}', b'{"\\uffff": 1, "\\ud83d\\ude00": 2}',
        b'[[[[[[[[[[1]]]]]]]]]]', b'{"a": "\\u0000"}', b'[true, 1, 1.0]', b'[1, true, 1.0]', b'[1.0, 1, true]', b'[false, 0, 0.0, -0.0]',
        b'{"b": [1, 2], "a": [1, 2]}', b'{"b": "b", "a": "a"}', b'{"b": "a", "a": "b"}', b'{"x": {"b": 1, "a": 2}, "a": {"y": 1, "x": 2}}',
    ]:
        q.ask(text, '-R')
    q.variants(json.dumps(documents[0]).encode('utf8'), '-R -a', '-R -e hex', '-R -d md5', '-R -a -e hex')


def run(*command: str, cwd: Path | None = None) -> bytes:
    return subprocess.run(list(command), check=True, capture_output=True, cwd=cwd).stdout


def tool(name: str) -> str | None:
    for folder in ('C:/Program Files/Git/usr/bin', 'C:/Windows/System32'):
        path = Path(folder) / F'{name}.exe'
        if path.exists():
            return str(path)
    return shutil.which(name)


def python_dump(data: bytes, width: int = 16, address: str = '{:08x}: ', group: int = 1, upper: bool = False, preview: bool = True) -> bytes:
    lines = []
    for k in range(0, len(data), width):
        row = data[k:k + width]
        text = row.hex().upper() if upper else row.hex()
        cells = ' '.join(text[j:j + 2 * group] for j in range(0, len(text), 2 * group))
        line = address.format(k) + cells
        if preview:
            line = line.ljust(len(address.format(0)) + width * 2 + (width // group) - 1)
            line += '  ' + ''.join(chr(b) if 0x20 <= b < 0x7F else '.' for b in row)
        lines.append(line)
    return '\n'.join(lines).encode('ascii')


@generator
def hexload(q: Questions):
    import random
    rng = random.Random(0x5EED)
    binary = bytes(rng.randrange(256) for _ in range(200))
    text = b'The quick brown fox jumps over the lazy dog. 0123456789 ABCDEF abcdef; "quoted" <tags> & more text here!\r\n' * 2
    mixed = bytes(range(256))
    zeros = bytes(100) + b'tail' + bytes(64)
    short = b'\x4d\x5a\x90\x00\x03'
    hexish = b'deadbeef cafe 00 11 22 abcd 1234 5678 9abc def0 ' * 3
    samples = {'binary': binary, 'text': text, 'mixed': mixed, 'zeros': zeros, 'short': short, 'hexish': hexish,
               'one': b'A', 'sixteen': b'0123456789abcdef', 'seventeen': b'0123456789abcdefg', 'spaces': b' ' * 40, 'empty': b''}
    dumps: list[bytes] = []
    xxd = tool('xxd')
    od = tool('od')
    hexdump = tool('hexdump')
    certutil = tool('certutil')
    powershell = tool('powershell')
    with tempfile.TemporaryDirectory() as root:
        # The tools run in the folder of the samples, so that the name of that folder is in none of the dumps.
        for name, data in samples.items():
            path = F'{name}.bin'
            (Path(root) / path).write_bytes(data)
            if xxd:
                for options in ([], ['-u'], ['-c', '8'], ['-g', '2'], ['-g', '4'], ['-g', '8'], ['-g', '0'], ['-p'], ['-p', '-c', '20'],
                                ['-e'], ['-b'], ['-i'], ['-c', '32'], ['-s', '3'], ['-o', '0x1000'], ['-c', '1'], ['-g', '2', '-u', '-c', '10']):
                    dumps.append(run(xxd, *options, path, cwd=root))
            if od:
                for options in (['-A', 'x', '-t', 'x1z'], ['-A', 'x', '-t', 'x1'], ['-t', 'x1'], ['-A', 'n', '-t', 'x1'], ['-A', 'x', '-t', 'x2'],
                                ['-A', 'x', '-t', 'x4z'], ['-A', 'd', '-t', 'x1z', '-w8'], ['-A', 'x', '-t', 'x1z', '-v'], ['-A', 'x', '-t', 'x1z', '-w32'],
                                ['-A', 'o', '-t', 'x1z'], ['-c'], ['-A', 'x', '-t', 'x8z']):
                    dumps.append(run(od, *options, path, cwd=root))
            if hexdump:
                for options in (['-C'], ['-C', '-v'], [], ['-x']):
                    dumps.append(run(hexdump, *options, path, cwd=root))
            if certutil and data:
                for kind in ('0', '4', '5', '8', '10', '11', '12', '0x40000004', '0x40000005'):
                    target = F'{name}.{kind}.txt'
                    run(certutil, '-f', '-encodehex', path, target, kind, cwd=root)
                    dumps.append((Path(root) / target).read_bytes())
            if powershell and data and name in ('binary', 'text', 'zeros', 'short', 'sixteen', 'seventeen'):
                out = run(powershell, '-NoProfile', '-Command',
                          F"[Console]::OutputEncoding = [Text.Encoding]::UTF8; Format-Hex -Path '{path}' | Out-String -Width 200", cwd=root)
                # Format-Hex prints the full path of the file, which is replaced by a path that is always the same.
                shown = [line for line in out.splitlines() if b'Path:' in line]
                if len(shown) != 1:
                    raise RuntimeError('the output of Format-Hex has no line with the path')
                out = out.replace(shown[0], shown[0][:shown[0].index(b'Path:')] + B'Path: C:' + BS + B'Samples' + BS + path.encode())
                dumps.append(out)
                dumps.append(out.decode('utf8', 'replace').replace('\r\n', '\n').strip('\n').encode('utf8'))
    for name, data in samples.items():
        dumps.append(python_dump(data))
        dumps.append(python_dump(data, upper=True, address='{:04X}  '))
        dumps.append(python_dump(data, width=8, address='0x{:08x} '))
        dumps.append(python_dump(data, group=2))
        dumps.append(python_dump(data, group=4, width=32))
        dumps.append(python_dump(data, preview=False, address=''))
        dumps.append(python_dump(data, preview=False, address='', width=20, group=20))
        dumps.append(python_dump(data, address='{:06d} | ', width=12))
        dumps.append(data.hex().encode())
        dumps.append(data.hex(' ').encode())
        dumps.append(data.hex(':').encode())
        dumps.append(data.hex(' ', 2).upper().encode())
        dumps.append(data.hex(' ', -4).encode())
        dumps.append('\n'.join(data.hex()[k:k + 64] for k in range(0, 2 * len(data), 64)).encode())
        dumps.append('\r\n'.join(data.hex(' ')[k:k + 48] for k in range(0, 3 * len(data), 48)).encode())
        dumps.append(', '.join(F'0x{b:02x}' for b in data).encode())
        dumps.append(''.join(F'\\x{b:02x}' for b in data).encode())
    seen = set()
    for dump in dumps:
        if dump in seen or len(dump) > LIMIT:
            continue
        seen.add(dump)
        q.ask(dump)
    reference = python_dump(binary)
    xxd_like = python_dump(text[:100])
    q.variants(reference, '-L', '-T', '-B 2', '-D', '-E', '-N', '-W 8', '-v', '-Q')
    q.damaged(reference)
    q.damaged(xxd_like, '-L')
    lines = reference.split(b'\n')
    for variant in [
        b'\n'.join(lines[:1]), b'\n'.join(lines[:2]), b'\n'.join(lines[:3]), b'\r\n'.join(lines), b'\r'.join(lines), b'\n\n'.join(lines),
        b'\x0b'.join(lines), b'\x0c'.join(lines), b'\x1c'.join(lines), b'\x1d'.join(lines), b'\x1e'.join(lines), b'\x1f'.join(lines),
        '\x85'.join(line.decode() for line in lines).encode('utf8'), '\u2028'.join(line.decode() for line in lines).encode('utf8'),
        '\u2029'.join(line.decode() for line in lines).encode('utf8'), '\xa0'.join(line.decode() for line in lines).encode('utf8'),
        b'\n'.join(lines) + b'\n', b'\n'.join(lines) + b'\n\n   \n\t\n', b'\n \n' + b'\n'.join(lines), b'# header\n' + b'\n'.join(lines),
        b'\n'.join(lines) + b'\n# footer', b'\n'.join(lines[:5]) + b'\n...\n' + b'\n'.join(lines[5:]), b'\n'.join(lines[:5] + [b'*'] + lines[5:]),
        b'\n'.join(lines[:5] + [lines[5][:30]] + lines[6:]), b'\n'.join(lines[:5] + [lines[5][:31]] + lines[6:]), b'\n'.join(lines[:-1] + [lines[-1][:20]]),
        b'\n'.join(lines[:-1] + [lines[-1][:21]]), b'\n'.join(lines[:-1] + [lines[-1][:13]]), b'\n'.join(lines[:-1] + [lines[-1][:10]]),
        b'\n'.join(lines[:-1] + [lines[-1][:9]]), b'\n'.join(lines[:-1]), b'\n'.join(b'  ' + line for line in lines), b'\n'.join(b'\t' + line for line in lines),
        b'\n'.join(b'> ' + line for line in lines), b'\n'.join(line + b' |' for line in lines), b'\n'.join(line.replace(b' ', b'  ') for line in lines),
        b'\n'.join(line.replace(b' ', b'\t') for line in lines), b'\n'.join(line.replace(b' ', b'   ') for line in lines),
        b'\n'.join(line.replace(b' ', b'\xc2\xa0') for line in lines), b'\n'.join(line.replace(b' ', b'\xe2\x80\x83') for line in lines),
        b'\n'.join(line.replace(b': ', b':\xc2\xa0') for line in lines), b'\n'.join(line.replace(b': ', b':\x1f') for line in lines),
        b'\n'.join(line[:40].replace(b' ', b'\x1f') for line in lines), b'\n'.join(line[:40] + b'\xc2\xa0\xc3\xa9' for line in lines),
        b'\n'.join(b'\xc3\xa9\xe4\xb8\x96 ' + line for line in lines), b'\n'.join(b'\xf0\x9f\x98\x80 ' + line for line in lines),
        b'\n'.join(line.upper() for line in lines), b'\n'.join(line[10:] for line in lines), b'\n'.join(line[10:58] for line in lines),
        b'\n'.join(line[10:57] for line in lines), b'\n'.join(line[:58] for line in lines), b'\n'.join(line[:58] + b' ' for line in lines),
        b'\n'.join(line[:58] + b'  wrong preview' for line in lines), b'\n'.join(line[:58] + b'  ' + b'.' * 16 for line in lines),
        b'\n'.join(reversed(lines)), b'\n'.join(lines[:3] + lines[2:]), b'\n'.join(lines[:6] + [lines[6].replace(b'0', b'g', 1)] + lines[7:]),
        b'\n'.join(lines[:6] + [lines[6][:25] + b'zz' + lines[6][27:]] + lines[7:]), b'\n'.join(lines[:6] + [lines[6][:25] + b'  ' + lines[6][27:]] + lines[7:]),
        b'\n'.join(lines[:6] + [lines[6][:24] + b'    ' + lines[6][28:]] + lines[7:]), b'\n'.join(lines[:6] + [b'not a hex line at all'] + lines[7:]),
        b'\n'.join(lines[:6] + [b'00000060: zz'] + lines[7:]), b'\n'.join(lines + [b'00000060: zz']), b'\n'.join(lines + [b'000000c8:']),
        b'\n'.join(lines + [b'000000d0: 41 42']), b'\n'.join(lines + [b'000000d0: 41 4']), b'\n'.join(lines + [b'000000d0: 41 42 xx']),
        b'\n'.join(lines[:4] + [lines[4][:34]] + lines[5:]), b'\n'.join(lines[:4] + [lines[4][:34], lines[5][:34]] + lines[6:]),
        b'\n'.join(line[:10] + line[10:58].replace(b' ', b'') for line in lines), b'\n'.join(line[:10] + line[10:58].replace(b' ', b'') + line[58:] for line in lines),
    ]:
        q.ask(variant)
    for odd in [
        b'', b' ', b'\n', b'\n\n \t \n', b'41', b'4', b'414', b'4142', b'41 42', b'41 4', b'41  42', b'41   42', b'41\t42', b'41 42 ', b' 41 42', b'x41 42',
        b'41 42x', b'zz', b'hello world', b'41\n42\n43', b'41\n4243\n44', b'4142\n4344\n45', b'41 42\n43 44\n45', b'41 42\n43 44\n45 4', b'41 42\n43\n44 45',
        b'41 42\n\n43 44', b'0x41 0x42', b'41,42', b'41:42', b'41-42', b'4142 4344', b'4142 4344 45', b'41424344 45464748', b'41424344 4546',
        b'41 4243 44', b'4142 43 4445', b'41 42 4344 45', b'aa bb\nAA BB', b'AB CD\nab cd\nEf 01', b'00: 41 42\n02: 43 44', b'00 41 42\n02 43 44',
        b'0000 4142\n0002 4344', b'0000 4142 4344\n0004 4546 4748', b'ab cd ef 01\nab cd ef 01\n00 11', b'aa\nbb\ncc\ndd', b'aabb\nccdd\nee', b'aabb\nccdd\neeff00',
        b'00 11 22 33  00 11 22 33\n44 55 66 77  44 55 66 77', b'00 11 22 33   00 11 22 33\n44 55 66 77   44 55 66 77', b'1122 3344   5566\n1122 3344   5566',
        b'11 22   33 44\n55 66   77 88\n99 aa   bb cc', b'11 22 33   44\n55 66   77 88', b'aaaa   bbbb   cccc\ndddd   eeee   ffff', b'aaaa   bb   cccccc\ndddd   ee   ffffff',
        b'aa   bbbb   cccccc\ndd   eeee   ffffff', b'aaaaaa   bbbb   cc\ndddddd   eeee   ff', b'aa   bb   cc   dd   ee\n11   22   33   44   55',
        b'aa   bb   cc   dd   ee   ff   00   11   22   33   44\n11   22   33   44   55   66   77   88   99   00   aa',
        b'   '.join(b'%02x' % k for k in range(40)), b'   '.join(b'%04x' % k for k in range(40)), b'   '.join(b'%02x' % k for k in range(200)),
        b'   '.join(b'%02x' % k for k in range(40)) + b'\n' + b'   '.join(b'%02x' % k for k in range(40, 80)),
        b'cafe: de ad\nbabe: be ef', b'cafe  de ad\nbabe  be ef', b'cafe   dead\nbabe   beef', b'dead   cafe\nbeef   babe\n0000   1111',
        b'41 42 43  ABC\n44 45 46  DEF', b'41 42 43  ABC\n44 45 46  XYZ', b'41 42 43 ABC\n44 45 46 DEF', b'41 42 43 |ABC|\n44 45 46 |DEF|',
        b'41 00 43  A.C\n44 ff 46  D.F', b'41 00 43  AxC\n44 ff 46  DyF', b'41 42 43  \xc3\xa9\n44 45 46  DEF', b'e9 42 43  \xc3\xa9BC\n44 45 46  DEF',
        b'41 42 43  ABC\n44 45     DE', b'41 42 43  ABC\n44 45', b'41 42 43  ABC\n44', b'41 42 43\n44 45 46\n47', b'41 42 43\n44 45\n46 47 48', b'41 42 43\n44 45\n46 47',
        b'41 42\n43 44 45\n46 47 48\n49', b'41\n42 43\n44 45 46', b'41 42 43\n44 45 46 47\n48 49 4a', b'\xff\xfe', b'41 42\xff', '41 42 \u00e9'.encode('utf8'),
        '\u00e9 41 42\n\u00e9 43 44'.encode('utf8'), '\u4e16\u754c 41 42\n\u4e16\u754c 43 44'.encode('utf8'), '41 42'.encode('utf-16'),
        '41\u200342\n43\u200344'.encode('utf8'), '41\u00a042'.encode('utf8'), b'41\x1f42', b'41\x1c42', b'41 42\x00', b'41\x0042', b'\x0041 42',
        b'4\x0b1', b'41 42\x0b43 44', b'41 42 \n 43 44 \n', b'\t41 42\t\n\t43 44\t', b'41 42\r\n43 44\r\n', b'41 42\r43 44\r', b'41 42\n\r43 44',
        '\uff14\uff11 \uff14\uff12'.encode('utf8'), '\u0664\u0661 \u0664\u0662'.encode('utf8'), 'a\u017f a\u212a'.encode('utf8'),
        b'A' * 60000, b'41' * 30000, b'41 ' * 20000, (b'41 ' * 16 + b'\n') * 1300, b'4' * 1001, b'41' * 500 + b'\n' + b'42' * 499 + b'\n' + b'43' * 500,
    ]:
        q.ask(odd)
    # the reverse operation
    for name, data in samples.items():
        q.ask(data, '-R')
        q.variants(data, '-R -W 16', '-R -N', '-R -D', '-R -E', '-R -B 2', '-R -B 4 -W 4', '-R -W 20', '-R -N -D -W 32', '-R -B 8', '-R -B 3',
                   '-R -W 1', '-R -N -W 1', '-R -B 2 -D -N', '-R -B 2 -E -W 7')
    q.variants(mixed, '-R -W 0', '-R -W -1', '-R -B 0', '-R -B -1', '-R -W 1000', '-R -B 1000', '-R -B 300 -W 1', '-R -W 0x10', '-R -B 16 -W 2',
               '-R -B 64', '-R -B 50', '-R -B 33', '-R -B 40 -N', '-R -B 20 -D', '-R -N -B 47')
    q.ask(bytes(5000), '-R')
    q.ask(bytes(5000), '-R', '-E', '-W', '64')
    q.ask(bytes(5000) + b'x', '-R')
    q.ask(b'x' + bytes(5000), '-R')
    q.ask(bytes(32) + b'A' * 32 + bytes(48) + b'B' * 3, '-R', '-W', '16')
    q.ask(bytes(32) + b'A' * 32 + bytes(48), '-R', '-W', '16')
    q.ask(bytes(33), '-R', '-W', '16')
    q.ask(bytes(32), '-R', '-W', '16')
    q.ask(bytes(48), '-R', '-W', '16')
    q.ask(bytes(160), '-R', '-W', '16', '-B', '2')
    q.ask(bytes(rng.randrange(256) for _ in range(0x10001 - 1)), '-R', '-W', '64')
    q.ask(bytes(0x10000), '-R')
    q.ask(b'A' * 0x1000, '-R', '-N')


def random_json(rng, depth: int = 0):
    """
    A random JSON value with many repeated and odd scalars.
    """
    scalars = [None, True, False, 0, 1, -1, 255, 256, 65536, 2 ** 32, 2 ** 63, -2 ** 63, 2 ** 64 - 1, 2 ** 64, 0.0, -0.0, 1.0, 1.5,
               1e22, 1e-7, '', 'a', 'b', 'key', 'é', '世界', '\U0001f600', 'x' * 15, 'a,b', 'q"q', "it's", ' sp ', 'l\nf',
               '2024-01-02 10:11:12', '007', '42', '\x7f', '\x00', ' ', '\U0010ffff', '￿']
    kind = rng.randrange(10 if depth < 3 else 6)
    if kind < 6:
        return rng.choice(scalars)
    if kind < 8:
        return [random_json(rng, depth + 1) for _ in range(rng.randrange(5))]
    keys = ['a', 'b', 'c', 'Name', 'Value', '', 'é', 'k,1', 'B', 'aa', '\U0010ffff', 'z' * 16]
    return {rng.choice(keys): random_json(rng, depth + 1) for _ in range(rng.randrange(5))}


def fuzz_csv(q: Questions):
    import random
    rng = random.Random(0xC5F)
    alphabet = ['a', 'b', '1', '0', '7', ',', ',', '"', '"', ' ', '\n', '\r', '\r\n', "'", ';', '\t', 'é', 'x"', '",', '""', ', ']
    for k in range(700):
        text = ''.join(rng.choice(alphabet) for _ in range(rng.randrange(1, 40)))
        argv = [[], [], [], ['-q', "'"], ['-d', ';'], ['-d', 'h:20'], ['-q', 'a'], ['-d', '1', '-q', '0'], ['-p']][rng.randrange(9)]
        q.ask(text.encode('utf8'), *argv)
    # mutated dates and numbers, many in one document
    templates = ['2024-01-02 10:11:12', '2024-01-02T10:11:12.123456', '20240102T101112', '20240102T1011+02:00', '2024-W05-3T10:11:12',
                 '2024W053T101112', '2024-01-02T10:11+01', '2024-12-31T23:59:59Z', '20240102T10+01:30:15', '2024-W52T23:59:59',
                 '20240102T101112.5+01', '2024-02-29 00:00', '1999-W53-7 10:00:00', '2024W01 10:00:00.5']
    pool = '0123456789-:TWZ+., 9999'
    for _ in range(40):
        rows = [['k', 'v']]
        for k in range(60):
            text = list(rng.choice(templates))
            for _ in range(rng.randrange(1, 4)):
                position = rng.randrange(len(text))
                action = rng.randrange(4)
                if action == 0:
                    text[position] = rng.choice(pool)
                elif action == 1:
                    del text[position]
                elif action == 2:
                    text.insert(position, rng.choice(pool))
                else:
                    text[position] = str(rng.randrange(10))
            rows.append([str(k), ''.join(text)])
        q.ask(table(rows))
    for _ in range(400):
        document = random_json(rng)
        if rng.randrange(3):
            document = [random_json(rng, 1) for _ in range(rng.randrange(4))]
        if rng.randrange(4) == 0:
            document = [{rng.choice('abc'): random_json(rng, 2) for _ in range(rng.randrange(4))} for _ in range(rng.randrange(4))]
        argv = [[], [], ['-d', ';'], ['-q', "'"], ['-d', 'h:20']][rng.randrange(5)]
        q.ask(json.dumps(document, ensure_ascii=bool(rng.randrange(2))).encode('utf8'), '-R', *argv)


def fuzz_plist(q: Questions):
    import random
    rng = random.Random(0xB1157)
    leaves = ['<true/>', '<false/>', '<string>s</string>', '<string/>', '<integer>7</integer>', '<integer>-0x10</integer>', '<integer>0x1F</integer>',
              '<real>1.5</real>', '<real>nan</real>', '<data>AAEC</data>', '<data>AAE</data>', '<date>2024-01-02T10:11:12Z</date>', '<key>k</key>',
              '<key>j</key>', '<key></key>', '<key>k</key><true/>', '<other/>', '<other>t</other>', 'text', ' ', '<!-- c -->', '&amp;', '&unknown;',
              '<integer>1_0</integer>', '<real>1_0</real>', '<date>2024-01-02Z</date>', '<date>2024-01Z</date>', '<string>a<b/>c</string>',
              '<integer><true/>5</integer>', '<string>&#1114111;&#65536;</string>']

    def tree(depth: int) -> str:
        kind = rng.randrange(8 if depth < 4 else 5)
        if kind < 5:
            return rng.choice(leaves)
        tag = rng.choice(['dict', 'array', 'dict', 'array', 'plist', 'string', 'key', 'other'])
        return F'<{tag}>' + ''.join(tree(depth + 1) for _ in range(rng.randrange(5))) + F'</{tag}>'
    for _ in range(500):
        body = ''.join(tree(0) for _ in range(rng.randrange(1, 4)))
        head = rng.choice([XML_HEAD, XML_HEAD, b'<?xml version="1.0"?>', b''])
        q.ask(xml(body, head) if head or rng.randrange(2) else b'<plist>' + body.encode('utf8') + b'</plist>')
    valid = [plistlib.dumps(value, fmt=plistlib.FMT_BINARY) for value in (
        {'a': [1, 2.5, 'x', b'y', True, None if False else 'n'], 'b': {'c': datetime.datetime(2024, 1, 2, 3, 4, 5), 'd': plistlib.UID(3) if False else 4}},
        [1, 'two', [3, [4, {'five': 5}]], 'two', 1, 'é世', -5, 2 ** 40, 1e10, b'\x00\xff'],
        {'k' + str(k): k for k in range(20)},
        ['s' * 20, 's' * 20, ['t' * 300], {'u': 'v' * 16}],
    )]
    for _ in range(900):
        data = bytearray(rng.choice(valid))
        for _ in range(rng.randrange(1, 4)):
            position = rng.randrange(8, len(data))
            action = rng.randrange(5)
            if action == 0:
                data[position] = rng.randrange(256)
            elif action == 1:
                data[position] ^= 1 << rng.randrange(8)
            elif action == 2:
                data[position] = rng.choice(b'\x00\x08\x09\x10\x11\x13\x14\x1f\x22\x23\x33\x40\x4f\x50\x5f\x60\x80\x8f\xa0\xa1\xaf\xd0\xd1\xdf\x01\x02\x03')
            elif action == 3:
                data[position] = (data[position] + rng.choice((1, -1))) % 256
            else:
                other = rng.randrange(8, len(data))
                data[position], data[other] = data[other], data[position]
        q.ask(bytes(data))
    for _ in range(500):
        q.ask(json.dumps(random_json(rng), ensure_ascii=bool(rng.randrange(2))).encode('utf8'), '-R')


def fuzz_hexload(q: Questions):
    import random
    rng = random.Random(0x4E7)
    alphabet = ['0', '1', 'a', 'F', 'f', '9', ' ', ' ', ' ', '  ', '\n', '\n', 'g', ':', '|', '.', 'dead', 'be ef', '00 ', 'x', '\t', '\r\n', '   ']
    for _ in range(600):
        text = ''.join(rng.choice(alphabet) for _ in range(rng.randrange(1, 60)))
        q.ask(text.encode('ascii'), *([] if rng.randrange(4) else ['-L']))
    # dumps with columns of equal width, between which the reference implementation chooses by the order of a set
    for _ in range(500):
        lines = []
        widths = [rng.choice((2, 2, 4, 4, 8, 6, 5, 11)) for _ in range(rng.randrange(1, 40))]
        gaps = [rng.choice(('   ', '   ', ' | ', '    ', ' x ', '  ')) for _ in widths]
        lead = rng.choice(('', '', ' ', 'row ', '> '))
        for _ in range(rng.randrange(1, 6)):
            line = lead
            for width, gap in zip(widths, gaps):
                if width in (5, 11):
                    line += ' '.join(F'{rng.randrange(256):02x}' for _ in range((width + 1) // 3))
                else:
                    line += ''.join(rng.choice('0123456789abcdef') for _ in range(width))
                line += gap
            lines.append(line if rng.randrange(8) else line[:rng.randrange(len(line) + 1)])
        q.ask('\n'.join(lines).encode('ascii'), *([] if rng.randrange(4) else ['-L']))
    for _ in range(300):
        data = bytes(rng.choice(b'\x00\x00\x00AAAB\xff abcdefghij\n') if rng.randrange(3) else rng.randrange(256) for _ in range(rng.randrange(0, 300)))
        if rng.randrange(3) == 0:
            data = bytes([rng.randrange(256)]) * rng.randrange(1, 400) + data
        argv = ['-R']
        if rng.randrange(2):
            argv += ['-W', str(rng.choice((1, 2, 3, 4, 7, 8, 16, 20, 32, 33, 100)))]
        if rng.randrange(3) == 0:
            argv += ['-B', str(rng.choice((1, 2, 3, 4, 5, 8, 16)))]
        for flag in ('-D', '-E', '-N'):
            if rng.randrange(4) == 0:
                argv.append(flag)
        q.ask(data, *argv)


FUZZERS = {'csv': fuzz_csv, 'plist': fuzz_plist, 'hexload': fuzz_hexload}


def main():
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    for name in sys.argv[2:] or GENERATORS:
        q = Questions(name)
        GENERATORS[name](q)
        FUZZERS[name](q)
        q.save(folder)


if __name__ == '__main__':
    main()
