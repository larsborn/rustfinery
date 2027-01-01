"""
Generates differential test vectors for the expression evaluator: expressions as refinery
arguments use them, evaluated by the reference implementation's own `PythonExpression`.

usage: pyexpr_vectors.py <output.jsonl>
"""
from __future__ import annotations

import json
import random
import sys
import warnings

warnings.simplefilter('ignore')

from refinery.lib.argformats import PythonExpression

VARIABLES = {
    'x': 13,
    'y': -7,
    'z': 0,
    'n': 0x1_0000_0000_0000_0000_0000_0001,
    's': b'refinery',
    'e': b'',
    'f': 2.5,
    't': True,
    'k': [3, 1, 2],
}

CURATED = '''
1
0x10 + 0b11 + 0o7
1_000_000
7 // 2
-7 // 2
7 // -2
-7 % 3
7 % -3
-7 % -3
7.5 // 2
-7.5 % 2
2 ** 10
2 ** -2
(-2) ** 3
-2 ** 2
2 ** 3 ** 2
10 / 4
10 / 5
1 / 3
0.1 + 0.2
1e3
1e16
1e22
1e-5
123456789.123456789
1.0
-0.0
5 << 3
-5 >> 1
1 << 70
~5
~-1
6 & 3
6 | 3
6 ^ 3
6 @ 3
True + True
True & False
True | False
not 0
not 5
0 or 5
3 and 0
3 and 4
0 and 4
None or 2
1 < 2 < 3
1 < 2 > 3
1 == 1.0
1 != 2
2 if 1 else 3
2 if 0 else 3
x + y * z
x * y
x - y
x / y
x // y
x % y
x ** 2
n + 1
n * n
n >> 64
n % 1000
n // 7
-n // 7
n & 0xFF
len(s)
len(e)
s + s
s * 2
2 * s
s[0]
s[-1]
s[1:3]
s[::-1]
s[::2]
s[5:1:-1]
s[10:]
s[:-2]
s[100]
e[0]
s == b'refinery'
s == 'refinery'
'ab' + 'cd'
'ab' * 3
'abc'[1]
len('abc')
b'a' in s
b'z' in s
114 in s
b'ef' in s
s < b'z'
k[0] + k[-1]
len(k)
sum(k)
min(k)
max(k)
min(3, 1, 2)
max(x, y)
abs(y)
abs(-2.5)
sorted(k)
list(range(5))
list(range(2, 10, 3))
list(range(5, 0, -2))
sum(range(10))
int('42')
int('ff', 16)
int('0x1f', 0)
int(' 12 ')
int(3.9)
int(-3.9)
int(True)
float(3)
float('1.5')
bool(0)
bool(s)
bool(e)
hex(255)
hex(-255)
bin(5)
oct(8)
ord('a')
chr(65)
str(12)
repr(12)
round(2.5)
round(3.5)
round(-2.5)
round(2.675, 2)
round(7)
pow(2, 10)
pow(2, 10, 1000)
pow(3, 5, 7)
pow(0x10001, -1, 3120)
pow(3, -2, 7)
pow(-3, -1, 7)
pow(3, -1, -7)
pow(2, -1, 4)
pow(5, -1, 1)
pow(5, -1, -1)
pow(0, -1, 1)
pow(-5, 3, -7)
pow(4, -3, 9)
pow(2, 10, -1000)
divmod(7, 2)
divmod(-7, 2)
any(k)
all(k)
any([0, 0])
all([])
(1, 2)
(1,)
()
[1, 2, 3][1]
[1, 2, 3][::-1]
[1, 2] + [3]
[0] * 3
(1, 2) + (3,)
1, 2
x if x > y else y
x > 0 and y < 0
x < 0 or y < 0
x == 13
t + 1
f * 2
f // 1
int(f)
x / f
1 / z
1 // z
1 % z
1.0 / z
2 ** 0.5
(-8) ** (1/3)
s + 1
1 + s
s[1.5]
len(5)
undefined
undefined + 1
int('zz')
int('')
chr(-1)
ord('ab')
1 +
(1
)
08
1 2
x y
b'\\x00\\xff'
b'\\n\\t\\\\'
'\\x41'
'\\u0041'
b'abc'[0] + 1
int.from_bytes(b'\\x01\\x02', 'little')
int.from_bytes(b'\\x01\\x02', 'big')
int.from_bytes(s, 'little')
(513).to_bytes(2, 'little')
(513).to_bytes(2, 'big')
(255).to_bytes(1, 'big')
(256).to_bytes(1, 'big')
x.bit_length()
n.bit_length()
(0).bit_length()
s.hex()
s.upper()
s.lower()
s.startswith(b're')
s.endswith(b'ry')
s.find(b'fin')
s.find(b'zzz')
s.count(b'e')
bytes(3)
bytes([65, 66])
bytes(range(3))
bytearray(b'ab')
bytes.fromhex('4142')
s.decode()
'abc'.encode()
'ABC'.lower()
'abc'.upper()
5 in k
5 not in k
x is None
None is None
x is not None
1 if None else 2
[] or 5
[0] and 5
3 > 2 > 1 > 0
3 > 2 < 1
1 <= 1 >= 1
0x7FFFFFFFFFFFFFFF + 1
-0x8000000000000000 - 1
0xFFFFFFFFFFFFFFFF * 0xFFFFFFFFFFFFFFFF
10 ** 30
10 ** 30 // 7
-(10 ** 30) // 7
10 ** 30 % 7
(10 ** 30) / 3
int(1e20)
1e308 * 10
float('inf')
float('nan') == float('nan')
5 // 2.0
5 % 2.5
-5 % 2.5
divmod(5.5, 2)
abs(-0.0)
max(1, 2.5)
min(1.0, 1)
max(s)
min(s)
sum(s)
sorted(s)
list(s)
tuple(k)
list('ab')
s[0:0]
s[-100:100]
s[::-100]
s[::0]
k[1:]
k[5]
k[-5]
'%d' % 5
'a' < 'b'
'a' < 1
[1, 2] < [1, 3]
[1, 2] == [1, 2]
(1, 2) == [1, 2]
b'a' == 'a'
1 == True
0 == False
'' == b''
not not x
- - x
+ x
+s
-s
~f
~s
x & f
x << -1
x >> -1
1 << 1.0
'''.strip('\n').split('\n')


def generate(rng: random.Random, depth: int) -> str:
    def atom():
        choice = rng.randrange(14)
        if choice < 4:
            return str(rng.choice([0, 1, 2, 3, 5, 7, 8, 13, 255, 256, 2 ** 64 - 1, 10 ** 20]))
        if choice < 6:
            return rng.choice(['x', 'y', 'z', 'n', 't'])
        if choice == 6:
            return rng.choice(['s', 'e', "b'ab'", "b'\\x00\\xff'", "'cd'"])
        if choice == 7:
            return rng.choice(['f', '0.5', '2.0', '1.5'])
        if choice == 8:
            return rng.choice(['k', '[1, 2]', '(3, 4)', '[]'])
        if choice == 9:
            return hex(rng.randrange(1 << 9))
        if choice == 10:
            return rng.choice(['True', 'False', 'None'])
        return str(rng.randrange(-20, 20))
    if depth <= 0:
        return atom()
    choice = rng.randrange(20)
    a = generate(rng, depth - 1)
    b = generate(rng, depth - 1)
    if choice < 8:
        op = rng.choice(['+', '-', '*', '//', '%', '/', '&', '|', '^', '@', '<<', '>>'])
        if op in ('<<', '>>'):
            b = str(rng.randrange(0, 40))
        return F'({a} {op} {b})'
    if choice == 8:
        return F'({a} ** {rng.randrange(0, 5)})'
    if choice == 9:
        return F'({rng.choice(["-", "~", "+", "not "])}{a})'
    if choice in (10, 11):
        op = rng.choice(['<', '>', '<=', '>=', '==', '!=', 'in', 'not in'])
        return F'({a} {op} {b})'
    if choice == 12:
        return F'({a} {rng.choice(["and", "or"])} {b})'
    if choice == 13:
        return F'({a} if {b} else {generate(rng, depth - 1)})'
    if choice == 14:
        f = rng.choice(['len', 'abs', 'int', 'bool', 'hex', 'min', 'max', 'sum', 'str', 'ord', 'chr', 'sorted', 'float', 'round', 'bytes', 'list', 'any', 'all'])
        return F'{f}({a})'
    if choice == 15:
        return F'{rng.choice(["min", "max", "divmod"])}({a}, {b})'
    if choice == 16:
        return F'{a}[{rng.randrange(-3, 4)}]'
    if choice == 17:
        parts = [rng.choice(['', str(rng.randrange(-4, 5))]) for _ in range(rng.choice([2, 3]))]
        return F'{a}[{":".join(parts)}]'
    if choice == 18:
        return F'[{a}, {b}]'
    return atom()


def plain(value):
    if isinstance(value, bool) or value is None:
        return repr(value)
    if isinstance(value, (bytearray, memoryview)):
        return repr(bytes(value))
    if isinstance(value, (list, tuple)):
        body = ', '.join(plain(v) for v in value)
        if isinstance(value, tuple):
            return F'({body},)' if len(value) == 1 else F'({body})'
        return F'[{body}]'
    return repr(value)


def evaluate(source: str) -> dict:
    case = {'expr': source}
    try:
        parsed = PythonExpression(source, all_variables_allowed=True)
    except Exception as error:
        case['error'] = type(error).__name__
        case['stage'] = 'parse'
        return case
    try:
        missing = [name for name in parsed.variables if name not in VARIABLES]
        if missing:
            case['error'] = 'ParserVariableMissing'
            return case
        value = parsed(dict(VARIABLES))
    except Exception as error:
        case['error'] = type(error).__name__
        return case
    if isinstance(value, (range, map, filter, zip, reversed, set, frozenset, dict, type, complex)) or callable(value):
        return {}
    if isinstance(value, (bytes, bytearray, str, list, tuple)) and len(value) > 300:
        return {}
    try:
        text = plain(value)
    except ValueError:
        return {}
    if len(text) > 400:
        return {}
    case['result'] = text
    return case


CURRENT = [None, 0.0]


def watchdog():
    """
    Ends the process when one expression takes too long, and names the expression: the generator
    is then adjusted so that it does not produce it.
    """
    import os
    import time
    while True:
        time.sleep(1)
        source, started = CURRENT
        if source is not None and time.monotonic() - started > 5:
            print(F'expression takes too long: {source}', file=sys.stderr)
            sys.stderr.flush()
            os._exit(3)


def main(target: str):
    import threading
    import time
    threading.Thread(target=watchdog, daemon=True).start()
    rng = random.Random(0xBAADF00D)
    sources = list(CURATED)
    for _ in range(6000):
        sources.append(generate(rng, rng.choice([1, 1, 2, 2, 3])))
    seen = set()
    count = 0
    with open(target, 'w', encoding='utf8', newline='\n') as stream:
        for source in sources:
            if source in seen:
                continue
            seen.add(source)
            CURRENT[:] = source, time.monotonic()
            case = evaluate(source)
            CURRENT[0] = None
            if not case:
                continue
            stream.write(json.dumps(case))
            stream.write('\n')
            count += 1
    print(F'{count} expression vectors')


if __name__ == '__main__':
    main(sys.argv[1])
