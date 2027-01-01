"""
Generates differential test vectors for argument expressions: multibin expressions, numbers,
integer sequences and slices, evaluated by the reference implementation, with and without a
chunk of data.

usage: multibin_vectors.py <output.jsonl>
"""
from __future__ import annotations

import itertools
import json
import sys
import warnings

from refinery.lib.argformats import LazyEvaluation, multibin, number, numseq, pathvar, regexp, sliceobj
from refinery.lib.frame import Chunk
from refinery.lib.types import RepeatedInteger

warnings.simplefilter('ignore')

DATA = b'Binary Refinery!'
META = {'x': 5, 'k': b'KEY', 'name': 'k', 'big': 2 ** 70, 'neg': -3, 'txt': 'text', 'sl': b'2:6', 'lst': [1, 2, 3]}

BINARY = r'''
hello
s:hello
S:hello world
u:hi
a:hi
h:4142
H:6a6B
h:4
h:zz
q:a%20b%2c
q:%zz%4
s:
s:a:b
s:h:41
h:s:41
hex:4142
b64:SGVsbG8=
!hex:AB
hex[-R]:AB
!b64:Hello
b64[-R]:Hello
xor[0xAA]:b64:2c/J2M/e
xor[0x20]:hello
rev:hello
snip[1:3]:hello
snip[::-1]:hello
cca[s:x]:y
ccp[s:x]:y
md5:password
sha1:x
sha256:
hex[-R]:md5:password
!hex:md5:password
nope:hello
nope[1]:hello
hex[-Z]:41
hex[:41
hex]:41
a[b]c[d]:e
x::2
x:1:2
cut::2
cut:-2:
c::2
c:1:2
copy:-4:
copy:2:3:1
copy::
copy:x:
copy:x:x
c:0:100
var:k
v:k
var:x
var:txt
var:lst
var:name
var:var:name
var:nope
var:n*me
var:b*
eat:k
eat:x
e:1+2
e:x*2
e:len(k)
e:size
e:index
E:0x10
eval:x+neg
e:nope
e:x +
le:e:x
be:e:x
le[4]:e:x
be[4]:e:x
le:AB
be:AB
le[1]:ABC
be[2]:ABC
be:e:0
be:e:big
le:e:big
itob:e:x
itob[2]:e:x
itob[-2]:e:x
itob:btoi:ABCD
itob[1]:btoi[2]:ABCD
itob:btoi[-2]:ABCD
itob[4]:range:3
range:4
range:2:6
range:0:10:3
range:x
range:250:260
range:-2:3
range::4
range:4:2
itob:take[:5]:inc:e:x
itob:take[:5]:dec:e:x
itob:take[:5]:inc[8]:h:FE
itob:take[1:4]:range:10
take[:3]:hello
take[1:]:hello
take[::2]:hello
take:hello
itob:take[:6]:cycle:h:0102
itob[4]:take[:3]:rand[5]:ansi
itob[4]:take[:3]:rand[5]:msvc
itob[4]:take[:3]:rand[5,3]:libc
itob[4]:take[:3]:rand[x]:msvb
itob[8]:take[:3]:rand[5]:java
rand:nope
prng[5]:8
prng[x]:4
e:reduce[S+B]:h:010203
reduce[S+B]:h:010203
reduce[S*B,1]:h:020304
reduce[S^B,x]:h:0102
rx:a.b*c
rx:h:5b5d28
pb:/path/to/file.ext
pd:/path/to/file.ext
pd[2:]:/a/b/c/d
pd[:2]:/a/b/c/d
pn:/path/to/file.ext
px:/path/to/file.ext
pn:/path/to/file
px:/path/to/file
pn:a\b\c.tar.gz
px:a\b\c.tar.gz
n:a\nb
n:a\x41\tb
!n:s:tab	here
env:RF_SURELY_NOT_SET_VARIABLE
read:rf_surely_no_such_file.bin
readfrom:s:rf_surely_no_such_file.bin
rng:4
'''.strip('\n').split('\n')

NUMBERS = '''
5
0x10
-3
1+2
x
x+1
x*neg
big
size
index
len(k)
10K
1.5M
2KiB
3GB
1E
1e3
50%
5%
100%
0%
abc
1.5
size//2
e:x+1
le:AB
0x10H
10H
ABH
0xABH
nope+1
k
txt
k[0]
True
None
b'ab'[0]
e:1+
0b101
0o17
1_000
min(x, 3)
x if x > 3 else 0
'''.strip('\n').split('\n')

# The handler pos: the data is 'Binary Refinery!'.
BINARY += r'''
pos:e
pos[1]:e
pos[-1]:e
pos:nope
'''.strip('\n').split('\n')

NUMBERS += r'''
pos:e
pos[1]:e
pos[-1]:e
pos[-2]:e
pos[-3]:e
pos[-4]:e
pos[2]:e
pos[3]:e
pos[0x1]:e
pos[x]:e
pos[1,2]:e
pos:Ref
pos:[a-z]+
pos[-1]:[a-z]+
pos[-1]:
pos:
pos[-1]:$
pos:nope
pos[-1]:nope
pos:(
pos:h:21
pos[-1]:h:21
pos:.$
pos[1]:(?i)r
pos:rx:y!
e:pos:e
'''.strip('\n').split('\n')

REGEXP = r'''
a.b
(??url)
((??ipv4)\x00){2}
(?/x=ab+)c
(?/x=a)(?/y=b)\1
(?/=a)
(?/x y=a)
f:b64
f:nope
f:hex
f:[hex]
f:hostname
f:ipv4
f:b58
f:numarray
yara:41 ?? 4? ?5 [2-4] ~42
y:~??
Y:AB[4]CD[-]EF[2-]
yara:41[ ]
yara:41[-]42
y:4G [1 - 2] zz ~?a ~B?
y:[ - 7 ]ff
rx:a.b
rx:h:5b5d28
(??nope)
(??hex)
(??hexarray),(??hexarray)
(??num)
(??b58)
(??hostname)
(??int)(??str)
(??b64u)=
(??path)
(??winpath)|(??winpath)
(??json)
(??[hex])
(??-hex)
(??hex
(??(??hex))
a(?:b)
h:4142
s:(??hex)
(??date)
(??guid)
var:k
copy::3
'''.strip('\n').split('\n')

NUMSEQS = '''
5
0x10
-3
x
big
hello
s:hello
h:0102
range:4
btoi:ABCD
btoi[2]:ABCD
btoi[-2]:ABCD
btoi[1]:ABC
btoi[2,1]:ABCD
btoi:ABC
btoi:AB
btoi[4]:ABCDEFGH
btoi[3]:ABCDEF
inc:5
dec:5
inc:h:0102
cycle:h:0102
take[:3]:h:0102030405
k
txt
lst
var:k
var:lst
e:x
e:[1,2,3]
[1,2,3]
(4,)
[7]
1,2
1.0
1.5
nope
x+
rand:ansi
copy::2
cut::2
'''.strip('\n').split('\n')

SLICES = '''
1
1:
:5
1:5
1:5:2
::-1
:
x
x:
:x
x:x+2
-1
-1:
neg:
size//2:
k
sl
1:2:3:4
a
1.5
x:neg
0x10:0x20
big:
1+1:2*3
'''.strip('\n').split('\n')

SLICES.append('')


def plain(value, depth=0):
    if value is None:
        return None
    if isinstance(value, RepeatedInteger):
        return {'repeat': str(int(value))}
    if isinstance(value, bool):
        return {'B': value}
    if isinstance(value, int):
        return {'i': str(value)}
    if isinstance(value, float):
        return {'f': repr(float(value))}
    if isinstance(value, str):
        return {'s': value}
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {'b': bytes(value).hex()}
    if isinstance(value, slice):
        return {'slice': [plain(value.start), plain(value.stop), plain(value.step)]}
    if isinstance(value, (list, tuple)):
        return {'l': [plain(v, depth + 1) for v in value]}
    try:
        head = list(itertools.islice(iter(value), 12))
    except Exception:
        return {'?': type(value).__name__}
    return {'head': [plain(v, depth + 1) for v in head]}


def evaluate(kind: str, expression: str, with_data: bool) -> dict:
    case = {'kind': kind, 'expr': expression, 'data': with_data}
    parser = {
        'binary': multibin,
        'path': pathvar,
        'regexp': regexp,
        'number': number,
        'numseq': numseq,
        'slice': lambda e: sliceobj(e),
        'intok': lambda e: sliceobj(e, intok=True),
    }[kind]
    try:
        value = parser(expression)
    except BaseException as error:
        case['error'] = type(error).__name__
        case['stage'] = 'parse'
        return case
    delayed = isinstance(value, LazyEvaluation)
    case['delayed'] = delayed
    if delayed:
        if not with_data:
            return case
        chunk = Chunk(DATA)
        chunk.meta.update(META)
        chunk.meta.index = 3
        try:
            value = value(chunk)
        except BaseException as error:
            case['error'] = type(error).__name__
            return case
        case['after'] = bytes(chunk).hex()
        case['vars'] = sorted(chunk.meta.current.keys())
    elif with_data:
        return {}
    case['value'] = plain(value)
    return case


def main(target: str):
    count = 0
    with open(target, 'w', encoding='utf8', newline='\n') as stream:
        for kind, expressions in (
            ('binary', BINARY),
            ('regexp', REGEXP),
            ('path', ['hello', 's:x', 'var:txt', 'var:k', 'h:4142', 'e:x', 'copy::3', 'nope:x']),
            ('number', NUMBERS),
            ('numseq', NUMSEQS),
            ('slice', SLICES),
            ('intok', SLICES),
        ):
            for expression in expressions:
                for with_data in (False, True):
                    if any(expression.startswith(p) for p in ('rng:', 'prng:')) and kind == 'binary' and 'prng[' not in expression:
                        continue
                    case = evaluate(kind, expression, with_data)
                    if not case:
                        continue
                    stream.write(json.dumps(case, sort_keys=True))
                    stream.write('\n')
                    count += 1
    print(F'{count} argument vectors')


if __name__ == '__main__':
    main(sys.argv[1])
