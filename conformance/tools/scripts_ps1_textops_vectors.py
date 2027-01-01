"""
Vectors for `refinery.lib.scripts.ps1.analysis.textops` (Rust: `src/scripts/ps1/analysis/textops.rs`
and `textops/strre.rs`), compared by `tests/scripts_ps1_textops.rs`.

Writes
  conformance/core/scripts_ps1_textops_re.jsonl   Python `re` over `str` (fixed and random patterns)
  conformance/core/scripts_ps1_textops.jsonl      every function of textops over many inputs

Encoding
  text     {"s": text} or {"u": [code points]} (text with a lone surrogate)
  fact     "U" | "N" | {"t": type} | {"c": type, "p": payload}
  payload  {"b": bool} {"i": "digits"} {"f": "repr"} {"d": [sign, "digits", exponent]}
           {"s": text} {"u": [code points]} {"a": [facts]}
  raised   {"raise": "ExceptionName"}

Run: oracle/.venv/Scripts/python.exe -I conformance/tools/scripts_ps1_textops_vectors.py
"""
from __future__ import annotations

import decimal
import json
import random
import re
import sys

from pathlib import Path

from refinery.lib.scripts.ps1 import data
from refinery.lib.scripts.ps1.analysis import textops as X
from refinery.lib.scripts.ps1.analysis import values as V

sys.setrecursionlimit(10000)

ROOT = Path(__file__).resolve().parents[2]
T = data.named_type


def out_text(s: str):
    if len(s) > 2000:
        return {'L': [len(s), text(s[:64]), text(s[-64:])]}
    return text(s)


def text(s: str):
    try:
        s.encode('utf-8')
        return {'s': s}
    except UnicodeEncodeError:
        return {'u': [ord(c) for c in s]}


def payload(p):
    if isinstance(p, bool):
        return {'b': p}
    if isinstance(p, int):
        return {'i': str(p)}
    if isinstance(p, float):
        return {'f': repr(p)}
    if isinstance(p, decimal.Decimal):
        sign, digits, exponent = p.as_tuple()
        return {'d': [sign, ''.join(map(str, digits)), exponent]}
    if isinstance(p, str):
        return out_text(p)
    if isinstance(p, tuple):
        return {'a': [fact(f) for f in p]}
    raise TypeError(p)


def fact(f):
    if f is V.UNKNOWN:
        return 'U'
    if f is V.NULL:
        return 'N'
    if isinstance(f, V.Ps1Typed):
        return {'t': str(f.type)}
    if isinstance(f, V.Ps1Constant):
        return {'c': str(f.type), 'p': payload(f.payload)}
    if isinstance(f, V.Ps1Array):
        return {'A': str(f.type), 'e': [fact(e) for e in f.elements]}
    raise TypeError(f)


def raised(e: BaseException):
    return {'raise': type(e).__name__}


def call(function, *args, **kwargs):
    try:
        return True, function(*args, **kwargs)
    except Exception as e:
        return False, e


# ------------------------------------------------------------------------------------------------
# Python `re` over `str`
# ------------------------------------------------------------------------------------------------

def re_row(pattern: str, flags: int, subject: str):
    row = {'pattern': text(pattern), 'flags': flags, 'text': text(subject)}
    try:
        compiled = re.compile(pattern, flags)
    except (re.error, OverflowError, RecursionError, ValueError) as e:
        row['result'] = raised(e)
        return row
    matches = []
    for m in compiled.finditer(subject):
        groups = [None if g is None else text(g) for g in m.groups()]
        matches.append([m.start(), m.end(), groups])
    split = [None if p is None else text(p) for p in compiled.split(subject)]
    search = compiled.search(subject)
    full = compiled.fullmatch(subject)
    row['result'] = {
        'groups': compiled.groups,
        'names': sorted(compiled.groupindex.items(), key=lambda kv: kv[1]),
        'matches': matches,
        'split': split,
        'sub': text(compiled.sub(lambda m: '<' + m.group(0) + '>', subject)),
        'search': None if search is None else [search.start(), search.end()],
        'full': None if full is None else [full.start(), full.end()],
    }
    return row


FIXED_PATTERNS = [
    'a', 'abc', 'a|b', '.', '..', '.*', '.+?', 'a*', 'a+', 'a?', 'a{2}', 'a{1,2}', 'a{,2}', 'a{2,}', '{', '}', 'a{',
    'a{1', 'a{1,', 'a{}', '\\w', '\\W', '\\d', '\\D', '\\s', '\\S', '\\w+', '\\W+', '\\d+', '\\s+', '\\b', '\\B',
    '\\bw', 'w\\b', '\\Bo', '^', '$', '^a', 'a$', '\\Aa', 'a\\Z', '[a-c]', '[^a]', '[^a-c]+', '[\\w-]', '[é-ü]',
    '[^é]', '[^\\s]', '[\\s\\d]', '[\\W\\d]', '[Kk]', '[ſs]', '[\u0100-\u017f]+', '[\\u00e0-\\u00ff]', '\\u00e9',
    '\\x41', '\\xe9', '\\101', '\\0', '\\07', '\\x7', '\\u12', '\\U0001F600', '\\U00110000', '\\N{EM DASH}',
    '(a)', '(a)(b)?', '(?:ab)+', '(?P<x>a)(?P=x)', '(a)\\1', '(?P<x>a)|b', '(?<=a)b', '(?<!a)b', '(?=a)', '(?!a).',
    '(?<=é)l', '(?<=.)l', '(?<!.)l', '(?<=\\w)\\W', '(?<=[aé])x', '(?<=ab|cd)e', '(?<=a|bc)', '(?<=a*)b',
    '(?>a+)a', 'a++', 'a*+b', '(?i)k', '(?i)s', '(?i)ß', '(?i)\u212a', '(?i)\u017f', '(?i)i', '(?i)\u0130',
    '(?i)\u0131', '(?i)σ', '(?i)ς', '(?i)µ', '(?i)[a-z]+', '(?i)[k]', '(?i)[^k]', '(?i)[\u212a]', '(?i)[ſ]',
    '(?i)[^\\W]', '(?a)\\w+', '(?a)\\b', '(?ai)k', '(?i:k)K', '(?-i:k)', '(?s).', '(?m)^a', '(?m)a$', '(?x) a b # c',
    '(?x)[ ]', 'a(?i)b', '(?L)a', '(?au)a', '(?i', '(?', '(?P', '(?P<', '(?P<1>a)', '(?P<x>a)(?P<x>b)', '(?P=y)',
    '(?(1)a|b)', '(a)?(?(1)b|c)', '(?(1)a)', '(?(x)a)', '(?(0)a)', '(a)(?(2)b)', '(', ')', 'a)', '[', '[a', '[]',
    '[]a]', '[^]a]', '[a-]', '[-a]', '[z-a]', '[\\d-z]', '*', 'a**', 'a*?', 'a{2}{3}', '^*', '\\', 'a\\', '\\q',
    '\\8', '\\1', '(a)\\2', '(a\\1)', '\\9', '\\00', '\\400', '(?#comment)a', '(?#unterminated', '(?<x>a)',
    '(?i)(a)\\1', '(?i)(é)\\1', '(?i)(k)\\1', 'a{4294967295}', 'a{4294967294}', 'a{3,2}', '(?:)*', '(?:^)*', '(?!)',
    '\\Z', '\\A', 'é+', 'é*?', '[😀-😂]', '😀', '\ud800', '[\ud800-\udfff]', '.\ud800', '(?u)\\w', '(?a:\\w)',
    '(?i)[\U00010400-\U0001044f]', '(?i)\U00010400', '(?i)[\u00c0-\u00de]', '[\\x00-\\x7f]+', '[^\\x00-\\x7f]',
    '[\u2000-\u200a]', '\\s', '(?i)[A-Z]', '(?i)[^A-Z]', '(?i)[\u0390]', '(?i)\u1fd3', '(?i)[\u0345]', '[\\b]',
    '\\a\\f\\n\\r\\t\\v', '(?x)\\ a', 'x(?x)y', '(?-x:a b)', '(?x:a b)', '(?x)(?-x:a b)', '(?x)[#]', '(?x)a#b\nc',
]

FIXED_SUBJECTS = [
    '', 'a', 'abc', 'banana', 'aab', 'AbC', 'héllo wörld', 'é', 'ÉÉé', 'kK\u212a', 'sSſ', 'iIİı', 'Straße STRASSE',
    'σΣς', 'µΜμ', '٣٤ 12', 'a\nb\n', '\n', 'a b\tc\x1cd\u2003e', '😀x😁', 'x\ud800y', 'ab\ncd', '_x_', 'ab ab',
    '\u0390\u1fd3', '\u0345\u03b9\u1fbe', 'aaaa', 'cdeabe', 'élal', 'w éw', 'Ǆǅǆ', 'ꭰᏸ',
]

ALPHABET = list('abcAB k_ -.') + ['é', 'É', 'ß', 'ſ', '\u212a', 'K', 's', 'S', 'i', 'I', 'İ', 'ı', 'σ', 'Σ', 'ς',
                                 'µ', '٣', '1', '\u2003', '\n', '\x1c', '😀', 'Ǆ', 'ǅ']
ATOMS = [
    'a', 'b', 'k', 's', 'é', 'K', 'ß', 'ſ', '\u212a', '.', '\\w', '\\W', '\\d', '\\D', '\\s', '\\S', '\\b', '\\B',
    '^', '$', '[a-c]', '[^a]', '[\\w-]', '[é-ü]', '[^\\s]', '[Kk]', '[^é]', '[\u00c0-\u00ff]', '\\u00e9', '\\x41',
    '[a-zA-Z]', '[^\\W\\d]', '[ſ]', '[\u212a]', 'İ', 'ı', 'σ', '😀', '[😀-😂]', ' ', '\\n', '٣',
]
QUANTIFIERS = ['', '', '', '*', '+', '?', '{2}', '{1,3}', '*?', '+?', '??', '{0,2}?', '*+']
FLAGS = [0, re.IGNORECASE, re.IGNORECASE | re.DOTALL, re.MULTILINE, re.IGNORECASE | re.MULTILINE | re.DOTALL,
         re.ASCII, re.ASCII | re.IGNORECASE, re.VERBOSE]


def random_piece(rng: random.Random, depth: int = 0) -> str:
    kind = rng.random()
    if depth < 2 and kind < 0.12:
        inner = ''.join(rng.choice(ATOMS) for _ in range(rng.randint(1, 2)))
        return '(' + inner + ')' + rng.choice(QUANTIFIERS[:6])
    if depth < 2 and kind < 0.18:
        a = rng.choice(ATOMS)
        b = rng.choice(ATOMS)
        return '(?:' + a + '|' + b + ')'
    if kind < 0.24:
        a = rng.choice([x for x in ATOMS if x not in ('^', '$', '\\b', '\\B')])
        return rng.choice(['(?<=', '(?<!', '(?=', '(?!']) + a + ')'
    atom = rng.choice(ATOMS)
    if atom in ('^', '$', '\\b', '\\B'):
        return atom
    return atom + rng.choice(QUANTIFIERS)


def random_pattern(rng: random.Random) -> str:
    pieces = ''.join(random_piece(rng) for _ in range(rng.randint(1, 4)))
    if rng.random() < 0.15:
        pieces += '|' + ''.join(random_piece(rng) for _ in range(rng.randint(1, 2)))
    return pieces


def random_subject(rng: random.Random) -> str:
    return ''.join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 12)))


def re_rows():
    rows = []
    for pattern in FIXED_PATTERNS:
        for flags in (0, re.IGNORECASE):
            for subject in FIXED_SUBJECTS:
                rows.append(re_row(pattern, flags, subject))
    rng = random.Random(0x7E0)
    for _ in range(6000):
        pattern = random_pattern(rng)
        flags = rng.choice(FLAGS)
        for _ in range(3):
            rows.append(re_row(pattern, flags, random_subject(rng)))
    return rows


# ------------------------------------------------------------------------------------------------
# textops
# ------------------------------------------------------------------------------------------------

def result_of(ok, value, encode):
    return encode(value) if ok else raised(value)


DOTNET_PATTERNS = [
    'a', '(?<n>a)', "(?'n'a)", '(?<n>a)\\k<n>', "(?'n'a)\\k'n'", '\\k<n>', '(?<n>a)(b)', '(a)(?<n>b)', '(?<=a)b',
    '(?<!a)b', '[(?<n>a)]', '\\(?<n>a)', '{,3}', 'a{,3}', 'a{2}', 'a{2,}', 'a{2,3}', '{', '}', 'a{x}', 'a{٣}',
    '[a-z-[aeiou]]', '[a\\-[b]]', '[\\]-[a]]', '[]-[a]]', 'x{4294967295}', 'x{4294967294}', '(' * 3 + ')' * 3,
    '(?<1n>a)', '(?<n-m>a)', '(?<n', "(?'n", '\\k<1>', '(', '[', '[^]-[a]', '(?<é>a)', '\\', 'a\\', '(?i)a',
    '\\p{L}', '\\d+', '(?<a>x)(?<b>y)', '(a)|(?<b>c)', '\\k<x', '\\k<>', '(?<>a)',
    '(' * 400 + ')' * 400, '(?:' * 3000 + ')' * 3000,
]

REPLACEMENTS = [
    '', 'x', '$1', '$2', '$0', '$&', '$`', "$'", '$_', '$+', '$$', '$', 'a$', '${n}', '${1}', '${0}', '${x}', '${}',
    '${', '$11', '$9', '$01', '$2147483647', '$2147483648', '${2147483648}', '${2147483647}', '$²', '${²}',
    '$٣', '\\1', '$1$2$3', '$n', 'pre$1post', '$1²', '$+$+', '[$`|$&|$\']',
]

REPLACE_CASES = [
    ('(a)(b)?', 'abacab'), ('(?<n>a)', 'banana'), ('a|(b)', 'abc'), ('', 'ab'), ('x*', 'axb'), ('(é)', 'éa'),
    ('(?i)K', 'k\u212aK'), ('(\\w)(\\w)', 'héllo'), ('(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)', 'abcdefghijk'),
    ('(?<a>x)(?<b>y)', 'xyxy'), ('.', 'é😀'), ('b', 'abc'), ('(?<n>a)\\k<n>', 'aab'),
]

METHOD_CALLS = []


def add_method(s, method, *args):
    METHOD_CALLS.append((s, method, list(args)))


for s in ['', 'abc', 'Hello World', '  padded  ', '\t\n x \u2003\u00a0', 'héllo', 'a,b;c', 'aXbXc', 'Straße',
          'x\ud800y', '\x1c abc \x1c', 'ABC']:
    for m in ['tostring', 'tolower', 'toupper', 'trim', 'trimstart', 'trimend', 'unknown', 'tochararray']:
        add_method(s, m)
    for a in ['b', 'B', '', 'é', 'abc', 'll', 0, 1, 2, 3, -1, 99]:
        for m in ['contains', 'startswith', 'endswith', 'indexof', 'split', 'substring', 'remove', 'unknown']:
            add_method(s, m, a)
    for a, b in [('b', 'x'), ('', 'x'), ('X', ''), (0, 1), (1, 1), (1, 2), (0, 0), (2, 5), (-1, 1), (1, -1),
                 (0, 'x'), (1, 'ZZ'), ('a', 1), (3, 0), (4, 0), (1, 'é'), ('l', 'L'), (0, 99)]:
        for m in ['replace', 'substring', 'insert', 'remove', 'split']:
            add_method(s, m, a, b)
    add_method(s, 'substring', 0, 1, 2)


def fact_pool():
    S, C, B = T('System.String'), T('System.Char'), T('System.Boolean')
    pool = [V.UNKNOWN, V.NULL, V.Ps1Typed(S), V.Ps1Typed(T('System.Int32'))]
    for s in ['', 'abc', 'a,b,c', ' a  b ', '42', '-10', '+5', ' 5', '0x1F', 'FF', '1FF', '-FF', 'FFFFFFFF',
              '7FFFFFFF', '80000000', '101', '777', '1.5', 'héllo', 'K', 'SGVsbG8=', 'SGVsbG8', 'S G V s\nb G 8 =',
              '{0}', '{0,5}', '{0:X}', 'a\u2003b', 'Straße', '-40000', '40000', '255', '256', 'aXbXc', 'b']:
        pool.append(V.Ps1Constant(S, s))
    for c in ['a', 'A', 'é', ' ', '\u2003', '7']:
        pool.append(V.Ps1Constant(C, c))
    pool += [V.Ps1Constant(B, True), V.Ps1Constant(B, False)]
    for name, values in [('System.Int32', [0, 1, 2, 5, -1, 72, 105, 255, 65, 2147483647, -2147483648, 10, 16]),
                         ('System.Int64', [-1, 5, 2 ** 40]), ('System.Byte', [0, 72, 255]), ('System.SByte', [-1]),
                         ('System.Int16', [-1, 300]), ('System.UInt16', [65535]), ('System.UInt32', [4294967295]),
                         ('System.UInt64', [18446744073709551615])]:
        for v in values:
            pool.append(V.Ps1Constant(T(name), v))
    D = T('System.Double')
    for f in [1.5, -2.5, 2.5, 0.5, 3.5, -0.0, 0.0, 36.0, 2.0, 10.0, -3.0, 1e300, float('nan'), float('inf'), 1e16]:
        pool.append(V.Ps1Constant(D, f))
    M = T('System.Decimal')
    for d in ['2.5', '-3.75', '3.5', '0.5', '-0.5', '79228162514264337593543950335', '1.00', '10']:
        pool.append(V.Ps1Constant(M, decimal.Decimal(d)))
    OA, SA, IA, CA, BA = (T('System.Object[]'), T('System.String[]'), T('System.Int32[]'), T('System.Char[]'),
                          T('System.Byte[]'))
    i32 = lambda v: V.Ps1Constant(T('System.Int32'), v)  # noqa
    st = lambda v: V.Ps1Constant(S, v)  # noqa
    pool += [
        V.Ps1Constant(OA, (st('a'), st('b'))),
        V.Ps1Constant(OA, (i32(72), i32(105))),
        V.Ps1Constant(OA, (st('x'), i32(3))),
        V.Ps1Constant(OA, (st(','), i32(2))),
        V.Ps1Constant(OA, (st(','), i32(1))),
        V.Ps1Constant(OA, (st(','), i32(0))),
        V.Ps1Constant(OA, (st(','), i32(-1))),
        V.Ps1Constant(OA, (st('b'), st('X'))),
        V.Ps1Constant(OA, (st('(a)'), st('[$1]'))),
        V.Ps1Constant(OA, (st('a'), st('$2147483648'))),
        V.Ps1Constant(OA, (st('['), st('x'))),
        V.Ps1Constant(OA, (V.NULL, st('b'), st('c'))),
        V.Ps1Constant(OA, (st('a'), st('b'), st('c'))),
        V.Ps1Constant(OA, ()),
        V.Ps1Constant(SA, (st('a'), st('b'))),
        V.Ps1Constant(SA, (V.NULL, st('b'), st('c'))),
        V.Ps1Constant(IA, (i32(1), i32(2))),
        V.Ps1Constant(CA, (V.Ps1Constant(C, 'H'), V.Ps1Constant(C, 'i'))),
        V.Ps1Constant(BA, tuple(V.Ps1Constant(T('System.Byte'), b) for b in b'Hello')),
        V.Ps1Constant(BA, tuple(V.Ps1Constant(T('System.Byte'), b) for b in b'\xff\xfeH\x00i\x00')),
        V.Ps1Constant(BA, tuple(V.Ps1Constant(T('System.Byte'), b) for b in b'\xc3\xa9\x80')),
        V.Ps1Constant(OA, (i32(300),)),
        V.Ps1Constant(OA, (st('ab'), st('cd'))),
        V.Ps1Constant(OA, (st('a b'),)),
    ]
    return pool


def textops_rows():
    rows = []
    add = rows.append
    for p in DOTNET_PATTERNS:
        ok, v = call(X.dotnet_regex_pattern, p)
        add({'fn': 'dotnet_regex_pattern', 'args': [text(p)], 'result': result_of(ok, v, out_text)})
        add({'fn': 'reads_alike_from_the_right', 'args': [text(p)], 'result': X.reads_alike_from_the_right(p)})
    for p in ['.', '\\.', 'a', '[ab]', '[a\\]]', '[]', '[a\\]', '\\d', '\\w', '\\٣', '\\b', '\\k', 'ab', '[^a]',
              '\\', '[', '|', '\\\\', '[\\\\]', '[a]]', 'é', '\n', '[\\n]', '\\p', '\\x']:
        add({'fn': 'reads_alike_from_the_right', 'args': [text(p)], 'result': X.reads_alike_from_the_right(p)})
    for p in DOTNET_PATTERNS[:46]:
        for r in REPLACEMENTS[:12]:
            for s in ['abc', 'aaa', 'xyz']:
                for flags in (0, re.IGNORECASE):
                    ok, v = call(X.dotnet_regex_replace, p, r, s, flags=flags)
                    add({'fn': 'dotnet_regex_replace', 'args': [text(p), text(r), text(s), flags],
                         'result': result_of(ok, v, out_text)})
    for p, s in REPLACE_CASES:
        for r in REPLACEMENTS:
            for flags in (0, re.IGNORECASE):
                ok, v = call(X.dotnet_regex_replace, p, r, s, flags=flags)
                add({'fn': 'dotnet_regex_replace', 'args': [text(p), text(r), text(s), flags],
                     'result': result_of(ok, v, out_text)})
    for s in ['', 'AAAA', 'AAAA=', 'AA==', 'AAA=', 'A===', 'AA=', 'A', 'AB', 'ABC', '=AAA', 'AB=A', 'QQ==QQ==',
              'QR==', 'QUI=', 'QUJ=', 'SGVsbG8=', 'SGVs bG8=', 'S\tG\rV\ns bG8=', 'SGVsbG8', 'SGV\u00e9bG8=',
              'SGVsbG8=\x0b', '++//', '-_', 'AAA==', 'AA===', ' ', 'SGVsbG8gV29ybGQ=']:
        v = X.dotnet_from_base64(s)
        add({'fn': 'dotnet_from_base64', 'args': [text(s)], 'result': None if v is None else v.hex()})
    for s, m, args in METHOD_CALLS:
        ok, v = call(X.apply_string_method, s, m, args)
        enc = lambda r: {'list': [text(x) for x in r]} if isinstance(r, list) else (  # noqa
            {'b': r} if isinstance(r, bool) else ({'i': str(r)} if isinstance(r, int) else out_text(r)))
        add({'fn': 'apply_string_method', 'args': [text(s), m, [a if isinstance(a, int) else text(a) for a in args]],
             'result': result_of(ok, v, enc)})
    pool = fact_pool()
    for f in pool:
        ok, v = call(X.format_arguments, f)
        add({'fn': 'format_arguments', 'args': [fact(f)],
             'result': result_of(ok, v, lambda r: None if r is None else [fact(x) for x in r])})
    S = T('System.String')
    i32 = lambda v: V.Ps1Constant(T('System.Int32'), v)  # noqa
    templates = ['', 'abc', '{0}', '{1}', '{0}{1}', '{{0}}', '{{', '}}', '{', '}', 'a{0', 'a}b', '{0,5}', '{0,-5}|',
                 '{0:X}', '{0:x4}', '{0:D}', '{0:D5}', '{0:d3}', '{0:X99}', '{0:X100}', '{0:D0010}', '{0:N}', '{0:X²}',
                 '{0:}', '{0,999999}', '{0,1000000}', '{0000001}', '{1000000}', '{0,-0}', '{ 0}', '{0 }', '{0:é}',
                 'é{0}ü', '{0,3:X2}', '{-1}', '{0:X}{0:x}', '{01}']
    for t in templates:
        for args in ([], [i32(255)], [i32(-1), i32(7)], [V.Ps1Constant(S, 'xy')], [V.NULL],
                     [V.Ps1Constant(T('System.Int64'), -1)], [V.Ps1Constant(T('System.Byte'), 200)],
                     [V.Ps1Constant(T('System.Double'), 1.5)], [V.Ps1Constant(T('System.Boolean'), True)],
                     [V.Ps1Constant(T('System.Char'), 'c')], [V.UNKNOWN], [V.Ps1Typed(S)],
                     [V.Ps1Constant(T('System.Int16'), -2)], [V.Ps1Constant(T('System.UInt64'), 2 ** 64 - 1)]):
            ok, v = call(X.format_text, t, args)
            add({'fn': 'format_text', 'args': [text(t), [fact(a) for a in args]],
                 'result': result_of(ok, v, lambda r: None if r is None else out_text(r))})
    encodings = ['ascii', 'bigendianunicode', 'default', 'unicode', 'utf7', 'utf8', 'utf32', 'UTF8', 'Unicode',
                 'latin1', 'utf-8', '']
    blobs = [b'', b'Hello', b'H\x00i\x00', b'\x00H\x00i', b'\xc3\xa9', b'\xff', b'\x80abc', b'H\x00\x00\x00',
             b'+AGEAYgBj-', b'+AOk-', b'+', b'a+-b', b'\xef\xbb\xbfhi', b'\xff\xfeh\x00', b'\xfe\xff\x00h',
             b'\xff\xfe\x00\x00h\x00\x00\x00', b'\x00\x00\xfe\xff\x00\x00\x00h', b'\x00\xd8', b'\x00\xd8\x00\xdc',
             b'\xed\xa0\x80', b'\x00\x00\x11\x00', b'H\x00i', b'\xff\xfe\xff', b'\xef\xbb\xbf\xff', b'\x7f']
    for e in encodings:
        for b in blobs:
            ok, v = call(X.dotnet_decoded, e, b)
            add({'fn': 'dotnet_decoded', 'args': [e, b.hex()], 'result': result_of(ok, v, lambda r: None if r is None else out_text(r))})
            ok, v = call(X.stream_reader_text, b, e)
            add({'fn': 'stream_reader_text', 'args': [b.hex(), e], 'result': result_of(ok, v, lambda r: None if r is None else out_text(r))})
    return rows


def fact_rows():
    rows = []
    add = rows.append
    pool = fact_pool()
    S = T('System.String')
    i32 = lambda v: V.Ps1Constant(T('System.Int32'), v)  # noqa
    for f in pool:
        add({'fn': 'split_unary', 'args': [fact(f)], 'result': fact(X.split_unary(f))})
        for m in ['tostring', 'tolower', 'trim', 'tochararray', 'toupper']:
            add({'fn': 'string_method', 'args': [fact(f), m, []], 'result': fact(X.string_method(f, m, []))})
        for m in ['tochar', 'tostring', 'frombase64string', 'tobase64string', 'toint32', 'unknown']:
            add({'fn': 'convert_method', 'args': [m, [fact(f)]], 'result': fact(X.convert_method(m, [f]))})
        for e in ['utf8', 'unicode', 'ascii', 'nope']:
            add({'fn': 'decoded_text', 'args': [fact(f), e], 'result': fact(X.decoded_text(f, e))})
        for m in ['Abs', 'Floor', 'Ceiling', 'Round', 'Sqrt', 'Truncate', 'abs']:
            add({'fn': 'math_method', 'args': [m, [fact(f)]], 'result': fact(X.math_method(m, [f]))})
        for m in ['IsNullOrEmpty', 'Concat', 'Format', 'Join']:
            add({'fn': 'string_static', 'args': [m, [fact(f)]], 'result': fact(X.string_static(m, [f]))})
    small = [f for k, f in enumerate(pool) if k % 2 == 0 and (
        not isinstance(f, V.Ps1Constant) or not isinstance(f.payload, float) or f.payload in (1.5, 2.0, -3.0))]
    seconds = [f for k, f in enumerate(pool) if k % 10 == 0] + [
        V.Ps1Constant(S, ','), V.Ps1Constant(S, '-'), V.Ps1Constant(S, 'b'), V.Ps1Constant(S, '(a)'),
        V.Ps1Constant(S, 'A*'), V.Ps1Constant(S, '*b*'), V.Ps1Constant(S, '[a-c]*'), V.Ps1Constant(S, '['),
        i32(16), i32(2), i32(8), i32(10), i32(3), i32(1), i32(0)]
    for f in small:
        for g in seconds:
            for cs in (False, True):
                add({'fn': 'split_operator', 'args': [fact(f), fact(g), cs], 'result': fact(X.split_operator(f, g, cs))})
                add({'fn': 'replace_operator', 'args': [fact(f), fact(g), cs],
                     'result': fact(X.replace_operator(f, g, cs))})
                ok, v = call(X.match_operator, f, g, cs)
                add({'fn': 'match_operator', 'args': [fact(f), fact(g), cs], 'result': result_of(
                    ok, v, lambda r: None if r is None else [r[0], [[k, text(x)] for k, x in r[1].items()]])})
                add({'fn': 'like_operator', 'args': [fact(f), fact(g), cs], 'result': fact(X.like_operator(f, g, cs))})
            add({'fn': 'join_operator', 'args': [fact(f), fact(g)], 'result': fact(X.join_operator(f, g))})
            for m in ['contains', 'startswith', 'indexof', 'split', 'substring', 'remove', 'padleft', 'padright',
                      'endswith']:
                add({'fn': 'string_method', 'args': [fact(f), m, [fact(g)]], 'result': fact(X.string_method(f, m, [g]))})
            for m in ['toint32', 'tobyte', 'toint16', 'toint64']:
                add({'fn': 'convert_method', 'args': [m, [fact(f), fact(g)]], 'result': fact(X.convert_method(m, [f, g]))})
            for m in ['Min', 'Max', 'Pow', 'Round', 'Abs']:
                ok, v = call(X.math_method, m, [f, g])
                add({'fn': 'math_method', 'args': [m, [fact(f), fact(g)]], 'result': result_of(ok, v, fact)})
            for m in ['Join', 'Concat', 'Format', 'IsNullOrEmpty']:
                add({'fn': 'string_static', 'args': [m, [fact(f), fact(g)]], 'result': fact(X.string_static(m, [f, g]))})
    for f in pool[::8]:
        for g in seconds[::3]:
            for h in [V.Ps1Constant(S, 'x'), i32(2), V.Ps1Constant(S, ''), V.NULL]:
                for m in ['replace', 'substring', 'insert', 'remove', 'padleft', 'padright']:
                    add({'fn': 'string_method', 'args': [fact(f), m, [fact(g), fact(h)]],
                         'result': fact(X.string_method(f, m, [g, h]))})
                for m in ['Join', 'Format', 'Concat']:
                    add({'fn': 'string_static', 'args': [m, [fact(h), fact(f), fact(g)]],
                         'result': fact(X.string_static(m, [h, f, g]))})
    small_settings = V.Ps1ValueSettings(max_size=8)
    for f in pool[::3]:
        for g in seconds[::2]:
            add({'fn': 'join_operator_small', 'args': [fact(f), fact(g)],
                 'result': fact(X.join_operator(f, g, small_settings))})
            add({'fn': 'replace_operator_small', 'args': [fact(f), fact(g), False],
                 'result': fact(X.replace_operator(f, g, False, small_settings))})
            add({'fn': 'string_method_small', 'args': [fact(f), 'padleft', [fact(g)]],
                 'result': fact(X.string_method(f, 'padleft', [g], small_settings))})
            add({'fn': 'string_static_small', 'args': ['Concat', [fact(f), fact(g)]],
                 'result': fact(X.string_static('Concat', [f, g], small_settings))})
    return rows


# ------------------------------------------------------------------------------------------------
# mutation, handoff, variable_types over parsed snippets
# ------------------------------------------------------------------------------------------------

MODEL_TEST_FILES = [
    'test/lib/scripts/ps1/analysis/test_variable_types.py',
    'test/lib/scripts/ps1/analysis/test_objects.py',
    'test/lib/scripts/ps1/analysis/test_value_cache.py',
    'test/lib/scripts/ps1/deobfuscation/test_witnessed.py',
    'test/lib/scripts/ps1/deobfuscation/test_open_world_cast_folding.py',
]

OWN_MODEL_SNIPPETS = [
    '$a = 1, 2, 3; [Array]::Reverse($a); $a',
    '$a = 1, 2, 3, 4; [Array]::Reverse($a, 1, 2); $a',
    '$a = 1, 2, 3; [Array]::Reverse($a, 0, 99); $a',
    '$a = 1, 2, 3; [Array]::Reverse($a, -1, 1); $a',
    '$a = 1, 2, 3; [Array]::Reverse($a, 1); $a',
    "$a = 'x', 'y', 'z'; [Array]::Clear($a, 0, 2); $a",
    "$a = 'x', 'y', 'z'; [Array]::Clear($a, 1, 5); $a",
    "$a = 'x', 'y', 'z'; [Array]::Clear($a); $a",
    '$a = 3, 1, 2; [Array]::Sort($a); $a',
    '$a = 3, 1, 1; [Array]::Sort($a); $a',
    "$a = 3, 'b', 2; [Array]::Sort($a); $a",
    "$a = 'b', 'a'; [Array]::Sort($a); $a",
    '$a = 2.5, 1, 3; [Array]::Sort($a); $a',
    '$a = [char]98, [char]97; [Array]::Sort($a); $a',
    '$a = @(3, 1, 2); [Array]::Sort($a); $a',
    '$a = (3, 1, 2); [System.Array]::Reverse($a); $a',
    '$a = 1, 2; [Array]::Reverse([int[]]$a); $a',
    '$p = (1, 2), 3; [Array]::Reverse($p[0]); $p',
    '$a = 1, 2; $a.SetValue(9, 0); $a',
    '$a = 1, 2; [Array]::Copy($a, $b, 2); $b',
    '$a = 1, 2; [Array]::Sort($a, $b); $a',
    '$a = 1, 2; [Array]::Unknown($a); $a',
    '$a = 1,2; $b = $a; $c = @($a); $d = $a[0]; $e = $a.Count',
    '$a = 1,2; $h = @{ k = $a }; $l = ,$a; foreach ($e in $a) { $e }',
    '$a = 1,2; Write-Host $a; Write-Output $a | Out-Null; $a | Select-Object -First 1',
    '$a = 1,2; $y = $x = $a; @{ k = ($x = 1, 2, 3) }',
    '$a = 1,2; $list.Add($a); [string]::Join(" ", $a); [Text.Encoding]::UTF8.GetString($a)',
    '$a = 1,2; [Array]::Copy($a, $b, 2); [Buffer]::BlockCopy($a, 0, $b, 0, 2)',
    'function f { $a = 1,2; $a }; $r = f',
    'function f { $a = 1,2; return $a }; $r = f',
    'class C { [object] M() { $a = 1,2; return $a } }',
    'class C { [object] M() { $a = 1,2; $a } }',
    '$a = 1,2; $s = "$a"; $r = 1..$a; throw $a',
    '$a = 1,2; $b = $a -as [int[]]; $c = $a + 1; $d = -not $a',
    '$a = 1,2; $h[$a] = "v"; $q = $h[$a]',
    '$a = 1,2; Set-Variable y $a; New-Variable z $a',
    '$a = 1,2; $a | ForEach-Object { $_ }; $a | Where-Object { $_ }',
    '$a = 1,2; $a.ForEach({ $_ }); $a.Where({ $_ }); $a.CopyTo($b, 0)',
    '$a = 1,2; Write-Output -NoEnumerate $a; $r = Write-Output $a',
    '$a = 1,2; $r = $(Write-Output $a); $s = @(Write-Output $a)',
    'param($p = $a) $a = 1',
    '$a = 1, 2; $b, $c = $a',
    '$a = 1, 2; switch ($a) { 1 { } }',
    '[string]$q = 5; $q',
    '[int]$q = "7"; $q',
    '[string]$q = 1, 2; $q',
    '[ValidateRange(1,5)][int]$q = 9; $q',
    '$env:zq = 5; $env:zq',
    '[int]$env:zq = 5; $env:zq',
    "$env:zq = ''; $env:zq",
    "foreach ($env:zq in 'a', 'b') { $env:zq }",
    "foreach ($env:zq in 'a', '') { $env:zq }",
    "foreach ($q in 'a', 'b') { $q }",
    "foreach ($q in 'a', 1) { $q }",
    "foreach ($q in 'abc') { $q }",
    '$q = New-Object Net.WebClient; $q.Proxy = $null; $q',
    '$a = $b; $b = $a; $a',
    '$q = Get-Date; $q',
    '$ErrorView; $PID; $env:PID; $global:PID',
    '$q = [string]::Empty; $q',
    '$q = 1; $q = "a"; $q',
    'if ($x) { $q = 1 } else { $q = 2 }; $q',
    'while ($c) { $x.P = 1 }; $x',
    '[object]$q = "abc"; $q',
    '[regex]$q = "a+"; $q',
    '[string]$q = "abc"; $q = 1, 2, 3; $q',
]


def model_snippets() -> list[str]:
    import ast as pyast
    import inspect
    seen: set[str] = set()
    found: list[str] = []

    def add(t: str):
        if t in seen or not t.strip() or len(t) > 4000:
            return
        seen.add(t)
        found.append(t)

    refinery = Path(data.__file__).resolve().parents[4]
    for name in MODEL_TEST_FILES:
        path = refinery / name
        if not path.exists():
            raise FileNotFoundError(path)
        tree = pyast.parse(path.read_text(encoding='utf8'))
        for node in pyast.walk(tree):
            if isinstance(node, pyast.Constant) and isinstance(node.value, str):
                add(node.value)
                add(inspect.cleandoc(node.value))
    for t in OWN_MODEL_SNIPPETS:
        add(t)
    return found


def model_rows():
    from refinery.lib.scripts.analysis.cycles import CycleModel
    from refinery.lib.scripts.ps1.analysis.blocks import build_block_model
    from refinery.lib.scripts.ps1.analysis.cfg import build_control_flow_model
    from refinery.lib.scripts.ps1.analysis.dataflow import build_variable_flow
    from refinery.lib.scripts.ps1.analysis.dominance import build_dominance
    from refinery.lib.scripts.ps1.analysis.handoff import Ps1CallTrust, assignment_handoff, object_handoff
    from refinery.lib.scripts.ps1.analysis.model import build_semantic_model, written_call_slot
    from refinery.lib.scripts.ps1.analysis.mutation import value_after
    from refinery.lib.scripts.ps1.analysis import variable_types as VT
    from refinery.lib.scripts.ps1.ast import stored_value
    from refinery.lib.scripts.ps1.model import Ps1AssignmentExpression, Ps1Script, Ps1Variable, Expression
    from refinery.lib.scripts.ps1.parser import Ps1Parser
    from refinery.lib.scripts.ps1.synth import Ps1Synthesizer

    trusting = Ps1CallTrust(lambda name: True, lambda node: True)
    doubting = Ps1CallTrust(lambda name: False, lambda node: False)
    rows = []
    for src in model_snippets():
        try:
            tree = Ps1Parser(src).parse()
        except Exception:
            continue
        if not isinstance(tree, Ps1Script):
            continue
        try:
            nodes = list(tree.walk_in_order())
            index = {id(n): k for k, n in enumerate(nodes)}
            semantic = build_semantic_model(tree)
            control = build_control_flow_model(tree)
            blocks = build_block_model(tree)
            flow = build_variable_flow(semantic, control, build_dominance(control), blocks,
                                       CycleModel(control, blocks.body_site))
            variables, assigns, after, constrained = [], [], [], []
            for node in nodes:
                if isinstance(node, Ps1Variable):
                    t = VT.type_at(node, flow)
                    o = VT.non_null_type_at(node, flow, None)
                    variables.append([
                        index[id(node)], None if t is None else str(t), None if o is None else str(o),
                        object_handoff(node, trusting).name, object_handoff(node, doubting).name])
                    if written_call_slot(node) is not None:
                        write = flow.reaching_definition(node)
                        stored = stored_value(write) if isinstance(write, Ps1Variable) else None
                        previous = stored.value if stored is not None else None
                        if isinstance(previous, Expression):
                            result = value_after(node, previous)
                            after.append([index[id(node)], index[id(previous)],
                                          None if result is None else Ps1Synthesizer().convert(result)])
                    stored = stored_value(node)
                    if stored is not None and isinstance(stored.value, Expression):
                        converted = VT.value_under_declared_constraint(node, stored.value)
                        binding = semantic.binding_of(node)
                        constrained.append([
                            index[id(node)], None if converted is None else Ps1Synthesizer().convert(converted),
                            VT.constraint_converts(binding, stored.value)])
                elif isinstance(node, Ps1AssignmentExpression):
                    assigns.append([index[id(node)], assignment_handoff(node, trusting).name,
                                    assignment_handoff(node, doubting).name])
        except RecursionError:
            continue
        rows.append({'src': src, 'variables': variables, 'assigns': assigns, 'after': after,
                     'constrained': constrained})
    return rows


def write(name: str, rows: list):
    path = ROOT / 'conformance' / 'core' / name
    with path.open('w', encoding='utf-8', newline='\n') as fd:
        for row in rows:
            fd.write(json.dumps(row, ensure_ascii=False) + '\n')
    print(F'{path.name}: {len(rows)} rows')


if __name__ == '__main__':
    write('scripts_ps1_textops_re.jsonl', re_rows())
    write('scripts_ps1_textops.jsonl', textops_rows())
    write('scripts_ps1_textops_facts.jsonl', fact_rows())
    write('scripts_ps1_textops_models.jsonl', model_rows())
