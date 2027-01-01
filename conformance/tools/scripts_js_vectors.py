"""
Dumps what the Python JavaScript front end (`refinery.lib.scripts.js`: token, utf16, numbers,
lexer, model, strict, parser, synth) computes into `conformance/core/scripts_js_*.jsonl`, which
`tests/scripts_js.rs` replays against the Rust port.

Run with the oracle interpreter:

    oracle/.venv/Scripts/python.exe -I conformance/tools/scripts_js_vectors.py

Encoding conventions (shared with the Rust test):
- a string is a JSON string when it encodes as UTF-8, else `{"h": hex}` of its UTF-8 bytes with
  `surrogatepass` (JS strings hold lone surrogates);
- a float is `{"f": hex}` of its big-endian IEEE-754 bits, a big integer `{"i": decimal}`;
- an enum member is `{"e": value}`; a Python exception is `{"x": "error", "t": type name}`, and
  `ImplementationApproximated` is `{"x": "approx"}`.

Inputs: the snippets in `temp/js/vec/snippets.json` (string constants of the Python JS tests that
look like JS), string constants of the lexer/number tests, a hand-written list covering escapes,
astral characters, lone surrogates, HTML comments, hashbangs, regex/division, templates and long
lines, seeded mutations (prefix truncations, deletions and insertions of brackets, quotes and
separators, also applied twice), seeded token soup, and up to 600 benign `.js` files installed on
the machine (Node.js/npm, Git, rustup docs; files naming the user or machine are skipped). The
syntax tree dump is kept for sources up to `AST_LIMIT` characters. Everything is deterministic for
a given machine (fixed seeds, sorted walks, ordered pool map).
"""
from __future__ import annotations

import ast
import json
import multiprocessing
import random
import struct
import sys

from pathlib import Path

sys.path.insert(0, r'refinery')

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / 'conformance' / 'core'
TESTS = Path(r'test\lib\scripts\js')
SNIPPETS = ROOT / 'temp' / 'js' / 'vec' / 'snippets.json'

MAX_FILE = 9_000_000
SEED = 0x5EED_15


# ------------------------------------------------------------------------------------------------
# Encoding
# ------------------------------------------------------------------------------------------------

def S(s: str):
    try:
        s.encode('utf8')
        return s
    except UnicodeEncodeError:
        return {'h': s.encode('utf8', 'surrogatepass').hex()}


def F(x: float):
    return {'f': struct.pack('>d', x).hex()}


def I(x: int):
    return {'i': str(x)}


def X(e: BaseException):
    from refinery.lib.scripts.js.numbers import ImplementationApproximated
    if isinstance(e, ImplementationApproximated):
        return {'x': 'approx'}
    return {'x': 'error', 't': type(e).__name__}


def V(value):
    """A value field of a node."""
    import enum
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, enum.Enum):
        return {'e': value.value}
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return F(value)
    if isinstance(value, str):
        return S(value)
    raise TypeError(F'unexpected value field type {type(value).__name__}')


# ------------------------------------------------------------------------------------------------
# Inputs
# ------------------------------------------------------------------------------------------------

def test_constants(names: list[str]) -> list[str]:
    out = []
    for name in names:
        path = TESTS / name
        tree = ast.parse(path.read_text(encoding='utf8'))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) <= 4000:
                out.append(node.value)
    return out


HANDWRITTEN = [
    '', ' ', '\n', ';', 'a', 'x = 1', '#!/usr/bin/env node\nvar a = 1;', '#! hashbang only',
    ' #!not a hashbang', '<!-- html comment\nx = 1;\n--> also a comment\ny = 2;',
    'x = 1 <!-- y\n', 'a\n-->b\n', 'a-->b', '/* c */ --> d\ne', 'x = a<!--b;',
    'var \\u0061bc = 1; abc++;', 'var \\u{62}cd = "\\u{1F600}";', 'var a\\u0062 = 0;',
    '"\\ud800"', '"\\udc00\\ud800"', '"\\ud83d\\ude00"', "'\\u{10FFFF}'", "'\\u{110000}'",
    '"\\x4"', '"\\x41\\101\\0\\08\\8\\9"', '"use strict"; "\\07"', "'\\\n'", '"\\u{}"',
    'x = "\U0001F600"; y = \'\U0001F4A9\U0001F4A9\';', 'var \U00010400 = 1;', 'var a\U0001D7D8 = 2;',
    '`\U0001F600${x}\U0001F600`', 'x = "\u2028\u2029"', 'x\u00a0=\ufeff1\u3000;',
    '`a${b}c${d}e`', '`unterminated ${x', '`a${`b${c}`}`', 'tag`\\unicode and \\u{55}`',
    '`\\xg`', 'String.raw`\\n${1}\\t`', '`line1\r\nline2\rline3`', '`${', '`${}`',
    'a = b / c / d', 'a = /b/g / c', 'x = y\n/re/g.exec(z)', 'if (x) /re/.test(y)', 'x = ) / 1 /',
    'a++ / 2 / b', '(a) / 2 / g', '[] / 1 / g', '{} /foo/', 'return /x/', 'typeof /x/',
    'x = a ? /b/ : /c/', '/[/]/.test(x)', '/a\\/b/gimsuyd', '/unterminated', '/a\n/', 'x /= 2 /= 3',
    'a = b\n++c', 'a\n(b)', 'let\n[a] = b', 'async\nfunction f(){}', 'yield\n/x/g',
    '0x1F + 0o17 + 0b101 + 017 + 08 + 1_000 + 1e3 + .5 + 5. + 1n + 0x1Fn + 1e+ + 0_1',
    '1..toString()', '1.0.toString()', '1 .toString()', '0.0000001', '1e21', '123456789012345678901234567890',
    '0xFFFFFFFFFFFFFFFFFFFFFFFF', '9007199254740993', '5e-324', '1e400', '2e-400', '.e1', '1__0', '1_',
    'a?.b?.[c]?.(d)', 'a ?? b || c', 'a?.5:1', 'a ? .5 : 1', 'x **= 2 ** -1', '(-1) ** 2', '- -a', '+ +a', 'a-- > b',
    'class A { #x = 1; static #y; get [z]() {} static { this.a = 1 } }', 'class B extends (A, C) {}',
    'async function* g() { for await (const x of y) yield* x; }', 'label: for (;;) { break label; continue label }',
    'function f(a = 1, {b, c: [d]} = {}, ...e) { "use strict"; }', 'with (o) { x }', 'debugger;',
    'import x, {y as z, "s" as t} from "m" with {type: "json"}; export * as ns from "n";',
    'export default class {}; export {a as default, b as "c"};', 'import("m", {with: {}})', 'import.meta.url',
    'new.target', 'new new A()()', 'new A', 'a = function () {}.call(this)', '(function () {})()',
    '({a, b: c, [d]: e, ...f, get g() {}, set h(v) {}, i() {}, async *j() {}})', '({}) => ({})',
    'async (a, b) => await a', 'async x => x', '(a, b) => { return a + b }', '() => {}', 'x => y => z',
    'var a = [1, , 3, ...b, ,];', 'var [a, , b = 2, ...c] = d;', 'for (var i = 0, j; i < 10; i++, j--) ;',
    'for (const k in o) {} for (let [a, b] of c) {}', 'for (x of y);', 'for (let in o);', 'for (async of => {}; ;);',
    'switch (x) { case 1: case 2: y(); break; default: z() }', 'try { a } catch { b } finally { c }',
    'try { a } catch ({message}) { b }', 'throw new Error("x")', 'do x++; while (x < 10)', 'while (1) {}',
    'if (a) b; else if (c) d; else { e }', 'if (a) function f() {}', 'a: b: c;', 'var x = (1, 2, 3);',
    '"use strict"; var eval = 1; arguments = 2; delete x; with (a) {} 010; "\\1";',
    'function f(a, a) { "use strict" }', 'function g(a = 1) { "use strict" }', 'let let = 1;', 'var yield, await;',
    'class C { constructor() {} constructor() {} }', 'get = set = static = async = of = 1;',
    '// only a comment', '/* block */', '/* unterminated', 'x = 1; // trailing', '/** doc */ function f() {}',
    'a /* inline */ + b', 'f(/* arg */ a, b /* after */)', '{ // in block\n}', 'var x = [ // in array\n1, 2 ];',
    'x = {\n  // in object\n  a: 1, // after a\n};', 'if (a) { b } // after if\nelse { c }',
    'var s = "' + 'a' * 300 + '";', 'f(' + ', '.join(str(i) for i in range(60)) + ');',
    'var b = [' + ', '.join(str((i * 37) % 256) for i in range(200)) + '];',
    'var c = [' + ', '.join(F'0x{(i * 91) % 256:02X}' for i in range(40)) + '];',
    'var n = [[1, 2, [3, 4, [5, 6]]], [7, [8, [9, [10]]]], [], [[]], [[[]]]];',
    'x = ' + ' + '.join(F'"part{i}"' for i in range(40)) + ';',
    'obj.method1().method2(argument1, argument2).method3(function (x) { return x * 2; }).method4([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]).method5();',
    'var o = {' + ', '.join(F'key{i}: "value{i}"' for i in range(30)) + '};',
    'if (aaaaaaaaaaaaaaaaaaaaaaaa && bbbbbbbbbbbbbbbbbbbbbbbbbbbbb || cccccccccccccccccccccccccccccccc && ddddddddddddddddddddddddddddddd || eeeeeeeeeeeeeeeeee) {}',
    'var s = "\\x48\\x65\\x6c\\x6c\\x6f" + \'\\u0057\\u006f\' + "\\t\\n\\r\\v\\f\\b\\0";', "x = '\\'\"';", 'x = "\'\\"";',
    'x = "\\u00e9\\u4e2d\\uD83D\\uDE00"', "x = '\u00e9\u4e2d'", 'x = "\\\\"', 'x = "a\\\nb"',
    'a\u2028b', 'a\u2029b', 'a\rb\r\nc', '\ufeffvar bom = 1;', 'x = "unterminated', "x = 'also\nbroken'",
    '}', ')', ']', '{', '(', '[', '{{{', '((((', 'a(b(c(d(', '[[[[', 'function', 'function (', 'class', 'class {',
    'var', 'var =', 'if', 'if (', 'for (', 'for (;', 'return', 'x =', 'x +', '. a', '?.', '=>', '...', '@dec class X {}',
    'a = b = c = d', 'a += b -= c *= d /= e %= f <<= g >>= h >>>= i &= j |= k ^= l &&= m ||= n ??= o',
    'x = a in b instanceof c', 'void typeof delete a.b', '!(a && b)', '~~x', 'x = y, z', 'x = (y, z) => y',
    '0, eval("x")', 'eval?.(x)', 'a\n?.b', 'a?.\nb', '`${a}${b}`', "'\\u{1F600}'.length", '"\\u{D800}"',
    'x = "\\uD800\\u0041"', 'var \\u{D800} = 1', 'var a\\u200Db = 1', 'var \\u0030 = 1', 'x.\\u0069f = 1',
]


def own_mutations(corpus: list[str], rng: random.Random, count: int) -> list[str]:
    specials = '{}()[];,\'"`/'
    pool = [s for s in corpus if 8 <= len(s) <= 400]
    picked = rng.sample(pool, min(count, len(pool)))
    out = []
    for s in picked:
        n = len(s)
        for _ in range(3):
            out.append(s[:rng.randrange(1, n)])
        positions = [i for i, c in enumerate(s) if c in specials]
        for _ in range(2):
            if positions:
                i = rng.choice(positions)
                out.append(s[:i] + s[i + 1:])
        for _ in range(2):
            i = rng.randrange(0, n + 1)
            out.append(s[:i] + rng.choice(specials) + s[i:])
    return out


def special_mutations(rng: random.Random) -> list[str]:
    """Variants with astral characters, escapes and surrogates spliced into hand-written code."""
    pieces = ['\U0001F600', '\\u{1F600}', '\\ud83d', '\\ude00', '\\ud83d\\ude00', '\u00e9', '\\x41',
              '\u2028', '<!--', '-->', '/*', '*/', '//', '`', '${', '/', '\\']
    base = [h for h in HANDWRITTEN if 4 <= len(h) <= 120]
    out = []
    for _ in range(600):
        s = rng.choice(base)
        i = rng.randrange(0, len(s) + 1)
        out.append(s[:i] + rng.choice(pieces) + s[i:])
    return out


TOKEN_SOUP = [
    'a', 'b', 'x', 'let', 'var', 'const', 'function', 'class', 'async', 'await', 'yield', 'get', 'set', 'static', 'of', 'in',
    'new', 'this', 'super', 'return', 'if', 'else', 'for', 'while', 'do', 'try', 'catch', 'finally', 'switch', 'case',
    'default', 'import', 'export', 'from', 'as', 'typeof', 'delete', 'void', 'instanceof', 'null', 'true', '0', '1.5',
    '0x1f', '1n', '.5', '"s"', "'t'", '`u`', '`a${', '}`', '/r/g', '(', ')', '[', ']', '{', '}', ';', ',', '.', '?.', '?',
    ':', '=>', '=', '==', '===', '+', '-', '*', '/', '%', '**', '++', '--', '!', '~', '&&', '||', '??', '&', '|', '^',
    '<<', '>>', '>>>', '<', '>', '<=', '+=', '...', '#p', '@', '\n', ' ', '/*c*/', '//c\n', '<!--', '-->', '\\u0061',
]


def token_soup(rng: random.Random, count: int) -> list[str]:
    out = []
    for _ in range(count):
        n = rng.randrange(2, 30)
        out.append(' '.join(rng.choice(TOKEN_SOUP) for _ in range(n)))
    return out


#: Directories with benign JavaScript installed on the build machine; the files are read, never run.
MACHINE_DIRS = [r'C:\Program Files\nodejs', r'C:\Program Files\Git', str(Path.home() / '.rustup')]
#: Files naming the user or the machine are skipped so that nothing personal lands in the vectors.
PERSONAL = [w for w in {Path.home().name.lower(), (__import__('platform').node() or '').lower()} if w]


def machine_sources(limit_files: int = 600, limit_chars: int = 3_000_000) -> list[str]:
    import hashlib
    import os
    found = []
    for base in MACHINE_DIRS:
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames.sort()
            for name in sorted(filenames):
                if name.endswith('.js'):
                    path = Path(dirpath) / name
                    try:
                        if path.stat().st_size <= 24_000:
                            found.append(path)
                    except OSError:
                        pass
    seen = set()
    texts = []
    for path in found:
        data = path.read_bytes()
        digest = hashlib.sha256(data).digest()
        if digest in seen:
            continue
        seen.add(digest)
        low = data.lower()
        if any(w.encode() in low or w.encode('utf-16le') in low for w in PERSONAL):
            continue
        try:
            text = data.decode('utf8')
        except UnicodeDecodeError:
            continue
        if text.lower().count('sidebar_items') or not text.strip():
            continue
        texts.append(text)
    rng = random.Random(SEED + 3)
    rng.shuffle(texts)
    out = []
    total = 0
    for text in texts:
        if len(out) >= limit_files or total + len(text) > limit_chars:
            break
        out.append(text)
        total += len(text)
    return out


def dedup(items):
    seen = set()
    out = []
    for s in items:
        if s in seen:
            continue
        seen.add(s)
        out.append(s)
    return out


def gather_sources() -> tuple[list[str], list[str]]:
    """Returns (corpus for the parser, extra strings for the lexer and string functions)."""
    snippets = [x['code'] for x in json.loads(SNIPPETS.read_text(encoding='utf8'))]
    short = [s for s in snippets if len(s) <= 2000]
    long = [s for s in snippets if 2000 < len(s) <= 20000]
    extra = test_constants([
        'test_lexer.py', 'test_numbers.py', 'test_template_literal.py', 'test_regexp_or_division.py',
        'test_html_comments.py', 'test_parser_expr.py', 'test_parser_stmt.py', 'test_printing.py',
    ])
    extra += test_constants([p.name for p in TESTS.glob('*_programs.py')])
    rng = random.Random(SEED)
    base = dedup(HANDWRITTEN + short + [s for s in extra if len(s) <= 2000] + long)
    mutated = own_mutations(base, rng, 3000) + special_mutations(rng)
    # a second round of mutations on mutated text: two defects in one source
    mutated += own_mutations(mutated, rng, 800)
    corpus = dedup(base + mutated + token_soup(rng, 3000) + machine_sources())
    return corpus, dedup(extra)


# ------------------------------------------------------------------------------------------------
# Lexer and string helpers
# ------------------------------------------------------------------------------------------------

def lex_row(src: str):
    from refinery.lib.scripts.js.lexer import JsLexer
    row = {'src': S(src)}
    try:
        tokens = list(JsLexer(src).tokenize())
    except Exception as e:
        row['err'] = type(e).__name__
        return row
    row['tok'] = [[t.kind.name, S(t.value), t.offset, int(bool(t.terminated))] for t in tokens]
    return row


def lexfn_rows(sources: list[str], extra: list[str]):
    from refinery.lib.scripts.js import lexer as L
    from refinery.lib.scripts.js.token import JsTokenKind
    bodies = set()
    names = set()
    for src in sources:
        try:
            tokens = list(L.JsLexer(src).tokenize())
        except Exception:
            continue
        for t in tokens:
            v = t.value
            if t.kind in (JsTokenKind.IDENTIFIER, JsTokenKind.PRIVATE_IDENTIFIER) or t.kind.value.isalpha():
                names.add(v.lstrip('#'))
            elif t.kind == JsTokenKind.STRING_SINGLE or t.kind == JsTokenKind.STRING_DOUBLE:
                bodies.add(v[1:-1] if t.terminated else v[1:])
            elif t.kind.name.startswith('TEMPLATE'):
                bodies.add(v.strip('`').removeprefix('}').removesuffix('${'))
    hand = [
        '', 'a', '\\', '\\u', '\\u0', '\\u00', '\\u004', '\\u0041', '\\u{41}', '\\u{}', '\\u{110000}', '\\u{10FFFF}',
        '\\ud800', '\\udc00', '\\ud83d\\ude00', '\\u{1F600}', '\U0001F600', '\ud83d', '\\x', '\\x4', '\\x41', '\\xZZ',
        '\\0', '\\00', '\\01', '\\08', '\\1', '\\7', '\\8', '\\9', '\\\\1', '\\\\', 'a\\', '\\\n', '\\\r\n', '\\\u2028',
        '\r\n', '\r', 'a\rb', '\\b\\f\\n\\r\\t\\v', '\\q', "\\'", '\\"', '\\`', '\\$', '$', '_', '0a', '\\u0030a',
        'a\\u0030', '\\u200D', 'a\\u200D', '\u00e9', '\u0300', 'a\u0300', '\u2118', '\u212e', '\u309b', '\U00010400',
        '\U0001D7D8', 'a\U0001D7D8', 'let', 'yield', 'await', '\\u0061wait', 'x\\u{62}', '\\u{0000000061}',
        '\\u{FFFFFFFFFFFFFFFFF}', '\\u{-1}', '\\u{ 41}', '\\u+0041', 'a b', 'a-b', '\\u002D', '\\u0024', '\\u005F',
    ]
    pool = sorted(bodies | names | set(hand) | {s for s in extra if len(s) <= 200})
    for s in pool:
        for name in ('identifier_string_value', 'decode_js_string_body', 'decode_js_template_body',
                     'has_legacy_numeric_escape', 'is_identifier_name'):
            fn = getattr(L, name)
            try:
                r = fn(s)
                out = r if isinstance(r, bool) or r is None else S(r)
            except Exception as e:
                out = X(e)
            yield {'fn': name, 'a': S(s), 'out': out}


# ------------------------------------------------------------------------------------------------
# Numbers
# ------------------------------------------------------------------------------------------------

def number_rows(extra: list[str]):
    from refinery.lib.scripts.js import numbers as N
    ints = set()
    for e in (53, 54, 63, 64, 1023, 1024, 1025, 1074, 2000):
        for d in range(-3, 4):
            ints.add(2 ** e + d)
            ints.add(-(2 ** e + d))
    ints |= {0, 1, -1, 2, 10, 255, 4294967295, 4294967296, 2 ** 53 - 1, 2 ** 53 + 1, 10 ** 21, 10 ** 22, 10 ** 308, 10 ** 309,
             (2 ** 53 + 1) * 2 ** 970, (2 ** 53 - 1) * 2 ** 971, 2 ** 1024 - 2 ** 970, 2 ** 1024 - 2 ** 970 - 1,
             2 ** 1024 - 2 ** 971, 2 ** 53 + 3, 2 ** 54 + 2, 2 ** 54 + 6, 2 ** 64 + 2 ** 11, 2 ** 64 + 2 ** 11 + 1}
    rng = random.Random(SEED + 1)
    for _ in range(200):
        ints.add(rng.getrandbits(rng.randrange(1, 1100)) * rng.choice((1, -1)))
    for v in sorted(ints):
        try:
            out = F(N.to_js_number(v))
        except Exception as e:
            out = X(e)
        yield {'fn': 'to_js_number', 'a': [I(v)], 'out': out}

    floats = [0.0, -0.0, 1.0, -1.0, 0.1, 0.2, 0.3, 1 / 3, 5e-324, -5e-324, 2.2250738585072014e-308, 1.7976931348623157e308,
              float('inf'), float('-inf'), float('nan'), 1e21, 1e21 - 65536, 999999999999999900000.0, 1e-7, 1.5e-7, 1e-6,
              1.234e-6, 123456789.0, 781.03521728515625, 0.5, 1.5, 2.5, 100.0, 1e20, 1e100, 123e-20, 4.35, 0.000001,
              2.0 ** 53, 2.0 ** 53 + 2, -2.0 ** 63, 2.0 ** 64, 4294967295.0, 4294967296.0, 1.0000000000000002,
              0.30000000000000004, 9007199254740993.0, 1e16, 12345678901234567890.0, 5e-7, 25.0, 1e-323, 3.14159,
              -123.456, 1e15 + 0.3, 2 ** -1074 * 3, 7.0e-10, 1.1e21, 0.1 + 0.7, 1.0e-5, 0.00001234]
    for _ in range(200):
        floats.append(struct.unpack('>d', struct.pack('>Q', rng.getrandbits(64)))[0])
    for _ in range(100):
        floats.append(round(rng.uniform(-1e6, 1e6), rng.randrange(0, 8)))
    for x in floats:
        for name in ('js_number_to_string', 'exact_integer', 'is_negative_zero'):
            fn = getattr(N, name)
            try:
                r = fn(x)
                if isinstance(r, bool) or r is None:
                    out = r
                elif isinstance(r, int):
                    out = I(r)
                else:
                    out = S(r)
            except Exception as e:
                out = X(e)
            yield {'fn': name, 'a': [F(x)], 'out': out}

    strings = [
        '', ' ', '0', '-0', '+0', '00', '1', '-1', '+1', ' 12 ', '\u00a012\ufeff', '\u2028 5 \u2029', '\t\n\v\f\r 7',
        '\u3000 8', '\u1680 9', '\u180e 9', '\u200b 9', 'Infinity', '-Infinity', '+Infinity', 'infinity', 'inf', 'NaN', 'nan',
        '0x10', '0X1f', '0x', '-0x10', '+0x10', '0o17', '0O17', '0o8', '0b101', '0B2', '0b', '1_000', '1e3', '1E3', '1e+3', '1e-3',
        '1e+', '1e', 'e1', '.5', '5.', '.', '-.5', '+.5e1', '..5', '5..', '1.2.3', '0.0000001', '1e21', '1e400', '-1e400',
        '5e-324', '2e-324', '1e-400', '123abc', 'abc', '12px', '0x1g', '3 4', '1n', '010', '08', '0.1e-1_0', '١٢', '\uff11',
        '9007199254740993', '9007199254740992.5', '18446744073709551616', '123456789012345678901234567890',
        '0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF', '0x' + 'f' * 300, '1' * 400, '0' * 100 + '1', '0.' + '0' * 400 + '1',
        '1' + '0' * 308, '1' + '0' * 309, '17976931348623157' + '0' * 292, '2.4703282292062327e-324', '2.4703282292062328e-324',
        '-', '+', '+-1', '--1', ' - 1', '0x-1', '1 e3', 'Infinityx', '  Infinity  ', '0.1', '0.30000000000000004',
        '781.03521728515625', '4.35', '1.7976931348623157e308', '1.7976931348623159e308', '1.8e308', 'z', 'Z', 'zz', '10',
    ]
    strings += [s for s in extra if len(s) <= 40][:400]
    strings = dedup(strings)
    for s in strings:
        for name in ('js_string_to_number', 'js_parse_float'):
            fn = getattr(N, name)
            try:
                out = F(fn(s))
            except Exception as e:
                out = X(e)
            yield {'fn': name, 'a': [S(s)], 'out': out}
        try:
            r = N.canonical_array_index(s)
            out = None if r is None else I(r)
        except Exception as e:
            out = X(e)
        yield {'fn': 'canonical_array_index', 'a': [S(s)], 'out': out}
    index_strings = ['0', '1', '01', '-0', '4294967294', '4294967295', '4294967296', '1.0', '1e3', ' 1', '+1', '42',
                     '9007199254740993', '00', '١', '18446744073709551616']
    for s in index_strings:
        r = N.canonical_array_index(s)
        yield {'fn': 'canonical_array_index', 'a': [S(s)], 'out': None if r is None else I(r)}

    radices = [0, 2, 8, 10, 16, 36] + list(range(3, 36)) + [-1, 1, 37, 100, -100, 2 ** 40]
    int_strings = ['0', '10', '-10', '+10', ' 10 ', 'ff', 'FF', '0x1f', '0X1F', '-0x1f', '0x', '0xg', 'z', 'Z', 'zz', '9', '19',
                   '1e3', '12.5', '', ' ', '-', '+', '0b11', '0o17', '\u00a0 42', 'abc123', '777', '1' * 30, '1' * 60,
                   'f' * 13, 'f' * 14, 'f' * 20, 'z' * 11, 'z' * 12, '1' * 53, '1' * 54, '0' * 50 + '1', '0' * 50,
                   '9' * 400, '1' + '0' * 308, '1' + '0' * 309, '9007199254740993', '9007199254740992', '-9007199254740993',
                   '18446744073709551617', '0x' + 'f' * 260, '0x' + 'f' * 13, '0x20000000000001', '-0', '+-1', '07', '08',
                   '1\u00002', '١٢', 'Infinity', 'NaN']
    for s in int_strings:
        for radix in radices:
            try:
                r = N.js_parse_int(s, radix)
                out = None if r is None else F(r)
            except Exception as e:
                out = X(e)
            yield {'fn': 'js_parse_int', 'a': [S(s), radix], 'out': out}

    numerals = ['0', '1', '10', '007', '08', '09', '0x1F', '0X1f', '0o17', '0O17', '0b101', '0B101', '017', '0178', '00', '0',
                '123', '1e3', '1.5', '.5', '5.', '0x', '0b', '0o', '0b2', '0o9', '0xg', '1_000', '0x_1', '', ' 12 ', '١٢',
                '9007199254740993', '1' + '0' * 400, '1' * 5000, '0x' + 'f' * 300, '0' + '7' * 400, '123abc', '-1', '+1',
                '1e400', '0.' + '0' * 400 + '1', '1e-400', '1.7976931348623159e308', '0b' + '1' * 1100, '0e0', '00.5', '08.5']
    for s in numerals:
        for name in ('integer_of_numeral', 'number_of_numeral'):
            fn = getattr(N, name)
            try:
                r = fn(s)
                out = I(r) if isinstance(r, int) else F(r)
            except Exception as e:
                out = X(e)
            yield {'fn': name, 'a': [S(s)], 'out': out}


# ------------------------------------------------------------------------------------------------
# UTF-16
# ------------------------------------------------------------------------------------------------

def utf16_rows(extra: list[str]):
    from refinery.lib.scripts.js import utf16 as U
    strings = ['', 'a', 'abc', '\u00e9', '\u4e2d\u6587', '\uffff', '\U0001F600', 'a\U0001F600b', '\U00010000', '\U0010FFFF',
               '\ud800', '\udc00', '\udbff', '\udfff', '\ud83d\ude00', '\ude00\ud83d', '\ud83d\ud83d\ude00', '\ud83da',
               'a\udc00', '\ud83d\ude00\ude00', '\U0001F600\ud800', '\ud800\U0001F600', '\ud7ff\ue000', 'x\ud83d',
               '\ud83d\ude00\U0001F4A9', '\U0001F4A9' * 3, '\u2028\u2029', '\x00\x7f\x80', 'mixed \U0001D7D8 \ud801\udc00 \udc01']
    rng = random.Random(SEED + 2)
    alphabet = ['a', '\u00e9', '\ud800', '\udbff', '\udc00', '\udfff', '\U0001F600', '\U00010400', '\uffff', 'z']
    for _ in range(300):
        strings.append(''.join(rng.choice(alphabet) for _ in range(rng.randrange(1, 8))))
    strings += [s for s in extra if not s.isascii()][:200]
    for s in dedup(strings):
        for name in ('is_well_formed', 'to_code_units', 'from_code_units'):
            r = getattr(U, name)(s)
            yield {'fn': name, 'a': S(s), 'out': r if isinstance(r, bool) else S(r)}
    for v in [0, 1, 0x41, 0x7F, 0x80, 0xFF, 0x100, 0xD7FF, 0xD800, 0xDBFF, 0xDC00, 0xDFFF, 0xE000, 0xFFFF, 0x10000, 0x1F600,
              0x10400, 0x10FFFF] + [rng.randrange(0, 0x110000) for _ in range(100)]:
        yield {'fn': 'code_units', 'a': v, 'out': S(U.code_units(v))}


# ------------------------------------------------------------------------------------------------
# Parse, AST, early errors, synthesis
# ------------------------------------------------------------------------------------------------

OPTIONS = {
    'd': ('  ', False, False),
    'i4': ('    ', False, False),
    'u': ('  ', True, False),
    'c': ('  ', False, True),
    'pp': ('    ', True, False),
    'ppc': ('    ', True, True),
    'i4c': ('    ', False, True),
}


#: The syntax tree dump is about ten times the size of its source; longer sources (installed
#: library files) are checked through the synthesized text and the early errors only.
AST_LIMIT = 4000


def ast_dump(root):
    import dataclasses
    from refinery.lib.scripts import _classify_fields, _SKIP_FIELDS
    from refinery.lib.scripts.js.numbers import to_js_number
    rows = []
    cache = {}
    for node in root.walk():
        cls = type(node)
        names = cache.get(cls)
        if names is None:
            kids = dict(_classify_fields(cls))
            names = cache[cls] = [f.name for f in dataclasses.fields(cls) if f.name not in _SKIP_FIELDS and f.name not in kids]
        values = []
        for name in names:
            v = getattr(node, name)
            if name == 'value' and cls.__name__ == 'JsNumericLiteral' and isinstance(v, int) and not isinstance(v, bool):
                v = to_js_number(v)
            values.append(V(v))
        row = [cls.__name__, node.offset, values]
        if node.leading_comments or node.trailing_comments:
            row.append([S(c) for c in node.leading_comments])
            row.append([S(c) for c in node.trailing_comments])
        rows.append(row)
    return rows


def parse_row(src: str):
    from refinery.lib.scripts.js.parser import JsParser
    from refinery.lib.scripts.js.synth import JsSynthesizer
    row = {'src': S(src)}
    try:
        script = JsParser(src).parse()
    except Exception as e:
        row['err'] = type(e).__name__
        return row
    if len(src) <= AST_LIMIT:
        try:
            row['ast'] = ast_dump(script)
        except Exception as e:
            row['ast_err'] = type(e).__name__
    try:
        row['ee'] = [[v.offset, v.rule, S(v.name)] for v in script.early_errors()]
    except Exception as e:
        row['ee_err'] = type(e).__name__
    out = {}
    default = None
    for key, (indent, unescape, strip) in OPTIONS.items():
        try:
            text = JsSynthesizer(indent=indent, unescape_strings=unescape, strip_comments=strip).convert(script)
        except Exception as e:
            out[key] = {'x': 'error', 't': type(e).__name__}
            continue
        if key == 'd':
            default = text
            out[key] = S(text)
        else:
            out[key] = 0 if text == default else S(text)
    row['out'] = out
    return row


# ------------------------------------------------------------------------------------------------
# Output
# ------------------------------------------------------------------------------------------------

def write_split(stem: str, rows) -> list[tuple[str, int]]:
    written = []
    index = 1
    handle = None
    size = 0
    count = 0
    single = stem in ('numbers', 'utf16')

    def name():
        return F'scripts_js_{stem}.jsonl' if single else F'scripts_js_{stem}_{index}.jsonl'

    for old in CORE.glob(F'scripts_js_{stem}*.jsonl'):
        old.unlink()
    for row in rows:
        line = json.dumps(row, ensure_ascii=False, separators=(',', ':')) + '\n'
        data = line.encode('utf8')
        if handle is None or (not single and size + len(data) > MAX_FILE):
            if handle is not None:
                handle.close()
                written.append((name(), count))
                index += 1
            handle = open(CORE / name(), 'wb')
            size = count = 0
        handle.write(data)
        size += len(data)
        count += 1
    if handle is not None:
        handle.close()
        written.append((name(), count))
    return written


def main():
    corpus, extra = gather_sources()
    print(F'{len(corpus)} parser sources, {len(extra)} extra strings', file=sys.stderr)
    CORE.mkdir(parents=True, exist_ok=True)
    report = []
    report += write_split('numbers', number_rows(extra))
    report += write_split('utf16', utf16_rows(extra))
    report += write_split('lexfn', lexfn_rows(corpus, extra))
    # longer sources reach the lexer through the parse vectors; this keeps the lexer files small
    lexer_inputs = [s for s in dedup(corpus + extra) if len(s) <= 1500]
    with multiprocessing.Pool() as pool:
        report += write_split('lexer', pool.imap(lex_row, lexer_inputs, chunksize=64))
        report += write_split('parse', pool.imap(parse_row, corpus, chunksize=16))
    for name, count in report:
        print(F'{name}: {count} rows', file=sys.stderr)


if __name__ == '__main__':
    main()
