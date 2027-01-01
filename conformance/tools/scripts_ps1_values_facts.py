"""
The fact section of `scripts_ps1_values_vectors.py`: what `refinery.lib.scripts.ps1.analysis.values`
answers over a pool of facts (operators, conversions, the per-fact readers), over numeral
spellings, and per node over parsed snippets.

Encoding (shared with `tests/scripts_ps1_values.rs`):
  type     an index into the `types` table of the header row; a table entry is
           [name, arity, [argument types], [ranks], pointers, byref, assembly]
  fact     "U" (UNKNOWN), "N" (NULL), {"t": type} (Ps1Typed), {"c": type, "p": payload}
           (Ps1Constant), {"A": type, "e": [facts], "is": "l" | "r" | "v" | null} (Ps1Array, with
           whether it is the left/right/only operand object itself)
  payload  {"b": bool} {"i": "digits"} {"f": "repr"} {"d": [sign, "digits", exponent]}
           {"s": text} or {"u": [code points]} (text with a lone surrogate) {"a": [facts]}
  outcome  [throws, fact] where throws is "never" | "maybe" | "always"
  raised   {"raise": "ExceptionName"} where Python raises
"""
from __future__ import annotations

import ast
import decimal
import inspect
import random
import sys

from pathlib import Path

from refinery.lib.scripts.ps1 import data
from refinery.lib.scripts.ps1.analysis import values as V
from refinery.lib.scripts.ps1.analysis.world import Ps1TypeWorld
from refinery.lib.scripts.ps1.analysis.worldflow import Ps1WorldReach
from refinery.lib.scripts.ps1.dotnet import Ps1TypeName
from refinery.lib.scripts.ps1.model import (
    Expression,
    Ps1BinaryExpression,
    Ps1ArrayExpression,
    Ps1ArrayLiteral,
    Ps1CastExpression,
    Ps1IntegerLiteral,
    Ps1ParenExpression,
    Ps1RealLiteral,
    Ps1StringLiteral,
    Ps1Variable,
)
from refinery.lib.scripts.ps1.parser import Ps1Parser
from refinery.lib.scripts import Node

T = data.named_type


class Encoder:
    #: Whether texts and arrays are written in full (the operand pool) rather than summarized.
    exact = False

    def __init__(self):
        self.types: list = []
        self.index: dict = {}

    def type(self, t: Ps1TypeName) -> int:
        key = tuple(t)
        found = self.index.get(key)
        if found is None:
            found = self.index[key] = len(self.types)
            self.types.append([
                t.name, t.arity, [self.type(a) for a in t.arguments], list(t.ranks), t.pointers, t.byref, t.assembly])
        return found

    @staticmethod
    def text(s: str):
        if len(s) > 256 and not Encoder.exact:
            return {'L': [len(s), Encoder.text(s[:64]), Encoder.text(s[-64:])]}
        try:
            s.encode('utf-8')
            return {'s': s}
        except UnicodeEncodeError:
            return {'u': [ord(c) for c in s]}

    def payload(self, p):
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
            return self.text(p)
        if isinstance(p, tuple):
            if len(p) > 64 and not Encoder.exact:
                return {'aL': [len(p), [self.fact(f) for f in p[:8]], [self.fact(f) for f in p[-8:]]]}
            return {'a': [self.fact(f) for f in p]}
        raise TypeError(repr(p))

    def fact(self, f, left=None, right=None):
        if f is V.UNKNOWN:
            return 'U'
        if f is V.NULL:
            return 'N'
        if isinstance(f, V.Ps1Typed):
            return {'t': self.type(f.type)}
        if isinstance(f, V.Ps1Constant):
            return {'c': self.type(f.type), 'p': self.payload(f.payload)}
        if isinstance(f, V.Ps1Array):
            same = 'l' if f is left else 'r' if f is right else None
            return {'A': self.type(f.type), 'e': [self.fact(e) for e in f.elements], 'is': same}
        raise TypeError(repr(f))

    def outcome(self, o, left=None, right=None):
        return [o.throws.value, self.fact(o.value, left, right)]

    def node(self, n):
        if n is None:
            return None
        if isinstance(n, Ps1Variable):
            return ['Variable', n.name]
        if isinstance(n, Ps1StringLiteral):
            return ['String', self.text(n.value)]
        if isinstance(n, Ps1IntegerLiteral):
            return ['Int', n.raw]
        if isinstance(n, Ps1RealLiteral):
            return ['Real', n.raw]
        if isinstance(n, Ps1CastExpression):
            return ['Cast', n.type_name, self.node(n.operand)]
        if isinstance(n, Ps1ArrayExpression):
            return ['ArrayExpr', [self.node(s) for s in n.body]]
        if isinstance(n, Ps1ArrayLiteral):
            return ['ArrayLit', [self.node(e) for e in n.elements]]
        if isinstance(n, Ps1ParenExpression):
            return ['Paren', self.node(n.expression)]
        return ['Other', type(n).__name__]


def attempt(fn, enc=None):
    try:
        return fn()
    except Exception as error:  # the reference raising is an observable answer
        return {'raise': type(error).__name__}


def C(name, payload):
    return V.Ps1Constant(T(name), payload)


D = decimal.Decimal


def pool() -> list:
    facts = [V.UNKNOWN, V.NULL, V.Ps1Typed(T('System.Int32')), V.Ps1Typed(T('System.String'))]
    for v in [0, 1, -1, 2, 3, 7, 10, 48, 65, 255, 256, 1000000, 2147483647, -2147483648, 46341]:
        facts.append(C('System.Int32', v))
    for v in [0, 5, -5, 2 ** 31, 2 ** 63 - 1, -2 ** 63, 4294967297]:
        facts.append(C('System.Int64', v))
    facts += [C('System.Byte', 0), C('System.Byte', 200), C('System.Byte', 255), C('System.SByte', -128),
              C('System.SByte', 5), C('System.SByte', 64), C('System.Int16', -32768), C('System.Int16', 16384),
              C('System.UInt16', 65535), C('System.UInt16', 5), C('System.UInt32', 0), C('System.UInt32', 1),
              C('System.UInt32', 4294967295), C('System.UInt32', 3000000000), C('System.UInt64', 0),
              C('System.UInt64', 1), C('System.UInt64', 2 ** 64 - 1), C('System.UInt64', 2 ** 63)]
    for v in [0.0, -0.0, 1.5, 2.5, -1.5, 0.1, 1e20, 1e308, 5e-324, 3000000000.0, 5000000000.0, 7.0, 0.5,
              123.456, 1e-7, 9223372036854775808.0, -2.5, float('nan'), float('inf'), float('-inf')]:
        facts.append(C('System.Double', v))
    for v in ['0', '1.0', '1.50', '-2.5', '79228162514264337593543950335', '-79228162514264337593543950335',
              '0.0000000000000000000000000001', '3', '10', '0.5', '1.5', '-0.0', '7.000', '2']:
        facts.append(C('System.Decimal', D(v)))
    for v in ['A', 'a', '0', '\0', '\u00df', '\uffff', 'B', ' ']:
        facts.append(C('System.Char', v))
    facts += [C('System.Boolean', True), C('System.Boolean', False)]
    for v in ['', '0', '1', '2', '5', ' 7 ', 'abc', '1e3', '1kb', '0x10', '0xFFFFFFFF', '1.5L', '5L', '1,000', '&hFF',
              '#FF', '-1', '007', 'True', 'ss', 'ABC', '1e400', '  ', '3.9', '.5', '5.', 'Stop', 'continue', '0b10',
              '1_0', '2147483648', 'a', 'A', '\u00df', '1.0', '10', '9', '0x80', '300', '-5', 'x', '1d', '1.50d',
              '\t5\n', '\x0b5', 'high', 'Inquire', '4294967297', 'x\ud800y', 'ab' * 150, 'K', '1Kb']:
        facts.append(C('System.String', v))
    OA = T('System.Object[]')
    i = lambda v: C('System.Int32', v)
    facts += [
        V.Ps1Constant(OA, (i(1), i(2))),
        V.Ps1Constant(OA, ()),
        V.Ps1Constant(OA, (i(0),)),
        V.Ps1Constant(OA, (i(0), i(0))),
        V.Ps1Constant(OA, (C('System.String', 'a'), C('System.String', 'b'))),
        V.Ps1Constant(OA, (C('System.Char', 'A'),)),
        V.Ps1Constant(OA, (V.NULL,)),
        V.Ps1Constant(OA, (V.Ps1Constant(OA, (i(1), i(2))), i(3))),
        V.Ps1Constant(OA, (i(10), i(20), i(30), i(20))),
        V.Ps1Constant(OA, (i(72), i(105))),
        V.Ps1Constant(T('System.Byte[]'), (C('System.Byte', 1), C('System.Byte', 2))),
        V.Ps1Constant(T('System.Char[]'), (C('System.Char', 'h'), C('System.Char', 'i'))),
        V.Ps1Constant(T('System.Int32[]'), (i(1), i(2))),
        V.Ps1Constant(T('System.String[]'), (C('System.String', 'a'), C('System.String', 'b'))),
        V.Ps1Array(OA, [i(1), i(2)]),
        V.Ps1Array(T('System.Byte[]'), [C('System.Byte', 7)]),
        C('System.Management.Automation.ActionPreference', 1),
        C('System.Management.Automation.ActionPreference', 2),
        C('System.Management.Automation.ActionPreference', 0),
        C('System.Management.Automation.ConfirmImpact', 3),
    ]
    return facts


TARGETS = [
    'System.Boolean', 'System.Byte', 'System.SByte', 'System.Int16', 'System.UInt16', 'System.Int32', 'System.UInt32',
    'System.Int64', 'System.UInt64', 'System.Single', 'System.Double', 'System.Decimal', 'System.String', 'System.Char',
    'System.Object[]', 'System.Char[]', 'System.Byte[]', 'System.Int32[]', 'System.Int64[]', 'System.String[]',
    'System.UInt16[]', 'System.Management.Automation.ActionPreference', 'System.Management.Automation.ConfirmImpact',
    'System.Array', 'System.Object', 'System.Void', 'System.Double[]',
]

NUMERALS = [
    '0', '1', '-1', '+5', '-0', '-0.0', '2147483647', '2147483648', '-2147483648', '-2147483649',
    '9223372036854775807', '9223372036854775808', '-9223372036854775808', '-9223372036854775809',
    '79228162514264337593543950335', '79228162514264337593543950336', '-79228162514264337593543950335', '1' + '0' * 32,
    '1e32', '0xFF', '0XFF', '0xFFFFFFFF', '0x7FFFFFFF', '0x80000000', '0x100000000', '0xFFFFFFFFFFFFFFFF',
    '0x7FFFFFFFFFFFFFFF', '0x8000000000000000', '0x1FFFFFFFFFFFFFFFF', '0xFFL', '0xFFFFFFFFL', '0x7FFFFFFFFFFFFFFFL',
    '0x8000000000000000L', '-0xFF', '-0xFFFFFFFF', '1kb', '1KB', '4gb', '1lkb', '1.5kb', '1.5L', '2.5L', '-2.5L', '1.5d',
    '1.50d', '1e3d', '1E+3d', '1e3', '.5', '5.', '1_0', '1L', '1D', '1l', '1d', '0x', '0xG', '', '-', '+', '1.5e400',
    '1.5e400d', '1e999d', '1e-5', '1E-28d', '1E-29d', '5E-29d', '9' * 29 + 'd', '7922816251426433759354395033.5d',
    '-0.0d', '0.0d', '0.00000000000000000000000000000d', '0.000000000000000000000000000000d', '1Lkb', '1dkb', '0x10kb',
    '0xFFFFFFFFkb', '0x7FFFFFFFkb', '1pb', '9pb', '10pb', '8191pb', '8192pb', '0x1pb', '1.5pb', '1e3kb', '0x10L',
    '0x10l', '0xFFFFFFFFFFFFFFFFL', '1.0', '1.', '1e', '1e+', 'e5', '0.1', '1.7976931348623157e308', '2e308',
    '4.9e-324', '1e-400', '123456789012345678901234567890', '1' * 4301, '1' * 4300 + 'd', '00', '007', '0x0',
    '0x00000000000000000001', '1.5e3L', '1e20L', '1e19L', '9.2e18L', '0.5L', '1.5D', '1.0d', '1.000d', '100d',
    '1e1d', '2kb', '1mb', '1tb', '1gbL', '0x1gb', '0xFFkbL', '1.5gb', '.5kb', '5.kb', '1E3KB', '1\u212ab', '\u0661',
    '0x1L5', '12abc', '1e3.5', '1..2', '--1', '+-1', '1-', '1e-3d', '0.0000001d', '1234.5678d',
]


def numeral_rows(enc: Encoder) -> list:
    rows = []
    for raw in NUMERALS:
        result = attempt(lambda: V._numeral(raw))
        rows.append({'num': raw, 'x': result if isinstance(result, dict) and 'raise' in result else enc.fact(result)})
    return rows


def fact_rows(enc: Encoder, facts: list) -> list:
    rows = []
    targets = [T(t) if t != 'System.Array' else data.resolve_type('array') for t in TARGETS]
    tests = ['System.String', 'System.Int32', 'System.ValueType', 'System.Object', 'System.Array', 'System.Char',
             'System.Collections.IEnumerable', 'System.IConvertible', 'System.Enum']

    def guarded(fn, wrap):
        try:
            value = fn()
        except Exception as error:
            return {'raise': type(error).__name__}
        return wrap(value)

    def opt(v):
        return v

    for k, f in enumerate(facts):
        row = {'f': k}
        row['truth'] = guarded(lambda: V.truth_of(f), opt)
        row['coerced'] = guarded(lambda: V.coerced_text(f), lambda v: None if v is None else enc.text(v))
        row['invariant'] = guarded(lambda: V.invariant_text(f), lambda v: None if v is None else enc.text(v))
        row['sort'] = guarded(lambda: V.sort_key(f), lambda v: None if v is None else enc.payload(v[0]))
        row['frozen'] = guarded(lambda: V.frozen(f), enc.fact)
        row['survives'] = guarded(lambda: V.survives_being_written(f), opt)
        row['integer'] = guarded(lambda: V.integer_of(f), lambda v: None if v is None else str(v))
        row['ordinal'] = guarded(lambda: V.ordinal_of(f), lambda v: None if v is None else str(v))
        row['text'] = guarded(lambda: V.text_of(f), lambda v: None if v is None else enc.text(v))
        row['value'] = V.is_value(f)
        row['type'] = guarded(lambda: V.type_of(f), lambda v: None if v is None else enc.type(v))
        row['elements'] = guarded(lambda: V.elements_of(f), lambda v: None if v is None else [enc.fact(e) for e in v])
        row['tests'] = [guarded(lambda: V.type_test(f, t), opt) for t in tests]
        row['render'] = guarded(lambda: V.render(f), enc.node)
        row['convert'] = [guarded(lambda: V.convert(f, t), lambda o: enc.outcome(o, f)) for t in targets]
        row['as'] = [guarded(lambda: V.convert_as(f, t), lambda o: enc.outcome(o, f)) for t in targets]
        row['unary'] = [guarded(lambda: V.apply_unary(op, f), enc.outcome) for op in ('-', '+', '-not', '!', '-bnot', '-NOT', '-x')]
        row['grid'] = [guarded(lambda: V.convert_by_the_grid(f, t), lambda o: enc.outcome(o, f)) for t in targets[:16]]
        rows.append(row)
    return rows, [enc.type(t) for t in targets], tests


CORE_OPERATORS = ['+', '-', '*', '/', '%']
SECOND_OPERATORS = ['-band', '-bor', '-bxor', '-shl', '-shr', '-and', '-or', '-xor', '-eq', '-ne', '-lt', '-le',
                    '-gt', '-ge', '-ceq', '-cne', '-ieq', '-clt', '-ige', '-BAND', '-Eq']


def apply_rows(enc: Encoder, facts: list, operators: list, sample: float, seed: int, settings=None) -> list:
    rng = random.Random(seed)
    rows = []
    for op in operators:
        for li, left in enumerate(facts):
            for ri, right in enumerate(facts):
                if sample < 1 and rng.random() > sample:
                    continue
                if settings is None:
                    result = attempt(lambda: V.apply(op, left, right))
                else:
                    result = attempt(lambda: V.apply(op, left, right, settings))
                x = result if isinstance(result, dict) else enc.outcome(result, left, right)
                row = {'a': op, 'l': li, 'r': ri, 'x': x}
                if settings is not None:
                    row['s'] = [settings.max_size, settings.separator]
                rows.append(row)
    return rows


def switch_rows(enc: Encoder, facts: list) -> list:
    rng = random.Random(7)
    rows = []
    for li, left in enumerate(facts):
        for ri, right in enumerate(facts):
            if rng.random() > 0.25:
                continue
            for cs in (False, True):
                rows.append({'sw': [li, ri], 'cs': cs, 'x': attempt(lambda: V.switch_matches(left, right, cs))})
    return rows


OWN_SNIPPETS = [
    '1 + 2', '1 + 2 * 3', "'a' + 'b'", "'a' + 1", "1 + 'a'", '[char]65 + 1', '1 + [char]65', '$true + 1', '$true * 2',
    '2 * $true', '[byte]255 + 1', '- 2147483648', '-2147483648', '-(2147483648)', '- (-2147483648)', '- [uint32]1',
    "- '5'", "- ' 5 '", "- ''", "- 'abc'", "+ '1e3'", "- '5L'", '-not 0', '! 1', '-not @()', '-bnot 5', '-bnot [byte]5',
    '-bnot 3000000000.0', '-bnot 1L', '1 / 0', '1 / 0.0', '1.5 / 0.0', '7 % 0', '7 % -3', '-7 % 3', '1d / 3d',
    '2d / 3d', '1d / 8d', '79228162514264337593543950335d + 0d', '79228162514264337593543950335d + 1d',
    '[decimal]::MaxValue % 1.5d', '1.0d + 0d', '1.500d + 1.500d', "'x' + 1.00d", "'x' + 1.100d", "'x' + (1.0d)",
    '- 1.0d', '- 1.10d', '$z = 1.0d; $z + 0d', '0 - 0.0', '0 + -0.0', '1 / -0.0', '[int]1.5', '[int]2.5', '[int]-1.5',
    "[int]'0xFFFFFFFF'", "[byte]'0x80'", "[sbyte]'0x80'", "[byte]'0x100'", "[byte]'-1'", "[int]'1e3'", "[int]'1,000'",
    "[int]'abc'", "[int]''", "[int]'   '", "[char]''", "[char]'AB'", "[bool]'0'", "[bool]''", '[bool][char]0',
    "[char[]]'ABC'", '[char[]](72, 73)', "[byte[]]'80'", "[byte[]]'AB'", '[byte[]](1, 2) * 2', '[byte[]]$null',
    "[ActionPreference]'Stop'", '[ActionPreference]4294967297L', '[ActionPreference]6', '[string][ActionPreference]1',
    "[System.Management.Automation.ActionPreference]'stop'", '[bool][System.Management.Automation.ActionPreference]0',
    '@(1, 2) + @(3, 4)', '@(1, 2) + 5', '@(1, 2) + $null', '$null + @(1, 2)', '@(1, 2) * 2', '@(1, 2) * 0',
    "'ab' * 2", "'ab' * 1.5", "'ab' * -1", "'5' * 2", '10, 20, 30 -eq 20', '10, 20, 30, 20, 10 -ne 20',
    '@(1, 2) -eq $null', '$null -eq $null', '$null -eq 0', "$null -lt ''", '$null -lt -5', '$null -gt -5',
    "'1.0' -eq 1", "1 -eq '1.0'", "1 -eq 'abc'", "1 -lt 'abc'", '[char]65 -eq [char]97', '[char]65 -ceq [char]97',
    '[char]97 -lt [char]66', "[char]48 -eq '0'", '[char]48 -eq 48', "'ss' -eq [char]0x00DF", '$true -eq 2',
    "$true -eq '0'", '$true -lt 2', "'10' -lt '9'", "'a' -eq 'A'", "'a' -ceq 'A'", '[byte]255 -shl 1',
    '[byte]65 -shl 7', '[byte]1 -shl 32', '[sbyte]64 -shl 1', '[int16]16384 -shl 2', '1 -shl [char]65',
    '256 -shr [char]66', '2 -shl $true', '-1 -shr 1', '1L -shl 63', '[uint64]1 -shl 63', "'10' -band 6",
    '[char]48 -band [byte]255', '[char]65 -bxor 32', '0xFF -band 0x0F', '$true -and $false', '1 -or 0',
    "'' -xor 'a'", '$false -and (1 / 0)', '$true -or (1 / 0)', '(1 / 0) -and $false', '@() + (0 -shl $true)',
    '(,[char]0)', '(,(,0))', '[bool](,[char]0)', '[bool](,(,0))', '[bool]@(0)', '[bool]@(0, 0)', '[bool]@()',
    '$(1)', '@(1)', '$()', '@()', '$(1, 2)', '$(@(1, 2))', '$(1; 2)', '$((1, 2), 3)', '@(@(1, 2))', '@((1, 2))',
    '@(@(1, 2), 3)', '(1, 2), 3', ',(1, 2)', '"abc"', '"a$b"', "@'\nhere\n'@", '@"\nhere\n"@', '[string]@(1, 2)',
    '[string]1.50d', '[string]10d', '[string]1e3d', '[string]0.5', '[string]1E20', '[string]0.0000001',
    '[string]9223372036854775808.0', '[string]-0.0', '[string]$true', '[string][char]65', '[string]$null',
    '[int]$null', '[decimal]$null', '[char]$null', '[bool]$null', '[double]5', '[double]1.5d', '[decimal]1.5',
    '[decimal]5', '[single]5', '[array]$null', '[array]5', '[int[]](1, 2)', '[long[]](1, 2)', '[string[]](1, 2)',
    '[int] $s', '[byte] 300', '[char] $x', '$x', '$_', '$null', '$true', '$false', '$Null', '$global:true',
    '[int]', '[int]::MaxValue', '"abc".Length', "'abc'.Length", '(Get-Date).Year', 'Get-Date', 'New-Object Net.WebClient',
    "New-Object 'System.Text.StringBuilder'", '[Text.Encoding]::UTF8', '[Text.Encoding]::UTF8.GetString($b)',
    '[Convert]::FromBase64String($s)', '$PSVersionTable', '$env:x', '$host.UI', '1..10', '1..100000', '4242424242..4242424245',
    "'a'..'z'", '@{ a = 1 }', '@{ a = 1; a = 2 }', "@{ 1 = 'a'; '1' = 'b' }", "@{ a = [Int]'x' }", '@{ 1.5 = 1 }',
    "- 'abc' + 1", '[int]::Parse("1")', '1 -match 1', "'abc' -replace 'b', 'x'", "'a,b' -split ','", "'{0}' -f 1",
    "-join ('a', 'b')", "('a', 'b') -join '-'", '$x = 5; $x++', 'throw "x"', '$null = [Int]\'abc\'', "[void][int]'abc'",
    "[void](1 + 1)", '1; 2; 3', 'if (1) { 2 }', 'while ($false) { }', '0xFFFFFFFF..0', '-5..5', '[char]65..[char]70',
    '1kb + 1', "1 + '1kb'", "1 + '1.5L'", "1 + '2147483648'", "16 + 'file'", "1 + '5'", "12 + '0xabc'", "1 + '1e400'",
    "'1e400' + 1", "1 + '  '", "1 + ' 7 '", "1 + '1,000'", '512MB * 512MB', '2147483647 + 1', '0 - [uint64]::MaxValue',
    '[uint64]18446744073709551615 + 1', '[uint32]1 - 2', '[uint64]1 - 2', '[int64]::MaxValue + 1', '1.5 + 1',
    '1.0d + 1.5', '[char]48 * 2', "[char]48 * '1'", '$true - 1.0d', '1.0d - $true', '$true - 1.5', '@() * [uint64]18446744073709551615',
    "'x' -replace 'x', $true", '0x7FFFFFFF + 0x7FFFFFFF', '[sbyte]-128 + [uint32]1', '[int16]-1 * [uint16]2',
    '1e308 * 10', '-1e308 * 10', '[double]::MaxValue', "'abc'[0]", '$a[0]', '(1, 2)[0]', '1 -is [int]', "'a' -as [int]",
    '5 -as [long]', '300 -as [byte]', '[int]"42"', "[Int]'42'", "6 * 7", "'ab' + 'cd'", '(6 * 7)', '((1))', '(((1, 2)))',
    "$(throw 'x')", '- $null', '+ $null', '+ [uint16]5', '+ [char]65', '+ $true', "-bnot 'abc'", '-bnot @(1, 2)',
    '-bnot 7.0', '-bnot 5000000000.0', '-bnot [uint32]7', '-bnot $null', '-bnot [char]65', "-bnot '5'",
    '0.000000000000000000000000000000d', "'x' + 0.000000000000000000000000000000d", '$x + 1', '$s + 1', '[int]$s',
    '$client.DownloadString(\'a\')', '$x.ToString()', "'a' * 300", "'ab' * 200 + 'c'", '@(1) * 100', '$x -shl 2',
    '[string]$x', '$s.Length', '$s.Substring(1)', '[byte[]]$x', "'a' | Measure-Object | ForEach-Object { $_ }",
    "Get-Date | ForEach-Object { $_ }", "Get-Date | ForEach-Object { $PSItem }", '(Get-Date @p)', 'Get-Random -InputObject $x',
    '[Diagnostics.Process]::GetCurrentProcess()', '[Math]::Max($a, $b)', '[Convert]::ChangeType($x, $t)',
    '$x++', '$x--', '$x += 1', '[char]65 + [char]66', "'abc'.Replace('a', 'b')", '$null.GetType()',
    '7922816251426433759354395033.5d + 0d', '1E-28d * 1E-28d', '0.0d * 0.0000000000000000000000000001d',
    '[decimal]::MaxValue / 1d', '1d / 3d * 3d', '[decimal]1 / [decimal]7', '5d % 1.5d', '-5d % 1.5d', '5.5d % -2d',
    '[uint64]::MaxValue * 2', '[int]::MinValue - 1', '[long]::MinValue / -1', '[int]::MinValue / -1', '7 / 2',
    '-7 / 2', '9007199254740993 / 3', '18446744073709551615 / 7', '1 / 3', '2 / 3 * 3', '0.1 + 0.2', '1e15 + 0.3',
]


def harvest_snippets() -> list:
    root = Path(r'test\lib\scripts\ps1')
    files = [root / 'analysis' / 'test_values.py', root / 'analysis' / 'test_value_facts.py',
             root / 'deobfuscation' / 'test_value_domain.py']
    seen, out = set(), []

    def add(text):
        if text in seen or len(text) > 3000:
            return
        seen.add(text)
        out.append(text)

    for s in OWN_SNIPPETS:
        add(s)
    for path in files:
        tree = ast.parse(path.read_text(encoding='utf-8'))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                add(inspect.cleandoc(node.value))
                add(node.value)
    sys.path.insert(0, r'refinery')
    try:
        from test.lib.scripts.ps1 import corpus
        for group in (corpus.BOUNDARIES, corpus.PROBES, corpus.SPELLINGS, corpus.TYPES):
            for s in group:
                add(s)
        for s in corpus.SNIPPETS.values():
            add(s)
        for witnesses in corpus.GRID_WITNESSES.values():
            for w in witnesses:
                add(w)
        try:
            from test.lib.scripts.ps1.test_oracle import TYPE_TRANSCRIPTS
            for item in TYPE_TRANSCRIPTS:
                if isinstance(item, str):
                    add(item)
                elif isinstance(item, (tuple, list)) and item and isinstance(item[0], str):
                    add(item[0])
        except Exception:
            pass
        # Every pair of witnesses under the arithmetic operators, through the parser and `evaluate`.
        witnesses = [w for ws in corpus.GRID_WITNESSES.values() for w in ws]
        rng = random.Random(11)
        for op in ('+', '-', '*', '/', '%', '-band', '-shl', '-eq', '-lt', '-and', '-join', '-f', '-replace'):
            for a in witnesses:
                for b in witnesses:
                    if rng.random() < 0.06:
                        add(F'({a}) {op} ({b})')
        for a in witnesses:
            for target in ('int', 'byte', 'char', 'bool', 'string', 'decimal', 'double', 'long', 'uint64', 'char[]',
                           'byte[]', 'int[]', 'array', 'ActionPreference'):
                add(F'[{target}]({a})')
            for op in ('-', '+', '-not', '-bnot'):
                add(F'{op} ({a})')
    finally:
        sys.path.pop(0)
    return out


#: Per-node entries equal to these are left out of a row (the reader restores them).
TREE_DEFAULTS = {
    'read': 'U', 'ro': 'U', 'ev': ['maybe', 'U'], 'ff': False, 'tr': None, 'ct': False, 'sct': False, 'pff': False,
    'ret': None, 'floor': None, 'nn': None, 'cf': None, 'cb': None, 'ci': None, 'ct2': None, 'pv': False, 'ual': None,
    'render': None, 'cand': [[], [], []], 'candt': [], 'evt': ['maybe', 'U'], 'rett': None, 'floort': None,
    'nnj': None, 'fb': None, 'fi': [None, None],
}

WORLDS = [
    Ps1WorldReach(Ps1TypeWorld(True, frozenset())),
    Ps1WorldReach(Ps1TypeWorld(False, frozenset())),
    Ps1WorldReach(Ps1TypeWorld(True, frozenset({'measure-object', 'get-date'}))),
]


def typing(var):
    """The variable typing the vectors use: `$x` an Int32, `$s` a String, `$client` a WebClient."""
    name = var.name.lower()
    return {'x': T('System.Int32'), 's': T('System.String'), 'client': T('System.Net.WebClient')}.get(name)


def sorted_types(enc, types):
    return [enc.type(t) for t in sorted(types, key=str)]


def tree_rows(enc: Encoder) -> list:
    rows = []
    for source in harvest_snippets():
        try:
            script = Ps1Parser(source).parse()
        except Exception as error:
            rows.append({'src': source, 'parse': type(error).__name__})
            continue
        nodes = list(script.walk_in_order())
        position = {id(n): k for k, n in enumerate(nodes)}
        out = []
        for index, node in enumerate(nodes):
            entry = {'n': index}
            entry['read'] = attempt(lambda: enc.fact(V.read(node)))
            entry['ro'] = attempt(lambda: enc.fact(V.read_operand(node)))
            entry['ev'] = attempt(lambda: enc.outcome(V.evaluate(node)))
            entry['ff'] = attempt(lambda: V.is_fault_free(node))
            entry['tr'] = attempt(lambda: V.is_truthy(node))
            entry['ct'] = attempt(lambda: V.certainly_throws(node))
            entry['sct'] = attempt(lambda: V.statement_certainly_throws(node))
            entry['pff'] = attempt(lambda: V.point_is_fault_free(node))
            entry['ret'] = attempt(lambda: (lambda t: None if t is None else enc.type(t))(V.resolve_expression_type(node)))
            entry['floor'] = attempt(lambda: (lambda t: None if t is None else enc.type(t))(V.resolve_type_floor(node)))
            entry['nn'] = attempt(lambda: (lambda t: None if t is None else enc.type(t))(V.non_null_type(node, None, None, None)))
            entry['cf'] = attempt(lambda: (lambda fs: None if fs is None else [enc.fact(f) for f in fs])(V.collect_facts(node)))
            entry['cb'] = attempt(lambda: (lambda b: None if b is None else b.hex())(V.collect_byte_array(node)))
            entry['ci'] = attempt(lambda: (lambda b: None if b is None else [str(x) for x in b])(V.collect_integers(node)))
            entry['ct2'] = attempt(lambda: (lambda b: None if b is None else [enc.text(x) for x in b])(V.collect_texts(node)))
            entry['pv'] = attempt(lambda: V.is_pipeline_variable(node))
            entry['ual'] = attempt(lambda: (lambda u: None if u is None else position.get(id(u), -1))(V.unwrap_to_array_literal(node)))
            entry['render'] = attempt(lambda: enc.node(V.render(V.read(node))))
            entry['cand'] = [attempt(lambda: sorted_types(enc, V.candidate_types(node, world))) for world in WORLDS]
            entry['candt'] = attempt(lambda: sorted_types(enc, V.candidate_types(node, WORLDS[0], typing)))
            entry['evt'] = attempt(lambda: enc.outcome(V.evaluate(node, typing)))
            entry['rett'] = attempt(lambda: (lambda t: None if t is None else enc.type(t))(V.resolve_expression_type(node, typing)))
            entry['floort'] = attempt(lambda: (lambda t: None if t is None else enc.type(t))(V.resolve_type_floor(node, typing)))
            entry['nnj'] = attempt(lambda: (lambda t: None if t is None else enc.type(t))(V.non_null_type(node, typing, typing, None)))
            if isinstance(node, Ps1BinaryExpression) and node.left is not None and node.right is not None:
                entry['fb'] = attempt(lambda: enc.node(V.folded_binary(node.left, node.operator, node.right)))
            if isinstance(node, Expression):
                entry['fi'] = [attempt(lambda: enc.node(V.folded_increment(node, d))) for d in (1, -1)]
            for key, default in TREE_DEFAULTS.items():
                if key in entry and entry[key] == default:
                    del entry[key]
            out.append(entry)
        rows.append({'src': source, 'nodes': out})
    return rows


def _py(v):
    """A Python value as the test reads it into `values::PyValue`."""
    if v is None:
        return {'n': 1}
    if isinstance(v, bool):
        return {'b': v}
    if isinstance(v, int):
        return {'i': str(v)}
    if isinstance(v, float):
        return {'f': repr(v)}
    if isinstance(v, str):
        return {'s': v}
    if isinstance(v, (list, tuple)):
        return {'q': [_py(x) for x in v]}
    return {'o': 1}


def direct_rows(enc: Encoder) -> list:
    rows = []
    payloads = [None, True, False, 0, 1, -1, 2 ** 31, 2 ** 63, 2 ** 64, 10 ** 29, 10 ** 400, 1.5, -0.0, float('inf'),
                float('nan'), 'abc', '', [1, 'a', None], (1, (2, 3)), [1, object()], [], 2 ** 96 - 1, -(10 ** 28) * 79]
    for p in payloads:
        rows.append({'fact_of': _py(p), 'x': enc.fact(V.fact_of(p))})
    widths = ['System.Byte', 'System.SByte', 'System.Int16', 'System.UInt16', 'System.Int32', 'System.UInt32',
              'System.Int64', 'System.UInt64', 'System.Char', 'System.Double']
    numbers = [0, 1, -1, 127, 128, 255, 256, -128, -129, 32767, 32768, 65535, 65536, 2 ** 31 - 1, 2 ** 31, 2 ** 32 - 1,
               2 ** 32, 2 ** 63 - 1, 2 ** 63, 2 ** 64 - 1, 2 ** 64, -(2 ** 63), -(2 ** 63) - 1, 10 ** 30]
    for w in widths:
        t = T(w)
        for n in numbers:
            row = {'at': [enc.type(t), str(n)], 'x': enc.fact(V.integer_at(t, n))}
            if n >= 0:
                row['pat'] = enc.fact(V.pattern_at(t, n))
            rows.append(row)
    texts = ['', '0', '7', '+7', '-5', '007', '0x10', '1_0', '0b1010', '7.5', '1e3', '1,000', ' 7', '10', '0X1f', 'ff',
             '12', '8', '-0', '+', '-', '0x', '0xG', '١', '7\n']
    for text in texts:
        rows.append({'cs': text, 'x': bool(V.CONVERT_SIGNED.match(text)),
                     'cp': [bool(V.CONVERT_PATTERN[b].match(text)) for b in (2, 8, 16)]})
    for text in ['', 'a', 'ab', 'ß', '\U0001F600']:
        rows.append({'char': text, 'x': enc.fact(V.char_fact(text))})
    i = lambda v: V.Ps1Constant(T('System.Int32'), v)
    for facts in [[], [i(1)], [i(1), V.NULL], [i(1), V.UNKNOWN], [V.Ps1Typed(T('System.Int32'))],
                  [V.Ps1Array(T('System.Object[]'), [i(1)])]]:
        rows.append({'coll': [enc.fact(f) for f in facts], 'x': enc.fact(V.collection_fact(facts))})
    return rows
