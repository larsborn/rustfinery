"""
Differential vectors for `refinery.lib.scripts.ps1.analysis.values` (Rust:
`src/scripts/ps1/analysis/values/`), checked by `tests/scripts_ps1_values.rs`.

Writes:
  conformance/core/scripts_ps1_values_decimal.jsonl  - the Python `decimal` subset the domain uses
  conformance/core/scripts_ps1_values.jsonl          - facts: read / evaluate / apply / convert / render

Run with the oracle: oracle/.venv/Scripts/python.exe -I conformance/tools/scripts_ps1_values_vectors.py [decimal|facts|all]
"""
from __future__ import annotations

import decimal
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
CORE = os.path.join(ROOT, 'conformance', 'core')


def dec_tuple(d: decimal.Decimal):
    sign, digits, exponent = d.as_tuple()
    return [sign, ''.join(map(str, digits)), exponent]


def attempt(fn):
    try:
        return fn()
    except (decimal.DecimalException, ArithmeticError, ValueError) as error:
        return {'raise': type(error).__name__}


def wrap(value):
    if isinstance(value, dict):
        return value
    if isinstance(value, decimal.Decimal):
        return {'d': dec_tuple(value)}
    if isinstance(value, bool):
        return {'b': value}
    if isinstance(value, int):
        return {'i': str(value)}
    if isinstance(value, float):
        return {'f': repr(value)}
    if isinstance(value, str):
        return {'s': value}
    raise TypeError(value)


def decimal_corpus(rng: random.Random) -> list[decimal.Decimal]:
    texts = [
        '0', '-0', '0.0', '-0.0', '0E-28', '0E-30', '0E+3', '1', '-1', '1.0', '1.00', '1.50', '2.5', '3.5',
        '-2.5', '0.5', '-0.5', '1.5', '0.1', '0.3', '10', '100', '1E+3', '1E+28', '1E-28', '1E-29',
        '1E-7', '0.0000001', '0.000001', '12345.6789', '79228162514264337593543950335',
        '-79228162514264337593543950335', '7922816251426433759354395033.5', '99999999999999999999999999999',
        '0.00000000000000000000000000005', '0.00000000000000000000000000001', '1.0000000000000000000000000001',
        '3', '7', '9', '0.25', '123456789012345678901234567890', '5E-29', '1.23E-10', '9.99', '99.97',
        '18446744073709551615', '9223372036854775808', '-9223372036854775808', '2147483648',
    ]
    values = [decimal.Decimal(t) for t in texts]
    for _ in range(160):
        digits = rng.randint(1, 30)
        coefficient = rng.randrange(10 ** digits)
        exponent = rng.randint(-30, 4)
        sign = rng.randint(0, 1)
        values.append(decimal.Decimal((sign, tuple(int(c) for c in str(coefficient)), exponent)))
    return values


def decimal_rows() -> list[dict]:
    rng = random.Random(0x5EED)
    rows: list[dict] = []
    values = decimal_corpus(rng)
    contexts = {'p120': decimal.Context(prec=120), 'p28': decimal.Context(prec=28), 'p5': decimal.Context(prec=5)}
    step = decimal.Decimal(1).scaleb(-28)
    for d in values:
        rows.append({
            'op': 'unary', 'a': dec_tuple(d),
            'str': str(d), 'f': format(d, 'f'), 'float': repr(float(d)),
            'round': wrap(attempt(lambda: round(d))),
            'integral': wrap(attempt(lambda: d.to_integral_value())),
            'integral120': wrap(attempt(lambda: decimal.Context(prec=120).to_integral_value(d))),
            'adjusted': d.adjusted(),
            'neg': dec_tuple(d.copy_negate()),
            'qdown': wrap(attempt(lambda: d.quantize(step, rounding=decimal.ROUND_HALF_DOWN, context=decimal.Context(prec=120)))),
            'qup': wrap(attempt(lambda: d.quantize(step, rounding=decimal.ROUND_HALF_UP, context=decimal.Context(prec=120)))),
            'lt0': bool(d < 0),
        })
    pairs = []
    for _ in range(700):
        pairs.append((rng.choice(values), rng.choice(values)))
    for a in values[:40]:
        for b in values[:40:3]:
            pairs.append((a, b))
    for a, b in pairs:
        row = {'op': 'binary', 'a': dec_tuple(a), 'b': dec_tuple(b), 'cmp': (a > b) - (a < b)}
        for name, context in contexts.items():
            row[name] = {
                '+': wrap(attempt(lambda: context.add(a, b))),
                '-': wrap(attempt(lambda: context.subtract(a, b))),
                '*': wrap(attempt(lambda: context.multiply(a, b))),
                '/': wrap(attempt(lambda: context.divide(a, b))),
                '%': wrap(attempt(lambda: context.remainder(a, b))),
            }
        rows.append(row)
    # Mixed comparisons and float/int helpers.
    floats = [0.0, -0.0, 0.1, 0.5, 1.0, 2.5, -1.5, 1e20, 1e-7, 123.456, 5e-324, 1.7976931348623157e308]
    for d in values[:60]:
        for f in floats:
            rows.append({'op': 'cmpf', 'a': dec_tuple(d), 'f': repr(f), 'cmp': (d > f) - (d < f), 'eq': d == f})
    for _ in range(400):
        a = rng.randrange(-(1 << 66), 1 << 66)
        b = rng.randrange(-(1 << 66), 1 << 66) or 1
        rows.append({'op': 'intdiv', 'a': str(a), 'b': str(b), 'q': repr(a / b)})
    for a, b in [(1, 3), (2, 3), (10, 4), (-7, 2), ((1 << 64) - 1, 3), ((1 << 63), 7), (1 << 53 | 1, 2), ((1 << 54) + 3, 4)]:
        rows.append({'op': 'intdiv', 'a': str(a), 'b': str(b), 'q': repr(a / b)})
    return rows


def write(name: str, rows: list[dict]):
    path = os.path.join(CORE, name)
    with open(path, 'w', encoding='utf-8', newline='\n') as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False))
            stream.write('\n')
    print(F'{path}: {len(rows)} rows')


def main(argv: list[str]):
    what = argv[1] if len(argv) > 1 else 'all'
    if what in ('decimal', 'all'):
        write('scripts_ps1_values_decimal.jsonl', decimal_rows())
    if what in ('facts', 'all', 'tree'):
        sys.path.insert(0, HERE)
        import scripts_ps1_values_facts as F
        from refinery.lib.scripts.ps1.analysis import values as V
        enc = F.Encoder()
        facts = F.pool()
        F.Encoder.exact = True
        pool_row = {'pool': [enc.fact(f) for f in facts]}
        F.Encoder.exact = False
        if what in ('facts', 'all'):
            per_fact, targets, tests = F.fact_rows(enc, facts)
            numerals = F.numeral_rows(enc)
            switch = F.switch_rows(enc, facts)
            core = F.apply_rows(enc, facts, F.CORE_OPERATORS, 1.0, 1)
            second = F.apply_rows(enc, facts, F.SECOND_OPERATORS, 0.27, 2)
            others = sorted(set(F.data.binary_operators()) - set(F.CORE_OPERATORS) - set(F.SECOND_OPERATORS))
            third = F.apply_rows(enc, facts, others, 0.04, 3)
            tight = F.apply_rows(enc, facts, ['+', '*'], 0.3, 4, V.Ps1ValueSettings(max_size=3, separator=','))
            header = {'types': enc.types, 'targets': targets, 'tests': tests}
            direct = F.direct_rows(enc)
            header = {'types': enc.types, 'targets': targets, 'tests': tests}
            write('scripts_ps1_values_facts.jsonl', [header, pool_row] + per_fact + numerals + switch + direct)
            write('scripts_ps1_values_apply.jsonl', [header, pool_row] + core)
            write('scripts_ps1_values_apply2.jsonl', [header, pool_row] + second)
            write('scripts_ps1_values_apply3.jsonl', [header, pool_row] + third + tight)
        if what in ('tree', 'all'):
            rows = F.tree_rows(enc)
            header = {'types': enc.types}
            half = len(rows) // 2
            write('scripts_ps1_values_tree.jsonl', [header] + rows[:half])
            write('scripts_ps1_values_tree2.jsonl', [header] + rows[half:])


if __name__ == '__main__':
    main(sys.argv)
