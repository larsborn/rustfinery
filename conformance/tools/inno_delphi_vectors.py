"""
Writes conformance/core/inno_delphi_*.jsonl: what refinery.lib.inno.delphi computes (x87/SSE
arithmetic, number parsing and formatting, the runtimes, Variants, Format) for many inputs.
Run with the oracle interpreter: oracle/.venv/Scripts/python.exe -I conformance/tools/inno_delphi_vectors.py

Encoding: a Real is {"float": repr} or {"ext": [mantissa, exponent]}; an int is a decimal string;
a Fraction is [numerator, denominator] as strings; an error is {"error": [class, message]}.
"""
import json
import math
import random
import sys

sys.set_int_max_str_digits(0)

from fractions import Fraction
from pathlib import Path

from refinery.lib.inno.delphi import x87, numbers, runtime as rt, variants as vr, formatting as fm, strings
from refinery.lib.inno.delphi.x87 import FPU, SSE, Format, Rounding, Extended, real
from refinery.lib.inno.delphi.numbers import FormatSettings, FloatFormat
from refinery.lib.inno.delphi.variants import Variant, VarType, Operator
from refinery.lib.inno.delphi.formatting import VType, VarRec

rng = random.Random(1979)
OUT = Path(__file__).parent.parent / 'core'


def enc_real(v):
    if isinstance(v, Extended):
        return {'ext': [str(v.mantissa), v.exponent]}
    assert isinstance(v, float), v
    return {'float': repr(v)}


def enc_frac(f):
    return [str(f.numerator), str(f.denominator)]


def enc_value(v):
    if v is None:
        return None
    if isinstance(v, bool):
        return {'bool': v}
    if isinstance(v, int):
        return {'int': str(v)}
    if isinstance(v, float):
        return {'float': repr(v)}
    if isinstance(v, Extended):
        return enc_real(v)
    if isinstance(v, Fraction):
        return {'cur': enc_frac(v)}
    if isinstance(v, str):
        return {'str': v}
    if isinstance(v, list):
        return {'arr': [enc_variant(x) for x in v]}
    if isinstance(v, Variant):
        return {'variant': enc_variant(v)}
    return {'obj': 1}


def enc_variant(v):
    return {'t': int(v.type), 'v': enc_value(v.value)}


def enc_result(r):
    if isinstance(r, Variant):
        return {'variant': enc_variant(r)}
    if isinstance(r, (float, Extended)):
        return enc_real(r)
    if isinstance(r, bool):
        return {'bool': r}
    if isinstance(r, int):
        return {'int': str(r)}
    if isinstance(r, Fraction):
        return {'frac': enc_frac(r)}
    if isinstance(r, str):
        return {'str': r}
    if r is None:
        return None
    if isinstance(r, numbers.OleNumber):
        return {'ole': [enc_frac(r.value), r.exponent]}
    if isinstance(r, tuple):
        return {'tuple': [enc_result(x) for x in r]}
    if isinstance(r, numbers.Decimal):
        return {'decimal': [r.negative, r.digits, r.exponent]}
    if isinstance(r, numbers.Special):
        return {'special': r.value}
    if isinstance(r, numbers.OleNumber):
        return {'ole': [enc_frac(r.value), r.exponent]}
    if isinstance(r, FormatSettings):
        return {'settings': [r.decimal_separator, r.thousand_separator, r.currency_string,
                             r.currency_format, r.negative_currency_format, r.currency_decimals]}
    return {'obj': repr(r)}


def call(fn, *args, **kwargs):
    try:
        return enc_result(fn(*args, **kwargs))
    except (x87.EMathError, x87.Undefined, numbers.EConvertError) as e:
        return {'error': [type(e).__name__, str(e)]}
    except Exception as e:
        if type(e).__module__.startswith('refinery.lib.inno.delphi'):
            return {'error': [type(e).__name__, str(e)]}
        return {'error': ['Python:' + type(e).__name__, str(e)]}


class Writer:
    def __init__(self, name):
        self.name = name
        self.rows = []

    def add(self, fn, args, result):
        self.rows.append(json.dumps({'fn': fn, 'args': args, 'result': result}, ensure_ascii=False, separators=(',', ':')))

    def close(self):
        path = OUT / F'inno_delphi_{self.name}.jsonl'
        path.write_text(''.join(r + '\n' for r in self.rows), encoding='utf8', newline='\n')
        print(path.name, len(self.rows))


# ---------------------------------------------------------------------------------------------
# x87

NEAREST = FPU(x87.MASKED_CONTROL_WORD)

FLOATS = [
    0.0, -0.0, 1.0, -1.0, 0.5, 0.1, -0.1, 2.0, 3.0, 10.0, 1e18, 1e-5, 123456.789, -987.25,
    float(2 ** 63), -float(2 ** 63), float(2 ** 64), float(2 ** 53 + 2), 5e-324, -5e-324,
    2.2250738585072014e-308, 1.7976931348623157e308, -1.7976931348623157e308, 1e300, 1e-300,
    math.inf, -math.inf, math.nan, 3.4028234663852886e38, 1.401298464324817e-45, 16777217.0,
    1 / 3, 7.0, 1e15, 0.75, 4503599627370497.0,
]
EXTENDEDS = [
    real(2 ** 64 - 1),
    real(2 ** 64 - 1, 16383 - 63),
    real(-(2 ** 64 - 1), 16383 - 63),
    real(1, -16445),
    real(1, -16383),
    real(2 ** 64 - 1, -16382 - 64),
    NEAREST.rational(1, 3, Format.Extended),
    NEAREST.rational(-2, 3, Format.Extended),
    NEAREST.pi(),
    real(3, -1080),
    real(2 ** 60 + 1, 1000),
    real(-(2 ** 63 + 1), -10),
    real(2 ** 65 + 1, 5000),
    real(10 ** 19 + 1),
    real(2 ** 64 + 1, -64),
    NEAREST.rational(10 ** 4000, 7, Format.Extended),
    NEAREST.rational(1, 10 ** 4000, Format.Extended),
]
VALUES = FLOATS + EXTENDEDS

CONTROL_WORDS = [0x1332, 0x037F, 0x027F, 0x007F, 0x0F7F, 0x077F, 0x0B7F, 0x1300, 0x1320, 0x133F, 0x1F32, 0x1732]
FULL_UNITS = [0x1332]


def make_unit(spec):
    if spec == 'sse':
        return SSE()
    return FPU(spec)


def enc_unit(spec):
    return {'sse': True} if spec == 'sse' else {'cw': spec}


def x87_vectors():
    w = Writer('x87')
    units = CONTROL_WORDS + ['sse']
    pairs_all = [(a, b) for a in VALUES for b in VALUES]
    for spec in units:
        unit = make_unit(spec)
        u = enc_unit(spec)
        pairs = pairs_all if spec in FULL_UNITS else rng.sample(pairs_all, 1000 if spec == 'sse' else 150)
        for a, b in pairs:
            for op in ('add', 'subtract', 'multiply', 'divide', 'compare'):
                w.add(op, {'unit': u, 'a': enc_real(a), 'b': enc_real(b)}, call(getattr(unit, op), a, b))
        for a in VALUES:
            ea = enc_real(a)
            w.add('square_root', {'unit': u, 'a': ea}, call(unit.square_root, a))
            w.add('result', {'unit': u, 'a': ea}, call(unit.result, a))
            w.add('negate', {'unit': u, 'a': ea}, call(unit.negate, a))
            w.add('absolute', {'unit': u, 'a': ea}, call(unit.absolute, a))
            w.add('sine', {'unit': u, 'a': ea}, call(unit.sine, a))
            w.add('cosine', {'unit': u, 'a': ea}, call(unit.cosine, a))
            for r in (None, *Rounding):
                rr = None if r is None else int(r)
                w.add('integer', {'unit': u, 'a': ea, 'rounding': rr}, call(unit.integer, a, r))
                w.add('round_integral', {'unit': u, 'a': ea, 'rounding': rr}, call(unit.round_integral, a, r))
                for f in Format:
                    w.add('round', {'unit': u, 'a': ea, 'fmt': f.name, 'rounding': rr}, call(unit.round, a, f, r))
            for f in Format:
                w.add('store', {'unit': u, 'a': ea, 'fmt': f.name}, call(unit.store, a, f))
        w.add('pi', {'unit': u}, call(unit.pi))
        for n, d in [(1, 3), (-2, 3), (10 ** 30, 7), (1, 10 ** 30), (7, -11), (0, 5), (2 ** 70 + 1, 2 ** 3),
                     (10 ** 5000, 1), (1, 10 ** 5000), (355, 113), (-1, 2 ** 16500), (2 ** 16384, 3)]:
            for f in (None, *Format):
                w.add('rational', {'unit': u, 'n': str(n), 'd': str(d), 'fmt': f and f.name},
                      call(unit.rational, n, d, f))
        for k in (0, 1, -1, 2 ** 53 + 1, -(2 ** 63), 2 ** 63 - 1, 2 ** 64 + 3, 12345):
            w.add('load', {'unit': u, 'n': str(k)}, call(unit.load, k))
        # trigonometry on more operands
        trig = [rng.uniform(-10, 10) for _ in range(30)] + [rng.uniform(-1e6, 1e6) for _ in range(15)]
        trig += [k * math.pi / 2 for k in range(-8, 9)] + [float(2 ** 62), float(2 ** 63), 1e17, 9e15, -9.5e15]
        for a in trig:
            w.add('sine', {'unit': u, 'a': enc_real(a)}, call(unit.sine, a))
            w.add('cosine', {'unit': u, 'a': enc_real(a)}, call(unit.cosine, a))
        # random arithmetic
        for _ in range(200):
            a = rng.choice([real(rng.getrandbits(64) | 1, rng.randrange(-200, 100)), rng.uniform(-1e10, 1e10)])
            b = rng.choice([real(rng.getrandbits(64) | 1, rng.randrange(-200, 100)), rng.uniform(-1e10, 1e10)])
            if rng.random() < 0.5:
                b = unit.negate(b)
            for op in ('add', 'subtract', 'multiply', 'divide'):
                w.add(op, {'unit': u, 'a': enc_real(a), 'b': enc_real(b)}, call(getattr(unit, op), a, b))
            w.add('square_root', {'unit': u, 'a': enc_real(a)}, call(unit.square_root, a))
    # module functions
    for v in VALUES:
        ev = enc_real(v)
        w.add('is_special', {'a': ev}, call(x87.is_special, v))
        w.add('is_negative', {'a': ev}, call(x87.is_negative, v))
        if not x87.is_special(v):
            w.add('exact', {'a': ev}, call(x87.exact, v))
            w.add('parts', {'a': ev}, call(x87.parts, v))
    for m, e in [(0, 5), (1, 0), (6, 3), (-6, -1080), (2 ** 53, 970), (2 ** 53 - 1, 971), (1, -1074), (1, -1075),
                 (3, -1075), (2 ** 54 + 2, 0), (-(2 ** 100), -100), (5, 1020), (1, 1023), (1, 1024)]:
        w.add('real', {'m': str(m), 'e': e}, call(real, m, e))
    w.close()


# ---------------------------------------------------------------------------------------------
# numbers

LOCALES = [None, 0x0407, 0x040C, 0x0411, 0x0401, 0x0405, 0x0816, 0x100C, 0x0439, 0x2C0A, 0x040D, 0x0404, 0x0C04, 0x0419, 0x141A]


def settings_of(lcid):
    return FormatSettings() if lcid is None else FormatSettings.of_locale(lcid)


def make_runtime(platform, cw=0x1332, lcid=None):
    s = settings_of(lcid)
    return rt.Win32(s, cw) if platform == 32 else rt.Win64(s)


def enc_runtime(platform, cw=0x1332, lcid=None):
    return {'platform': platform, 'cw': cw, 'locale': lcid}


RUNTIMES = [(32, 0x1332), (32, 0x037F), (32, 0x0F7F), (32, 0x007F), (32, 0x1320), (64, 0x1332)]

INT_TEXTS = [
    '', ' ', '0', '1', '-1', '+1', '  42', '42 ', '4 2', '$FF', '$ff', 'xFF', 'X10', '0x10', '0X1f', '-$10', '-0x80000000',
    '2147483647', '2147483648', '-2147483648', '-2147483649', '9223372036854775807', '9223372036854775808',
    '-9223372036854775808', '-9223372036854775809', '18446744073709551615', '18446744073709551616', '$7FFFFFFF',
    '$80000000', '$FFFFFFFF', '$100000000', '$FFFFFFFFFFFFFFFF', '$10000000000000000', '0x', '$', '-', '+', '--1',
    '12a', 'abc', '00000000000000000000000001', '1e3', '1.0', ' -0', '-0', '0x0x1', '$-1', '127', '128', '-128',
    '-129', '255', '256', '32767', '32768', '65535', '65536', '٣', '\t1', '0123', '$0000000000000000000001',
    '99999999999999999999', '-99999999999999999999', '0x7fffffffffffffff', '-0x8000000000000000', 'x', 'X',
    '1 ', '   ', '+$1F', '+0x1F', '- 1', '+-1', '0xG', '$1g', '01x', '0b1',
]

FLOAT_TEXTS = [
    '', ' ', '0', '1', '-1', '+1', '1.5', '-1.5', '.5', '5.', '.', '-', '+', 'e5', '1e', '1e+', '1e-', '1e5', '1E5',
    '1e-5', '1.25e+3', '  3.14', '3.14 ', '3,14', '1e308', '1e309', '1e4932', '1e4933', '1e-4950', '1e-4951',
    '1e5000', '1e-5000', '1e5197', '1e5198', '1e-5200', '0.1', '0.2', '0.3', '123456789012345678901234567890',
    '0.000000000000000000000000000001', '1e2147483647', '1e-2147483648', '1e4294967296', '1e-2147483647',
    '1e99999999999999999999999999999999999', '0e5000', '0.0e9999', '00000.000001', '2.5', '1.7976931348623157e308',
    '4.9406564584124654e-324', '2.2250738585072014e-308', 'abc', '1x', '1.2.3', '1e5x', '٣', '1e+05', '9' * 30,
    '0.' + '0' * 40 + '1', '1' + '0' * 30 + 'e-30', '3.4028236e38', '1.17549435e-38', '1e-2147483649',
    '1.5e-2147483647', '12345678901234567890', '-0', '-0.0', '1e0', '1e00', '1.e1', '7e-1', '1e4900', '1e-4900',
]

FLOAT_VALUES = VALUES + [
    123.456, 0.001, 0.0001, 1e-4, 9.99999999999999e14, 1e15, 1e16, 123456789012345.0, 1234567890123456789.0,
    0.5, 1.5, 2.5, -2.5, 0.05, 0.005, 1e-10, 99.995, 999999.5, 1e21, 1e-7, 314.159265358979, 100.0, 1000000.0,
    real(10 ** 18 - 1), real(10 ** 17 + 1), NEAREST.rational(2, 3, Format.Extended), real(1, -16400),
    real(3, -16382), NEAREST.rational(10 ** 4931, 1, Format.Extended), NEAREST.rational(1, 10 ** 4931, Format.Extended),
    real(999999999999999999), real(99999999999999999), 1e-320, 0.3, 0.7, 12.345, -0.000123,
]

OLE_TEXTS = [
    '', ' ', '1', '-1', '+1', '1-', '1+', '(1)', '( 1 )', '(-1)', '(1', '1)', '$1', '1$', '-$1', '$-1', '$ 1', '1 $',
    '$(1)', '($1)', '1.5', '1,5', '1,000', '1,000.5', '1,,0', ',1', '1.', '.5', '.', '1e5', '1E5', '1e+5', '1e-5',
    '1e', '1e+', '&H1F', '&h1f', '&O17', '&o8', '&H', '&HG', '&H-1', '&H 1', '  &H10  ', 'true', 'abc', '1 2',
    '\t12\t', '1e400', '1e-400', '1e401', '1e-401', '1' * 900, '0.' + '1' * 900, '1' * 801 + '5', '12' + '0' * 805,
    '1e99999999999', '1e-99999999999', '-1e309', '1e308', '1e309', '1' + '0' * 400, '1' + '0' * 309,
    '0.' + '0' * 330 + '1', '0', '0.0', '-0', '00012', '1.2.3', '1e5e5', '€1', '1 €', '1 Kč', '١', '&H١٢',
    '&H' + 'F' * 801, '&O' + '7' * 30, '(+1)', '+-1', '--1', '1--', '-(1)', '0e0', '5e00', '1 000', '1\xa0000',
    "1'000", '1.000,5', '1 000,5', '12,34,567.8', '+ 1', '- 1', '1 -', '$', '-', '()', '(', ')',
]


def numbers_vectors():
    w = Writer('numbers')
    for t in INT_TEXTS:
        for bits in (8, 16, 32, 64):
            w.add('val_integer', {'text': t, 'bits': bits}, call(numbers.val_integer, t, bits))
        w.add('val_unsigned', {'text': t}, call(numbers.val_unsigned, t))
        w.add('str_to_int64', {'text': t}, call(numbers.str_to_int64, t))
        w.add('str_to_int64_default', {'text': t}, call(numbers.str_to_int64_default, t, -7))
        w.add('str_to_uint64', {'text': t}, call(numbers.str_to_uint64, t))
        w.add('str_to_uint64_default', {'text': t}, call(numbers.str_to_uint64_default, t, 7))
    for _ in range(400):
        t = ''.join(rng.choice(' +-$xX0123456789abcdefABCDEFg') for _ in range(rng.randrange(0, 24)))
        for bits in (8, 16, 32, 64):
            w.add('val_integer', {'text': t, 'bits': bits}, call(numbers.val_integer, t, bits))
        w.add('val_unsigned', {'text': t}, call(numbers.val_unsigned, t))
    float_texts = list(FLOAT_TEXTS)
    for _ in range(300):
        float_texts.append(''.join(rng.choice(' +-.eE0123456789') for _ in range(rng.randrange(0, 16))))
    for _ in range(200):
        float_texts.append(F'{rng.uniform(-1e5, 1e5):.{rng.randrange(0, 25)}f}e{rng.randrange(-5100, 5100)}')
    for platform, cw in RUNTIMES:
        r = make_runtime(platform, cw)
        er = enc_runtime(platform, cw)
        for t in float_texts:
            w.add('val_float', {'runtime': er, 'text': t}, call(numbers.val_float, t, r.library))
    w.close()
    w = Writer('float_text')
    for platform, cw in RUNTIMES:
        for lcid in ([None, 0x0407, 0x0411] if (platform, cw) == (32, 0x1332) else [None]):
            r = make_runtime(platform, cw, lcid)
            er = enc_runtime(platform, cw, lcid)
            for v in FLOAT_VALUES:
                ev = enc_real(v)
                w.add('float_to_str', {'runtime': er, 'a': ev}, call(numbers.float_to_str, v, r))
                for style in FloatFormat:
                    for precision, digits in [(15, 0), (15, 3), (18, 2), (7, 2), (1, 0), (0, 0), (19, 1), (3, 5)]:
                        w.add('float_to_text', {'runtime': er, 'a': ev, 'style': style.value, 'precision': precision,
                                                'digits': digits},
                              call(numbers.float_to_text, v, style, precision, digits, r))
                if lcid is None:
                    for decimals in (0, 1, 2, 12, 18, 20, -1, 30):
                        w.add('str_fixed', {'runtime': er, 'a': ev, 'decimals': decimals},
                              call(numbers.str_fixed, v, decimals, r.library))
                    for precision, decimals in [(18, None), (15, None), (5, 2), (18, 0), (2, None), (0, None), (18, -3)]:
                        for dz in (True, False):
                            w.add('decimal', {'runtime': er, 'a': ev, 'precision': precision, 'decimals': decimals,
                                              'denormal_is_zero': dz},
                                  call(numbers.decimal, v, precision, decimals, library=r.library, denormal_is_zero=dz))
    # random values through general and fixed formats
    for platform, cw in [(32, 0x1332), (64, 0x1332)]:
        r = make_runtime(platform, cw)
        er = enc_runtime(platform, cw)
        for _ in range(600):
            v = rng.choice([
                rng.uniform(-1e6, 1e6), 10 ** rng.uniform(-30, 30), real(rng.getrandbits(64) | 1, rng.randrange(-120, 40)),
                float(rng.randrange(-10 ** 6, 10 ** 6)) / 100,
            ])
            ev = enc_real(v)
            w.add('float_to_str', {'runtime': er, 'a': ev}, call(numbers.float_to_str, v, r))
            style = rng.choice(list(FloatFormat))
            precision, digits = rng.randrange(0, 20), rng.randrange(0, 20)
            w.add('float_to_text', {'runtime': er, 'a': ev, 'style': style.value, 'precision': precision, 'digits': digits},
                  call(numbers.float_to_text, v, style, precision, digits, r))
            w.add('str_fixed', {'runtime': er, 'a': ev, 'decimals': 12}, call(numbers.str_fixed, v, 12, r.library))
    w.close()
    w = Writer('parse')
    for lcid in LOCALES:
        s = settings_of(lcid)
        for t in OLE_TEXTS:
            w.add('ole_number', {'locale': lcid, 'text': t}, call(numbers.ole_number, t, s))
    for v in FLOAT_VALUES:
        if not x87.is_special(v):
            w.add('shortest', {'a': enc_real(v)}, call(numbers.shortest, v))
            w.add('shortest', {'a': enc_real(NEAREST.negate(v))}, call(numbers.shortest, NEAREST.negate(v)))
    for _ in range(1500):
        v = real(rng.getrandbits(64) | (1 << 63) | 1, rng.randrange(-16400, 16300))
        w.add('shortest', {'a': enc_real(v)}, call(numbers.shortest, v))
    for _ in range(300):
        v = real(rng.getrandbits(rng.randrange(54, 64)) | 1, rng.randrange(-80, 20))
        w.add('shortest', {'a': enc_real(v)}, call(numbers.shortest, v))
    for key in sorted(numbers._regional_formats()):
        lcid = int(key, 16)
        w.add('of_locale', {'lcid': lcid}, call(FormatSettings.of_locale, lcid))
    for lcid in (0, 1, 0x7F, 0xFFFF, 0x0400, 0x12345):
        w.add('of_locale', {'lcid': lcid}, call(FormatSettings.of_locale, lcid))
    for t in ['', ' ', ' a ', '\t\n x\r\x00', '\x01abc\x1f', 'abc', '  a b  ', '\xa0x\xa0', '　y']:
        w.add('trim', {'text': t}, call(strings.trim, t))
        w.add('trim_left', {'text': t}, call(strings.trim_left, t))
        w.add('trim_right', {'text': t}, call(strings.trim_right, t))
    w.close()


# ---------------------------------------------------------------------------------------------
# runtime

CURRENCIES = [Fraction(0), Fraction(1), Fraction(-1), Fraction(12345, 10000), Fraction(-5, 10000), Fraction(1, 3),
              Fraction(922337203685477, 1), Fraction(-922337203685477), Fraction(2 ** 63 - 1, 10000),
              Fraction(-(2 ** 63), 10000), Fraction(7, 2), Fraction(1, 10000), Fraction(99999, 10000)]
OPERANDS = CURRENCIES + [0, 1, -3, 2 ** 40, -(2 ** 63), 2 ** 62] + [0.0, 1.5, -2.25, 1e10, 1e300, math.inf, math.nan,
                                                                     real(1, -100), 0.1]


def enc_operand(b):
    if isinstance(b, Fraction):
        return {'cur': enc_frac(b)}
    if isinstance(b, int):
        return {'int': str(b)}
    return enc_real(b)


def runtime_vectors():
    w = Writer('runtime')
    for platform, cw in RUNTIMES:
        r = make_runtime(platform, cw)
        er = enc_runtime(platform, cw)
        w.add('control_word', {'runtime': er}, call(lambda: r.control_word))
        for a in CURRENCIES:
            for b in OPERANDS:
                for op in rt.Operation:
                    w.add('currency_arithmetic', {'runtime': er, 'op': op.value, 'a': enc_frac(a), 'b': enc_operand(b)},
                          call(r.currency_arithmetic, op, a, b))
            w.add('currency_to_real', {'runtime': er, 'a': enc_frac(a)}, call(r.currency_to_real, a))
            w.add('check_currency_divisor', {'runtime': er, 'a': enc_frac(a)}, call(r.check_currency_divisor, a))
            for v in (1.0, -2.5, 1e300, 0.0, real(1, -100), math.inf):
                for f in Format:
                    w.add('real_divided_by_currency', {'runtime': er, 'a': enc_real(v), 'b': enc_frac(a), 'fmt': f.name},
                          call(r.real_divided_by_currency, v, a, f))
        for v in VALUES + [922337203685477.5807, 0.00005, 0.00015, -0.00005, 1e15, 9.3e14]:
            w.add('currency', {'runtime': er, 'a': enc_real(v)}, call(r.currency, v))
            w.add('variant_currency', {'runtime': er, 'a': enc_real(v)}, call(r.variant_currency, v))
        for k in (0, 1, -1, 922337203685477, 922337203685478, -922337203685478, 2 ** 63 - 1, -(2 ** 63), 2 ** 50):
            w.add('currency_of_integer', {'runtime': er, 'n': str(k)}, call(r.currency_of_integer, k))
        for a, b in [(7, 2), (-7, 2), (7, -2), (-7, -2), (0, 5), (5, 0), (-(2 ** 63), -1), (2 ** 63 - 1, -1), (-(2 ** 63), 1)]:
            w.add('int64_division', {'runtime': er, 'a': str(a), 'b': str(b)}, call(r.int64_division, a, b))
        for a in VALUES[:20]:
            for b in VALUES[:20]:
                for op in rt.Operation:
                    for f in Format:
                        w.add('real_arithmetic', {'runtime': er, 'op': op.value, 'a': enc_real(a), 'b': enc_real(b),
                                                  'fmt': f.name},
                              call(r.real_arithmetic, op, a, b, f))
    r = make_runtime(32, 0x1332)
    for cw in (0x1332, 0x037F, 0x0F7F, 0x12345, 0):
        r.control_word = cw
        w.add('set_control_word', {'platform': 32, 'cw': cw},
              call(lambda: (r.control_word, r.fpu.control, r.library.unit.control, int(r.fpu.rounding), r.fpu.precision.name)))
    r = make_runtime(64)
    for cw in (0x1332, 0x037F, 0x0F7F):
        r.control_word = cw
        w.add('set_control_word', {'platform': 64, 'cw': cw},
              call(lambda: (r.control_word, r.fpu.control, r.library.unit.control, int(r.fpu.rounding), r.fpu.precision.name)))
    for f in CURRENCIES + [Fraction(1, 7), Fraction(-22, 7)]:
        w.add('units', {'a': enc_frac(f)}, call(rt.units, f))
    for a, b in [(7, 2), (-7, 2), (7, -2), (-7, -2), (0, 5), (5, 0), (-(2 ** 63), -1)]:
        w.add('truncated_division', {'a': str(a), 'b': str(b)}, call(rt.truncated_division, a, b))
    w.close()


# ---------------------------------------------------------------------------------------------
# variants

def V(t, v=None):
    return Variant(t, v)


VARIANTS = [
    vr.EMPTY, vr.NULL,
    V(VarType.SmallInt, 5), V(VarType.SmallInt, -32768), V(VarType.Integer, 0), V(VarType.Integer, 7),
    V(VarType.Integer, -7), V(VarType.Integer, 2147483647), V(VarType.Integer, -2147483648),
    V(VarType.ShortInt, -1), V(VarType.Byte, 255), V(VarType.Word, 65535), V(VarType.LongWord, 4294967295),
    V(VarType.Int64, 9223372036854775807), V(VarType.Int64, -9223372036854775808), V(VarType.Int64, 3),
    V(VarType.UInt64, 18446744073709551615), V(VarType.UInt64, 5), V(VarType.UInt64, 0),
    V(VarType.Single, 1.5), V(VarType.Double, 2.5), V(VarType.Double, -0.1), V(VarType.Double, 0.0),
    V(VarType.Double, 1e300), V(VarType.Double, math.inf), V(VarType.Double, math.nan), V(VarType.Double, 3e9),
    V(VarType.Double, 1e19), V(VarType.Double, 4e18), V(VarType.Double, -0.5),
    V(VarType.Currency, Fraction(12345, 10000)), V(VarType.Currency, Fraction(0)), V(VarType.Currency, Fraction(-7, 2)),
    V(VarType.Currency, Fraction(922337203685477)),
    V(VarType.Boolean, True), V(VarType.Boolean, False),
    V(VarType.UString, ''), V(VarType.UString, '12'), V(VarType.UString, '-3'), V(VarType.UString, '2.5'),
    V(VarType.UString, 'true'), V(VarType.UString, 'False'), V(VarType.UString, 'abc'), V(VarType.UString, '1e5'),
    V(VarType.UString, '$10'), V(VarType.UString, '&H1F'), V(VarType.UString, '99999999999'), V(VarType.UString, '1e400'),
    V(VarType.UString, '1' * 320), V(VarType.UString, ' 7 '), V(VarType.UString, '0x10'), V(VarType.UString, '1,5'),
    V(VarType.UString, '-1e-3'), V(VarType.UString, '18446744073709551615'), V(VarType.UString, '(5)'),
    V(VarType.OleStr, 'x'), V(VarType.String, '4'), V(VarType.UString, '0'),
    V(VarType.Dispatch, object()), V(VarType.Date, 1.0), V(VarType.Array | VarType.Variant, [vr.EMPTY]),
    V(0x4711, None),
]
_SKIP_OPS = {'99999999999', ' 7 ', '0x10', '(5)', 'x', '4', 'False'}
OP_VARIANTS = [v for v in VARIANTS if v.type not in (VarType.Date,) and not (isinstance(v.value, str) and v.value in _SKIP_OPS)]


def variants_vectors():
    w = Writer('variants')
    for platform, cw, lcid in [(32, 0x1332, None), (64, 0x1332, None), (32, 0x037F, None), (32, 0x1332, 0x0407)]:
        r = make_runtime(platform, cw, lcid)
        er = enc_runtime(platform, cw, lcid)
        for v in VARIANTS:
            ev = enc_variant(v)
            for name in ('to_integer', 'to_int64', 'to_uint64', 'to_cardinal', 'to_real', 'to_currency', 'to_string',
                         'to_text', 'to_boolean', 'negate', 'invert'):
                w.add(name, {'runtime': er, 'v': ev}, call(getattr(vr, name), v, r))
            w.add('to_dispatch', {'runtime': er, 'v': ev}, call(lambda: vr.to_dispatch(v, r) is None))
            w.add('to_string_target', {'runtime': er, 'v': ev}, call(vr.to_string, v, r, 'AnsiString'))
            if lcid is None and platform == 32 and cw == 0x1332:
                w.add('type_text', {'v': ev}, call(vr.type_text, v))
                w.add('is_float', {'v': ev}, call(vr.is_float, v))
        if (platform, cw, lcid) == (64, 0x1332, None):
            w.close()
            w = Writer('variants_other')
        ops = list(Operator)
        for a in OP_VARIANTS:
            for b in OP_VARIANTS:
                if platform == 32 and cw == 0x1332 and lcid is None:
                    chosen = ops
                else:
                    chosen = rng.sample(ops, 2)
                for op in chosen:
                    w.add('operate', {'runtime': er, 'op': op.value, 'a': enc_variant(a), 'b': enc_variant(b)},
                          call(vr.operate, op, a, b, r))
                w.add('compare', {'runtime': er, 'a': enc_variant(a), 'b': enc_variant(b)}, call(vr.compare, a, b, r))
    for lcid in (None, 0x0407, 0x040C):
        s = settings_of(lcid)
        for f in CURRENCIES + [Fraction(-12345, 10000), Fraction(1, 2), Fraction(-1, 10000)]:
            w.add('currency_text', {'locale': lcid, 'a': enc_frac(f)}, call(vr.currency_text, f, s))
    for x in [None, True, False, 0, -1, 2 ** 31 - 1, 2 ** 31, -(2 ** 31), -(2 ** 31) - 1, 2 ** 63, 2 ** 64 + 5,
              -(2 ** 70) - 3, 1.5, real(1, -2000), real(2 ** 64 - 1), Fraction(5, 2), 'abc', [1, 'x']]:
        if isinstance(x, list):
            arg = {'list': [enc_value(i) for i in x]}
        else:
            arg = enc_value(x)
        w.add('from_python', {'x': arg}, call(vr.from_python, x))
    w.close()


# ---------------------------------------------------------------------------------------------
# formatting

def I(v):
    return VarRec(VType.Integer, v)


def L(v):
    return VarRec(VType.Int64, v)


def S(v):
    return VarRec(VType.UnicodeString, v)


def E(v):
    return VarRec(VType.Extended, v)


def enc_varrec(rec):
    return {'kind': int(rec.kind), 'value': enc_value(rec.value)}


FORMATS = [
    ('%d', [I(5)]), ('%d', [I(-5)]), ('%5d', [I(42)]), ('%-5d|', [I(42)]), ('%.5d', [I(42)]), ('%.5d', [I(-42)]),
    ('%8.3d', [I(-7)]), ('%u', [I(-1)]), ('%u', [L(-1)]), ('%x', [I(-1)]), ('%X', [L(-1)]), ('%x', [I(255)]),
    ('%.4x', [I(10)]), ('%d', [L(-9223372036854775808)]), ('%s', [S('abc')]), ('%5s|', [S('ab')]), ('%-5s|', [S('ab')]),
    ('%.2s', [S('abc')]), ('%.0s', [S('abc')]), ('%s %s', [S('a'), S('b')]), ('%1:s %0:s', [S('a'), S('b')]),
    ('%:s %s', [S('a'), S('b')]), ('%s %1:s %s', [S('a'), S('b'), S('c')]), ('%*d', [I(5), I(1)]),
    ('%-*d|', [I(5), I(1)]), ('%*d|', [I(-5), I(1)]), ('%-*d|', [I(-5), I(1)]), ('%.*d', [I(4), I(1)]),
    ('%*.*d', [I(6), I(3), I(1)]), ('%*d', [L(5), I(1)]), ('%*d', [L(2 ** 40), I(1)]), ('%*d', [S('5'), I(1)]),
    ('%d', [S('5')]), ('%s', [I(5)]), ('%d', []), ('%s %s', [S('a')]), ('100%%', []), ('%%%d%%', [I(3)]),
    ('%', []), ('abc%', []), ('%5', [I(1)]), ('%-', [I(1)]), ('%.', [I(1)]), ('%5.', [I(1)]), ('%y', [I(1)]),
    ('%!', [I(1)]), ('a%1', [I(1)]), ('%p', [VarRec(VType.Pointer, 0x1234)]), ('%p', [VarRec(VType.Pointer, None)]),
    ('%p', [I(1)]), ('%e', [E(1.5)]), ('%e', [E(-1234.5678)]), ('%.3e', [E(1234.5678)]), ('%E', [E(0.0)]),
    ('%f', [E(1.005)]), ('%.0f', [E(2.5)]), ('%.3f', [E(-0.0005)]), ('%g', [E(1e20)]), ('%g', [E(0.0001)]),
    ('%g', [E(123.456)]), ('%.3g', [E(123.456)]), ('%n', [E(1234567.891)]), ('%.0n', [E(1234567.891)]),
    ('%m', [E(1234.5)]), ('%m', [E(-1234.5)]), ('%.1m', [E(1.25)]), ('%10.2f|', [E(3.14159)]), ('%-10.2f|', [E(3.14159)]),
    ('%f', [E(math.inf)]), ('%g', [E(math.nan)]), ('%e', [E(real(2 ** 64 - 1, 16383 - 63))]), ('%f', [I(1)]),
    ('%d', [E(1.0)]), ('%.25f', [E(0.1)]), ('%.18e', [E(1 / 3)]), ('%.19g', [E(1 / 3)]), ('%f', [E(1e25)]),
    ('%s', [VarRec(VType.Variant, vr.NULL)]), ('%s', [VarRec(VType.Variant, Variant(VarType.Integer, 5))]),
    ('%s', [VarRec(VType.Variant, Variant(VarType.Double, 2.5))]),
    ('%s', [VarRec(VType.Variant, Variant(VarType.Dispatch, object()))]),
    ('%d', [VarRec(VType.Variant, Variant(VarType.Integer, 5))]), ('%s', [VarRec(VType.Char, 'c')]),
    ('%s', [VarRec(VType.AnsiString, 'ansi')]), ('%s', [VarRec(VType.WideString, 'wide')]),
    ('%s', [VarRec(VType.PChar, 'pc')]), ('%s', [VarRec(VType.Boolean, True)]), ('%2147483648d', [I(1)]), ('%0:d %0:d', [I(1)]), ('%3:d', [I(1)]), ('%00001:d', [I(1), I(2)]),
    ('%.99999999999d', [I(5)]), ('%.2147483648d', [I(5)]), ('%' + '9' * 41 + 'd', [I(1)]),
    ('%' + '1' * 40 + 'd', [I(1)]), ('%D %U %X %S', [I(1), I(2), I(10), S('s')]), ('%-*s|', [I(-3), S('a')]),
    ('%*s|', [I(-2147483648), S('a')]), ('aé%s中', [S('ü')]), ('%5s|', [S('éé')]),
    ('%.1s', [S('中文')]), ('This is a rather long format string that exceeds thirty-one characters %d', []),
    ('%e', [E(1e-310)]), ('%g', [E(1e15)]), ('%g', [E(1e14)]), ('%.0e', [E(5.5)]), ('%.1e', [E(9.96)]),
    ('%.20e', [E(1.0)]), ('%.18n', [E(1.0)]), ('%n', [E(-0.001)]), ('%m', [E(0.0)]), ('%.*f', [I(-1), E(1.5)]),
]


def format_vectors():
    w = Writer('format')
    for platform, cw, lcid in [(32, 0x1332, None), (64, 0x1332, None), (32, 0x1332, 0x0407), (32, 0x1332, 0x040C),
                               (32, 0x0F7F, None), (32, 0x1332, 0x0411)]:
        r = make_runtime(platform, cw, lcid)
        er = enc_runtime(platform, cw, lcid)
        for fmt, args in FORMATS:
            w.add('format', {'runtime': er, 'fmt': fmt, 'args': [enc_varrec(a) for a in args]},
                  call(fm.format, fmt, args, r))
        reserved = []

        def reserve(n):
            reserved.append(n)
            if n > 100000:
                raise fm.Undefined('reserve limit')
        for fmt, args in FORMATS[:40] + [('%2147483647d', [I(1)]), ('%*d', [I(2000000), I(1)]), ('%.*d', [I(300000), I(1)])]:
            reserved.clear()
            result = call(fm.format, fmt, args, r, reserve)
            w.add('format_reserve', {'runtime': er, 'fmt': fmt, 'args': [enc_varrec(a) for a in args]},
                  {'text': result, 'reserved': reserved})
        letters = 'dusxefgnmpDSX'
        for _ in range(500):
            spec = '%'
            if rng.random() < 0.3:
                spec += rng.choice(['', '0', '1', '2']) + ':'
            if rng.random() < 0.4:
                spec += '-'
            if rng.random() < 0.5:
                spec += rng.choice(['*', str(rng.randrange(0, 20))])
            if rng.random() < 0.5:
                spec += '.' + rng.choice(['*', str(rng.randrange(0, 20)), ''])
            spec += rng.choice(letters)
            fmt = rng.choice(['', 'x', '[']) + spec + rng.choice(['', ']', ' %s'])
            pool = [I(rng.randrange(-1000, 1000)), L(rng.randrange(-2 ** 63, 2 ** 63)), S(rng.choice(['', 'a', 'hello'])),
                    E(rng.choice([rng.uniform(-1e6, 1e6), 10 ** rng.uniform(-20, 20)])), I(rng.randrange(0, 10))]
            args = [rng.choice(pool) for _ in range(rng.randrange(0, 4))]
            w.add('format', {'runtime': er, 'fmt': fmt, 'args': [enc_varrec(a) for a in args]},
                  call(fm.format, fmt, args, r))
    w.close()


if __name__ == '__main__':
    x87_vectors()
    numbers_vectors()
    runtime_vectors()
    variants_vectors()
    format_vectors()
