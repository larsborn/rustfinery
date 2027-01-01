"""
Reference dumps for the IFPS emulator port (agent E2A): `refinery.lib.inno.pascal` on matrices of
values, `expand_constant` with code constants on the scripts of the corpus, and the event traces
of `emulate_installation`. Output: conformance/core/inno_emulator_{pascal,expand,trace}.jsonl,
read by tests/inno_emulator.rs.

Run: oracle/.venv/Scripts/python.exe -I conformance/tools/inno_emulator_vectors.py
"""
import itertools
import json
import sys

from dataclasses import replace
from fractions import Fraction
from pathlib import Path

from refinery.lib.inno import pascal
from refinery.lib.inno.archive import InnoArchive, _archive_config
from refinery.lib.inno.delphi import x87
from refinery.lib.inno.delphi.numbers import FormatSettings
from refinery.lib.inno.delphi.runtime import Win32
from refinery.lib.inno.delphi.variants import Variant, VarType
from refinery.lib.inno.emulator import InnoSetupEmulator
from refinery.lib.inno.ifps import TC, AOp, COp, Dialect, IFPSFile, TPrimitive

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / 'conformance' / 'core'
REAL = ROOT / 'temp' / 'inno' / 'corpus' / 'real'
IFPS = ROOT / 'temp' / 'inno' / 'corpus' / 'ifps'

SAMPLES = {
    'U08': [0, 200], 'S08': [-128, 5], 'U16': [65535, 7], 'S16': [-3, 300], 'U32': [0xFFFFFFFF, 10],
    'S32': [-0x80000000, 7], 'S64': [-(1 << 63), 12345678901], 'U64': [(1 << 64) - 1, 3],
    'Single': [1.5, -0.0], 'Double': [0.1, 1e300], 'Extended': [2.5, -7.0],
    'Currency': [Fraction(12345, 10000), Fraction(-3, 1)], 'AnsiString': ['abc', ''],
    'UnicodeString': ['xé', '12'], 'WideString': ['W', '3.5'], 'Char': ['a', '\0'], 'WideChar': ['ÿ', 'Z'],
    'Variant': [Variant(VarType.Integer, 7), Variant(VarType.UString, '5'), Variant(VarType.Double, 0.5),
                Variant(VarType.Empty, None)],
    'Boolean': [1, 0],
}


def type_of(name):
    if name == 'Boolean':
        return TPrimitive(TC.U08, symbol='BOOLEAN')
    return TPrimitive(TC[name])


def enc(value):
    if isinstance(value, bool):
        return {'b': value}
    if isinstance(value, int):
        return {'i': str(value)}
    if isinstance(value, float):
        return {'f': repr(value)}
    if isinstance(value, x87.Extended):
        return {'x': [str(value.mantissa), value.exponent]}
    if isinstance(value, Fraction):
        return {'c': [str(value.numerator), str(value.denominator)]}
    if isinstance(value, str):
        return {'s': value}
    if isinstance(value, Variant):
        return {'v': [int(value.type), None if value.value is None else enc(value.value)]}
    if value is None:
        return {'n': None}
    raise TypeError(value)


def canon(value):
    if isinstance(value, bool):
        return 'True' if value else 'False'
    if isinstance(value, Fraction):
        return F'Fraction({value.numerator}, {value.denominator})'
    return repr(value)


def run(f, *args):
    try:
        return canon(f(*args))
    except pascal.IFPSException as e:
        return F'E:{e.kind.name}:{e.message}'
    except Exception as e:
        return F'X:{type(e).__name__}'


def machine(dialect):
    return pascal.Machine(dialect, Win32(FormatSettings(), x87.DEFAULT_CONTROL_WORD))


def pascal_rows():
    names = list(SAMPLES)
    for dialect in (Dialect.Inno6, Dialect.Inno7):
        m = machine(dialect)
        d = dialect.value
        small = 2 if dialect is Dialect.Inno6 else 1
        for tn in names:
            t = type_of(tn)
            for a in SAMPLES[tn][:small]:
                yield {'op': 'negate', 'd': d, 't': tn, 'a': enc(a), 'out': run(pascal.negate, t, a, m.runtime)}
                yield {'op': 'invert', 'd': d, 't': tn, 'a': enc(a), 'out': run(pascal.invert, t, a, m.runtime)}
                yield {'op': 'not', 'd': d, 't': tn, 'a': enc(a), 'out': run(pascal.logical_not, t, a, m.runtime)}
                yield {'op': 'step', 'd': d, 't': tn, 'a': enc(a), 'up': True, 'out': run(pascal.step, t, a, True, m)}
                yield {'op': 'truth', 'd': d, 't': tn, 'a': enc(a), 'out': run(pascal.truth, t, a)}
                yield {'op': 'to_variant', 'd': d, 't': tn, 'a': enc(a), 'out': run(pascal.to_variant, t, a, m)}
                yield {'op': 'representation', 'd': d, 't': tn, 'a': enc(a), 'out': run(pascal.representation, t, a)}
            for sn in names:
                s = type_of(sn)
                for a, b in itertools.product(SAMPLES[tn][:small], SAMPLES[sn][:small]):
                    yield {'op': 'store', 'd': d, 't': tn, 's': sn, 'b': enc(b), 'out': run(pascal.store, t, s, b, m)}
                    for aop in AOp:
                        yield {'op': 'calc', 'd': d, 'aop': aop.name, 't': tn, 'a': enc(a), 's': sn, 'b': enc(b),
                               'out': run(pascal.calculate, aop, t, a, s, b, m)}
                    for cop in COp:
                        if cop in (COp.IN, COp.IS):
                            continue
                        yield {'op': 'cmp', 'd': d, 'cop': cop.name, 't': tn, 'a': enc(a), 's': sn, 'b': enc(b),
                               'out': run(pascal.compare, cop, t, a, s, b, m)}


def error_text(e):
    return {'error': [type(e).__name__, str(e)]}


def code_functions(emulator):
    from refinery.lib.inno.installation import CODE_CONSTANT
    names = []
    for k, f in enumerate(emulator.ifps.functions):
        if f.body is not None and emulator._fits(f, CODE_CONSTANT):
            names.append(f.name)
    return names


def expand_rows(name, emulator, texts):
    for function in code_functions(emulator):
        texts.append(F'{{code:{function}|arg}}')
    for text in texts:
        try:
            out = {'ok': emulator.reset().expand_constant(text)}
        except Exception as e:
            out = error_text(e)
        yield {'file': name, 'text': text, **out}


def trace_rows(name, emulator):
    events = []
    error = None
    try:
        for event in emulator.emulate_installation():
            text = str(event)
            events.append(text)
    except Exception as e:
        error = [type(e).__name__, str(e)]
    yield {'file': name, 'events': events, 'error': error}


def corpus():
    config = replace(_archive_config(), log_calls=True, max_seconds=0, max_opcodes=300_000)
    for path in sorted(REAL.glob('*.exe')):
        archive = InnoArchive(path.read_bytes())
        emulator = InnoSetupEmulator(archive, config)
        texts = []
        for f in archive.files:
            if f.setup is not None and '{code:' in (f.setup.Destination or '').lower():
                if f.setup.Destination not in texts:
                    texts.append(f.setup.Destination)
        yield ('real/' + path.name, emulator, texts[:4])
    for path in sorted(IFPS.glob('*.bin')):
        try:
            ifps = IFPSFile.Parse(path.read_bytes())
            emulator = InnoSetupEmulator(ifps, config)
        except Exception:
            continue
        yield ('ifps/' + path.name, emulator, [])


def main():
    CORE.mkdir(parents=True, exist_ok=True)
    counts = {}
    with open(CORE / 'inno_emulator_pascal.jsonl', 'w', encoding='utf8') as out:
        for row in pascal_rows():
            out.write(json.dumps(row, ensure_ascii=True) + '\n')
            counts['pascal'] = counts.get('pascal', 0) + 1
    with open(CORE / 'inno_emulator_expand.jsonl', 'w', encoding='utf8') as ex, \
            open(CORE / 'inno_emulator_trace.jsonl', 'w', encoding='utf8') as tr:
        for name, emulator, texts in corpus():
            for row in expand_rows(name, emulator, texts):
                ex.write(json.dumps(row, ensure_ascii=True) + '\n')
                counts['expand'] = counts.get('expand', 0) + 1
            for row in trace_rows(name, emulator):
                tr.write(json.dumps(row, ensure_ascii=True) + '\n')
                counts['trace'] = counts.get('trace', 0) + 1
    print(counts, file=sys.stderr)


if __name__ == '__main__':
    main()
