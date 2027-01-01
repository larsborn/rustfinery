"""
Generates random pipelines of frame-related units and records what the reference implementation
produces for them. Recorded pipelines pin single behaviours; these random ones pin how the units
and the frame engine behave in combination: nesting, squeezing, scoping, variables.

The vectors have the format of recorded stream vectors and are written to
`conformance/vectors/fuzz/<first unit>.jsonl`.

usage: pipeline_fuzz.py <count> [seed]
"""
from __future__ import annotations

import collections
import hashlib
import json
import os
import random
import sys
import threading
import time
import warnings

from pathlib import Path

warnings.simplefilter('ignore')
sys.path.insert(0, str(Path(__file__).parent))

from rf_recorder import enc  # noqa: E402

from refinery.lib.loader import resolve as load  # noqa: E402
from refinery.units import LogLevel, Unit  # noqa: E402

ROOT = Path(__file__).parent.parent / 'vectors' / 'fuzz'

WORDS = ['a', 'bb', 'ccc', 'Foo', 'BAR', '12', '0', 'x y', 'ab-cd', 'Zz', '', 'A', 'k=v']
NAMES = ['x', 'y', 'k', 'n']
CURRENT = [None, 0.0]


def word(rng):
    return rng.choice(WORDS)


def nonempty(rng):
    return rng.choice([w for w in WORDS if w])


def bound(rng):
    return rng.choice(['', '0', '1', '2', '3', '-1', '-2'])


def slice_(rng):
    style = rng.randrange(6)
    if style == 0:
        return str(rng.randrange(0, 4))
    if style == 1:
        return F'{bound(rng)}:{bound(rng)}'
    if style == 2:
        return F'{bound(rng)}:{bound(rng)}:{rng.choice(["1", "2", "-1", ""])}'
    if style == 3:
        return F'{rng.randrange(0, 3)}:'
    if style == 4:
        return F':{rng.randrange(1, 4)}'
    return '::-1'


def positive_slice(rng):
    style = rng.randrange(4)
    if style == 0:
        return str(rng.randrange(0, 4))
    if style == 1:
        return F'{rng.randrange(0, 3)}:'
    if style == 2:
        return F':{rng.randrange(1, 4)}'
    return F'{rng.randrange(0, 2)}:{rng.randrange(2, 5)}'


UNITS = {
    'emit': lambda r: [nonempty(r) for _ in range(r.randrange(1, 5))],
    'chop': lambda r: [str(r.randrange(1, 4))] + (['-t'] if r.random() < 0.2 else []),
    'rep': lambda r: [str(r.randrange(0, 4))] + ([r.choice(NAMES)] if r.random() < 0.2 else []),
    'cca': lambda r: [r.choice(['s:.', 's:-', 'var:x', 'eat:x', 'c::1', 'x::1', 'e:index', 'h:21'])],
    'ccp': lambda r: [r.choice(['s:>', 'var:k', 'x:-1:', 'copy:1:1', 's:', 'b64:QQ=='])],
    'snip': lambda r: [slice_(r) for _ in range(r.randrange(1, 3))] + (['-l'] if r.random() < 0.15 else []) + (['-r'] if r.random() < 0.15 else []),
    'pick': lambda r: [slice_(r) for _ in range(r.randrange(0, 3))],
    'scope': lambda r: [positive_slice(r) for _ in range(r.randrange(0, 3))] + (['-n'] if r.random() < 0.2 else []),
    'put': lambda r: [r.choice(NAMES)] + ([r.choice(['5', 'ab', 'h:4142', 'index', 'size', 'x::1', 'e:index+1', 'range:3'])] if r.random() < 0.8 else []),
    'pop': lambda r: [r.choice(NAMES + ['1', '2', '@', 'x:le', 'k:b64', 'y=size']) for _ in range(r.randrange(0, 3))],
    'push': lambda r: [nonempty(r)] if r.random() < 0.3 else [],
    'sep': lambda r: ([r.choice(['s:,', 's:|', 'h:00'])] if r.random() < 0.5 else []) + (['-s'] if r.random() < 0.2 else []),
    'sbs': lambda r: [],
    'sbc': lambda r: [],
    'nop': lambda r: [],
    'rev': lambda r: [],
    'hex': lambda r: ['-R'] if r.random() < 0.8 else [],
    'b64': lambda r: ['-R'] if r.random() < 0.8 else [],
    'clower': lambda r: [],
    'cupper': lambda r: [],
    'swap': lambda r: [r.choice(NAMES)] + ([r.choice(NAMES)] if r.random() < 0.3 else []),
    'rmv': lambda r: [r.choice(NAMES) for _ in range(r.randrange(0, 2))],
    'mvg': lambda r: [r.choice(NAMES) for _ in range(r.randrange(0, 2))] + (['-t'] if r.random() < 0.2 else []),
    'eat': lambda r: [r.choice(NAMES)],
    'sorted': lambda r: [r.choice(['size', 'index', 'x'])] if r.random() < 0.4 else [],
    'dedup': lambda r: [],
    'group': lambda r: [str(r.randrange(1, 4))],
    'pad': lambda r: [str(r.randrange(1, 6))] + ([r.choice(['s:_', 'h:00'])] if r.random() < 0.5 else []),
    'iff': lambda r: [r.choice(['size', 'index', 'x', 'size > 1', 'index == 0', 'x == 5'])] + (['-r'] if r.random() < 0.2 else []),
    'pf': lambda r: [r.choice(['{}', '{index}', '{size}', '{x}', '{k}', '[{}]', '{index}:{}', '{x!r}', '{size!r}'])],
    'xor': lambda r: [r.choice(['0x20', 's:k', 'var:k', 'e:index', 'h:0102'])],
    'add': lambda r: [r.choice(['1', 'e:index', 'x'])],
    'trim': lambda r: [r.choice(['s:a', 's:-', 'h:00'])] if r.random() < 0.6 else [],
    'cm': lambda r: [r.choice(['-S', '-I', '-3', '-C'])] if r.random() < 0.7 else [],
    'max': lambda r: [r.choice(['size', 'index'])] if r.random() < 0.5 else [],
    'min': lambda r: [r.choice(['size', 'index'])] if r.random() < 0.5 else [],
    'qf': lambda r: [nonempty(r)],
    'qb': lambda r: [nonempty(r)],
    'p1': lambda r: [],
    'b2f': lambda r: [],
    'transpose': lambda r: [],
}

WEIGHTS = {'emit': 2, 'chop': 4, 'pick': 3, 'scope': 3, 'put': 4, 'pop': 3, 'push': 3, 'sep': 3, 'cca': 3, 'ccp': 2, 'snip': 3, 'pf': 3, 'rep': 2}


def pipeline(rng: random.Random) -> list[list[str]]:
    names = list(UNITS)
    weights = [WEIGHTS.get(n, 1) for n in names]
    depth = 0
    stages = []
    length = rng.randrange(2, 8)
    for position in range(length):
        if position == 0 and rng.random() < 0.6:
            name = 'emit'
        else:
            name = rng.choices(names, weights)[0]
        argv = [name, *UNITS[name](rng)]
        last = position == length - 1
        roll = rng.random()
        bracket = ''
        if last:
            if depth > 0 and roll < 0.75:
                bracket = ']' * rng.choice([depth, depth, depth + 1, max(1, depth - 1)])
        elif roll < 0.30 and depth < 3:
            bracket = '[' * rng.choice([1, 1, 1, 2])
        elif roll < 0.45 and depth > 0:
            bracket = ']' * rng.randrange(1, depth + 1)
        if bracket and rng.random() < 0.12:
            bracket = '[]' + bracket
        elif not bracket and rng.random() < 0.04:
            bracket = '[]'
        if bracket:
            argv.append(bracket)
            opened = bracket.replace('[]', '', 1) if bracket.startswith('[]') else bracket
            depth = max(0, depth + opened.count('[') - opened.count(']'))
        stages.append(argv)
    return stages


def run(stages: list[list[str]], data: bytes) -> dict:
    record = {'kind': 'stream', 'pipeline': stages, 'input': enc(data)}
    try:
        unit = None
        for name, *argv in stages:
            stage = load(name).assemble(*argv)
            stage.log_level = LogLevel.DETACHED
            unit = stage if unit is None else unit | stage
        assert isinstance(unit, Unit)
        output = data | unit | bytes
    except BaseException as error:
        record['error'] = type(error).__name__
        record['message'] = str(error)[:200]
    else:
        if len(output) > 0x2000:
            return {}
        record['output'] = enc(output)
    return record


def watchdog():
    while True:
        time.sleep(1)
        current, started = CURRENT
        if current is not None and time.monotonic() - started > 10:
            print(F'does not terminate: {json.dumps(current)}', file=sys.stderr)
            os._exit(3)


def main():
    count = int(sys.argv[1])
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    rng = random.Random(seed)
    threading.Thread(target=watchdog, daemon=True).start()
    ROOT.mkdir(parents=True, exist_ok=True)
    files = collections.defaultdict(list)
    errors = 0
    seen = set()
    produced = 0
    while produced < count:
        stages = pipeline(rng)
        data = rng.choice([b'', b'Hello World', b'refinery', b'AAAABBBBCCCC', b'0123456789', b'a,b;c'])
        key = json.dumps([stages, enc(data)])
        if key in seen:
            continue
        seen.add(key)
        CURRENT[:] = [stages, enc(data)], time.monotonic()
        record = run(stages, data)
        CURRENT[0] = None
        if not record:
            continue
        if 'error' in record:
            if errors > produced // 4:
                continue
            errors += 1
        record['id'] = 'f' + hashlib.sha256(key.encode()).hexdigest()[:11]
        record['tests'] = [F'fuzz seed {seed}']
        files[stages[0][0]].append(record)
        produced += 1
    for name, records in files.items():
        path = ROOT / F'{name}.jsonl'
        known = {}
        if path.exists():
            with open(path, encoding='utf8') as stream:
                known = {json.loads(line)['id']: line for line in stream if line.strip()}
        for record in records:
            known[record['id']] = json.dumps(record, sort_keys=True) + '\n'
        with open(path, 'w', encoding='utf8', newline='\n') as stream:
            for key in sorted(known):
                stream.write(known[key])
    print(F'{produced} pipelines, {errors} of them fail in the reference')


if __name__ == '__main__':
    main()
