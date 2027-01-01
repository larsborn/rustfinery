"""
Reproducible generator of the W6 djs vector files `conformance/vectors/extra/djs_v*.jsonl`.

The expected outputs come from the Python reference (`conformance/tools/ask.py`'s `ask`), asked
in parallel worker processes started with `PYTHONHASHSEED=0`. The inputs are:

- `djs_vharvest`: every program the reference's test modules compose at import time (module
  globals, class attributes, dict/list/tuple values; `temp/djs/gen/vec_harvest.py`) that no older
  djs vector holds as input: the flattened control flow corpus, string arrays with every accessor,
  compressed strings, packed programs, base91 tables, ... run with default options.
- `djs_vopts`: a sample of those and of the obfuscated programs under every switch of the unit
  (`-m`, `-c`, `-l`, `-s`, `-e` with each host, `-t`, entrypoint patterns incl. `*`, long forms).
- `djs_vobf`: programs made by the small obfuscation transforms of `temp/djs/gen/vec_obf.py`
  (string arrays with rotation in base64/rc4/plain, control-flow flattening dispatchers and state
  machines, proxy objects, eval/Function/timer reflection, base91 tables, junk code, JSFuck
  strings) and their combinations, each under a random option set.
- `djs_vmut`: truncations and mutations of obfuscated and harvested programs.
- `djs_vdeep`: inputs at the nesting limit, with options.
- `djs_vlimit`: small iteration limits (`-t 1..3`) that end in a partial result.

No JavaScript is executed; the reference only parses and rewrites it.

usage: scripts_djs_vectors.py [--jobs N] [--only name[,name]] [--list]
"""
from __future__ import annotations

import argparse
import glob
import json
import random
import sys
import time

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'temp' / 'djs' / 'gen'))

import vec_ask  # noqa: E402
import vec_obf as O  # noqa: E402

OUT = ROOT / 'conformance' / 'vectors' / 'extra'

OPTION_SETS: list[list[str]] = [
    [], ['-m'], ['-c'], ['-c', '-l'], ['-m', '-l'], ['-l'], ['-s'], ['-s', '-m'], ['-s', '-c'],
    ['-e', 'node'], ['-e', 'browser'], ['-e', 'worker'], ['-e', 'universal'], ['-e', 'browser', '-s'],
    ['-e', 'node', '-c'], ['-e', 'worker', '-m'], ['*'], ['run'], ['on*'], ['-m', '*'],
    ['-c', 'main', 'run'], ['--environment=worker'], ['--module', '--strict'], ['--commonjs', '--loaded'],
    ['-t', '1'], ['-t', '2'], ['f?o*', 'g*'], ['[a-h]*'], ['-s', '*'], ['-e', 'node', '-l', '-c', '*'],
]


def _known_inputs() -> set[str]:
    known = set()
    files = [f for f in glob.glob(str(OUT / 'djs_*.jsonl')) if not Path(f).name.startswith('djs_v')]
    files.append(str(ROOT / 'conformance' / 'vectors' / 'act' / 'djs.jsonl'))
    for f in files:
        with open(f, encoding='utf8') as stream:
            for line in stream:
                known.add(json.loads(line)['input'])
    return known


def q(text: str, argv: list[str]) -> dict:
    return {'unit': 'djs', 'argv': list(argv), 'input': vec_ask.enc(text)}


_harvest_cache = None


def harvested() -> list[tuple[str, str]]:
    global _harvest_cache
    if _harvest_cache is None:
        import vec_harvest
        known = _known_inputs()
        _harvest_cache = [(t, p) for t, p in vec_harvest.harvest().items() if vec_ask.enc(t) not in known]
    return _harvest_cache


def _obfuscated(rng: random.Random) -> list[tuple[str, str]]:
    """Every transform over every seed, plus combinations: (label, program)."""
    out = []
    for n, seed in enumerate(O.SEEDS):
        for enc in ('none', 'base64', 'rc4'):
            for rot in ('none', 'checksum', 'counted'):
                style = rng.choice(['function', 'variable', 'replacing', 'var'])
                out.append((F's{n} sa {enc} {rot} {style}', O.string_array(
                    seed, rng, encoding=enc, rotation=rot, style=style,
                    index_as_string=rng.random() < 0.2, alias=rng.random() < 0.6, compact=rng.random() < 0.7)))
        for loop in ('while', 'for', 'true'):
            out.append((F's{n} cff {loop}', O.cff_split(seed, rng, loop)))
        out.append((F's{n} state', O.cff_state(seed, rng)))
        out.append((F's{n} proxies', O.proxies(seed, rng)))
        for kind in O.REFLECTIONS:
            out.append((F's{n} reflect {kind}', O.reflect(seed, rng, kind)))
        out.append((F's{n} b91', O.b91_program(seed, rng, shuffle=False)))
        out.append((F's{n} b91 shuffled', O.b91_program(seed, rng, shuffle=True)))
        out.append((F's{n} junk', O.junk(seed, rng)))
        out.append((F's{n} hexify', O.hexify('\n'.join(seed), rng)))
        # combinations
        flat = O.cff_split(seed, rng)
        out.append((F's{n} sa(cff)', O.string_array([flat], rng, encoding=rng.choice(['none', 'base64', 'rc4']))))
        out.append((F's{n} cff(junk)', O.cff_split(O.junk(seed, rng).splitlines(), rng)))
        sa = O.string_array(seed, rng, encoding='base64', rotation='checksum')
        out.append((F's{n} eval(sa)', F'eval({O._js_str(sa, rng)});'))
        out.append((F's{n} sa(reflect)', O.string_array([O.reflect(seed, rng, rng.choice(O.REFLECTIONS))], rng)))
        out.append((F's{n} hexify(sa)', O.hexify(O.string_array(seed, rng, rotation='counted'), rng)))
        out.append((F's{n} proxies(cff)', O.proxies([O.cff_state(seed, rng)], rng)))
    for word in ('false', 'true', 'undefined', 'NaN', 'fun', 'den', 'tide', 'end', 'fault', '12', 'ruin'):
        p = O.jsf_program(word)
        if p:
            out.append((F'jsf {word}', p))
    return out


def build_vharvest(rng: random.Random) -> list[dict]:
    return [q(t, []) for t, _ in harvested()]


def _harvest_sample(rng: random.Random, count: int, limit: int) -> list[str]:
    pool = [t for t, _ in harvested() if len(t) <= limit]
    rng.shuffle(pool)
    return pool[:count]


def build_vopts(rng: random.Random) -> list[dict]:
    out = []
    sample = _harvest_sample(rng, 260, 4000)
    obf = [p for _, p in _obfuscated(random.Random(11))]
    rng.shuffle(obf)
    for text in sample + obf[:140]:
        for argv in rng.sample(OPTION_SETS, 12):
            out.append(q(text, argv))
    return out


def build_vobf(rng: random.Random) -> list[dict]:
    out = []
    for label, program in _obfuscated(random.Random(7)):
        out.append(q(program, []))
        out.append(q(program, rng.choice(OPTION_SETS[1:])))
    return out


def _mutate(text: str, rng: random.Random) -> str:
    r = rng.random()
    n = len(text)
    if n < 4:
        return text + ';'
    if r < 0.35:
        return text[:rng.randrange(1, n)]
    if r < 0.5:
        k = rng.randrange(n)
        return text[:k] + text[k + 1:]
    if r < 0.6:
        k = rng.randrange(n)
        return text[:k] + rng.choice('(){}[];,\'"`/*+-!') + text[k:]
    if r < 0.7:
        lines = text.splitlines(True)
        if len(lines) > 1:
            k = rng.randrange(len(lines))
            lines.insert(k, lines[rng.randrange(len(lines))])
            return ''.join(lines)
        return text + text
    if r < 0.8:
        a, b = sorted(rng.sample(range(n), 2))
        return text[:a] + text[b:]
    if r < 0.9:
        # swap two numbers / hex literals
        import re
        nums = list(re.finditer(r'0x[0-9a-f]+|\b\d+\b', text))
        if len(nums) >= 2:
            x, y = rng.sample(nums, 2)
            if x.start() > y.start():
                x, y = y, x
            return text[:x.start()] + y.group() + text[x.end():y.start()] + x.group() + text[y.end():]
        return text[::-1]
    # a string literal altered
    k = text.find("'", rng.randrange(n))
    if k < 0:
        return text[:n // 2]
    return text[:k + 1] + 'zz' + text[k + 1:]


def build_vmut(rng: random.Random) -> list[dict]:
    out = []
    obf = [p for _, p in _obfuscated(random.Random(13))]
    sample = _harvest_sample(rng, 900, 6000)
    for text in obf:
        for _ in range(2):
            out.append(q(_mutate(text, rng), rng.choice(OPTION_SETS[:16]) if rng.random() < 0.3 else []))
    for text in sample:
        for _ in range(2):
            out.append(q(_mutate(text, rng), rng.choice(OPTION_SETS[:16]) if rng.random() < 0.3 else []))
    return out


def _deep(kind: str, depth: int) -> str:
    if kind == 'paren':
        return 'var x = ' + '(' * depth + '1' + ')' * depth + ';\n'
    if kind == 'array':
        return 'var a = ' + '[' * depth + "'s'" + ']' * depth + ';\nconsole.log(a);\n'
    if kind == 'block':
        return '{' * depth + 'console.log(1);' + '}' * depth + '\n'
    if kind == 'if':
        return 'if (a) ' * depth + 'b();\n'
    if kind == 'func':
        return 'function f() { ' * depth + 'return 1;' + ' }' * depth + '\nf();\n'
    if kind == 'arrow':
        return 'var f = ' + '() => ' * depth + '1;\n'
    if kind == 'unary':
        return 'var x = ' + '!' * depth + '0;\n'
    if kind == 'neg':
        return 'var x = ' + '- ' * depth + '1;\n'
    if kind == 'concat':
        return 'var s = ' + ' + '.join(["'a'"] * depth) + ';\nconsole.log(s);\n'
    if kind == 'member':
        return 'var v = o' + '.p' * depth + ';\n'
    if kind == 'call':
        return 'f' + '()' * depth + ';\n'
    if kind == 'ternary':
        return 'var t = ' + 'a ? b : ' * depth + 'c;\n'
    if kind == 'object':
        return 'var o = ' + '{a: ' * depth + '1' + '}' * depth + ';\n'
    if kind == 'eval':
        code = "console.log('x');"
        for _ in range(depth):
            code = 'eval(' + json.dumps(code) + ');'
        return code + '\n'
    raise KeyError(kind)


DEEP_KINDS = ['paren', 'array', 'block', 'if', 'func', 'arrow', 'unary', 'neg', 'concat', 'member', 'call',
              'ternary', 'object']


def build_vdeep(rng: random.Random) -> list[dict]:
    out = []
    argvs = [[], ['-m'], ['-c'], ['-s'], ['-e', 'node'], ['*']]
    for kind in DEEP_KINDS:
        for depth in (100, 300, 600, 900, 1200, 1500, 1800, 2400, 3200):
            text = _deep(kind, depth)
            for argv in rng.sample(argvs, 2):
                out.append(q(text, argv))
    for depth in (2, 3, 4, 5, 6, 8):
        out.append(q(_deep('eval', depth), []))
        out.append(q(_deep('eval', depth), ['-s']))
    return out


def build_vlimit(rng: random.Random) -> list[dict]:
    out = []
    obf = [p for _, p in _obfuscated(random.Random(17))]
    rng.shuffle(obf)
    sample = _harvest_sample(rng, 300, 5000)
    for text in obf[:500] + sample:
        t = rng.choice(['1', '2', '3', '1', '2'])
        extra = rng.choice([[], [], ['-m'], ['-s'], ['-e', 'browser'], ['*']])
        out.append(q(text, ['-t', t] + extra))
    return out


def _every_harvested_under_one_option_set(part: int):
    def build(rng: random.Random) -> list[dict]:
        return [q(t, rng.choice(OPTION_SETS[1:])) for t, _ in harvested()]
    build.__name__ = F'build_vhopts{part}'
    return build


def build_vcat(rng: random.Random) -> list[dict]:
    """Two to four harvested programs, one after the other, so that their shapes meet."""
    pool = [t for t, _ in harvested() if len(t) <= 3000]
    out = []
    for _ in range(3000):
        parts = rng.sample(pool, rng.randrange(2, 5))
        text = '\n'.join(p.rstrip() for p in parts) + '\n'
        out.append(q(text, rng.choice(OPTION_SETS) if rng.random() < 0.5 else []))
    return out


def build_vmut2(rng: random.Random) -> list[dict]:
    pool = [t for t, _ in harvested() if len(t) <= 6000]
    out = []
    for _ in range(5000):
        text = rng.choice(pool)
        for _ in range(rng.randrange(1, 4)):
            text = _mutate(text, rng)
        out.append(q(text, rng.choice(OPTION_SETS) if rng.random() < 0.4 else []))
    return out


def build_vobf2(rng: random.Random) -> list[dict]:
    """The transforms over harvested programs (reflection, flattening of their lines, literal
    spelling) and over the seeds with other random choices."""
    pool = [t for t, _ in harvested() if len(t) <= 2500]
    out = []
    for _ in range(2500):
        text = rng.choice(pool)
        r = rng.random()
        if r < 0.45:
            made = O.reflect([text], rng, rng.choice(O.REFLECTIONS))
        elif r < 0.65:
            made = O.cff_split([line for line in text.splitlines() if line.strip()] or [text], rng)
        elif r < 0.85:
            made = O.hexify(text, rng)
        else:
            made = O.junk(text.splitlines() or [text], rng)
        out.append(q(made, rng.choice(OPTION_SETS) if rng.random() < 0.4 else []))
    for k in range(3):
        for _, program in _obfuscated(random.Random(100 + k)):
            out.append(q(program, rng.choice(OPTION_SETS) if rng.random() < 0.4 else []))
    return out


BUILDERS = {
    'vharvest': build_vharvest,
    'vopts': build_vopts,
    'vobf': build_vobf,
    'vmut': build_vmut,
    'vdeep': build_vdeep,
    'vlimit': build_vlimit,
    'vhopts0': _every_harvested_under_one_option_set(0),
    'vhopts1': _every_harvested_under_one_option_set(1),
    'vcat': build_vcat,
    'vmut2': build_vmut2,
    'vobf2': build_vobf2,
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--jobs', type=int, default=15)
    parser.add_argument('--only', default='')
    parser.add_argument('--list', action='store_true', help='only count the questions')
    args = parser.parse_args()
    names = args.only.split(',') if args.only else list(BUILDERS)
    for name in names:
        rng = random.Random(F'djs-{name}')
        questions = BUILDERS[name](rng)
        seen = set()
        unique = []
        for question in questions:
            key = json.dumps(question, sort_keys=True)
            if key not in seen:
                seen.add(key)
                unique.append(question)
        if args.list:
            print(name, len(unique), sum(len(x['input']) for x in unique))
            continue
        start = time.time()
        records = vec_ask.ask_all(unique, jobs=args.jobs, seed='0', progress=name)
        path = OUT / F'djs_{name}.jsonl'
        with open(path, 'w', encoding='utf8', newline='\n') as stream:
            for record in records:
                stream.write(json.dumps(record, sort_keys=True))
                stream.write('\n')
        errors = sum(1 for r in records if r.get('error'))
        print(F'{path.name}: {len(records)} vectors ({errors} with an error) in {time.time() - start:.0f}s', flush=True)


if __name__ == '__main__':
    main()
