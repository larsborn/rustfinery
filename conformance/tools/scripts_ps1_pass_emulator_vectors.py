"""
Generates per-pass differential test vectors for the PowerShell deobfuscation passes of
`refinery.lib.scripts.ps1.deobfuscation.emulator`, which `tests/scripts_ps1_pass_emulator.rs`
compares against the Rust port in `src/scripts/ps1/deobfuscation/emulator/`.

For every snippet and every pass, the snippet is parsed, a `Ps1ModelCache(ast, options)` is built,
ONE object of the pass is run once over the tree exactly as the pipeline runs it (`t = Cls();
t.models = cache; t.options = options; t.visit(ast)`), and the record holds `changed` and
`Ps1Synthesizer().convert(ast)`, or the name of the exception the run raised.

Snippets:

- every string constant of the matching Python tests (both as written and `inspect.cleandoc`ed);
- the trees each pass actually meets inside the full pipeline: the test snippets and a sample of
  the `dps1` unit inputs (`conformance/vectors/extra/dps1*.jsonl`) are deobfuscated with every pass
  of this file hooked, and the synthesized tree in front of each visit is kept (stage `collect`,
  cached in `temp/ps1/emulator/states.jsonl`); and the hand-written snippets and nesting shapes
  of `scripts_ps1_pass_emulator_snippets.py` (the rows at a frame-limit edge go to
  `scripts_ps1_pass_<name>_depth.jsonl`).

usage: scripts_ps1_pass_emulator_vectors.py [collect] [generate]
"""
from __future__ import annotations

import ast
import inspect
import json
import sys

from pathlib import Path

sys.path.insert(0, r'refinery')
sys.setrecursionlimit(10000)

from refinery.lib.scripts.ps1.analysis import Ps1ModelCache  # noqa: E402
from refinery.lib.scripts.ps1.deobfuscation import deobfuscate  # noqa: E402
from refinery.lib.scripts.ps1.deobfuscation.emulator import (  # noqa: E402
    Ps1ForEachPipeline,
    Ps1FunctionEvaluator,
    Ps1PrefixEvaluator,
    Ps1SubExpressionEvaluator,
)
from refinery.lib.scripts.ps1.options import Ps1DeobfuscationOptions  # noqa: E402
from refinery.lib.scripts.ps1.parser import Ps1Parser  # noqa: E402
from refinery.lib.scripts.ps1.synth import Ps1Synthesizer  # noqa: E402

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parent
TESTS = Path(r'test\lib\scripts\ps1\deobfuscation')
STATES = ROOT / 'temp' / 'ps1' / 'emulator' / 'states.jsonl'

PASSES = {
    'foreach_pipeline'        : Ps1ForEachPipeline,
    'function_evaluator'      : Ps1FunctionEvaluator,
    'subexpression_evaluator' : Ps1SubExpressionEvaluator,
    'prefix_evaluator'        : Ps1PrefixEvaluator,
}

OWN_TESTS = [
    'test_emulator.py',
    'test_emulator_oracle.py',
    'test_subexpression.py',
    'test_prefix.py',
    'test_witnessed.py',
    'test_trust_eval.py',
]

#: The option sets a snippet of the own tests is run under: (preserve_bare_output, trust_eval,
#: preserve_environment).
VARIANTS = [
    (False, False, False),
    (True, True, True),
]

MAX_DPS1 = 2500
MAX_TEXT = 4000


def test_strings(names: list[str]) -> list[str]:
    seen: set[str] = set()
    found: list[str] = []

    def add(text: str):
        if not text.strip() or len(text) > MAX_TEXT or text in seen:
            return
        seen.add(text)
        found.append(text)

    for name in names:
        tree = ast.parse((TESTS / name).read_text(encoding='utf8'))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                add(node.value)
                add(inspect.cleandoc(node.value))
    return found


def dps1_inputs() -> list[str]:
    seen: set[str] = set()
    found: list[str] = []
    for path in sorted((ROOT / 'conformance' / 'vectors' / 'extra').glob('dps1*.jsonl')):
        with path.open(encoding='utf8') as fd:
            for line in fd:
                record = json.loads(line)
                data = record.get('input')
                if not isinstance(data, str) or not data.startswith('t:'):
                    continue
                if record.get('argv'):
                    continue
                text = data[2:]
                if len(text) > MAX_TEXT or text in seen:
                    continue
                seen.add(text)
                found.append(text)
    step = max(1, len(found) // MAX_DPS1)
    return found[::step][:MAX_DPS1]


def parse(text: str):
    try:
        return Ps1Parser(text).parse()
    except Exception:
        return None


def collect():
    """
    Run the full pipeline over the test snippets and a sample of the unit inputs and keep the tree
    each pass of this file meets, synthesized, together with the options of the run.
    """
    states: dict[tuple, None] = {}
    current = [None]
    originals = {}

    def hook(name, cls):
        original = cls.visit

        def visit(self, node):
            try:
                text = Ps1Synthesizer().convert(node)
            except RecursionError:
                text = None
            if text is not None and len(text) <= MAX_TEXT:
                o = self.options
                flags = (o.preserve_bare_output, o.trust_eval, o.preserve_environment) if o else (False, False, False)
                states[(name, flags, text)] = None
            return original(self, node)

        originals[cls] = original
        cls.visit = visit

    for name, cls in PASSES.items():
        hook(name, cls)
    sources = test_strings(sorted(p.name for p in TESTS.glob('test_*.py'))) + dps1_inputs()
    for k, source in enumerate(sources):
        if k % 200 == 0:
            print(F'collect {k}/{len(sources)} states={len(states)}', file=sys.stderr)
        for flags in [(False, False, False)]:
            tree = parse(source)
            if tree is None:
                continue
            current[0] = source
            try:
                deobfuscate(tree, preserve_bare_output=flags[0], trust_eval=flags[1], preserve_environment=flags[2])
            except BaseException as e:
                if isinstance(e, KeyboardInterrupt):
                    raise
    for cls, original in originals.items():
        cls.visit = original
    STATES.parent.mkdir(parents=True, exist_ok=True)
    with STATES.open('w', encoding='utf8') as fd:
        for name, flags, text in states:
            fd.write(json.dumps({'pass': name, 'options': list(flags), 'source': text}) + '\n')


def run_pass(cls, source: str, flags):
    tree = parse(source)
    if tree is None:
        return None
    options = Ps1DeobfuscationOptions(
        preserve_bare_output=flags[0], trust_eval=flags[1], preserve_environment=flags[2])
    t = cls()
    t.models = Ps1ModelCache(tree, options)
    t.options = options
    try:
        before = Ps1Synthesizer().convert(tree)
    except RecursionError:
        before = None
    try:
        t.visit(tree)
    except RecursionError:
        return {'error': 'RecursionError'}
    except Exception as e:
        return {'error': type(e).__name__}
    try:
        output = Ps1Synthesizer().convert(tree)
    except RecursionError:
        return {'error': 'RecursionError(synth)'}
    if output == before:
        # The tree reads as it did before the run: the record says so rather than repeat the text.
        return {'changed': bool(t.changed), 'same': True}
    return {'changed': bool(t.changed), 'output': output}


def depth_boundary(cls, make, lo=10, hi=4000):
    """
    The longest nesting of the shape *make* whose run fails as the shortest one does, or `None`
    where the longest fails alike.
    """
    def key(n):
        r = run_pass(cls, make(n), (False, False, False))
        return 'none' if r is None else r.get('error', 'ok')
    low = key(lo)
    if key(hi) == low:
        return None
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if key(mid) == low:
            lo = mid
        else:
            hi = mid
    return lo


def extra_jobs():
    """
    The hand-written snippets of `scripts_ps1_pass_emulator_snippets.py` for every pass, and the
    lengths around the frame-limit edge of each of its nesting shapes.
    """
    sys.path.insert(0, str(HERE / 'tools'))
    from scripts_ps1_pass_emulator_snippets import DEPTH_SHAPES, EXTRA_SNIPPETS
    for source in EXTRA_SNIPPETS:
        for name in PASSES:
            yield name, source, False
    for name, shapes in DEPTH_SHAPES.items():
        cls = PASSES[name]
        for make in shapes:
            edge = depth_boundary(cls, make)
            print(F'{name}: edge {edge} for {make(3)!r}', file=sys.stderr)
            if edge is None:
                continue
            for n in range(edge - 2, edge + 3):
                yield name, make(n), True


def generate():
    jobs: dict[str, dict[tuple, None]] = {name: {} for name in PASSES}
    own = test_strings(OWN_TESTS)
    for name in PASSES:
        for source in own:
            for flags in VARIANTS:
                jobs[name][(flags, source)] = None
    #: The rows at the frame-limit edge of a nesting shape go to a file of their own
    #: (`scripts_ps1_pass_<name>_depth.jsonl`).
    depth: set[tuple] = set()
    for name, source, at_the_edge in extra_jobs():
        for flags in VARIANTS:
            jobs[name][(flags, source)] = None
            if at_the_edge:
                depth.add((name, flags, source))
    if STATES.exists():
        with STATES.open(encoding='utf8') as fd:
            for line in fd:
                record = json.loads(line)
                jobs[record['pass']][(tuple(record['options']), record['source'])] = None
    for name, cls in PASSES.items():
        out = HERE / 'core' / F'scripts_ps1_pass_{name}.jsonl'
        edge = HERE / 'core' / F'scripts_ps1_pass_{name}_depth.jsonl'
        count = 0
        with out.open('w', encoding='utf8') as fd, edge.open('w', encoding='utf8') as fe:
            for k, (flags, source) in enumerate(jobs[name]):
                if k % 500 == 0:
                    print(F'{name} {k}/{len(jobs[name])}', file=sys.stderr)
                result = run_pass(cls, source, flags)
                if result is None:
                    continue
                record = {'source': source, 'options': list(flags), **result}
                target = fe if (name, flags, source) in depth else fd
                target.write(json.dumps(record, ensure_ascii=False) + '\n')
                count += 1
        print(F'{name}: {count} vectors -> {out}', file=sys.stderr)


if __name__ == '__main__':
    stages = sys.argv[1:] or ['collect', 'generate']
    if 'collect' in stages:
        collect()
    if 'generate' in stages:
        generate()
