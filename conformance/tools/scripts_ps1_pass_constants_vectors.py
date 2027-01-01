"""
Generates per-pass differential test vectors for the PowerShell deobfuscation passes of
`refinery.lib.scripts.ps1.deobfuscation.{constants,unused,deadcode}`, which
`tests/scripts_ps1_pass_constants.rs` compares against the Rust port in
`src/scripts/ps1/deobfuscation/{constants,unused,deadcode}.rs`.

For every snippet and every pass, the snippet is parsed, a `Ps1ModelCache(ast, options)` is built,
ONE object of the pass is run once over the tree exactly as the pipeline runs it (`t = Cls();
t.models = cache; t.options = options; t.visit(ast)`), and the record holds `changed` and
`Ps1Synthesizer().convert(ast)`, or the name of the exception the run raised.

Snippets:

- every string constant of the matching Python tests (both as written and `inspect.cleandoc`ed);
- the trees each pass actually meets inside the full pipeline: the test snippets and a sample of
  the `dps1` unit inputs (`conformance/vectors/extra/dps1*.jsonl`) are deobfuscated with every pass
  of this file hooked, and the synthesized tree in front of each visit is kept (stage `collect`,
  cached in `temp/ps1/constants/states.jsonl`).

usage: scripts_ps1_pass_constants_vectors.py [collect] [generate]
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
from refinery.lib.scripts.ps1.deobfuscation.constants import (  # noqa: E402
    Ps1ConstantInlining,
    Ps1NullVariableInlining,
    Ps1SuccessFlagInlining,
)
from refinery.lib.scripts.ps1.deobfuscation.deadcode import Ps1DeadCodeElimination  # noqa: E402
from refinery.lib.scripts.ps1.deobfuscation.unused import (  # noqa: E402
    Ps1DeadStoreElimination,
    Ps1JunkStatementRemoval,
    Ps1UnusedVariableRemoval,
)
from refinery.lib.scripts.ps1.options import Ps1DeobfuscationOptions  # noqa: E402
from refinery.lib.scripts.ps1.parser import Ps1Parser  # noqa: E402
from refinery.lib.scripts.ps1.synth import Ps1Synthesizer  # noqa: E402

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parent
TESTS = Path(r'test\lib\scripts\ps1\deobfuscation')
STATES = ROOT / 'temp' / 'ps1' / 'constants' / 'states.jsonl'

PASSES = {
    'constant_inlining'       : Ps1ConstantInlining,
    'null_variable_inlining'  : Ps1NullVariableInlining,
    'success_flag_inlining'   : Ps1SuccessFlagInlining,
    'dead_store_elimination'  : Ps1DeadStoreElimination,
    'junk_statement_removal'  : Ps1JunkStatementRemoval,
    'unused_variable_removal' : Ps1UnusedVariableRemoval,
    'dead_code_elimination'   : Ps1DeadCodeElimination,
}

OWN_TESTS = [
    'test_constants.py',
    'test_unused.py',
    'test_deadcode.py',
    'test_automatic_variables.py',
    'test_removal.py',
    'test_removal_observability.py',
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


def generate():
    jobs: dict[str, dict[tuple, None]] = {name: {} for name in PASSES}
    own = test_strings(OWN_TESTS)
    for name in PASSES:
        for source in own:
            for flags in VARIANTS:
                jobs[name][(flags, source)] = None
    if STATES.exists():
        with STATES.open(encoding='utf8') as fd:
            for line in fd:
                record = json.loads(line)
                jobs[record['pass']][(tuple(record['options']), record['source'])] = None
    for name, cls in PASSES.items():
        out = HERE / 'core' / F'scripts_ps1_pass_{name}.jsonl'
        count = 0
        with out.open('w', encoding='utf8') as fd:
            for k, (flags, source) in enumerate(jobs[name]):
                if k % 500 == 0:
                    print(F'{name} {k}/{len(jobs[name])}', file=sys.stderr)
                result = run_pass(cls, source, flags)
                if result is None:
                    continue
                record = {'source': source, 'options': list(flags), **result}
                fd.write(json.dumps(record, ensure_ascii=False) + '\n')
                count += 1
        print(F'{name}: {count} vectors -> {out}', file=sys.stderr)


if __name__ == '__main__':
    stages = sys.argv[1:] or ['collect', 'generate']
    if 'collect' in stages:
        collect()
    if 'generate' in stages:
        generate()
