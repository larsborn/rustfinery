"""
The shared harness of the per-pass vector generators `scripts_ps1_pass_<name>_vectors.py` for the
PowerShell passes `Ps1Simplifications`, `Ps1AliasInlining`, `Ps1ExpandableStringHoist`,
`Ps1TypeCasts` and `Ps1VariableRenaming`.

For each snippet: `Ps1Parser(src).parse()`, a `Ps1ModelCache(ast, options)`, one run of the
transformer as `TransformerGroup._make` / `_visit` run it (`t = Cls(); t.models = cache;
t.options = options; t.visit(ast)`), and the record of `t.changed` and
`Ps1Synthesizer().convert(ast)`, or of the exception. The run happens on a thread with a large
stack and a recursion limit far above what any snippet needs, so no row depends on the depth at
which the harness happens to call the pass (the Rust test runs without a frame limit as well).

Snippets: every string constant of the given test files (via Python `ast`), every input and
output of the recorded unit vectors `conformance/vectors/extra/dps1*.jsonl` up to `MAX_SIZE`
characters that a filter selects, and the given own snippets.
"""
from __future__ import annotations

import ast
import hashlib
import json
import sys
import threading

from pathlib import Path

sys.path.insert(0, r'refinery')

from refinery.lib.scripts.ps1.analysis import Ps1ModelCache  # noqa: E402
from refinery.lib.scripts.ps1.options import Ps1DeobfuscationOptions  # noqa: E402
from refinery.lib.scripts.ps1.parser import Ps1Parser  # noqa: E402
from refinery.lib.scripts.ps1.synth import Ps1Synthesizer  # noqa: E402

HERE = Path(__file__).resolve().parents[1]
TESTS = Path(r'test\lib\scripts\ps1')
DEOB_TESTS = TESTS / 'deobfuscation'
MAX_SIZE = 4000

SHARED_TESTS = [
    DEOB_TESTS / 'test_helpers.py',
    DEOB_TESTS / 'test_removal.py',
    DEOB_TESTS / 'test_substitution.py',
]


def test_strings(paths) -> list[str]:
    found = []
    for path in paths:
        tree = ast.parse(path.read_text(encoding='utf8'))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                found.append(node.value)
                # `cleandoc` is how most tests spell a script.
                from inspect import cleandoc
                found.append(cleandoc(node.value))
    return found


def all_test_strings() -> list[str]:
    """
    The string constants of every PowerShell test of the reference that parse as more than a word.
    """
    found = []
    for text in test_strings(sorted(TESTS.rglob('*.py'))):
        if len(text) >= 4 and any(c in text for c in '$(|;= '):
            found.append(text)
    return found


def corpus() -> list[str]:
    found = []
    for name in ('dps1.jsonl', 'dps1-2.jsonl', 'dps1-3.jsonl'):
        with open(HERE / 'vectors' / 'extra' / name, encoding='utf8') as fd:
            for line in fd:
                row = json.loads(line)
                texts = [row['input']] + [o['data'] for o in row.get('outputs', [])]
                for text in texts:
                    if isinstance(text, str) and text.startswith('t:'):
                        found.append(text[2:])
    return found


def usable(text: str) -> bool:
    if not text or len(text) > MAX_SIZE:
        return False
    try:
        text.encode('utf8')
    except UnicodeEncodeError:
        return False
    return True


def run_pass(cls, src: str, options: Ps1DeobfuscationOptions) -> dict:
    try:
        root = Ps1Parser(src).parse()
    except BaseException as e:
        return {'err': F'parse:{type(e).__name__}'}
    try:
        cache = Ps1ModelCache(root, options)
        t = cls()
        t.models = cache
        t.options = options
        t.visit(root)
        out = Ps1Synthesizer().convert(root)
    except BaseException as e:
        return {'exc': type(e).__name__, 'msg': str(e)}
    return {'changed': bool(t.changed), 'out': out}


def calibration_run(cls, src: str) -> dict:
    """
    One run for the calibration rows, under the recursion limit of the unit: the parse, the pass
    and the synthesis each report a `RecursionError` of their own.
    """
    options = Ps1DeobfuscationOptions()
    try:
        root = Ps1Parser(src).parse()
    except RecursionError:
        return {'stage': 'parse'}
    t = cls()
    t.models = Ps1ModelCache(root, options)
    t.options = options
    try:
        t.visit(root)
    except RecursionError:
        return {'stage': 'visit'}
    try:
        out = Ps1Synthesizer().convert(root)
    except RecursionError:
        return {'stage': 'synth', 'changed': bool(t.changed)}
    return {'stage': 'done', 'changed': bool(t.changed), 'out': out}


def calibrate(name: str, cls, shapes: dict):
    """
    For every shape (a function of a depth to a snippet), the depth at which the run of *cls*
    first fails for want of frames, found by binary search under `sys.setrecursionlimit(10000)`,
    and the rows on both sides of it, written to `scripts_ps1_pass_<name>_calib.jsonl`. The frames
    below `t.visit` in this harness are a constant the Rust test states.
    """
    rows = []

    def work():
        for shape, make in shapes.items():
            def fails(n):
                return calibration_run(cls, make(n))['stage'] != 'done'
            lo, hi = 1, 1
            while not fails(hi) and hi < 20000:
                lo, hi = hi, hi * 2
            if not fails(hi):
                continue
            while hi - lo > 1:
                mid = (lo + hi) // 2
                if fails(mid):
                    hi = mid
                else:
                    lo = mid
            for n in (lo - 1, lo, hi, hi + 1):
                src = make(n)
                rows.append({'shape': shape, 'depth': n, 'src': src, **calibration_run(cls, src)})
            print(F'{name} {shape}: limit {hi}')

    sys.setrecursionlimit(10000)
    threading.stack_size(0x0C800000)
    thread = threading.Thread(target=work)
    thread.start()
    thread.join()
    path = HERE / 'core' / F'scripts_ps1_pass_{name}_calib.jsonl'
    with open(path, 'w', encoding='utf8', newline='\n') as fd:
        for row in rows:
            fd.write(json.dumps(row, ensure_ascii=False) + '\n')


#: Nested shapes for the calibration of every pass of this harness.
SHAPES = {
    'sum'    : lambda n: '$x = 1' + ' + 1' * n,
    'parens' : lambda n: '(' * n + '1' + ')' * n,
    'unary'  : lambda n: '-' * n + '1',
    'member' : lambda n: '$x' + '.Length' * n,
    'subexpr': lambda n: '$(' * n + 'Get-Date' + ')' * n,
    'block'  : lambda n: '& {' * n + 'gci' + '}' * n,
    'cast'   : lambda n: '[int]' * n + "'1'",
    'string' : lambda n: '"a$($y = ' + '(' * n + '1' + ')' * n + ')b"',
}


def generate(name: str, cls, tests, own, select, limit: int, option_sets=None):
    """
    Writes `conformance/core/scripts_ps1_pass_<name>.jsonl`. *select* picks corpus snippets that
    exercise the pass; at most *limit* of those are kept, chosen by hash so the choice is stable.
    """
    if option_sets is None:
        option_sets = [Ps1DeobfuscationOptions()]
    snippets: list[str] = []
    seen: set[str] = set()

    def add(text):
        if text in seen or not usable(text):
            return
        seen.add(text)
        snippets.append(text)

    for text in own:
        add(text)
    for text in test_strings(list(tests) + SHARED_TESTS):
        add(text)
    # The recorded unit vectors hold real samples, and a file that holds them as text is
    # quarantined by the virus scanner of this machine; the string constants of every PowerShell
    # test of the reference stand in for them.
    for text in all_test_strings():
        if select(text):
            add(text)
    picked = sorted(
        {t for t in corpus() if usable(t) and select(t)},
        key=lambda t: hashlib.sha256(t.encode('utf8')).hexdigest())
    for text in picked[:limit]:
        add(text)

    rows = []

    def work():
        for src in snippets:
            for options in option_sets:
                row = {
                    'src': src,
                    'options': [options.preserve_bare_output, options.trust_eval, options.preserve_environment],
                }
                row.update(run_pass(cls, src, options))
                rows.append(row)

    sys.setrecursionlimit(100000)
    threading.stack_size(0x0C800000)
    thread = threading.Thread(target=work)
    thread.start()
    thread.join()
    path = HERE / 'core' / F'scripts_ps1_pass_{name}.jsonl'
    with open(path, 'w', encoding='utf8', newline='\n') as fd:
        for row in rows:
            fd.write(json.dumps(row, ensure_ascii=False) + '\n')
    changed = sum(1 for r in rows if r.get('changed'))
    errors = sum(1 for r in rows if 'exc' in r or 'err' in r)
    print(F'{path.name}: {len(rows)} rows, {changed} changed, {errors} errors')
