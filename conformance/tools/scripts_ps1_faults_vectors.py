"""
Generates differential test vectors for the PowerShell analyses `errorstate`, `faults` and
`raising` (`refinery.lib.scripts.ps1.analysis.*`), which `tests/scripts_ps1_faults.rs` compares
against the Rust port in `src/scripts/ps1/analysis`.

Snippets: every string constant of `test_faults.py`, `test_error_paths.py`,
`deobfuscation/test_fault_*.py` and `deobfuscation/test_whether_a_line_fails.py`, multi-line ones
also after `cleandoc`, and a list of our own. A node is named by its index in `walk_in_order` of
the parsed root. The models are those of `Ps1ModelCache(tree)`: `faults`, `raises_alone`,
`raises_under_the_world` and `error_state`. The semantic half of the trap removal
(`SkipVerdicts`) is the effect layer's; it is replaced by three fixed readers here: nothing is
observed, everything is, and every node standing for a statement is.

Files written into `conformance/core`:

- `scripts_ps1_faults_nodes.jsonl`: per snippet, the positional and raise facts of every node.
- `scripts_ps1_faults_traps.jsonl`: per snippet, the trap questions per `trap` set.

usage: scripts_ps1_faults_vectors.py [nodes|traps ...]
"""
from __future__ import annotations

import ast
import json
import sys

from inspect import cleandoc
from pathlib import Path

sys.path.insert(0, r'refinery')

from refinery.lib.scripts import Block  # noqa: E402
from refinery.lib.scripts.ps1.analysis.cache import Ps1ModelCache  # noqa: E402
from refinery.lib.scripts.ps1.analysis.dispatch import member_of  # noqa: E402
from refinery.lib.scripts.ps1.analysis.raising import (  # noqa: E402
    bound_default_may_throw,
    may_raise_where_spliced,
    statement_raise_kinds,
)
from refinery.lib.scripts.ps1.ast import point_operands  # noqa: E402
from refinery.lib.scripts.ps1.model import (  # noqa: E402
    Ps1CatchClause,
    Ps1ParameterDeclaration,
    Ps1Script,
    Ps1ScriptBlock,
    Ps1TrapStatement,
    Ps1Variable,
)
from refinery.lib.scripts.ps1.parser import Ps1Parser  # noqa: E402

HERE = Path(__file__).resolve().parents[1]
TESTS = Path(r'test\lib\scripts\ps1')

TEST_FILES = [
    TESTS / 'analysis' / 'test_faults.py',
    TESTS / 'analysis' / 'test_error_paths.py',
    TESTS / 'deobfuscation' / 'test_fault_escalation.py',
    TESTS / 'deobfuscation' / 'test_fault_observability.py',
    TESTS / 'deobfuscation' / 'test_whether_a_line_fails.py',
]

OWN = [
    "trap { 'T'; continue }; [int]'x'; 'after'",
    "trap { break }; $null.Foo(); 'after'",
    "trap [System.Management.Automation.RuntimeException] { continue }; trap { 'b' }; 1/0",
    "trap [Exception] { continue }; trap { continue }; [int]'a'; 'z'",
    "trap { }; trap [int] { continue }; Get-Item nope -ErrorAction Stop; 'z'",
    "function f { trap { continue }; [int]'x'; 'f' }; f; 'after'",
    "function f { [int]'x'; 'f' }; try { f } catch { 'c' }; 'after'",
    "function f { throw 'x' }; trap { continue }; f; 'after'",
    "function f { param([int] $a = 'abc') 'f' }; f",
    "function f { param([int] $a = '42') 'f' }; f",
    "function f { param([Parameter()] $a) 'f' }; f",
    "function f { f }; f",
    "function f { g }; function g { f }; f",
    "& { [int]'x' }; . { 1/0 }; 'z'",
    "$ErrorActionPreference = 'Stop'; trap { continue }; Get-Item x; 'z'",
    "$PSDefaultParameterValues['*:ErrorAction'] = 'Stop'; trap { continue }; Get-Item x; 'z'",
    "Set-StrictMode -Version 1; $x | % { [void]$_ }",
    "Set-StrictMode -Version 2; $x.Count",
    "Set-PSDebug -Strict; $y",
    "iex ('Set-Strict' + 'Mode -Version 3'); $q",
    "$a = 1; $a; $b; $c = $a; [void]$c",
    "$x = $y = $z = 5; $x",
    "foreach ($Error in 1..2) { $Error }",
    "foreach ($i in 1..2) { $i }",
    "try { [int]'x' } catch { } ; 'a'",
    "try { [int]'x' } catch { 'c' } finally { 'f' }; 'a'",
    "try { [int]'x' } finally { 'f' }; 'a'",
    "while ($true) { try { break } finally { [int]'y' } }",
    "$x = $(1; [int]'z'; 2); @( [int]'q'; 3 ); 'done'",
    "$(trap { continue }; [int]'x'; 'in'); 'out'",
    "Get-Item x; $?; if ($?) { 'ok' }",
    "$?; 'x'",
    "param($a = 1) $?",
    "throw 'x'; $?",
    "[int]'x'; $?",
    "$Error.Clear(); [int]'x'; $Error[0]",
    "[int]'x'; Write-Host $StackTrace",
    "function g { $Error }; [int]'q'; g",
    "1..3 | ForEach-Object { throw }; 'after'",
    "trap { 'T' }; exit 3",
    "trap { throw }; [int]'x'",
    "trap { $_ ; continue }; function f { [int]'x' }; f; 'z'",
    "trap { continue }; & { trap { break }; [int]'x' }; 'z'",
    "trap { continue }; try { [int]'x' } catch [int] { 'c' }; 'z'",
    "function f { [CmdletBinding()] param() 1/0 }; f",
    "$f = { 1/0 }; & $f; Invoke-Command $f",
    "if ([int]'x') { 'a' } elseif (1/0) { 'b' } else { 'c' }",
    "switch ([int]'x') { 1 { 'a' } default { 'b' } }",
    "for ($i = [int]'x'; $i -lt 1/0; $i++) { 'b' }",
    "do { 'b' } while ([int]'x')",
    "${env:path}; $global:x; $using:y; @splat",
    "$null = Get-Item x; [void](Get-Item y); Get-Item z | Out-Null",
    "trap { continue }; trap { continue }; 1/0",
    "function f { param([int] $a = 5, [string] $b = 'x', [int] $c = 'y', [datetime] $d = 3) 'f' }; f",
    "function f { param([int] $a = $x, [Nope.Type] $b = 1, [int[]] $c = @(1,2), [bool] $d = 1.5) }; f",
    "function f { param([char] $a = 'ab', [byte] $b = 300, [double] $c = '1e3', $d = [int]'x') }; f",
    "function f { param([int] $a) 1 }; function g { param($a = 1/0) 2 }; f; g",
    "Get-Item x; $ok = $?; 'a'; $?",
    "$a = 1; $b = $?; if (-not $?) { 'x' }",
    "Write-Host 1; [int]'x'; $?; [int]'y'",
    "while ($?) { [int]'x' }",
    "try { $? } catch { $? } finally { $? }",
    "function f { $? }; f; $?",
    "[int]'a'; [int]'b'; if ($Error.Count) { 'e' }",
    "[int]'a'; $x = $Error[0].Exception; 'b'",
    "while ($true) { $Error; [int]'x' }",
    "$StackTrace; [int]'q'",
    "function a { b }; function b { c }; function c { a }; a",
    "function r { if ($args) { r } }; r 1",
    "$s = { & $s }; & $s",
    "function f { 1 }; f; function f { 2 }; f",
    "function f { trap { break }; 1/0 }; trap { continue }; f; 'z'",
    "function f { throw 'q' }; function g { f; 'g' }; trap { continue }; g; 'z'",
    "function f { Get-Item x -ErrorAction Stop }; try { f } catch { 'c' }",
    "function f { [int]'x' }; $ErrorActionPreference = 'SilentlyContinue'; f",
    "$ErrorActionPreference = 'Ignore'; trap { 'T' }; [int]'x'",
    "trap { 'T'; continue }; $x = 1; $y = 2; [int]'z'; $w = 3",
    "trap { continue }; foreach ($PSItem in 1) { }; foreach ($q in [int]'x') { $q }",
    "trap [System.DivideByZeroException] { continue }; 1/0; [int]'x'; 'z'",
    "trap { continue }; function f { [int]'x'; 'after-in-f' }; & f; . f; f",
    "& { trap { continue }; 1/0; 'in' }; 'out'",
    "1..2 | % { trap { continue }; [int]'x'; 'in' }; 'out'",
    "$a = [int]'x'; $b = $a; $c = $undefined; $d = $c",
    "$global:x = 1; $script:y = [int]'2'; $local:z = 3; $env:w = 4",
    "Set-StrictMode -Version 1.0; $x = $y",
    "Set-StrictMode -Version Latest; $x.Length",
    "Set-StrictMode -Off; $x",
    "Microsoft.PowerShell.Core\\Set-StrictMode -Version 2",
    "$c = 'Set-PSDebug'; & $c -Strict",
    "New-Variable x -Option ReadOnly; $x = 2",
    "Remove-Variable x; $x = 1; $x",
    "$PSDefaultParameterValues['New-Variable:Option'] = 'ReadOnly'; $x = 2; $x",
]


def snippets() -> list[str]:
    seen: set[str] = set()
    found: list[str] = []

    def add(text: str):
        if text in seen:
            return
        seen.add(text)
        found.append(text)

    for path in TEST_FILES:
        if not path.exists():
            continue
        tree = ast.parse(path.read_text(encoding='utf8'))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                text = node.value
                if not text.strip() or len(text) > 4000:
                    continue
                add(text)
                if '\n' in text:
                    add(cleandoc(text))
    for text in OWN:
        add(text)
    return found


def parse(text: str):
    try:
        tree = Ps1Parser(text).parse()
    except Exception:
        return None
    if not isinstance(tree, Ps1Script):
        return None
    return tree


class Index:
    def __init__(self, root):
        self.nodes = list(root.walk_in_order())
        self.ids = {id(n): k for k, n in enumerate(self.nodes)}

    def __call__(self, node):
        if node is None:
            return None
        return self.ids.get(id(node), -1)

    def many(self, nodes):
        return sorted(self(n) for n in nodes)


KINDS = (1, 2, 4, 8, 15)


def bits(values) -> str:
    return ''.join('1' if v else '0' for v in values)


def guarded(function, *args):
    try:
        return function(*args)
    except RecursionError:
        return 'RecursionError'
    except Exception as error:
        return type(error).__name__


def kinds_of(model, node):
    return model.kinds(node).value


def dump_nodes(text: str) -> dict:
    from refinery.lib.scripts.ps1.analysis.dispatch import Ps1ErrorKind
    tree = parse(text)
    ix = Index(tree)
    cache = Ps1ModelCache(tree)
    faults = cache.faults
    alone = cache.raises_alone
    world = cache.raises_under_the_world
    state = cache.error_state
    flow = faults.control_flow
    past_memo: dict = {}
    out_memo: dict = {}

    def raises(node):
        return world.kinds(node)

    nodes = []
    for k, node in enumerate(ix.nodes):
        facts = {}
        placed = flow.node_of(node) is not None
        member = member_of(node) is node
        if placed:
            facts['p'] = 1
            facts['obs'] = bits(faults.observed_at(node, Ps1ErrorKind(x)) for x in KINDS)
            facts['esc'] = bits(faults.escapes_the_body(node, Ps1ErrorKind(x)) for x in KINDS)
            facts['land'] = bits(faults.lands_past_a_live_tail(node, Ps1ErrorKind(x)) for x in KINDS)
            facts['trap'] = bits(faults.escapes_a_trap_body(node, Ps1ErrorKind(x)) for x in KINDS)
            facts['ka'] = kinds_of(alone, node)
            facts['kw'] = kinds_of(world, node)
            facts['pr'] = state.persistent_read_observed_after(node)
            operands = point_operands(node)
            if operands is not None and not isinstance(node, (Ps1CatchClause, Ps1TrapStatement, Block)):
                ops = []
                for operand in operands:
                    bodies, unknown = world.bodies_consulted(operand)
                    ops.append([
                        ix(operand),
                        alone.cannot_fault(operand, node),
                        world.cannot_fault(operand, node),
                        world.handed_back(operand).value,
                        world.raises_only_what_its_bodies_hand_back(operand),
                        ix.many(bodies),
                        unknown,
                        faults.error_is_terminating(operand),
                    ])
                facts['ops'] = ops
        if member:
            facts['m'] = 1
            facts['sa'] = statement_raise_kinds(node, node, alone).value
            facts['sw'] = statement_raise_kinds(node, node, world).value
            facts['spl'] = may_raise_where_spliced(node)
            facts['nr'] = faults.never_runs(node, world)
            facts['rp'] = faults.raises_past(node, raises, past_memo)
            facts['ro'] = faults.raises_out_of_the_body(node, raises, out_memo)
            facts['swo'] = state.success_flag_write_observed(node)
            facts['term'] = faults.error_is_terminating(node)
        if placed or member or isinstance(node, Ps1Variable):
            flag = state.success_flag_at(node)
            if flag is not None:
                facts['sf'] = flag
        if isinstance(node, Ps1ScriptBlock):
            facts['rec'] = world.is_recursive(node)
            facts['bwf'] = world.binds_without_fault(node)
        if isinstance(node, Ps1ParameterDeclaration):
            facts['bdt'] = bound_default_may_throw(node)
        if facts:
            facts['k'] = k
            nodes.append(facts)
    return {
        'src': text,
        'strict': faults.strict_mode_may_be_in_force(),
        'strict2': faults.strict_mode_v2_may_be_in_force(),
        'nodes': nodes,
    }


class Skips:
    def __init__(self, mode: int):
        self.mode = mode

    def observers(self, graph, regions):
        mode = self.mode
        if mode == 0:
            return [lambda node: False for _ in regions]
        if mode == 1:
            return [lambda node: True for _ in regions]
        return [lambda node: node.element is not None and not isinstance(node.element, Ps1TrapStatement) for _ in regions]


def dump_traps(text: str) -> dict | None:
    tree = parse(text)
    traps = [node for node in tree.walk_in_order() if isinstance(node, Ps1TrapStatement)]
    if not traps:
        return None
    ix = Index(tree)
    cache = Ps1ModelCache(tree)
    faults = cache.faults
    world = cache.raises_under_the_world
    alone = cache.raises_alone
    groups: dict[int, list] = {}
    for trap in traps:
        groups.setdefault(id(trap.parent), []).append(trap)
    # One reader per mode for the whole snippet: the fault model keeps its walks by the identity
    # of the reader, so a reader freed and another made in its place would be read as the first.
    readers = [Skips(mode) for mode in (0, 1, 2)]
    sets = []
    for group in groups.values():
        row = {'traps': [ix(t) for t in group]}
        for name, raises in (('w', world), ('a', alone)):
            for mode in (0, 1, 2):
                skips = readers[mode]
                row[F'rm{name}{mode}'] = guarded(lambda: [ix(t) for t in faults.removable_traps(group, raises, skips)])
                row[F'ob{name}{mode}'] = guarded(faults.removing_traps_is_observed, group, raises, skips)
                for trap in group:
                    row.setdefault(F'one{name}{mode}', []).append(guarded(faults.removing_traps_is_observed, [trap], raises, skips))
        owner = group[0].parent
        statements = list(getattr(owner, 'body', ()) or ())
        waiting, withheld = faults.edits_that_wait([group], [statements], world)
        row['wait'] = sorted(waiting)
        row['held'] = sorted(ix(n) for n in statements if id(n) in withheld)
        sets.append(row)
    deleted = [group for group in groups.values()]
    touched = [list(getattr(group[0].parent, 'body', ()) or ()) for group in deleted]
    waiting, withheld = faults.edits_that_wait(deleted, touched, world)
    all_statements = [n for group in touched for n in group]
    return {
        'src': text,
        'sets': sets,
        'wait': sorted(waiting),
        'held': sorted({ix(n) for n in all_statements if id(n) in withheld}),
    }


def main() -> None:
    sys.setrecursionlimit(10000)
    wanted = set(sys.argv[1:]) or {'nodes', 'traps'}
    texts = snippets()
    outputs = {}
    for name in wanted:
        outputs[name] = open(HERE / 'core' / F'scripts_ps1_faults_{name}.jsonl', 'w', encoding='utf8', newline='\n')
    counts = dict.fromkeys(wanted, 0)

    def emit(name, row):
        if row is None:
            return
        outputs[name].write(json.dumps(row, ensure_ascii=True))
        outputs[name].write('\n')
        counts[name] += 1

    def attempt(name, text, function):
        try:
            row = function(text)
        except RecursionError:
            row = {'src': text, 'err': 'RecursionError'}
        except Exception as error:
            row = {'src': text, 'err': type(error).__name__}
        emit(name, row)

    for text in texts:
        if parse(text) is None:
            continue
        if 'nodes' in wanted:
            attempt('nodes', text, dump_nodes)
        if 'traps' in wanted:
            attempt('traps', text, dump_traps)
    for out in outputs.values():
        out.close()
    print(counts)


if __name__ == '__main__':
    main()
