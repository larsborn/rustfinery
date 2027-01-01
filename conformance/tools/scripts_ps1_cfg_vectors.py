"""
Generates differential test vectors for the PowerShell control-flow builder and its neighbours
(`refinery.lib.scripts.ps1.analysis.{cfg,session,calls,binding,separator,environment}`), which
`tests/scripts_ps1_cfg.rs` compares against the Rust port in `src/scripts/ps1/analysis`.

Snippets: every string constant of the matching Python tests (`test_cfg.py`, `test_error_paths.py`,
`test_session.py`, `test_faults.py`, `test_raising.py`, `test_errorstate.py`, `test_dataflow.py`)
and a list of our own. A node is named by its index in `walk_in_order` of the parsed root; a graph
node by its position in `graph.nodes` (`-1` for a node not in that list).

Writes `conformance/core/scripts_ps1_cfg.jsonl` (graphs, trap sets, dispositions, session) and
`conformance/core/scripts_ps1_cfg_misc.jsonl` (calls, binding, separator, environment).

usage: scripts_ps1_cfg_vectors.py
"""
from __future__ import annotations

import ast
import json
import sys

from pathlib import Path

sys.path.insert(0, r'refinery')

from refinery.lib.scripts import Block  # noqa: E402
from refinery.lib.scripts.analysis.cfg import CfgEdge  # noqa: E402
from refinery.lib.scripts.analysis.cycles import CycleModel  # noqa: E402
from refinery.lib.scripts.ps1.analysis import blocks as B  # noqa: E402
from refinery.lib.scripts.ps1.analysis import cfg as C  # noqa: E402
from refinery.lib.scripts.ps1.analysis import session as S  # noqa: E402
from refinery.lib.scripts.ps1.analysis.binding import bind_arguments  # noqa: E402
from refinery.lib.scripts.ps1.analysis.calls import call_reader  # noqa: E402
from refinery.lib.scripts.ps1.analysis.dataflow import build_variable_flow  # noqa: E402
from refinery.lib.scripts.ps1.analysis.dominance import build_dominance  # noqa: E402
from refinery.lib.scripts.ps1.analysis.environment import (  # noqa: E402
    as_the_env_drive_holds,
    reads_a_stored_environment_name,
    stores_the_environment_name,
)
from refinery.lib.scripts.ps1.analysis.model import build_semantic_model  # noqa: E402
from refinery.lib.scripts.ps1.analysis.separator import coerced_text_at, output_field_separator_at  # noqa: E402
from refinery.lib.scripts.ps1.analysis.values import read  # noqa: E402
from refinery.lib.scripts.ps1.analysis.world import measure_world  # noqa: E402
from refinery.lib.scripts.ps1.analysis.worldflow import build_world_reach  # noqa: E402
from refinery.lib.scripts.ps1.ast import get_command_name  # noqa: E402
from refinery.lib.scripts.ps1.model import (  # noqa: E402
    Expression,
    Ps1ArrayExpression,
    Ps1CommandArgument,
    Ps1CommandArgumentKind,
    Ps1CommandInvocation,
    Ps1FunctionDefinition,
    Ps1InvokeMember,
    Ps1Script,
    Ps1ScriptBlock,
    Ps1SubExpression,
    Ps1TrapStatement,
    Ps1Variable,
    Ps1ScopeModifier,
)
from refinery.lib.scripts.ps1.parser import Ps1Parser  # noqa: E402

HERE = Path(__file__).resolve().parents[1]
TESTS = Path(r'test\lib\scripts\ps1')

TEST_FILES = [
    TESTS / 'analysis' / 'test_cfg.py',
    TESTS / 'analysis' / 'test_error_paths.py',
    TESTS / 'analysis' / 'test_session.py',
    TESTS / 'analysis' / 'test_faults.py',
    TESTS / 'analysis' / 'test_raising.py',
    TESTS / 'analysis' / 'test_errorstate.py',
    TESTS / 'analysis' / 'test_dataflow.py',
]

OWN = [
    "trap { continue }; $a = 1; $b = [int]'x'; $c = 3",
    "trap { break }; $a = 1",
    "trap [System.IO.IOException] { continue }; trap { 'x' }; Get-Item x; 2",
    "function f { trap { continue }; 1; if ($x) { trap { break }; 2 }; 3 }",
    "if ($a) { 1 } elseif ($b) { 2 } elseif ($c) { 3 } else { 4 }",
    ":outer foreach ($i in 1..3) { :inner while ($true) { break outer; continue inner } }",
    ":l switch ($x) { 1 { continue l } 2 { break } default { 3 } }",
    "switch -regex ($x) { 'a' {} 'b' {} 'c' {} }",
    "try { 1 } catch [System.IO.IOException] { 2 } catch { 3 } finally { 4 }",
    "try { throw 'x' } finally { return 5 }",
    "foreach ($i in 1..3) { try { break } finally { 'f' } }",
    "function g { begin { $a = 1 } process { $b = $_ } end { $c } }",
    "filter h { $_ * 2 }",
    "function k { dynamicparam { 1 } begin { 2 } }",
    "throw 'x'; 'after'",
    "$ErrorActionPreference = 'Stop'; throw 'x'; 'after'",
    "$ErrorActionPreference = 'SilentlyContinue'; throw 'x'; 'after'",
    "Get-Item x -ErrorAction Stop; trap { continue }; 1",
    "Get-Item x -ErrorAction SilentlyContinue; & { throw 'y' }",
    "$PSDefaultParameterValues['*:ErrorAction'] = 'Stop'",
    "$PSDefaultParameterValues.Add('*:ea', 'Stop')",
    "$PSDefaultParameterValues = @{ 'Get-Item:ErrorAction' = 1 }",
    "Set-Variable ErrorActionPreference Stop",
    "Set-Item Variable:ErrorActionPreference Stop",
    "$ExecutionContext.SessionState.PSVariable.Set('ErrorActionPreference', 'Stop')",
    "Get-Random -SetSeed 5; Get-Random",
    "Write-Host x -InformationAction Stop",
    "$InformationPreference = 'Stop'",
    "Get-Item -erroraction 0x1 x; Get-Item -ea st x; Get-Item -e Stop x; Get-Item -errora:1.0 x",
    "$a = $( trap { continue }; [int]'x'; 2 ); $b = @( 1; throw 'z'; 3 )",
    "do { 1 } while ($x); do { 2 } until ($y); for (;;) { 3; break }",
    "for ($i = 0; ; $i++) { continue }",
    "$x = { trap { continue }; throw 'q' }; & $x",
    "class C { $p = 5; [int] M() { return 1 } }",
    "exit 3; 4",
    "trap { $x = 1 }; function f { 1 }; f",
    "function f($a, [int]$b = 2) { $a + $b }; f 1; f -b '41' 2; f -a:3; f 1 2 3",
    "function f { param([Parameter(Mandatory)]$n, [string]$s) $n }; f -s 0x10 5; f",
    "function f { [CmdletBinding()] param($a) $a }; f 1 2; f -A x",
    "function f { param([switch]$s) }; f -s",
    "function f { param([bool]$b, [byte]$k, [char]$c) }; f -b $true -k 0x20 -c 65",
    "function f($bar, $baz) {}; f -ba 1; f -bar 1 -bar 2; f -bar",
    "$OFS = ','; $a = @(1, 2); \"$a\"; [string]$a",
    "$OFS = $null; [string]@(1, 2)",
    "Set-Variable OFS '-'; [string]@(1, 2)",
    "$env:q = 5; $env:q; $env:path; $env:r = ''",
    "[int]::Parse('5'); 'abc'.Substring(1); [Math]::Abs(-3); [Convert]::ToInt32('10', 16)",
    "Get-Date; Get-Random -Minimum 1 -Maximum 5; 'x' | Write-Output",
    "[Text.Encoding]::UTF8.GetString([byte[]](65, 66)); [char]::ToUpper('a')",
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
        tree = ast.parse(path.read_text(encoding='utf8'))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                text = node.value
                if not text.strip() or len(text) > 4000:
                    continue
                add(text)
    for text in OWN:
        add(text)
    return found


def generated() -> list[str]:
    from test.lib.scripts.ps1 import dispatch
    from test.lib.scripts.ps1.dispatch import BodyGenerator, Generator
    found = []
    for program, preference in Generator(11).programs(150):
        found.append(dispatch.render(program, preference))
    for program, preference in BodyGenerator(11).programs(150):
        found.append(dispatch.render(program, preference))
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


def graph_rows(ix, model):
    rows = []
    for graph in model.graphs.values():
        pos = {id(n): k for k, n in enumerate(graph.nodes)}

        def p(n):
            return pos.get(id(n), -1)
        nodes = []
        for n in graph.nodes:
            nodes.append([
                ix(n.element) if n.element is not None else -2,
                int(n.is_resumption_hub) | 2 * int(n.is_hub_bound),
                [p(s) for s in n.successors],
                [p(s) for s in n.predecessors],
            ])
        kinds = []
        for n in graph.nodes:
            for s in dict.fromkeys(n.successors):
                kind = graph.edge_kind(n, s)
                if kind is not CfgEdge.NORMAL:
                    kinds.append([p(n), p(s), kind.value])
        kinds.sort()
        completions = sorted(
            [ix(st), [p(c) for c in ends]] for st, ends in graph._completions.values())
        spans = sorted([ix(st), r.start, r.stop] for st, r in graph._spans.values())
        reports = [[p(n), ix(n.carries_on_after)] for n in graph.nodes if isinstance(n, C.Ps1ReportNode)]
        rows.append([ix(graph.owner), nodes, kinds, graph.carries_resumption, completions, spans, reports])
    rows.sort(key=lambda r: r[0])
    return rows


def trap_rows(ix, model):
    rows = []
    seen = {}
    for trap_set in model._trap_sets.values():
        if id(trap_set) in seen:
            continue
        seen[id(trap_set)] = trap_set
        graph = trap_set.graph
        pos = {id(n): k for k, n in enumerate(graph.nodes)}

        def p(n):
            return None if n is None else pos.get(id(n), -1)
        rows.append([
            [ix(t) for t in trap_set.members],
            [ix(t) for t in trap_set.selectable],
            ix(trap_set.owner),
            ix(graph.owner),
            [ix(s) for s in trap_set.statements],
            [[ix(t), p(trap_set.entry(t))] for t in trap_set.members],
            [p(n) for n in trap_set.chain],
            [[ix(t), trap_set.disposition(t).value] for t in trap_set.members],
            sorted([ix(s), p(n)] for s, n in ((s, trap_set.slots.get(id(s))) for s in trap_set.statements) if n is not None),
            [[ix(s), [p(n) for n in trap_set.completions[id(s)]]] for s in trap_set.statements if id(s) in trap_set.completions],
            p(trap_set.outward),
        ])
    return rows


def attempt(fn):
    try:
        return fn()
    except RecursionError:
        raise
    except Exception as error:
        return {'err': type(error).__name__}


def dump_cfg(text: str) -> dict:
    tree = parse(text)
    ix = Index(tree)
    row = {'src': text}
    for descend in (False, True):
        tree = parse(text)
        ix = Index(tree)
        model = C.build_control_flow_model(tree, descend=descend)
        row[F'graphs{int(descend)}'] = graph_rows(ix, model)
        row[F'traps{int(descend)}'] = trap_rows(ix, model)
    dispositions = C.trap_dispositions(tree)
    row['dispositions'] = [[ix(n), dispositions(n).value] for n in ix.nodes if isinstance(n, Ps1TrapStatement)]
    session = S.session_of(tree)
    row['session'] = [*map(int, session), int(S.a_stop_may_be_in_force(tree))]
    masks = []
    for n in ix.nodes:
        mask = int(S.selects_stop(n)) | 2 * int(S.selects_silence(n))
        mask |= 4 * int(S.writes_stop_to_the_preference(n)) | 8 * int(S.writes_stop_to_the_default_table(n))
        if isinstance(n, Ps1CommandInvocation):
            mask |= 16 * int(S.stops_on_error(n))
        masks.append(mask)
    row['nodes'] = masks
    carry = []
    for n in ix.nodes:
        if isinstance(n, (Block, Ps1ScriptBlock, Ps1Script, Ps1SubExpression, Ps1ArrayExpression)):
            carry.append([ix(n), int(C.list_may_carry_on(n.body))])
    row['carry'] = carry
    return row


def fact(value):
    return repr(value)


def dump_misc(text: str) -> dict:
    tree = parse(text)
    ix = Index(tree)
    row = {'src': text}
    control = C.build_control_flow_model(tree)
    world = build_world_reach(measure_world(tree), lambda: control)
    reader = call_reader(world)
    calls = []
    for n in ix.nodes:
        if isinstance(n, (Ps1InvokeMember, Ps1CommandInvocation)):
            outcome = reader.outcome(n)
            calls.append([ix(n), outcome.throws.value, fact(outcome.value)])
    row['calls'] = calls
    functions = {}
    for n in ix.nodes:
        if isinstance(n, Ps1FunctionDefinition) and n.body is not None:
            functions.setdefault(n.name.lower(), n.body)
    binds = []
    for n in ix.nodes:
        if not isinstance(n, Ps1CommandInvocation):
            continue
        name = get_command_name(n)
        body = functions.get(name.lower()) if name else None
        if body is None:
            continue
        values = []
        for argument in n.arguments:
            if isinstance(argument, Ps1CommandArgument):
                if argument.kind is Ps1CommandArgumentKind.SWITCH:
                    values.append(None)
                else:
                    values.append(read(argument.value))
            else:
                values.append(read(argument))
        binding = bind_arguments(body, n.arguments, values)
        if binding is None:
            binds.append([ix(n), None])
        else:
            binds.append([ix(n), [[k, fact(v)] for k, v in binding.parameters.items()], [fact(v) for v in binding.remaining]])
    row['bind'] = binds
    semantic = build_semantic_model(tree)
    blocks = B.build_block_model(tree)
    dominance = build_dominance(control)
    flow = build_variable_flow(semantic, control, dominance, blocks, CycleModel(control, blocks.body_site))
    statements = list(tree.body)
    sep = []
    for statement in statements:
        sep.append([ix(statement), output_field_separator_at(statement, flow), int(reads_a_stored_environment_name(statement, flow))])
    row['separator'] = sep
    coerced = []
    held = []
    for n in ix.nodes:
        if not isinstance(n, Expression):
            continue
        cursor = n
        while cursor.parent is not None and cursor.parent is not tree:
            cursor = cursor.parent
        text_at = coerced_text_at(n, cursor, flow)
        if text_at is not None:
            coerced.append([ix(n), text_at])
        literal = as_the_env_drive_holds(n)
        if literal is not None:
            held.append([ix(n), literal.value])
    row['coerced'] = coerced
    row['held'] = held
    names = sorted({n.name.lower() for n in ix.nodes if isinstance(n, Ps1Variable) and n.scope is Ps1ScopeModifier.ENV} | {'path', 'temp'})
    row['stores'] = [[name, int(stores_the_environment_name(name, semantic))] for name in names]
    return row


def main() -> None:
    sys.setrecursionlimit(10000)
    texts = [t for t in dict.fromkeys(snippets() + generated()) if parse(t) is not None]
    counts = {}
    for name, dump in (('cfg', dump_cfg), ('cfg_misc', dump_misc)):
        n = 0
        with open(HERE / 'core' / F'scripts_ps1_{name}.jsonl', 'w', encoding='utf8', newline='\n') as out:
            for text in texts:
                try:
                    row = dump(text)
                except Exception as error:
                    row = {'src': text, 'err': [type(error).__name__, str(error)]}
                out.write(json.dumps(row, ensure_ascii=True))
                out.write('\n')
                n += 1
        counts[name] = n
    print(counts)


if __name__ == '__main__':
    main()
