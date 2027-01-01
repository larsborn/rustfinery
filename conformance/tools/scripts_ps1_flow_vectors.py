"""
Generates differential test vectors for the PowerShell analysis layers `blocks`, `dispatch` and
`dataflow` (`refinery.lib.scripts.ps1.analysis.{blocks,dispatch,dataflow}`), which
`tests/scripts_ps1_flow.rs` compares against the Rust port in `src/scripts/ps1/analysis`.

Snippets: every string constant of the matching Python tests (`test_blocks.py`, `test_dataflow.py`,
`test_dispatch.py`), the programs of the dispatch generators of the test suite, and a list of our
own. A node is named by its index in `walk_in_order` of the parsed root.

Three files are written into `conformance/core`:

- `scripts_ps1_flow_blocks.jsonl`: per snippet and per `shadowed` set, the facts of every script
  block, the iterating/Invoke-Command readings of every command, `reads_one_of` over the invocation
  variables, and `runs_alike_in_the_scope_around_it` of every code node under two alias maps.
- `scripts_ps1_flow_dispatch.jsonl`: per snippet and per configuration (preferences, a synthetic
  trap disposition per trap, synthetic call sites or none), levels, fates, tails, jumps, readings,
  lifts and trap removals.
- `scripts_ps1_flow_data.jsonl`: per snippet, every question of `Ps1VariableFlow`.

usage: scripts_ps1_flow_vectors.py [blocks|dispatch|data ...]
"""
from __future__ import annotations

import ast
import json
import math
import sys

from pathlib import Path

sys.path.insert(0, r'refinery')

from refinery.lib.scripts import Block  # noqa: E402
from refinery.lib.scripts.analysis.cycles import CycleModel  # noqa: E402
from refinery.lib.scripts.ps1.analysis import blocks as B  # noqa: E402
from refinery.lib.scripts.ps1.analysis import dispatch as D  # noqa: E402
from refinery.lib.scripts.ps1.analysis.cfg import build_control_flow_model  # noqa: E402
from refinery.lib.scripts.ps1.analysis.dataflow import (  # noqa: E402
    Ps1ObservedWrite,
    _scopes_of,
    build_variable_flow,
)
from refinery.lib.scripts.ps1.analysis.dominance import build_dominance  # noqa: E402
from refinery.lib.scripts.ps1.analysis.handlers import Ps1TrapDisposition  # noqa: E402
from refinery.lib.scripts.ps1.analysis.model import build_semantic_model  # noqa: E402
from refinery.lib.scripts.ps1.analysis.world import measure_world  # noqa: E402
from refinery.lib.scripts.ps1.ast import STATEMENT_LIST_EXPRESSIONS  # noqa: E402
from refinery.lib.scripts.ps1.model import (  # noqa: E402
    Ps1CatchClause,
    Ps1Code,
    Ps1CommandInvocation,
    Ps1Script,
    Ps1ScriptBlock,
    Ps1TrapStatement,
    Ps1TryCatchFinally,
    Ps1Variable,
)
from refinery.lib.scripts.ps1.parser import Ps1Parser  # noqa: E402

HERE = Path(__file__).resolve().parents[1]
TESTS = Path(r'test\lib\scripts\ps1')

TEST_FILES = [
    TESTS / 'analysis' / 'test_blocks.py',
    TESTS / 'analysis' / 'test_dataflow.py',
    TESTS / 'test_dispatch.py',
]

OWN = [
    ". { $x = 'b' }",
    "& { $x = 'b' }",
    "$x = 1; . { . { $y = 2; & { $z = 3 } } }",
    "1..3 | % { $x = $_ } { $y } { $z }",
    "1..3 | ForEach-Object -Begin { $a = 1 } -Process { $b = $_ } -End { $c = 3 }",
    "1..3 | ForEach-Object -MemberName ToString { $x = 1 }",
    "1..3 | ForEach-Object -InputObject 5 { $x = 1 }",
    "1..3 | ForEach-Object -Verbose { $x = 1 }",
    "1..3 | ForEach-Object -Pro { $x = 1 }",
    "1..3 | Where-Object -FilterScript { $_ -gt 1 }",
    "1..3 | where { $x = 1 }",
    "1..3 | foreach { $x = 1 }",
    "1..3 | Microsoft.PowerShell.Core\\ForEach-Object { $x = 1 }",
    "icm -NoNewScope -ScriptBlock { $x = 1 }",
    "Invoke-Command -ScriptBlock { $x = 1 } -NoNewScope",
    "Invoke-Command -ScriptBlock $b",
    "Invoke-Command -ScriptBlock { 1 } -ScriptBlock { 2 }",
    "Microsoft.PowerShell.Core\\Invoke-Command -ScriptBlock { $x = 1 }",
    "1 | Invoke-Command -ScriptBlock { $x = 1 }",
    "Invoke-Command -ArgumentList 1 -ScriptBlock { $x = $args[0] }",
    "Invoke-Command { $x = 1 }",
    "function f { param($a) $x = $a }; f 1; . { $MyInvocation; $PSScriptRoot }",
    ". { $args; $input }; & { $local:x = 1; $private:y }",
    ". { 'a' -match 'b' }; & { switch -regex ('a') { 'a' { 1 } } }",
    "& { data d { 'x' } }; . { data { 'y' } }",
    "& { Set-Variable -Name x -Value 1 -Scope 1 }",
    "& { Set-Variable $n 1 }; . { New-Variable $m }",
    "& { Import-Module foo }; & { Set-StrictMode -Version 2 }; & { New-PSDrive x }",
    "& { iex $c }; & { . $b }; & { & $c }; & { foo }",
    "& { 1 | % $b }; & { 1 | % { 2 } }; & { 1 | % ToString }",
    "& { return 1 }; & { trap { continue }; 1 }; & { function g {} }",
    "& { class C {} }; & { enum E { A } }",
    "& { $script:x = 1; $global:y = 2; $env:z = 3 }",
    "& { sv x 1 }; & { foo x 1 }; & { bar 1 }",
    "& { [ref]$r = 1; $a, $b = 1, 2; $c++; foreach ($d in 1) {} }",
    "& { $ExecutionContext.SessionState.PSVariable.Set('x', 1) }",
    "& { Get-Variable -Name x }; & { Get-Process -OutVariable p }",
    "$x = 'a'; $b = { $x = 'b' }; & $b; Write-Host $x",
    "$x = 'a'; Set-Variable $n 'v'; Write-Host $x",
    "Write-Host $x; Set-Variable $n 'v'; $x = 1; Write-Host $x",
    "$x = 'a'; . { Set-Variable $n 'v' }; Write-Host $x",
    "$x = 'a'; $b = { Set-Variable $n 'v' }; Write-Host $x",
    "$x = 1, 2; $y = $x; [Array]::Reverse($x); $y",
    "$x = 1, 2; $y = $x; $y = 3; [Array]::Reverse($x); $y",
    "$x = 1, 2; $y = [array]$x; [Array]::Reverse($x); $y",
    "$x = 1, 2; $y = $x; . { $y = 9 }; [Array]::Reverse($x); $y",
    "$private:x = 'a'; & { $x }",
    "$x = 'a'; $global:x = 'b'; $x",
    "$x = 'a'; $global:x",
    "Set-Variable x 'a' -Option ReadOnly; $x = 'b'; $x",
    "Set-Variable x 'a' -Option Private; & { $x }",
    "$v = Get-Variable x; $x = 1; $x",
    "$x = 1; $c -and ($x = 2); $x",
    "$x = [char]($x); $x",
    "Write-Host $x ($x = 'new'); $x",
    "while ($c) { $x = $x[0] }",
    "$x = 1; $x += 1; $x++; $x",
    "$OFS = '-'; [string]@(1, 2)",
    "& { $OFS = '-'; [string]@(1, 2) }",
    "iex $c; Write-Host $env:ComSpec",
    "Write-Host $env:ComSpec; iex $c",
    "function f { Write-Host $env:ComSpec }; iex $c",
    "$ExecutionContext.($m); Write-Host $x",
    "Write-Host $x; $ExecutionContext.SessionState.PSVariable.Set($n, 1)",
    "$s = ''; $s = $s + 'a'; $s = $s + 'b'; $s = $s + 'c'; $s",
    "$q = New-Object Net.WebClient; & { $q.DownloadString('x') }",
    "try { $q = New-Object X } catch { $q.Foo }",
    "function f { $script:o = 0, 0; $o }",
    "$_ = 0, 0; switch (,$x) { default { $_[0] = 9 } }",
    "trap { continue }; $x = 1; throw 'e'; $x",
    "trap [IOException] { break }; trap { 'x' }; 1",
    "try { 1 } catch [IOException] { } catch { 'c' } finally { 'f' }",
    "try { try { 1 } finally { 2 } } catch { 3 }",
    "foreach ($i in 1) { try { break } finally { 'f' } }",
    "function f { try { return 1 } finally { 2 } }",
    "& { exit }; try { f } finally { 3 }",
    "if ($( 1; $null = [int]$s )) { Write-Host 'then' }; Write-Host 'after'",
    "if ($c) { $null = [int]$s }; Write-Host 'after'",
    ":l while (1) { & { break l } }",
    "while (1) { trap { break }; continue }",
    "$a = @( 1; 2 ); $b = $( trap { continue }; 3 )",
    "switch ($x) { 1 { break } default { continue } }",
    "do { 1 } while ($x); do { 2 } until ($y); for ($i = 0; $i -lt 1; $i++) { 3 }",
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
    for program, preference in Generator(7).programs(60):
        found.append(dispatch.render(program, preference))
    for program, preference in BodyGenerator(7).programs(60):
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

    def many(self, nodes):
        return sorted(self(n) for n in nodes)


# ---------------------------------------------------------------------------------------- blocks

INVOCATION = B._INVOCATION_VARIABLES
ALIAS_MAPS = [{}, {'foo': 'set-variable', 'bar': None, 'sv': 'write-host'}]


def occurrences(ix, items):
    return [[ix(o.node), o.role.name, o.key] for o in items]


def dump_blocks(text: str, tree) -> list[dict]:
    rows = []
    try:
        world_shadowed = measure_world(tree).world.shadowed_names
    except Exception:
        world_shadowed = frozenset()
    for shadowed in sorted({frozenset(), frozenset(world_shadowed)}, key=len):
        tree = parse(text)
        ix = Index(tree)
        model = B.build_block_model(tree, shadowed)
        row = {'src': text, 'shadowed': sorted(shadowed)}
        try:
            facts = []
            for node in ix.nodes:
                if not isinstance(node, Ps1ScriptBlock):
                    continue
                f = model.facts(node)
                site = model.body_site(node)
                facts.append([
                    ix(node),
                    f.reach.name, f.scope.name, f.iteration.name, ix(f.site),
                    model.may_write_caller_scope(node),
                    occurrences(ix, model.writes_reaching_caller(node)),
                    model.unattributable_writes_reaching_caller(node),
                    None if site is None else [ix(site[0]), site[1]],
                    ix(B.binds_the_pipeline_variable(node, shadowed)),
                ])
            row['blocks'] = facts
            commands = []
            for node in ix.nodes:
                if not isinstance(node, Ps1CommandInvocation):
                    continue
                icm = B.block_invoke_command_runs(node, shadowed)
                commands.append([
                    ix(node),
                    B.names_an_intact_iterating_command(node, shadowed),
                    None if icm is None else [ix(icm[0]), icm[1]],
                ])
            row['commands'] = commands
            row['reads'] = [k for k, node in enumerate(ix.nodes) if B.reads_one_of(node, INVOCATION)]
            alike = []
            for node in ix.nodes:
                if not isinstance(node, Ps1Code):
                    continue
                bits = []
                for aliases in ALIAS_MAPS:
                    for own in (True, False):
                        bits.append(B.runs_alike_in_the_scope_around_it(node, aliases, own))
                alike.append([ix(node), bits])
            row['alike'] = alike
        except RecursionError:
            continue
        except Exception as error:
            row = {'src': text, 'shadowed': sorted(shadowed), 'err': [type(error).__name__, str(error)]}
        rows.append(row)
    return rows


# -------------------------------------------------------------------------------------- dispatch

PREFS = {
    'C': frozenset({D.Ps1Preference.CONTINUE}),
    'CS': frozenset({D.Ps1Preference.CONTINUE, D.Ps1Preference.STOP}),
    'CSI': frozenset({D.Ps1Preference.CONTINUE, D.Ps1Preference.STOP, D.Ps1Preference.SILENT}),
    'CI': frozenset({D.Ps1Preference.CONTINUE, D.Ps1Preference.SILENT}),
}

T = Ps1TrapDisposition
DISPOSITIONS = [T.RESUMES, T.FALLS_THROUGH, T.RETHROWS, T.RESUMES | T.RETHROWS, T.NONE, T.FALLS_THROUGH | T.RETHROWS]

#: (script preferences, called preferences, disposition offset, synthetic sites)
CONFIGS = [
    ('C', 'C', 0, False),
    ('CSI', 'CI', 1, True),
    ('CS', 'CSI', 2, False),
    ('CI', 'C', 3, True),
]


class Sites:
    """
    Synthetic call sites: every script block is a body; a block placed by `classify_block` is run by
    its site, a function body by nobody that can be named (None) when its name is `g`, and by every
    command naming the function otherwise; every command with a computed name is unattributed.
    """

    def __init__(self, tree):
        self.blocks = [n for n in tree.walk_in_order() if isinstance(n, Ps1ScriptBlock)]
        self.commands = [n for n in tree.walk_in_order() if isinstance(n, Ps1CommandInvocation)]

    def bodies(self):
        return list(self.blocks)

    def sites_running(self, body):
        from refinery.lib.scripts.ps1.model import Ps1FunctionDefinition, Ps1StringLiteral
        parent = body.parent
        if isinstance(parent, Ps1FunctionDefinition):
            name = parent.name.lower()
            if name == 'g':
                return None
            return [
                c for c in self.commands
                if isinstance(c.name, Ps1StringLiteral) and c.name.value.lower() == name
            ]
        facts = B.classify_block(body)
        if facts.site is None:
            return []
        return [facts.site]

    def unattributed_sites(self):
        from refinery.lib.scripts.ps1.model import Ps1StringLiteral
        return [c for c in self.commands if not isinstance(c.name, (Ps1StringLiteral, Ps1ScriptBlock))]


def fate_row(ix, fate):
    if fate is None:
        return None
    return [
        ix.many(fate.carried), ix.many(fate.caught), ix.many(fate.swallowed), ix.many(fate.trapped),
        fate.acts, fate.offered_to_traps, fate.ends_run, fate.to_caller.value,
        ix.many(fate.replaces), None if math.isinf(fate.outermost) else fate.outermost,
    ]


def level_row(ix, level):
    if level is None:
        return None
    return [
        level.kind.name, ix(level.owner), None if level.parent is None else ix(level.parent.owner),
        ix(level.holder), None if level.traps is None else [ix(t) for t in level.traps.selectable],
        level.passes_on, level.called, sorted(p.name for p in level.preferences), list(level.guards()),
    ]


def list_owner(node):
    return isinstance(node, (Block, Ps1Code, *STATEMENT_LIST_EXPRESSIONS))


def dump_dispatch(text: str) -> list[dict]:
    rows = []
    for config in CONFIGS:
        pref, called, offset, synthetic = config
        tree = parse(text)
        ix = Index(tree)

        def disposition(trap, ix=ix, offset=offset):
            return DISPOSITIONS[(ix(trap) + offset) % len(DISPOSITIONS)]

        sites = Sites(tree) if synthetic else None
        row = {'src': text, 'config': list(config)}
        try:
            dispatch = D.Ps1Dispatch(PREFS[pref], PREFS[called], disposition, sites)
            members = []
            statements = []
            for k, node in enumerate(ix.nodes):
                member = D.member_of(node)
                members.append(ix(member))
                if member is node:
                    statements.append(node)
            row['members'] = members
            jumps = []
            for node in ix.nodes:
                jumps.append(int(dispatch.may_jump_out_of(node)) | 2 * int(dispatch.lets_out_a_loop_jump(node)))
            row['jumps'] = jumps
            st = []
            for node in statements:
                level = dispatch.level_of(node)
                entry = [ix(node), level_row(ix, level)]
                entry.append([fate_row(ix, dispatch.fate(node, kind)) for kind in D.ERROR_KINDS])
                entry.append(fate_row(ix, dispatch.fate(node, D.EVERY_KIND)))
                entry.append(fate_row(ix, dispatch.fate_under_any_caller(node, D.EVERY_KIND)))
                entry.append(ix.many(dispatch.tail_of(node)))
                if level is not None:
                    entry.append([fate_row(ix, dispatch.disposed(level, node, kind)) for kind in D.ERROR_KINDS])
                else:
                    entry.append(None)
                st.append(entry)
            row['statements'] = st
            owners = []
            for node in ix.nodes:
                if not list_owner(node):
                    continue
                owners.append([
                    ix(node), level_row(ix, dispatch.level(node)), dispatch.lets_past(node),
                    dispatch.traps_run_inside_a_try(node),
                ])
            row['owners'] = owners
            row['tries'] = [
                [ix(node), dispatch.jumps_through(node)] for node in ix.nodes if isinstance(node, Ps1TryCatchFinally)
            ]
            row['traps'] = [
                [ix(node), dispatch.disposition(node).value] for node in ix.nodes if isinstance(node, Ps1TrapStatement)
            ]
            readings = dispatch.readings()
            rr = []
            if len(readings) > 1:
                for reading in readings:
                    rr.append([fate_row(ix, reading.fate(node, D.EVERY_KIND)) for node in statements])
            row['readings'] = [len(readings), rr]
            lifts = []
            for node in ix.nodes:
                if not isinstance(node, Ps1CatchClause):
                    continue
                lift = dispatch.lifted(node)
                if lift is None:
                    lifts.append([ix(node), None])
                    continue
                inner = [n for n in node.body.walk_in_order() if D.member_of(n) is n] if node.body else []
                member = None
                if lift.keeps_the_flag:
                    member = [
                        [lift.member_alike(n, kind) for kind in D.ERROR_KINDS]
                        for n in node.body.body
                    ]
                points = [[ix(n), lift.point_alike(n, D.EVERY_KIND), lift.point_alike(n, D.Ps1ErrorKind.THROWN)] for n in inner]
                lifts.append([ix(node), lift.keeps_the_flag, member, points])
            row['lifts'] = lifts
            removals = []
            for node in ix.nodes:
                if not list_owner(node):
                    continue
                traps = [s for s in getattr(node, 'body', ()) if isinstance(s, Ps1TrapStatement)]
                if not traps:
                    continue
                for removed in ({id(traps[0])}, {id(t) for t in traps}):
                    reading = dispatch.without(dispatch.evaluation, node, removed)
                    removals.append([
                        ix(node), len(removed),
                        [fate_row(ix, reading.fate(s, D.EVERY_KIND)) for s in statements],
                    ])
            row['removals'] = removals
        except RecursionError:
            continue
        except Exception as error:
            row = {'src': text, 'config': list(config), 'err': [type(error).__name__, str(error)]}
        rows.append(row)
    return rows


# ------------------------------------------------------------------------------------------ data

def cfg_row(ix, node):
    if node is None:
        return None
    return ix(node.element) if node.element is not None else -2


def dump_data(text: str, tree) -> list[dict]:
    ix = Index(tree)
    row = {'src': text}
    try:
        semantic = build_semantic_model(tree)
        control = build_control_flow_model(tree)
        blocks = B.build_block_model(tree)
        dominance = build_dominance(control)
        flow = build_variable_flow(semantic, control, dominance, blocks, CycleModel(control, blocks.body_site))
        variables = []
        for node in ix.nodes:
            if not isinstance(node, Ps1Variable):
                continue
            entry = [ix(node)]
            found = flow.reaching_definition(node)
            entry.append(ix(found))
            reaching = flow.writes_reaching(node)
            entry.append(None if reaching is None else [ix(n) for n in reaching])
            entry.append(flow.written_before(node))
            entry.append(flow.foreign_write_before(node))
            entry.append(flow.ambient_value_survives(node))
            entry.append([[ix(g.owner), cfg_row(ix, c)] for g, c in flow.positions_on_the_way_out(node)])
            variables.append(entry)
        row['variables'] = variables
        bindings = []
        for scope in _scopes_of(semantic.root_scope):
            for key, binding in scope.bindings.items():
                bindings.append([ix(scope.node), key, flow.unknowns(binding).value])
        row['bindings'] = bindings
        keys = sorted({*semantic.root_scope.bindings, 'ofs', 'x'})
        observed = []
        for statement in tree.body:
            entry = [ix(statement)]
            for key in keys:
                found = flow.write_observed_at(key, statement)
                entry.append(found.name if isinstance(found, Ps1ObservedWrite) else ix(found))
            entry.append(flow.unattributable_write_may_precede(statement))
            observed.append(entry)
        row['keys'] = keys
        row['observed'] = observed
        graphs = []
        for graph in control.graphs.values():
            graphs.append([ix(graph.owner), [cfg_row(ix, n) for n in flow.unattributable_writes(graph)]])
        graphs.sort(key=lambda g: g[0])
        row['graphs'] = graphs
        row['flags'] = [flow.has_unattributable_writes, flow.deferred_unattributable_writes]
    except RecursionError:
        return []
    except Exception as error:
        row = {'src': text, 'err': [type(error).__name__, str(error)]}
    return [row]


def main() -> None:
    sys.setrecursionlimit(10000)
    wanted = set(sys.argv[1:]) or {'blocks', 'dispatch', 'dispatch_gen', 'data'}
    texts = snippets()
    gen = generated()
    outputs = {}
    for name in wanted:
        outputs[name] = open(HERE / 'core' / F'scripts_ps1_flow_{name}.jsonl', 'w', encoding='utf8', newline='\n')
    counts = dict.fromkeys(wanted, 0)

    def emit(name, rows):
        for row in rows:
            outputs[name].write(json.dumps(row, ensure_ascii=True))
            outputs[name].write('\n')
            counts[name] += 1

    for text in texts:
        tree = parse(text)
        if tree is None:
            continue
        if 'blocks' in wanted:
            emit('blocks', dump_blocks(text, tree))
        if 'dispatch' in wanted:
            emit('dispatch', dump_dispatch(text))
        if 'data' in wanted:
            emit('data', dump_data(text, parse(text)))
    for text in gen:
        if parse(text) is None:
            continue
        if 'dispatch_gen' in wanted:
            emit('dispatch_gen', dump_dispatch(text))
        if 'data' in wanted:
            emit('data', dump_data(text, parse(text)))
    for out in outputs.values():
        out.close()
    print(counts)


if __name__ == '__main__':
    main()
