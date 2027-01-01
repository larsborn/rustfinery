"""
Generates differential test vectors for the PowerShell analysis layers `effects`, `objects` and
`cache` (`refinery.lib.scripts.ps1.analysis.*`), which `tests/scripts_ps1_effects.rs` compares
against the Rust port in `src/scripts/ps1/analysis`.

Snippets: every string constant of `test_effects.py`, `test_objects.py`, `test_cache.py`,
`test_errorstate.py`, `test_raising.py` and `test_faults.py`, multi-line ones also after
`cleandoc`, and a list of our own. A node is named by its index in `walk_in_order` of the parsed
root. A query that raises in the reference is recorded as the string `'X'`.

Files written into `conformance/core`:

- `scripts_ps1_effects_pure.jsonl`: the context-free effect layer per node under a closed and an
  open leaf world (`is_side_effect_free`, `statement_effect`, `may_be_dropped`, `body_is_inert`,
  the redirection predicates, `may_write_what_it_is_handed`, `emptying_unhooks_a_handler`,
  `output_path`, `output_sink`, `unconsumed_statement`) and the contribution of the script.
- `scripts_ps1_effects_cache.jsonl`: the slots of `Ps1ModelCache` that are answers rather than
  models, under the default options and under `trust_eval`, `Ps1OutputFlow.resolved` per node, and
  the purity and contribution read under the cache's `world_reach`.
- `scripts_ps1_effects_verdicts.jsonl`: the removal veto (`fault_is_observed`,
  `deletion_is_observable`) per statement, and the handler verdicts.
- `scripts_ps1_effects_objects.jsonl`: the object flow per variable occurrence.
- `scripts_ps1_effects_reads.jsonl`: `_reflection_read_is_pure` and
  `reflection_read_cannot_throw` over a table of types and members.

usage: scripts_ps1_effects_vectors.py [pure|cache|verdicts|objects|reads ...]
"""
from __future__ import annotations

import ast
import json
import sys

from inspect import cleandoc
from pathlib import Path

sys.path.insert(0, r'refinery')

from refinery.lib.scripts import Statement  # noqa: E402
from refinery.lib.scripts.ps1 import data  # noqa: E402
from refinery.lib.scripts.ps1.analysis import effects as E  # noqa: E402
from refinery.lib.scripts.ps1.analysis.cache import Ps1ModelCache  # noqa: E402
from refinery.lib.scripts.ps1.analysis.model import is_write_occurrence  # noqa: E402
from refinery.lib.scripts.ps1.analysis.world import Ps1TypeWorld  # noqa: E402
from refinery.lib.scripts.ps1.analysis.worldflow import Ps1WorldReach  # noqa: E402
from refinery.lib.scripts.ps1.ast import get_body, stored_value  # noqa: E402
from refinery.lib.scripts.ps1.model import (  # noqa: E402
    Ps1CatchClause,
    Ps1InvokeMember,
    Ps1Script,
    Ps1TrapStatement,
    Ps1Variable,
)
from refinery.lib.scripts.ps1.options import Ps1DeobfuscationOptions  # noqa: E402
from refinery.lib.scripts.ps1.parser import Ps1Parser  # noqa: E402

HERE = Path(__file__).resolve().parents[1]
TESTS = Path(r'test\lib\scripts\ps1')

TEST_FILES = [
    TESTS / 'analysis' / 'test_effects.py',
    TESTS / 'analysis' / 'test_objects.py',
    TESTS / 'analysis' / 'test_cache.py',
    TESTS / 'analysis' / 'test_errorstate.py',
    TESTS / 'analysis' / 'test_raising.py',
    TESTS / 'analysis' / 'test_faults.py',
]

OWN = [
    # purity
    "'a' + 'b'; [Math]::Abs(-3); [Convert]::ToBase64String($b); $s.Substring(0, 2); Get-Date",
    "New-Object System.Text.StringBuilder; New-Object System.Net.WebClient; New-Object -TypeName Text.StringBuilder",
    "Start-Process notepad; Remove-Item x; [System.IO.File]::WriteAllText('a', 'b'); $x++; $s.Invoke()",
    "1..3 | ForEach-Object { $_ }; 1..3 | ForEach-Object { $Null = $_ }; 1..3 | Where-Object { [Void]$_ }",
    "1..3 | ForEach-Object { $x = $_ }; 1..3 | % { Write-Host $_ }; 1..3 | ForEach-Object Kill",
    "1..3 | ForEach-Object { [Void]$_ } -MemberName Delete; 1..3 | ForEach-Object { [Void]$_ } -End $sb",
    "Get-Process | Where-Object { begin { Start-Process notepad } process { $_ } }; 1..3 | ForEach-Object { param($p) [Void]$_ }",
    "$x.$(Start-Process notepad); [IO.Path]::$m(); [IO.Path]::'GetTempFileName'(); [IO.Path]::GetTempFileName()",
    "[Diagnostics.Process]::GetCurrentProcess().ProcessName; (Get-Date).Ticks; [Environment]::UserName; [Math]::PI",
    "(Get-Process).Path; [Diagnostics.Process]::GetCurrentProcess().ExitCode; ([ipaddress]'::1').Address; $Host.UI",
    "[Loader]'payload'; [Some.Unknown.Type]$x; [Int]'42'; [Void]1; [String]42; [Char[]]$s; [ordered]@{ a = 1 }",
    "(Get-Date).'Ticks'; (Get-Process).'Path'; (Get-Date).$($x); $input; $script:input; [Void]$input",
    "[Array]::Reverse('ab'.ToCharArray()); [Array]::Reverse($buffer); [Array]::Reverse($x -as [array]); [Array]::Reverse($x * 1)",
    "[Array]::Copy($live, $scratch, 3); [Array]::Copy($scratch, $live, 3); [Array]::Clear($a, 0, 1); [Array]::Sort($k, $v)",
    "[Int]::TryParse($s, [ref]$n); [Int]::TryParse($s, ([ref]$n)); [Int]::TryParse('1', [ref]1); [Int]::TryParse($s, $n)",
    "[Array]::BinarySearch($a, 1, $comparer); [Array]::BinarySearch($a, 1, $null); [Array]::IndexOf($a, 1)",
    "[Math]::Max($a, $b); [Math]::Max(1); [Math]::Round(1.5, 2, 3, 4, 5); [Convert]::ToInt32('1', 16)",
    "Get-Date -OutVariable d; Get-Date -OutVar d; Get-Date -ov d; Get-Random -SetSeed 5; Get-Date @options",
    "Out-String -InputObject (Start-Process x); Get-Date > out.txt; Get-Date 2>&1; Get-Date > $null; Get-Date 1>&2",
    "$a -match 'x'; $a -cnotmatch 'y'; $a -like 'z'; $a -replace 'a', 'b'; $a + $b; -not $a; -$a; !$a",
    "@(1, 2); @(Get-Date); @(); @{ (Start-Process x) = 1 }; @{ a = (Start-Process x) }; 1..(Start-Process x)",
    "\"$(Start-Process x)\"; \"$x and $y\"; @\"\n$x\n\"@; @'\nx\n'@; 'a', 'b', (Get-Date)",
    "$x[0]; $x[(Start-Process y)]; $x.Length; $x.Count; 'abc'.Length; 'abc'.Foo; (1).Bar; [Int]::MaxValue",
    "Get-Random; Get-Random -Maximum 10; Get-Random -SetSeed 7; Get-Random",
    "$PSDefaultParameterValues['*:Verbose'] = $true; Get-Random",
    "Get-Date | Out-Null; Get-Date | Out-Null -InputObject (Start-Process x); Start-Process x | Out-Null",
    "1..3 | ForEach-Object { [Void]$_ } | Out-Null; 1..3 | Where-Object { $_ } | Out-Null; Get-Date | Sort-Object",
    "$Null = Get-Date; $Null = Start-Process x; [Void](Get-Date); [Void](Start-Process x); $Null = 1",
    "[Array]::Reverse($a); [Console]::WriteLine('x'); [Array]::Empty[int](); [String]::Join(',', $a)",
    "function Get-Date { 1 }; Get-Date; Set-Alias Out-Null Write-Host; 1 | Out-Null",
    "iex $c; [Math]::Abs(1); (Get-Date).Ticks; 'x'.Length",
    "Add-Type -TypeDefinition $c; [Math]::Abs(1); [Int]'1'",
    # output paths
    "if ($x) { 1 }; function f { if ($x) { 1 } }; &{ if ($x) { 1 } }; $r = &{ 1 }; f > out.txt",
    "function f { 'junk'; Write-Host 'go' }; f; $r = f; f | Out-Null; @(f); $(f); [Void](f)",
    "function a { 'x'; b }; function b { a }",
    "function a { 'x'; b }; function b { a }; $r = b; a",
    "function c { 'x' }; function d { 'y' }; d",
    "trap { 1; continue }; try { 2 } catch { 3 } finally { 4 }; switch ($x) { 1 { 5 } default { 6 } }",
    "data { 'x' }; $sb = { 1 }; & $sb; . { 2 }; & { 3 } | Write-Host; & { 4 } 2>&1; & { 5 } > x",
    "class C { [int] M() { return 1 } }; function f { return 1 }; filter g { $_ }; f; g",
    "foreach ($i in 1..3) { $i }; while ($x) { $x }; do { 1 } until ($x); for ($i = 0; $i -lt 3; $i++) { $i }",
    "Get-Content < x; Write-Output (1); return 5",
    # contributions
    "function f { 1 }; $x = 1; $y = { Start-Process x }; [Void]1; $Null = 2",
    "function f { 1 }; $x = (Start-Process y)",
    "$Config.Path = 'x'; $a[0] = 1; $Config.Count++; $x++; ($y)++",
    "trap { Start-Process y; continue }\n[int]'abc'\n'a'",
    "exit; return; return 1; throw 'x'; break; continue",
    "& { return 1 }; . { exit }; & { Start-Process x }; & { 'x' } 'arg'",
    "param($a = (Start-Process x)) 1",
    "param($a = 1) $x = 2",
    "using namespace System; enum E { A }; class K { }",
    "begin { 1 } process { Start-Process x } end { }",
    "if ((Start-Process x)) { }; while ($x) { Write-Host 1 }; switch -file x { default { 1 } }",
    "try { Start-Process x } catch { Start-Process y } finally { 'z' }",
    # inert bodies
    "function f { }; function g { [Void]1 }; function h { param($x = (Start-Process n)) }; function i { param($x) }",
    "function j { param([int] $x = 'abc') }; function k { param([int] $x = '42') }; function l { [CmdletBinding()] param() }",
    "function m { param([Parameter(Mandatory)] $x) }; function n { begin { } }; function o { $Null = 1; '' | Out-Null }",
    # handlers and the veto
    "try { [int]'abc' } catch { Write-Host 1 }; try { 42 } catch { Start-Process calc }; try { } catch { }",
    "try { $r = @(1, [Int]'abc')[0] } catch { Write-Host payload }",
    "trap { continue }; [int]'abc'; Write-Host 1",
    "trap { Write-Host 1; break }; [int]'x'; $y = 2; Write-Host $y",
    "trap { continue }; $x = [int]'abc'; $y = $x; Write-Host $y",
    "try { throw 'x' } catch { Write-Host $_ }; $Error[0]",
    "[int]'x'; $Error.Count",
    "function f { [int]'x' }; f; Write-Host 1",
    "try { 1/0 } catch [DivideByZeroException] { Write-Host 1 }",
    "try { [int]'abc'; Write-Host after } catch { }",
    "$ErrorActionPreference = 'Stop'; [int]'x'; Write-Host 1",
    "function f { [int]'a'; 'b' }; try { throw 1 } catch { f }",
    "trap { continue }; try { throw 1 } catch { [int]'a'; Write-Host 2 }",
    "function g { try { throw 1 } catch { [int]'a'; Write-Host 2 } }; g",
    "$ErrorActionPreference = 'Stop'; try { throw 1 } catch { [int]'a' }",
    "try { throw 1 } catch { & { [int]'a'; 2 } }",
    "try { [int]'a' } catch [Management.Automation.RuntimeException] { 1 } catch { 2 }",
    "try { try { throw 1 } catch { Write-Host 1 } } finally { 3 }; $x = [int]$y; $z = [int]'q'",
    "f; function f { 1 }; f",
    "if ($x) { function h { 1 } }; h",
    "function k { k }; k; function m { n }; function n { m }; m",
    # objects
    "$x = 1, 2, 3; $y = $x; $y[0] = 9; Write-Output $x[0]",
    "$x = 1, 2, 3; function f { ,$x }; $y = f; $y[0] = 9; $x[0]",
    "$x = 1, 2, 3; [Array]::Reverse($x); $x",
    "$x = 1, 2, 3; $y = [Array]::Reverse(($x = 1, 2, 3)); $x",
    "$h = @{}; $h['a'] = 1; $g = $h; $g.b = 2; $h",
    "$s = 'abc'; $t = $s; $t += 'd'; $s",
    "$x = 1, 2, 3; $y = $x; iex $c; $x",
    "$x = [byte[]](1, 2); $y = $x; $y[0] = 3; $x",
    "$x = @(1, 2); foreach ($e in $x) { $e }; $q = $x[0]; $x",
    "$x = 1, 2, 3; 1..2 | ForEach-Object { $x[0] = $_ }; $x",
    "$x = New-Object System.Collections.ArrayList; $x.Add(1); $y = $x; $y.Clear(); $x",
    "$a = 1, 2; $b = $a; $c = $b; $c[0] = 0; $a",
    "if ($p) { $x = 1, 2 } else { $x = 3, 4 }; $y = $x; $y[0] = 5; $x",
    "$x = [ref]$v; $v = 1, 2; $x.Value[0] = 3; $v",
    "$x = 1, 2; $y = $x -as [array]; $y[0] = 3; $x",
    "$x = [Text.Encoding]::UTF8; $y = $x; $x",
    "$x = [string]; $y = $x; $x",
    "$z = 0, 0; $z[0] = 7; $x = 1, 2, 3; $y = & { ,$x }",
    "function f { $z[0] = 7 }; $x = 1, 2, 3; Write-Output $x",
    "$x = 1, 2, 3; $y = & { ,$x }; $y[0] = 9",
]

READ_TYPES = [
    'int', 'string', 'datetime', 'timespan', 'guid', 'version', 'double', 'decimal', 'byte',
    'diagnostics.process', 'environment', 'math', 'text.encoding', 'threading.thread',
    'threading.tasks.task', 'ipaddress', 'object', 'hashtable', 'int[]', 'string[]',
    'collections.arraylist', 'microsoft.powershell.commands.genericmeasureinfo',
    'system.io.fileinfo', 'collections.generic.list[int]', 'no.such.type',
]
READ_MEMBERS = [
    'Length', 'Count', 'Rank', 'Ticks', 'ProcessName', 'ExitCode', 'Path', 'UserName', 'PI', 'E',
    'MaxValue', 'Empty', 'UTF8', 'CurrentThread', 'ManagedThreadId', 'Status', 'Address',
    'ScopeId', 'Frobnicate', 'PSObject', 'pstypenames', 'Keys', 'Name', 'Major', 'Days',
    'MachineName', 'Id', 'Result',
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


CLOSED = Ps1WorldReach(Ps1TypeWorld(True, frozenset()))
OPEN = Ps1WorldReach(Ps1TypeWorld(False, frozenset()))

EFFECT = {E.StatementEffect.EFFECT: 'E', E.StatementEffect.OUTPUT: 'O', E.StatementEffect.DISCARD: 'D'}
SINK = {E.OutputSink.HOST: 'H', E.OutputSink.CALLER: 'C', E.OutputSink.CAPTURED: 'P', None: '-'}


def flag(compute) -> str:
    try:
        return '1' if compute() else '0'
    except Exception:
        return 'X'


def guarded(compute):
    try:
        return compute()
    except Exception:
        return 'X'


def effect(stmt, world) -> str:
    try:
        return EFFECT[E.statement_effect(stmt, world)]
    except Exception:
        return 'X'


def is_expression(node) -> bool:
    from refinery.lib.scripts import Expression
    return isinstance(node, Expression)


def script_row(tree, world) -> list:
    def compute():
        top = [E.contribution(statement, world).value for statement in (get_body(tree) or ())]
        return [E.script_contribution(tree, world).value, E.runs_something(tree, world), E.is_a_library(tree, world), top]
    return guarded(compute)


def dump_pure(text: str, tree) -> dict:
    ix = Index(tree)
    nodes = []
    for node in ix.nodes:
        flags = ''.join((
            flag(lambda: E.is_side_effect_free(node, CLOSED)),
            flag(lambda: E.is_side_effect_free(node, OPEN)),
            effect(node, CLOSED),
            effect(node, OPEN),
            flag(lambda: E.may_be_dropped(node, CLOSED)) if is_expression(node) else '-',
            flag(lambda: E.body_is_inert(node, CLOSED)),
            flag(lambda: E.body_is_inert(node, OPEN)),
            flag(lambda: E.takes_output_away(node)),
            flag(lambda: E.opens_a_redirection_target(node)),
            flag(lambda: E.may_write_what_it_is_handed(node)) if isinstance(node, Ps1InvokeMember) else '-',
            flag(lambda: E.emptying_unhooks_a_handler(node)),
            guarded(lambda: SINK[E.output_sink(node)]),
        ))
        path = guarded(lambda: E.output_path(node))
        if path == 'X':
            path_row = 'X'
        else:
            path_row = [SINK[path.sink], ix(path.function), path.guarded]
        unconsumed = guarded(lambda: ix(E.unconsumed_statement(node)))
        nodes.append([flags, path_row, unconsumed])
    return {
        'src': text,
        'nodes': nodes,
        'closed': script_row(tree, CLOSED),
        'open': script_row(tree, OPEN),
    }


def name_set(names) -> list:
    return [names.every_name, sorted(names.names)]


def slots_row(ix, cache) -> dict:
    def world():
        w = cache.closed_world
        return [w.type_system_closed, w.command_table_closed, w.closed_but_for_alias_bindings,
                w.closed_for_the_whole_run, sorted(w.shadowed_names)]
    return {
        'world': guarded(world),
        'ubd': guarded(lambda: sorted(cache.used_before_defined)),
        'cad': guarded(lambda: sorted(ix(n) for n in ix.nodes if id(n) in cache.calls_after_a_definition)),
        'unseen': guarded(lambda: name_set(cache.names_may_be_read_unseen)),
        'caller': guarded(lambda: cache.caller_reads_the_script_scope),
        'removed': guarded(lambda: name_set(cache.names_may_be_removed)),
        'constrained': guarded(lambda: name_set(cache.names_may_be_constrained)),
        'defined': guarded(lambda: sorted(cache.call_graph.defined_names)),
        'readable': guarded(lambda: cache.call_graph.is_readable),
    }


def dump_cache(text: str) -> dict:
    tree = parse(text)
    ix = Index(tree)
    cache = Ps1ModelCache(tree)
    row = {'src': text, 'slots': slots_row(ix, cache)}
    trusting_tree = parse(text)
    trusting = Ps1ModelCache(trusting_tree, Ps1DeobfuscationOptions(trust_eval=True))
    row['trusting'] = slots_row(Index(trusting_tree), trusting)
    flow = guarded(lambda: cache.output_flow)
    world = guarded(lambda: cache.world_reach)
    nodes = []
    for node in ix.nodes:
        resolved = 'X' if flow == 'X' else guarded(lambda: SINK[flow.resolved(E.output_path(node))])
        if world == 'X':
            nodes.append([resolved, 'X'])
            continue
        flags = ''.join((
            flag(lambda: E.is_side_effect_free(node, world)),
            effect(node, world),
            flag(lambda: E.body_is_inert(node, world)),
        ))
        nodes.append([resolved, flags])
    row['nodes'] = nodes
    row['script'] = 'X' if world == 'X' else script_row(tree, world)
    return row


def is_placed_statement(node) -> bool:
    return isinstance(node, Statement) and not isinstance(node, Ps1Script)


def dump_verdicts(text: str) -> dict:
    tree = parse(text)
    ix = Index(tree)
    cache = Ps1ModelCache(tree)
    handlers = guarded(lambda: cache.handlers)
    error_state = guarded(lambda: cache.error_state)
    raises = {flag_: guarded(lambda: cache.raises(flag_)) for flag_ in (True, False)}
    statements = []
    for node in ix.nodes:
        if not is_placed_statement(node):
            continue
        row = [ix(node)]
        for under in (True, False):
            model = raises[under]
            row.append('X' if model == 'X' else flag(lambda: E.fault_is_observed(node, model)))
            row.append('X' if model == 'X' or error_state == 'X' else flag(
                lambda: E.deletion_is_observable(node, model, error_state)))
        if handlers == 'X':
            row.extend(['X', 'X'])
        else:
            row.append(flag(lambda: handlers.raises_past(node)))
            row.append(flag(lambda: handlers.raises_out_of_the_body(node)))
        statements.append(row)
    handled = []
    if handlers != 'X':
        for node in ix.nodes:
            facts = []
            certain = guarded(lambda: ix(handlers.certain_handler(node)))
            if certain is not None:
                facts.append(['certain', certain])
            if isinstance(node, Ps1CatchClause):
                facts.append(['lifts', flag(lambda: handlers.lifts_unchanged(node))])
            if isinstance(node, Ps1Variable) and is_write_occurrence(node):
                facts.append(['fails', flag(lambda: handlers.fails_and_carries_on(node))])
            if facts:
                handled.append([ix(node), facts])
    traps = []
    if handlers != 'X':
        found = [node for node in ix.nodes if isinstance(node, Ps1TrapStatement)]
        for trap in found:
            row = [ix(trap)]
            for under in (True, False):
                model = raises[under]
                row.append('X' if model == 'X' else flag(
                    lambda: handlers.faults.removing_traps_is_observed([trap], model, handlers.skips)))
            traps.append(row)
        if found:
            traps.append(guarded(lambda: sorted(
                ix(t) for t in handlers.faults.removable_traps(found, raises[True], handlers.skips))))
    return {
        'src': text,
        'statements': statements,
        'handled': 'X' if handlers == 'X' else handled,
        'traps': 'X' if handlers == 'X' else traps,
    }


def dump_objects(text: str) -> dict:
    tree = parse(text)
    ix = Index(tree)
    cache = Ps1ModelCache(tree)
    objects = guarded(lambda: cache.object_flow)
    if objects == 'X':
        return {'src': text, 'objects': 'X'}

    def allocations(found):
        if found is None:
            return None
        return sorted(ix(n) for n in found)

    reads = []
    for node in ix.nodes:
        if not isinstance(node, Ps1Variable):
            continue
        row = [ix(node)]
        row.append(guarded(lambda: objects.handoff(node).name))
        row.append(guarded(lambda: allocations(objects.allocations_at(node))))
        row.append(flag(lambda: objects.change_may_follow(node)))
        writes = guarded(lambda: objects.variables.writes_reaching(node))
        pairs = []
        if writes not in (None, 'X'):
            for write in writes:
                pair = [ix(write), guarded(lambda: objects.unseen_change(write, node).name)]
                stored = stored_value(write) if isinstance(write, Ps1Variable) else None
                if stored is not None and stored.value is not None:
                    value = stored.value
                    pair.append(flag(lambda: objects.still_holds(write, node, value)))
                    pair.append(flag(lambda: objects.a_copy_may_stand_for(node, value)))
                pairs.append(pair)
        row.append('X' if writes == 'X' else None if writes is None else pairs)
        reads.append(row)
    changes = []
    every = guarded(lambda: objects._every_change())
    if every != 'X':
        for change in every:
            changes.append([ix(change), guarded(lambda: allocations(objects.changes_of(change)))])
    return {
        'src': text,
        'unreadable': guarded(lambda: [ix(n) for n in objects.unreadable_code]),
        'reads': reads,
        'changes': 'X' if every == 'X' else changes,
    }


def dump_reads() -> list[dict]:
    rows = []
    for spelled in READ_TYPES:
        resolved = data.resolve_type(spelled)
        if resolved is None:
            continue
        rows.append({
            'type': spelled,
            'pure': ''.join(flag(lambda: E._reflection_read_is_pure(resolved, m)) for m in READ_MEMBERS),
            'cannot': ''.join(flag(lambda: E.reflection_read_cannot_throw(resolved, m)) for m in READ_MEMBERS),
        })
    return rows


def main() -> None:
    sys.setrecursionlimit(10000)
    wanted = set(sys.argv[1:]) or {'pure', 'cache', 'verdicts', 'objects', 'reads'}
    texts = snippets()
    outputs = {}
    for name in wanted:
        outputs[name] = open(HERE / 'core' / F'scripts_ps1_effects_{name}.jsonl', 'w', encoding='utf8', newline='\n')
    counts = dict.fromkeys(wanted, 0)

    def emit(name, rows):
        for row in rows:
            outputs[name].write(json.dumps(row, ensure_ascii=True))
            outputs[name].write('\n')
            counts[name] += 1

    if 'reads' in wanted:
        emit('reads', dump_reads())
    for text in texts:
        tree = parse(text)
        if tree is None:
            continue
        if 'pure' in wanted:
            emit('pure', [dump_pure(text, tree)])
        if 'cache' in wanted:
            emit('cache', [dump_cache(text)])
        if 'verdicts' in wanted:
            emit('verdicts', [dump_verdicts(text)])
        if 'objects' in wanted:
            emit('objects', [dump_objects(text)])
    for out in outputs.values():
        out.close()
    for name, count in sorted(counts.items()):
        print(F'{name}: {count} rows')


if __name__ == '__main__':
    main()
