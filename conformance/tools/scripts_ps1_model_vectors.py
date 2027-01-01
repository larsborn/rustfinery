"""
Generates differential test vectors for the PowerShell semantic model and the analyses beside it
(`refinery.lib.scripts.ps1.analysis.{model,identity,arguments,handlers}`), which
`tests/scripts_ps1_model.rs` compares against the Rust port in `src/scripts/ps1/analysis`.

Snippets: every string constant (after `inspect.cleandoc`) of the test modules under
`test/lib/scripts/ps1/analysis` and `test/lib/scripts/ps1/deobfuscation`, plus the hand-written
ones below. A node is named by its index in `walk_in_order` of the parsed script.

Files written (each row is one JSON object):

- `scripts_ps1_model.jsonl`: per snippet, the scopes, bindings and occurrences, every predicate
  of `model.py` per variable, and the whole-script queries.
- `scripts_ps1_model_identity.jsonl`: per snippet, `object_sources` / `passage_out_of` per node,
  and the error handler predicates of `handlers.py`.
- `scripts_ps1_model_flow.jsonl`: per snippet, `Ps1DefiniteAssignment.assigned_before` per variable
  (with a fixed `completes` callback) and `build_dominance` over the statements of short snippets.
- `scripts_ps1_model_static.jsonl`: `written_slots`, `describes`, `keeps_nothing` over a grid,
  `names_every_error`, `settled`, `carries_on`.

usage: scripts_ps1_model_vectors.py [output-directory]
"""
from __future__ import annotations

import ast
import inspect
import json
import sys

from pathlib import Path

from refinery.lib.scripts.ps1 import data
from refinery.lib.scripts import Statement
from refinery.lib.scripts.ps1.analysis import arguments, assignment, dominance, handlers, identity, model
from refinery.lib.scripts.ps1.analysis.cfg import build_control_flow_model
from refinery.lib.scripts.ps1.model import (
    Ps1AssignmentExpression,
    Ps1CatchClause,
    Ps1CommandInvocation,
    Ps1InvokeMember,
    Ps1TrapStatement,
    Ps1TryCatchFinally,
    Ps1Variable,
)
from refinery.lib.scripts.ps1.parser import Ps1Parser

OWN_SNIPPETS = [
    '$x = 1; [ref]$x',
    '$i = 0; [int]::TryParse("42", [ref]$script:i); $i',
    '$i = 0; function f { [int]::TryParse("42", [ref]$global:i) }; f; $i',
    'function f { [int]::TryParse("42", [ref]$env:i) }',
    '$x = 1, 2, 3; $x[0] = 9; $x',
    '$x = 1, 2, 3; $x[0][1] = 9; $x',
    '$x = 1, 2, 3; ($x * 1)[0] = 9; $x',
    '$x = 1, 2, 3; $x[0]++; $x',
    '$x = @{}; $x.k = 9; $x.k',
    '$x = 1, 2, 3; [Array]::Reverse($x); $x',
    '$x = 1, 2, 3; [Array]::Reverse(($x)); $x',
    '$x = 1, 2, 3; [Array]::Reverse([array]$x); $x',
    '$x = 1, 2, 3; [Array]::Reverse([int[]]$x); $x',
    '$p = (1, 2), 3; [Array]::Reverse($p[0]); $p',
    '$m = "Reverse"; $x = 1, 2, 3; [Array]::$m($x); $x[0]',
    '$x = 1, 2, 3; $y = $x; [Array]::Reverse($x); $y',
    '$x = 1, 2, 3; $y = $x; $z = $y; $z[0] = 9; $x',
    '$x = 1, 2, 3; $y = [array]$x; $y[0] = 9; $x',
    '$x = 1, 2, 3; $y = @([object[]]$x); $y[0] = 9; $x',
    '$x = 1, 2, 3; $y = $($x); $y[0] = 9; $x',
    '[string]$y = 0; $x = 1, 2, 3; $y = $x; [Array]::Reverse($x); $y',
    '[array]$x = 1, 2, 3; $y = $x; [Array]::Reverse($x); $y',
    '$x = 1, 2, 3; $b, $c = $x; $b[0] = 1',
    '$x = 1, 2, 3; $b, $c = $x, 5; $b[0] = 1',
    '$x = 1, 2, 3; $env:q = $x; [Array]::Reverse($x)',
    '$x = 1, 2, 3; $y = $x; $y = 9, 9, 9; [Array]::Reverse($x); $y',
    '$a = $b = $c = 1, 2; [Array]::Reverse($c); $a',
    '$x.SetValue(9, 0); $x.CopyTo($y, 0); [Array]::Copy($src, $x, 3)',
    '$x.Substring(1, 2); [Text.Encoding]::UTF8.GetBytes($s)',
    '$sb = New-Object Text.StringBuilder; $sb.Append("a"); $sb.ToString()',
    '$l = New-Object Collections.ArrayList; $l.Add(1); $l.Reverse(); $l',
    '[Array]::Sort($a, $b); [Array]::Sort($a); [Array]::Clear($a, 0, 1)',
    '[Buffer]::BlockCopy($a, 0, $b, 0, 4); [Convert]::ToBase64CharArray($a, 0, 3, $c, 0)',
    '$x = 1; $using:x; $script:x; $global:x; $local:x; $private:x; $variable:x; $env:x; $function:x',
    'function f { $local:x = 1; $private:y = 2; $variable:z = 3; $script:w = 4; $global:v = 5 }; $x; $y; $z; $w; $v',
    'function f { $y = 1; Write-Host $local:y }',
    '$x = "a"; if (1) { trap { $local:x; continue }; throw "e" }',
    '$x = "a"; trap { $private:x; $variable:x; $x; break }; throw "e"',
    '$x = 1; Invoke-Command { $using:x }',
    'Set-Variable q 5; $q',
    'function f { Set-Variable q 5 -Scope Script }; f; $q',
    'function f { Set-Variable q 5 -Scope Global }; f; $q',
    'function f { Set-Variable q 5 -Scope 1 }; f; $q',
    'Set-Variable $n "v" -Scope Global; $x = 1; $x',
    'function g { Set-Variable $n "v" }; $x = 1; g; $x',
    'Get-Variable; $x = 1',
    '$v = Get-Variable b; $v.Value = 5; $b',
    'Remove-Variable x; $x = 1; $x',
    'Remove-Item env:*; $env:a; $env:b = 1',
    'Remove-Item env:zz; $env:zz; $env:zq',
    'Remove-Item env:*; $env:a; $env:b; $env:c; $env:d',
    'Remove-Item env:a*; $env:ab; $env:b; $env:ac = 1; function f { Get-ChildItem env:a* }',
    'Get-ChildItem env:; $env:path',
    'Get-Process -OutVariable x; $x',
    'Get-Process -OutVariable +x; $x',
    'New-Variable x -Option ReadOnly -Value 1; $x = 2',
    'Set-Variable x "a" -Option ReadOnly; $x = "b"',
    '$ExecutionContext.SessionState.PSVariable.GetValue("k"); $k = 1',
    '$ExecutionContext.SessionState.PSVariable.Set("k", 2); $k',
    'function f { $ExecutionContext.SessionState.PSVariable.Set($n, 2) }; f',
    '[Environment]::SetEnvironmentVariable("q", "1"); $env:q',
    '[Environment]::GetEnvironmentVariable("q"); $env:q = 1',
    'Get-Content Variable:k; $k = 1',
    'function f { param([int]$a, $b = 2) $a + $b }; f 1',
    'class C { [int]$x; [void] M() { $this.x = 1 } }; $x = 1',
    'foreach ($i in 1..3) { $i }; $i',
    'for ($i = 0; $i -lt 3; $i++) { $s += $i }; $s',
    '$x++; ++$y; $z--; --$w',
    '[int]$a = 1; [ValidateRange(1,5)][int]$b = 2; [string][int]$c = 3; [System.String]$d = 4; [string]$d = 5',
    '[Nonexistent.Type]$q = 1; $q',
    '$a, $b = 1, 2; ($c, $d) = 3, 4; $e, [int]$f = 5, 6',
    '$h = @{}; $h["k"] = 1; $h.k.l = 2; (f)[0] = 9; (f).p = 1',
    '$cb = { param($p) $p + $outer }; $outer = 1; & $cb 2',
    '$cb = { $x = 1; { $x; $y = 2 }; $y }; $x; $y',
    '&{ $x = 1 }; . { $y = 2 }; $x; $y',
    'function f { function g { $x } $x = 1; g }; f',
    'filter q { $_ }; 1 | q',
    '$_ = 1; $_[0] = 2; $_.p = 3; [Array]::Reverse($_)',
    '@p = @{a = 1}; f @p; $p',
    '$p = @{a = 1}; f @p; $p',
    '${a b} = 1; ${a b}; ${variable:c:d} = 2',
    'Set-Variable "env:x" 1; $env:x; ${env:x}',
    'try { 1 } catch { }',
    'try { 1 } catch [Exception] { 2 }',
    'try { 1 } catch [RuntimeException] { 2 }',
    'try { 1 } catch [System.Management.Automation.RuntimeException], [IO.IOException] { 2 } finally { 3 }',
    'try { 1 } catch [IO.IOException] { } catch { 3 }',
    'try { 1 } finally { 3 }',
    'trap { continue }; trap [Exception] { break }; trap [IO.IOException] { "x" }; trap { }; 1',
    'trap [IO.IOException] { continue }; trap { break outer }; 1',
    'trap [System.Exception] { continue }; trap { }; trap [Exception] { }',
    'if (1) { trap { continue }; trap { break } }; trap [ArgumentException] { }',
    'function f { trap { continue } trap { break } 1 }',
    '$x = ($y = 1); $z = [void]$x; $w = $x -as [int]; $v = $x * 2; $u = $x * "1"; $t = $null + $x; $s = @() + $x',
    '$x = @($a); $y = @(1, 2); $z = @(@(1)); $w = @([int[]]$a); $v = @($a; $b)',
    'function f { [object[]]$a = 1, 2; @($a) }; function g { param([int[]]$p) @($p) }; @($args)',
    '$x.PSObject; $x.psobject.BaseObject; $x.SyncRoot; $x.$m; [Array]::SyncRoot; $x.Length',
    '[int[]]::new(5); [int]::new(5); [string[]]::new(2)',
    'New-Object int[] 5; New-Object Text.StringBuilder; New-Object IO.MemoryStream (,$b)',
    '$x += 1; $x -= 1; $y = $x; $y += $x; ($a) = $b',
    '$global:x = 1, 2; $y = $global:x; [Array]::Reverse($global:x)',
    '$script:x[0] = 9; [Array]::Reverse($script:x)',
    'function f { $x[0] = 1 }; $x = 1, 2; f',
    '$x = 1; Get-Variable x -ValueOnly; Clear-Variable x; $x',
    '$x = 1; $x; if ($c) { $y = 2 }; $y; $removed = 1; $removed',
    '$a = 1; $b = $a; $c = $q; $c; $d = (Get-Date); $d; $e++; $e; [int]$f = 1; $f; $g = $b; $g',
    'while ($t) { $i = 1 }; $i; do { $j = 1 } while ($t); $j; try { $k = 1 } catch { }; $k',
    'function f { $x = 1; $x }; $x; $local:z = 1; $z; $script:w = 1; $w; $s = 1; @s; ${s}',
    'if ($c) { $y = 1 } else { $y = 2 }; $y; switch ($v) { 1 { $z = 1 } default { $z = 2 } }; $z',
    'foreach ($i in 1..3) { $n = $i }; $n; for ($m = 0; $m -lt 3; $m++) { }; $m; trap { continue }; $p = 1; $p',
]


def collect_snippets() -> list[str]:
    root = Path(r'test\lib\scripts\ps1')
    seen: set[str] = set()
    snippets: list[str] = []

    def add(text: str):
        if text in seen or len(text) > 4000:
            return
        seen.add(text)
        snippets.append(text)

    for snippet in OWN_SNIPPETS:
        add(snippet)
    for folder in ('analysis', 'deobfuscation'):
        for path in sorted((root / folder).glob('test_*.py')):
            tree = ast.parse(path.read_text(encoding='utf8'))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    add(inspect.cleandoc(node.value))
    return snippets


def occurrence_row(index, binding_id, occurrence: model.Occurrence):
    return [
        index.get(id(occurrence.node)),
        occurrence.role.name,
        occurrence.key,
        [
            [index.get(id(link.definition)), binding_id(link.first), binding_id(link.second), link.certain]
            for link in occurrence.shared_through
        ],
    ]


def model_row(source: str) -> dict | None:
    row: dict = {'src': source}
    try:
        script = Ps1Parser(source).parse()
        nodes = list(script.walk_in_order())
        index = {id(node): k for k, node in enumerate(nodes)}
        sm = model.build_semantic_model(script)
        scopes = list(sm.scopes())
        scope_index = {id(scope): k for k, scope in enumerate(scopes)}

        def binding_id(binding):
            if binding is None:
                return None
            return [scope_index.get(id(binding.scope)), binding.name]

        def occ(o):
            return occurrence_row(index, binding_id, o)

        scope_rows = []
        for scope in scopes:
            bindings = []
            for key, binding in scope.bindings.items():
                bindings.append({
                    'key': key,
                    'name': binding.name,
                    'reads': [occ(o) for o in binding.reads],
                    'writes': [occ(o) for o in binding.writes],
                    'rtu': binding.read_through_using,
                    'constraints': sorted('<none>' if c is None else str(c) for c in binding.constraints),
                    'is_read': binding.is_read,
                    'is_dead': binding.is_dead,
                    'uses': [index.get(id(o.node)) for o in binding.uses],
                    'one_object': [binding_id(b) for b in sm.names_for_one_object(binding)],
                })
            scope_rows.append({
                'kind': scope.kind.value,
                'node': index.get(id(scope.node)),
                'parent': None if scope.parent is None else scope_index.get(id(scope.parent)),
                'children': [scope_index.get(id(c)) for c in scope.children],
                'wun': scope.writes_unreadable_names,
                'bindings': bindings,
            })
        if sm._sweeps:
            # The bindings an environment sweep creates come out in hash order (bug semmodel-1 in
            # temp/bugs/scripting-ps1.md), so such a row is compared without regard to order.
            row['unordered'] = True
            for scope_row in scope_rows:
                scope_row['bindings'].sort(key=lambda b: b['key'])
        row['scopes'] = scope_rows
        variables = {}
        for k, node in enumerate(nodes):
            if not isinstance(node, Ps1Variable):
                continue
            scope = sm.scope_of(node)
            slot = model.written_call_slot(node)
            variables[k] = [
                model.occurrence_role(node).name,
                model.is_substitutable_position(node),
                model.declares_binding(node),
                model.is_assignment_write_target(node),
                model.replaces_value(node),
                model.observes_previous_value(node),
                model.is_mutated_in_place(node),
                model.changes_the_object_it_names(node),
                model.is_write_occurrence(node),
                None if slot is None else [
                    index.get(id(slot.call)), slot.slot, sorted(slot.written.slots),
                    slot.written.settled, slot.through_a_part, slot.may_be_a_copy],
                None if scope is None else model.stands_in_a_trap_body(node, scope),
                binding_id(sm.binding_of(node)),
            ]
        row['vars'] = variables
        row['scope_of'] = [
            None if (s := sm.scope_of(node)) is None else scope_index.get(id(s)) for node in nodes]
        row['observed'] = {
            k: list(model.observed_names(node)) for k, node in enumerate(nodes)
            if list(model.observed_names(node))
        }
        calls = {}
        for k, node in enumerate(nodes):
            if isinstance(node, Ps1InvokeMember) and isinstance(node.member, str):
                written = model.written_slots_of(node, node.member)
                calls[k] = [sorted(written.slots), written.settled]
        row['calls'] = calls
        in_scope = {}
        root_scope = sm.script_scope
        for k, node in enumerate(nodes):
            if not (node.__class__.__name__.endswith(('Statement', 'Loop', 'Pipeline')) or k == 0):
                continue
            own = sm.scope_of(node)
            entry = []
            for scope in (own, root_scope):
                if scope is None:
                    entry.append(None)
                    continue
                entry.append([
                    sorted(sm.reads_in_scope(node, scope)),
                    sorted(sm.variables_in_scope(node, scope)),
                ])
            in_scope[k] = entry
        row['in_scope'] = in_scope
        row['change_sites'] = [index.get(id(n)) for n in sm.object_change_sites]
        row['write_sites'] = [[key, [index.get(id(n)) for n in sites]] for key, sites in sm.write_sites().items()]
        if sm._sweeps:
            row['write_sites'].sort(key=lambda entry: entry[0])
        row['ssw'] = sorted(sm.script_scope_write_names())
        row['run'] = sm.reads_unreadable_names
        rib = sm.read_in_bodies
        row['rib'] = [rib.every_name, sorted(rib.names)]
        row['handed'] = sorted(sm.variables_handed_out)
        removed = sm.variables_removed
        row['removed'] = [removed.every_name, sorted(removed.names)]
        constrained = sm.variables_constrained
        row['constrained'] = [constrained.every_name, sorted(constrained.names)]
        row['options'] = sorted(sm.variables_given_options)
        row['wun'] = sm.writes_unreadable_names
        row['doubt'] = [index.get(id(n)) for n in sm.doubt_sources]
        keys = sorted(set(root_scope.bindings) | {'env:path', 'env:zz', 'env:a', 'x'})
        row['sweeps'] = [key for key in keys if sm.sweeps_over(key)]
    except RecursionError:
        return None
    except Exception as error:
        row['err'] = [type(error).__name__, str(error)]
    return row


def identity_row(source: str) -> dict | None:
    row: dict = {'src': source}
    try:
        script = Ps1Parser(source).parse()
        nodes = list(script.walk_in_order())
        index = {id(node): k for k, node in enumerate(nodes)}
        sources = {}
        passages = {}
        trusted = {}
        for k, node in enumerate(nodes):
            s = identity.object_sources(node)
            if s != identity.Ps1ObjectSources(unknown=True):
                sources[k] = [None if s.operand is None else index.get(id(s.operand)), s.made_here, s.unknown]
            p = identity.passage_out_of(node)
            if p is not None:
                passages[k] = [index.get(id(p.expression)), p.certain, p.whole]
            if isinstance(node, Ps1CommandInvocation):
                t = identity.object_sources(node, lambda name: True)
                trusted[k] = [None if t.operand is None else index.get(id(t.operand)), t.made_here, t.unknown]
        row['sources'] = sources
        row['passages'] = passages
        row['trusted'] = trusted
        handler_rows = {}
        for k, node in enumerate(nodes):
            if isinstance(node, Ps1CatchClause):
                handler_rows[k] = ['catch', handlers.catch_takes_every_error(node), handlers.handler_acts(node)]
            elif isinstance(node, Ps1TrapStatement):
                handler_rows[k] = ['trap', handlers.handler_acts(node)]
            elif isinstance(node, Ps1TryCatchFinally):
                handler_rows[k] = ['try', handlers.swallows_every_error(node)]
            body = getattr(node, 'body', None)
            if isinstance(body, list):
                traps = handlers.declared_traps(body)
                if traps:
                    selection = handlers.Ps1TrapSelection(traps)
                    catching = selection.catching()
                    removed = frozenset(id(t) for t in catching[:1])
                    handler_rows[k] = handler_rows.get(k, []) + ['traps', {
                        'declared': [index.get(id(t)) for t in traps],
                        'selectable': [index.get(id(t)) for t in selection.selectable],
                        'never': [index.get(id(t)) for t in selection.never_selected],
                        'catching': [index.get(id(t)) for t in catching],
                        'catching_removed': [index.get(id(t)) for t in selection.catching(removed)],
                        'every': selection.takes_every_error(),
                        'is_selectable': [selection.is_selectable(t) for t in traps],
                    }]
        row['handlers'] = handler_rows
    except RecursionError:
        return None
    except Exception as error:
        row['err'] = [type(error).__name__, str(error)]
    return row


TYPES = [
    None, 'Array', 'Buffer', 'Convert', 'Runtime.InteropServices.Marshal', 'Collections.ArrayList',
    'Collections.BitArray', 'Hashtable', 'IO.Stream', 'IO.MemoryStream', 'IO.TextReader',
    'IO.StreamReader', 'Random', 'Security.Cryptography.RandomNumberGenerator',
    'Security.Cryptography.RNGCryptoServiceProvider', 'Security.Cryptography.ICryptoTransform',
    'String', 'Text.Encoding', 'Text.UTF8Encoding', 'Text.StringBuilder', 'int', 'object',
    'System.Collections.Generic.List[int]', 'int[]',
]

MEMBERS = [
    'Clear', 'ConstrainedCopy', 'Copy', 'Reverse', 'Sort', 'BlockCopy', 'SetByte',
    'ToBase64CharArray', 'CopyTo', 'SetValue', 'Add', 'AddRange', 'Insert', 'Set', 'Read',
    'ReadBlock', 'NextBytes', 'GetNonZeroBytes', 'TransformBlock', 'Replace', 'GetBytes',
    'GetChars', 'GetString', 'Append', 'AppendLine', 'Join', 'Substring', 'Foo', 'REVERSE',
]

HANDLER_NAMES = [
    '', ' ', 'Exception', 'exception', ' System.Exception ', 'RuntimeException',
    'Management.Automation.RuntimeException', 'System.Management.Automation.RuntimeException',
    'IO.IOException', 'System.EXCEPTION', '\tException\n', 'Exception2',
]


def static_rows() -> list[dict]:
    rows = []
    for spelled in TYPES:
        type_name = None if spelled is None else data.resolve_type(spelled)
        if spelled is not None and type_name is None:
            raise RuntimeError(F'type {spelled} does not resolve')
        for member in MEMBERS:
            for static in (False, True):
                for arity in range(0, 7):
                    written = arguments.written_slots(type_name, member, arity, static=static)
                    rows.append({
                        'kind': 'written_slots', 'type': spelled, 'member': member, 'arity': arity,
                        'static': static, 'slots': sorted(written.slots), 'settled': written.settled,
                        'describes': arguments.describes(type_name, member, arity, static=static),
                    })
                if type_name is not None:
                    rows.append({
                        'kind': 'keeps_nothing', 'type': spelled, 'member': member, 'static': static,
                        'value': arguments.keeps_nothing(type_name, member, static=static),
                    })
    for name in HANDLER_NAMES:
        rows.append({'kind': 'names_every_error', 'name': name, 'value': handlers.names_every_error(name)})
    for bits in range(8):
        disposition = handlers.Ps1TrapDisposition(bits)
        for stops in (False, True):
            rows.append({
                'kind': 'settled', 'bits': bits, 'stops': stops,
                'value': handlers.settled(disposition, stops).value,
            })
        rows.append({'kind': 'carries_on', 'bits': bits, 'value': handlers.carries_on(disposition)})
    return rows


def _completes(made, stored) -> bool:
    """
    The `completes` callback the flow vectors give `Ps1DefiniteAssignment`: a store whose value
    runs a command may fail, any other completes where every plain read in its value was certainly
    stored before it.
    """
    value = made.value if isinstance(made, Ps1AssignmentExpression) else None
    if value is None:
        return True
    for node in value.walk():
        if isinstance(node, Ps1CommandInvocation):
            return False
        if isinstance(node, Ps1Variable) and not stored(node):
            return False
    return True


def flow_row(source: str) -> dict | None:
    row: dict = {'src': source}
    try:
        script = Ps1Parser(source).parse()
        nodes = list(script.walk_in_order())
        index = {id(node): k for k, node in enumerate(nodes)}
        control_flow = build_control_flow_model(script)
        definite = assignment.Ps1DefiniteAssignment(control_flow, lambda name: name == 'removed', _completes)
        row['assigned'] = [
            k for k, node in enumerate(nodes)
            if isinstance(node, Ps1Variable) and definite.assigned_before(node)
        ]
        statements = [node for node in nodes if isinstance(node, Statement) and node is not script]
        if len(statements) <= 24:
            relations = dominance.build_dominance(control_flow)
            row['dominates'] = [
                [index[id(a)], index[id(b)]]
                for a in statements for b in statements
                if a is not b and relations.dominates(a, b)
            ]
            row['strictly'] = [
                [index[id(a)], index[id(b)]]
                for a in statements for b in statements
                if relations.strictly_dominates(a, b)
            ]
    except RecursionError:
        return None
    except Exception as error:
        row['err'] = [type(error).__name__, str(error)]
    return row


def write(path: Path, rows):
    count = 0
    with open(path, 'w', encoding='utf8', newline='\n') as out:
        for row in rows:
            if row is None:
                continue
            out.write(json.dumps(row, ensure_ascii=True))
            out.write('\n')
            count += 1
    print(F'{count} vectors written to {path}')


def main() -> None:
    here = Path(__file__).resolve().parents[1]
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else here / 'core'
    sys.setrecursionlimit(10000)
    snippets = collect_snippets()
    write(target / 'scripts_ps1_model.jsonl', (model_row(s) for s in snippets))
    write(target / 'scripts_ps1_model_identity.jsonl', (identity_row(s) for s in snippets))
    write(target / 'scripts_ps1_model_static.jsonl', static_rows())
    write(target / 'scripts_ps1_model_flow.jsonl', (flow_row(s) for s in snippets))


if __name__ == '__main__':
    main()
