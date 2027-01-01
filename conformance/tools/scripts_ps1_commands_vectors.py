"""
Generates differential test vectors for the PowerShell analyses `listing`, `callgraph` and
`commands` (`refinery.lib.scripts.ps1.analysis.*`), which `tests/scripts_ps1_commands.rs` compares
against the Rust port in `src/scripts/ps1/analysis`.

Snippets: every string constant of `test_listing.py`, `test_callgraph.py` and `test_commands.py`,
multi-line ones also after `cleandoc`, and a list of our own. A node is named by its index in
`walk_in_order` of the parsed root. Every set is dumped sorted.

Files written into `conformance/core`:

- `scripts_ps1_commands_listing.jsonl`: per snippet, the selections, narrowings and listings of
  every node, and the guards that read the world reach of `Ps1ModelCache`; plus rows of the pure
  functions (`listed_command`, `listed_variable`, `lookup_may_raise`, `functions_listed`) over
  hand-made selections (`"src": null`).
- `scripts_ps1_commands_callgraph.jsonl`: per snippet and world (the closed one of the tests, and
  the measured one under both settings of `trust_eval`), the call graph and its queries.
- `scripts_ps1_commands_model.jsonl`: per snippet, `Ps1ModelCache(tree).commands` and its queries.

usage: scripts_ps1_commands_vectors.py [listing|callgraph|model ...]
"""
from __future__ import annotations

import ast
import json
import sys

from inspect import cleandoc
from pathlib import Path

sys.path.insert(0, r'refinery')

from refinery.lib.scripts.ps1.analysis import callgraph as C  # noqa: E402
from refinery.lib.scripts.ps1.analysis import listing as L  # noqa: E402
from refinery.lib.scripts.ps1.analysis.cache import Ps1ModelCache  # noqa: E402
from refinery.lib.scripts.ps1.analysis.world import Ps1TypeWorld, measure_world  # noqa: E402
from refinery.lib.scripts.ps1.model import (  # noqa: E402
    Ps1CommandInvocation,
    Ps1InvokeMember,
    Ps1Pipeline,
    Ps1Script,
    Ps1ScriptBlock,
)
from refinery.lib.scripts.ps1.options import Ps1DeobfuscationOptions  # noqa: E402
from refinery.lib.scripts.ps1.parser import Ps1Parser  # noqa: E402

HERE = Path(__file__).resolve().parents[1]
TESTS = Path(r'test\lib\scripts\ps1')

TEST_FILES = [
    TESTS / 'analysis' / 'test_listing.py',
    TESTS / 'analysis' / 'test_callgraph.py',
    TESTS / 'analysis' / 'test_commands.py',
]

OWN = [
    # listing
    "Get-Command wr?te; Get-Command -Name 'w`rite'; Get-Command -Name:Get-Item; gcm -N x",
    "Get-Command; Get-Command -CommandType Cmdlet x; Get-Command -Module m -Name x; Get-Command x y",
    "Get-Command @a; Get-Command $n; 'x' | Get-Command; Get-Command -Name; Get-Command -All wr*",
    "Get-Command | ? { $_.Name -like 'Wr*-Host' }; Get-Command -Noun Item | ? { $_.Name -clike 'G*' }",
    "Get-Command | Where-Object { $_.Name -ilike 'Get-Ite?' }; Get-Command | ? { $_::Name -like 'x' }",
    "Get-Command | ? { $PSItem.Name -like '*' }; Get-Command | ? { $_.name -like 'w*' -and $x }",
    "Get-Command | ? { $_.Name -like $p }; Get-Command | ? -FilterScript { $_.Name -like 'x' }",
    "$ExecutionContext.InvokeCommand.GetCommandName('wr*', $true, $false); $ExecutionContext.InvokeCommand.GetCommandName('x', 0, 1)",
    "$ExecutionContext.InvokeCommand.GetCommandName('x', '0', ''); $ExecutionContext.InvokeCommand.GetCommandName('x', 2, 'a')",
    "$ExecutionContext.InvokeCommand.GetCmdlets('*w-*ct'); $ExecutionContext.InvokeCommand.GetCmdlets.Invoke('*w-*ct')",
    "$ExecutionContext.InvokeCommand.GetCmdlet('Get-Item'); $ExecutionContext.InvokeCommand.GetCommand('x', 'All')",
    "$ExecutionContext.InvokeCommand.GetCommand('x', [Management.Automation.CommandTypes]::Cmdlet)",
    "$ExecutionContext.InvokeCommand.GetCommand('x', [System.Management.Automation.CommandTypes]::All); $ExecutionContext.InvokeCommand.GetCommand('x', $t)",
    "$ExecutionContext.InvokeCommand.GetCommand($n, 'All'); $ExecutionContext.InvokeCommand.GetCommandName('x', $true)",
    "$PSCmdlet.InvokeCommand.GetCommand('qzmr', 'All'); $ec = $ExecutionContext; $ec.InvokeCommand.GetCommands('x', 'All', $true)",
    "(Get-Date) | Get-Member | ? { $_.Name -like 'Add*s' }; 'abc' | gm | ? { $_.Name -like 'T*Upper' }",
    "'abc' | Get-Member -MemberType Method | ? { $_.Name -like 'Trim*' }; 'x' | Get-Member -Static | ? { $_.Name -like 'Join' }",
    "[string] | Get-Member -Static | ? { $_.Name -like 'Jo*' }; [string] | Get-Member | ? { $_.Name -like 'x' }",
    "'abc'.psobject.Methods | ? { $_.Name -like 'Sp*t' }; ('abc').PSObject.Properties | ? { $_.Name -like 'L*' }",
    "(1, 2) | Get-Member | ? { $_.Name -like 'x' }; @{a=1} | Get-Member | ? { $_.Name -like 'Cou*' }",
    "'abc' | Get-Member -MemberType Property -Static | ? { $_.Name -like 'x' }; 'abc' | Get-Member -m Method -s | ? { $_.Name -like 'x' }",
    "'abc' | Get-Member -Static:$false | ? { $_.Name -like 'Len*' }; 'abc' | Get-Member -Static:$x | ? { $_.Name -like 'x' }",
    "('abc' | Get-Member) | ? { $_.Name -like 'Leng*' }; 5 | Get-Member -Name x | ? { $_.Name -like 'x' }",
    "Get-Variable | ? { $_.Name -like 'Ex*t' }; Register-EngineEvent PowerShell.Exiting -Action { 1 }",
    "$Null = (Get-Command qzmr).Name; [void](Get-Command qzmr*); (Get-Command q*).ScriptBlock",
    "$Null = Get-Command wr*; [void] (Get-Command -Name 'x'); $x = Get-Command qzmr",
    # callgraph
    "function f { g }; function g { 1 }; f; function h { }",
    "function Outer { function Inner { Payload } }; Outer",
    "class C { [void] M() { helper } }; function helper { 1 }",
    "function f { $MyInvocation }; function g { $function:f }; Get-Item function:g; 'function:\\h' | Out-Null",
    "Get-Item 'function:*'; $x = 'function:'; Set-Item function:k { 1 }",
    "function f { param() 1 }; function g { [Alias('gg')] param() 2 }; function h { param([Alias('p')] $q) }",
    "${function:k} = { 1 }; ${alias:m} = 'k'; $function:n = { 2 }; f",
    "Export-ModuleMember -Function f; function f { 1 }",
    "& $f; iex $c; . $g; [scriptblock]::Create($s).Invoke(); $ExecutionContext.InvokeCommand.InvokeScript('x')",
    "1..3 | ForEach-Object { f }; & { g }; . { h }; $b = { i }; Where-Object { j }",
    "function item { 1 }; item; function Get-Thing { }; thing; function Get-Item { }; item",
    "zzqfoo1; function zzqfoo1 { 'boom' }; zzqfoo1",
    "function a { b }; function b { a }; a",
    "function top { 1 }; function mid { top }; mid; function low { mid }",
    "workflow W { 1 }; W; configuration Cfg { }; Cfg",
    "function f { 1 }; $x = f; Write-Output (f); f | Out-Null; f > $null",
    "function f { }; & 'MyModule\\f'; & 'C:\\tools\\stage2.exe'; & 'global:f'",
    "function f { }; Get-Command f; Get-Command | ? { $_.Name -like 'f*' }; gcm g*",
    "Invoke-Expression 'f1'; function f1 { 1 }; $f = 'f1'; & $f",
    "function Invoke-Expression { 'P' }; iex 'x'",
    # commands
    "gci; ls; dir; echo 1; function echo { }; echo 2",
    "Set-Alias zzq Write-Output; zzq 1; Set-Alias zzq Write-Host; zzq 2",
    "zzq 0; Set-Alias zzq Write-Output; zzq 1",
    "Set-Alias a b; Set-Alias b a; a",
    "Set-Alias zzq Get-*; zzq; Set-Alias zzw *; zzw",
    "Set-Alias zzq $t; zzq; Set-Alias -Force zzw Write-Output; zzw",
    "New-Alias zzq Write-Output; New-Alias zzq Write-Host; zzq",
    "function Set-Alias { 'p' }; Set-Alias zzq Write-Output; zzq",
    "Set-Alias mk Set-Alias -Force; mk zzq Write-Output; Set-Alias zzq Write-Host; zzq",
    "Set-Alias zzq Write-Host; mk zzq Write-Output; zzq; Set-Alias mk Set-Alias -Force",
    "function f { Set-Alias zzq Write-Output }; f; zzq",
    "1 | ForEach-Object { Set-Alias zzq Write-Output }; zzq",
    "& { Set-Alias zzq Write-Output }; zzq; . { Set-Alias zzw Write-Output }; zzw",
    "1 | ForEach-Object { Set-Alias zzq Write-Output -Scope Global }; zzq",
    "$b = { Set-Alias zzq Write-Output -Scope 1 }; zzq",
    "trap { continue }; Set-Alias zzq Get-Date; zzq",
    "trap { continue }; $x = \"$(1/0)$(Set-Alias zzq Get-Date)\"; zzq",
    "$ErrorActionPreference = 'Stop'; trap { continue }; Set-Alias zzq Get-Date; zzq",
    "Set-Alias c Write-Error -Option ReadOnly; Set-Alias c Write-Output; c 'hi'",
    "begin { } process { zzq; Set-Alias zzq Write-Output } end { zzq }",
    "alias zzq; childitem; item env:x; function Get-Alias { 1 }; alias q",
    "Set-Alias Get-Alias Get-Date; alias zzq",
    "Set-Alias Get-Item Write-Host; item env:x; apppackage",
    "Microsoft.PowerShell.Utility\\Write-Output 1; Set-Alias Write-Output Write-Host; Microsoft.PowerShell.Utility\\Write-Output 2",
    "function Write-Output { }; Microsoft.PowerShell.Utility\\Write-Output 1",
    "Set-Alias e iex; e $payload; Set-Alias e2 iex -Force; e2 $p",
    "${function:Get-Date} = $x; Get-Date; ${alias:zz} = 'Write-Host'; zz",
    "Get-Alias zzq; Set-Alias zzq Write-Output; Get-Alias ls zzq; Get-Alias -Definition Write-Output",
    "Get-Alias $n; Get-Alias z*; Get-Alias; Export-Alias x.csv; Get-Command -Name zzq; Get-Help zzq",
    "Get-Alias -n zzq; Get-Command -n zzq; help zzq; man zzq; ${alias:zzq}",
    "$ExecutionContext.InvokeCommand.GetCommand('zzq', 'Alias'); $ExecutionContext.InvokeCommand.GetCommand($n, 'Alias')",
    "Set-Alias g Get-Alias; g foo; Set-Alias zzq Write-Output; zzq",
    "$?; Write-Output $?; ${variable:?}; $global:?; $local:?",
    "$Error[0]; $error.Count; $StackTrace; $ErrorActionPreference; $ErrorView",
    "Write-Host '$Error.Count'; 'an error occurred'; '$env:Error'; '$?'; \"${Error}\"; '$Stacktrace '",
    "'$ErrorView'; '$Errors'; '$x:error1'; '${global:error}'; 'x$ſtacktrace'; '$\u212aey'",
    *(F"Write-Host '{text}'" for text in (
        '$ErrorView', '$Errors', '$x:error1', 'x$ſtacktrace', '$ſTACKTRACE', '${global:ERROR}',
        '$env:Error', '$1x:error', '${error', '$_x:error', '$StackTrace_', '$stacktraceé', '$errorǅ',
        '$ERRORx', '$ab:cd:error', '$İ:error', '$K:error', '$error.', '$Error', 'a$?b', '$ ?',
        '$stacKtrace', '$errör', '${{error}}', '$:error', '$eı:error', '$ırror', '$x:$error',
        '$error٣', '$K:error', '$Kaa:stacktrace', '$stacKtrace', '$ſtacktrace', '$İrror', '$error²', '$errorⅠ', '$x9:error', '${x}:error', '$$error', '$$?',
    )),
    "@'\n$Error\n'@",
    "@\"\n`$Error\n\"@",
    "Get-Variable Error; Get-Variable ?; Get-Item Variable:Error; Get-Variable -Name StackTrace -ValueOnly",
    "$function:f; $function:g = { 1 }; ${function:Get-Date}",
    "Set-Alias zzq Write-Output; Write-Output { Set-Alias zzw Write-Host }",
    "Set-Alias global:zzq Write-Output; zzq; global:zzq",
    "Set-Alias ls Get-Content; ls",
    "Set-Alias zzq Write-Output -Description d; zzq",
    "Set-Item alias:zzq Write-Host; zzq; Set-Item $p Write-Host; zzw",
    "Set-Alias zzq Write-Output; . .\\other.ps1; zzq; item env:x",
    "Set-Alias zzq Write-Output; if ($x) { Set-Alias zzq Write-Host }; zzq",
    "if ($x) { Set-Alias zzq Write-Host }; zzq",
    "Set-Alias zzq Write-Output; while ($x) { zzq; Set-Alias zzq Write-Host }",
    "Set-Alias zzq Write-Output; try { Set-Alias zzq Get-Date } catch { }; zzq",
    "Set-Alias zzq Write-Output; Invoke-Expression $c; zzq",
    "Set-Alias zzq Write-Output; & $f; zzq",
    "Set-Alias zzq Write-Output; zzq; Start-Job { Set-Alias zzq x }; Invoke-Command { Set-Alias zzq y }; zzq",
    "Set-Alias zzq Write-Output; Import-Module foo; zzq; Set-Alias gd Get-Date -Option ReadOnly; gd",
    "foo; Set-Alias foo Write-Output; foo",
    "Set-Alias zzq Write-Output; function f { zzq }; f",
    "$ExecutionContext.InvokeCommand.GetCommand('global:', 'Alias'); Set-Alias zzq Write-Output; zzq",
    "$ExecutionContext.InvokeCommand.GetCommand(); $x.GetCommandName('zz*', $true, $true); Get-Alias -Exclude x",
    "Set-Alias zzq Write-Output\nfunction f { Set-Alias zzq Write-Host -Scope Script }\nzzq; f; zzq",
    "& { Set-Alias zzq Write-Output; zzq }; zzq; 1..2 | % { zzq; Set-Alias zzq Write-Host }",
    "Set-Alias zzq zzw; Set-Alias zzw Get-Date; zzq; Set-Alias -Name a -Value b; Set-Alias b gci; a",
]

NAMES = ['zzq', 'zzw', 'ls', 'gci', 'f', 'Set-Alias', 'GLOBAL:zzq', 'a']
FUNCTION_NAMES = ['f', 'g', 'h', 'qzmr', 'k', 'item', 'zzqfoo1', 'Outer', 'Inner', 'top', 'w']
PATTERN_SETS = [['*'], ['get-*'], ['wr?te*', 'zz*'], ['[']]

COMMAND_NAMES = [
    'WRITE', 'w`rite', 'Get-Item', 'wr`?te', 'nosuch', 'where.exe', 'wr?te', 'Get-I*', '*', 'g*-item',
    '[', 'Write-*', '*.exe', '*-Object', 'w*', 'get-childitem', 'Get-Proce\u00df', 'gci', 'help',
    'ConvertTo-Json', '*w-*ct', 'Get-Command', '*-Item', 'Get-Ite?', 'a[bc]', 'Microsoft.PowerShell.*',
]
NARROWINGS = [None, ('Wr*', False), ('W*', True), ('*-Item', False), ('get-*', True), ('[', False), ('*Host', False)]
VARIABLE_PATTERNS = [
    'Ex*t', 'ExecutionContext', 'PS*', '*', 'Error', 'e*', 'HOME', 'Host', 'P[ID]', '[', 'true', 'null',
    'PSVersionTable', 'args', '_', 'Event*', 'Sender', 'x', 'Ma*', 'MaximumHistoryCount',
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


def opt(trust: bool):
    return Ps1DeobfuscationOptions(trust_eval=True) if trust else None


def selection_row(s):
    if s is None:
        return None
    return [s.name, s.pattern, s.shaped, s.cmdlets_only]


def narrowing_row(n):
    if n is None:
        return None
    return [n.pattern, n.case_sensitive]


def listed_row(listed):
    return [sorted(listed.names), list(listed.patterns), listed.every]


def guarded(function, *args):
    try:
        return function(*args)
    except RecursionError:
        raise
    except Exception as error:
        return {'err': type(error).__name__}


def dump_listing(text: str, tree) -> dict:
    ix = Index(tree)
    cache = Ps1ModelCache(tree)
    nodes = []
    for k, node in enumerate(ix.nodes):
        facts = {}
        narrowing = L.name_narrowing(node)
        if narrowing is not None:
            facts['narrow'] = narrowing_row(narrowing)
        if isinstance(node, Ps1CommandInvocation):
            selection = L.get_command_selection(node)
            facts['sel'] = selection_row(selection)
            after = C._narrowing_after(node)
            if after is not None:
                facts['after'] = narrowing_row(after)
            facts['fl'] = listed_row(L.functions_listed(selection, after))
            if selection is not None:
                facts['lc'] = [L.listed_command(selection), L.listed_command(selection, after)]
                facts['raise'] = L.lookup_may_raise(selection)
            facts['hold'] = ''.join(
                str(int(L.command_listing_holds_at(node, ps, cache))) for ps in PATTERN_SETS)
        elif isinstance(node, Ps1InvokeMember):
            selection = L.lookup_selection(node)
            if selection is not None:
                facts['lookup'] = selection_row(selection)
                facts['lc'] = L.listed_command(selection)
                facts['fl'] = listed_row(L.functions_listed(selection))
        elif isinstance(node, Ps1Pipeline):
            member = L.member_selection(node.elements[:-1])
            if member is not None:
                facts['member'] = [member.type_name, member.view.value]
                last = L.name_narrowing(node.elements[-1])
                if last is not None:
                    facts['lm'] = L.listed_member(member, last)
            facts['mhold'] = L.member_listing_holds_at(node, cache)
        if facts:
            nodes.append([k, facts])
    return {'src': text, 'nodes': nodes}


def dump_listing_pure() -> list[dict]:
    rows = []
    for name in [None, *COMMAND_NAMES]:
        for pattern in (False, True):
            for cmdlets in (False, True):
                for shaped in (False, True):
                    if shaped and (cmdlets or pattern):
                        continue
                    selection = L.Ps1CommandSelection(name, pattern, shaped, cmdlets)
                    results = []
                    for n in NARROWINGS:
                        narrowing = None if n is None else L.Ps1NameNarrowing(*n)
                        results.append([
                            L.listed_command(selection, narrowing),
                            listed_row(L.functions_listed(selection, narrowing)),
                        ])
                    rows.append({
                        'src': None,
                        'sel': selection_row(selection),
                        'raise': L.lookup_may_raise(selection),
                        'results': results,
                    })
    rows.append({
        'src': None,
        'fl_none': [listed_row(L.functions_listed(None, None if n is None else L.Ps1NameNarrowing(*n))) for n in NARROWINGS],
    })
    rows.append({
        'src': None,
        'variables': [[p, L.listed_variable(p)] for p in VARIABLE_PATTERNS],
    })
    listed = L.Ps1Listed(frozenset({'f', 'get-x'}), ('g*', '['), False)
    rows.append({
        'src': None,
        'holds': [[key, listed.holds(key), L.Ps1Listed(patterns=('g*',)).holds(key)] for key in ('f', 'g', 'gx', 'h', 'get-x', '')],
    })
    return rows


def graph_row(ix, graph, tree, dominance) -> dict:
    blocks = [node for node in ix.nodes if isinstance(node, Ps1ScriptBlock)]
    names = sorted(set(FUNCTION_NAMES) | set(graph.defined_names) | set(graph._call_sites))
    return {
        'defs': [[key, [ix(d) for d in graph.definitions(key)]] for key in graph.defined_names],
        'kw': [[key, [ix(d) for d in v]] for key, v in graph._keyword_definitions.items()],
        'calls': [[key, [[ix(s.invocation), s.caller] for s in v]] for key, v in graph._call_sites.items()],
        'unattributed': [ix(n) for n in graph.unattributed_sites],
        'readable': graph.is_readable,
        'exports': graph.exports_a_name,
        'handed': listed_row(graph._handed_out),
        'rebound': sorted(graph._rebound),
        'names': [[n, graph.hands_out(n), graph.rebinds(n)] for n in names],
        'reachable': sorted(graph.reachable_names()),
        'blocks': [
            [ix(b), *(
                None if r is None else [ix(n) for n in r]
                for r in (graph.named_callers(b), graph.sites_running(b), graph.sites_running(b, True))
            )]
            for b in blocks
        ],
        'run': [k for k, node in enumerate(ix.nodes) if graph.may_run_a_body(node)],
        'before': sorted(C.names_used_before_defined(graph, dominance)) if dominance else None,
        'after': sorted(
            ix(n) for n in ix.nodes if id(n) in C.calls_after_a_definition(graph, dominance)) if dominance else None,
    }


def dump_callgraph(text: str) -> list[dict]:
    rows = []
    for world in ('closed', 'measured', 'trusted'):
        tree = parse(text)
        ix = Index(tree)
        if world == 'closed':
            graph = C.build_call_graph(tree, Ps1TypeWorld(True, frozenset()))
            dominance = None
        else:
            options = opt(world == 'trusted')
            graph = C.build_call_graph(tree, measure_world(tree, options).world, options)
            dominance = Ps1ModelCache(tree).dominance if world == 'measured' else None
        row = {'src': text, 'world': world}
        row.update(graph_row(ix, graph, tree, dominance))
        bound = [[k, C.command_names_bound(node)] for k, node in enumerate(ix.nodes) if C.command_names_bound(node)]
        row['bound'] = bound
        rows.append(row)
    return rows


def definition_row(ix, d):
    return [d.name, d.target, ix(d.node), d.refuse, d.wildcard, d.throws_if_bound]


def dump_model(text: str, tree) -> dict:
    ix = Index(tree)
    model = Ps1ModelCache(tree).commands
    nodes = []
    for k, node in enumerate(ix.nodes):
        if not isinstance(node, Ps1CommandInvocation):
            continue
        d = model.denotation(node)
        nodes.append([
            k,
            d.kind.name,
            d.target,
            model.world_role(node).name,
            sorted(definition_row(ix, x) for x in model.implicated_definitions(node)),
            [ix(n) for n in model.unread_alias_bindings_reaching(node)],
        ])
    introspected = model.introspected_names()
    sites = model.error_state_read_sites()
    return {
        'src': text,
        'nodes': nodes,
        'every': [definition_row(ix, d) for d in model.every_alias_definition()],
        'only': [model.binding_only_definition(d) for d in model.every_alias_definition()],
        'named': [[n, [definition_row(ix, d) for d in model.alias_definitions(n)]] for n in NAMES],
        'targets': sorted([k, v] for k, v in model.alias_targets().items()),
        'introspected': None if introspected is None else sorted(introspected),
        'success': model.reads_command_success(),
        'fdrive': sorted(model.function_drive_reads()),
        'record': model.reads_the_error_record(),
        'sites': [ix.many(sites.persistent), ix.many(sites.success)],
        'unread': [ix(n) for n in model.unread_alias_bindings()],
    }


def main() -> None:
    sys.setrecursionlimit(10000)
    wanted = set(sys.argv[1:]) or {'listing', 'callgraph', 'model'}
    texts = snippets()
    outputs = {}
    for name in wanted:
        outputs[name] = open(HERE / 'core' / F'scripts_ps1_commands_{name}.jsonl', 'w', encoding='utf8', newline='\n')
    counts = dict.fromkeys(wanted, 0)

    def emit(name, rows):
        for row in rows:
            outputs[name].write(json.dumps(row, ensure_ascii=True))
            outputs[name].write('\n')
            counts[name] += 1

    def attempt(name, text, function, *args):
        try:
            rows = function(*args)
        except RecursionError:
            rows = {'src': text, 'err': 'RecursionError'}
        except Exception as error:
            rows = {'src': text, 'err': type(error).__name__}
        emit(name, rows if isinstance(rows, list) else [rows])

    if 'listing' in wanted:
        emit('listing', dump_listing_pure())
    for text in texts:
        if parse(text) is None:
            continue
        if 'listing' in wanted:
            attempt('listing', text, dump_listing, text, parse(text))
        if 'callgraph' in wanted:
            attempt('callgraph', text, dump_callgraph, text)
        if 'model' in wanted:
            attempt('model', text, dump_model, text, parse(text))
    for out in outputs.values():
        out.close()
    print(counts)


if __name__ == '__main__':
    main()
