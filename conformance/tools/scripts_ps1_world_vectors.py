"""
Generates differential test vectors for the PowerShell analysis layers `naming`, `opaque`,
`aliasdef`, `world` and `worldflow` (`refinery.lib.scripts.ps1.analysis.*`), which
`tests/scripts_ps1_world.rs` compares against the Rust port in `src/scripts/ps1/analysis`.

Snippets: every string constant of `test_naming.py`, `test_world.py`, `test_worldflow.py`,
`test_aliases.py` and `test_opaque.py` (where present), multi-line ones also after `cleandoc`, and
a list of our own. A node is named by its index in `walk_in_order` of the parsed root.

Files written into `conformance/core`:

- `scripts_ps1_world_naming.jsonl`: per snippet, the facts `naming`, `opaque` and `aliasdef`
  report of every node. The references of one node are sorted: `_out_variable_references`
  iterates a frozenset, whose order depends on the hash seed.
- `scripts_ps1_world_world.jsonl`: per snippet, `measure_world` under both settings of
  `trust_eval`, `names_taken_over`, and the per-node predicates of `world`.
- `scripts_ps1_world_flow.jsonl`: per snippet and `trust_eval` setting, the queries of the
  `Ps1WorldReach` that `build_world_reach` builds over `build_control_flow_model(root)`.

usage: scripts_ps1_world_vectors.py [naming|world|flow ...]
"""
from __future__ import annotations

import ast
import json
import sys

from inspect import cleandoc
from pathlib import Path

sys.path.insert(0, r'refinery')

from refinery.lib.scripts.ps1.analysis import naming as N  # noqa: E402
from refinery.lib.scripts.ps1.analysis import world as W  # noqa: E402
from refinery.lib.scripts.ps1.analysis.aliasdef import (  # noqa: E402
    extract_alias_definition,
    names_the_scope_it_binds_in,
)
from refinery.lib.scripts.ps1.analysis.cfg import build_control_flow_model  # noqa: E402
from refinery.lib.scripts.ps1.analysis.opaque import (  # noqa: E402
    runs_unreadable_code,
    writes_nobody_can_attribute,
)
from refinery.lib.scripts.ps1.analysis.worldflow import build_world_reach  # noqa: E402
from refinery.lib.scripts.ps1.ast import get_command_name, resolve_command_name  # noqa: E402
from refinery.lib.scripts.ps1.model import (  # noqa: E402
    Ps1CommandInvocation,
    Ps1InvokeMember,
    Ps1Script,
)
from refinery.lib.scripts.ps1.options import Ps1DeobfuscationOptions  # noqa: E402
from refinery.lib.scripts.ps1.parser import Ps1Parser  # noqa: E402

HERE = Path(__file__).resolve().parents[1]
TESTS = Path(r'test\lib\scripts\ps1')

TEST_FILES = [
    TESTS / 'analysis' / 'test_naming.py',
    TESTS / 'analysis' / 'test_world.py',
    TESTS / 'analysis' / 'test_worldflow.py',
    TESTS / 'analysis' / 'test_opaque.py',
    TESTS / 'analysis' / 'test_aliasdef.py',
]

OWN = [
    # naming
    "Set-Variable x 5; sv y 6; New-Variable -Name z -Value 1 -Option ReadOnly",
    "Get-Variable x -OutVariable y; Get-Process -ov +p; Get-Process -ev e -ov o",
    "Get-Process -o x; Get-Process -e y; Get-Process -PipelineVariable pv",
    "Remove-Variable x*; Remove-Variable $n; Clear-Variable -Name 'q' -Scope 1",
    "Set-Variable x 5 -Scope Script; Set-Variable x 5 -Scope $s; Set-Variable local:x 1",
    "Set-Variable 'env:x' 1; Set-Variable 007 v; Set-Variable 0x10 v; Set-Variable 1.50 v",
    "Set-Item variable:x 1; Set-Item 'Variable:global:x' 1; Set-Item Variable:e:x 1",
    "Set-Item env:PATH 'x'; Remove-Item env:*; Get-ChildItem env:P*; Set-Item \"env:$n\" 'v'",
    "Set-Item \"env:P$n\" 'v'; Remove-Item 'env:a', 'env:b'; Remove-Item @('env:c')",
    "Copy-Item variable:y variable:x; Move-Item variable:a variable:b; Rename-Item variable:c d",
    "Rename-Item env:c d; Copy-Item env:x env:*; Move-Item -Path env:a -Destination env:b",
    "Copy-Item -LiteralPath variable:a variable:b; Rename-Item -Path variable:c -NewName e",
    "'variable:x' | Remove-Item; 'variable:x', 'variable:y' | Remove-Item; Get-ChildItem env: | Remove-Item",
    "Get-Item variable:x | Remove-Item; Get-ChildItem variable: ; Get-Item \"variable:$n\"",
    "Get-ChildItem 'variable:' + $n; Get-Item ('variable:{0}' -f $n); Test-Path variable:q",
    "Get-Content variable:x; Add-Content variable:x 1; Set-Content env:y 2; Clear-Item env:z",
    "Set-Item variable::x 1; Set-Item 'Microsoft.PowerShell.Core\\Variable::y' 2; Set-Item variable:\\z 3",
    "$v = Get-Variable b; $v.Value = 'b'; (Get-Variable b).Value; (Get-Variable '*mdr*').Name",
    "$(Get-Variable c).Value; (Get-Variable d).Value = 1; (Get-Variable e).Value++; Get-Variable f | % Value",
    "Get-Variable g -ValueOnly; Get-Variable h -ValueOnly:$v; Get-Variable i -ValueOnly:$false",
    "Set-Variable j 1 -PassThru; Set-Variable k 1 -PassThru:$false; Set-Variable l 1 -PassThru:$x",
    "Get-Variable; Get-Variable -Name *; (Get-Variable).Name; Get-Variable -Scope 1",
    "$ExecutionContext.SessionState.PSVariable.Set('x', 'v'); $ExecutionContext.SessionState.PSVariable.Get('y')",
    "$ExecutionContext.SessionState.PSVariable.GetValue($n); $ExecutionContext.SessionState.PSVariable.Remove($v)",
    "$PSCmdlet.GetVariableValue('z'); $PSCmdlet.SessionState.PSVariable.Set('global:w', 1)",
    "$ExecutionContext.SessionState.PSVariable.($m)('x'); $ExecutionContext.SessionState.PSVariable.Clear()",
    "$s = $ExecutionContext.SessionState; $ExecutionContext.InvokeProvider; $ExecutionContext.InvokeCommand.InvokeScript('x')",
    "$ExecutionContext.SessionState.Path; $ExecutionContext.SessionState.Path.SetLocation('x'); $ExecutionContext.($n)",
    "$global:ExecutionContext.SessionState.PSVariable.Set('x', 1); $env:ExecutionContext.SessionState",
    "($ExecutionContext).SessionState.PSVariable.Set('a', 1); (($ExecutionContext.SessionState).PSVariable).Set('b', 2)",
    "$ExecutionContext.SessionState.PSVariable.Get('c').Value; $ExecutionContext.SessionState.PSVariable.Set('function:x', 1)",
    "[Environment]::SetEnvironmentVariable('X', 'v'); [Environment]::GetEnvironmentVariable('Y')",
    "[System.Environment]::SetEnvironmentVariable('X', 'v', 'User'); [Environment]::SetEnvironmentVariable('X', 'v', [EnvironmentVariableTarget]::Process)",
    "[Environment]::SetEnvironmentVariable('X', 'v', $t); [Environment]::GetEnvironmentVariables(); [Environment]::($m)('x')",
    "[Environment]::ExpandEnvironmentVariables('%PATH%;%TEMP%'); [Environment]::GetEnvironmentVariable($n)",
    "[Environment]::GetEnvironmentVariable('PS' + $n); $e::SetEnvironmentVariable('x', 'v'); $e::Foo('x')",
    "[Environment]::SetEnvironmentVariable(\"P$n\", 'v', 'Machine'); [Environment]::SetEnvironmentVariable('a', 'b', $o.User)",
    "$r = [ref]$y; [Math]::DivRem(1, 2, [ref]$z); $q = ([ref]$w); [int]::TryParse('1', ([ref]$p))",
    "Get-Process -OutVariable 'global:o'; Get-Process -OutVariable 'env:o'; Get-Process -OutVariable 'function:o'",
    "Select-String variable:x; Out-File variable:y; Resolve-Path variable:z | Remove-Item",
    "variable x; item variable:x; childitem env:; Microsoft.PowerShell.Utility\\Set-Variable x 1",
    "Set-Variable -Name x -Value 1 -Option $o; New-Item variable:n -Value 1 -Option ReadOnly",
    "Split-Path variable:x; Convert-Path variable:y; New-Item variable:z; Set-Item variable:q 1 -PassThru",
    # aliasdef
    "Set-Alias x Write-Host; sal y Write-Output; New-Alias z Get-Date; nal w Get-Item",
    "Set-Alias -Name x -Value Write-Host; Set-Alias -N x -V Write-Output; Set-Alias -Value y -Name x",
    "Set-Alias -Value -Name zzq Write-Output; Set-Alias -Description d zzq Write-Output",
    "Set-Alias -Force ls Get-Content; Set-Alias ls Get-Content -Force; Set-Alias x Write-*",
    "Set-Alias x $t; Set-Alias $n Write-Host; Set-Alias x; Set-Alias x y z",
    "Set-Alias -Scope Global zzq Write-Output; Set-Alias -PassThru x y; Set-Alias -Option AllScope x y",
    "Microsoft.PowerShell.Utility\\Set-Alias echo Write-Host -Option AllScope -Force; Foo\\Set-Alias a b",
    "Set-Alias -Name:x -Value:y; Set-Alias -Name $null -Value y; Set-Alias -WhatIf x y",
    # world
    "iex $x; Invoke-Expression 'x'; & $f; . $f; & (Get-Command $n); . $env:x",
    "Add-Type -TypeDefinition $c; Update-TypeData -TypeName x; $x | Add-Member -Name M -Value 1",
    "Import-Module foo; ipmo bar; New-Module { }; Add-PSSnapin x; Import-PSSession $s",
    "using module foo; using assembly bar; using namespace System",
    "class C { }; enum E { A }",
    "function Get-Date { 1 }; filter Get-Item { 2 }; function global:Get-Random { 3 }",
    "${function:Get-Date} = { 1 }; ${function:Get-Item} = $x; ${alias:gd} = 'Get-Date'",
    "${function:Get-Date}, $y = { 1 }, 2; ${function:Get-Random} += { 1 }",
    "Set-Item function:ForEach-Object { 1 }; Set-Item alias:x Write-Host; Set-Item Alias:\\y z",
    "Set-Item 'Microsoft.PowerShell.Core\\Function::Get-Date' { 1 }; Rename-Item function:t X",
    "workflow Get-Date { 1 }; configuration Foo { }; workflow $n { 1 }",
    "Get-ChildItem alias:; Test-Path 'function:more'; Write-Output 'alias'; Write-Output 'alias:x'",
    "Set-Location function:; Push-Location alias:; New-PSDrive -Name F -PSProvider Function -Root \\",
    "New-PSDrive F Function \\; New-PSDrive -PSProvider $p -Name x; New-PSDrive -Name E -PSProvider Environment -Root \\",
    "New-PSDrive -Name X -PSProvider FileSystem -Root C:\\; New-PSDrive @a",
    "$ExecutionContext.InvokeProvider.Item.Set('function:Get-Command', { 1 }); $ExecutionContext.InvokeCommand.GetCommand('x', 'All')",
    "$ExecutionContext.InvokeCommand.PreCommandLookupAction = { 1 }; $x.CommandNotFoundAction = $y; $z.($m) = 1",
    "$ExecutionContext.InvokeCommand.set_PostCommandLookupAction({ 1 }); $o.($m)({ 1 }); [Math]::($m)(1)",
    "[psobject].Assembly.GetType('System.Management.Automation.TypeAccelerators')::Add('x', [int])",
    "[System.Management.Automation.PSObject+TypeAccelerators]::Add('x', [int]); [Reflection.Assembly]::Load($b)",
    "[System.Reflection.Assembly]::LoadFile('x'); [AppDomain]::CurrentDomain.Load($b); $o.PSObject.Members.Add($m)",
    "[scriptblock]::Create($s); $sb.Invoke(); $sb.InvokeReturnAsIs(); (1, 2).ForEach({ 1 }); $x.($m)()",
    "$ExecutionContext.InvokeCommand.InvokeScript('x'); $ExecutionContext.InvokeCommand.NewScriptBlock('y')",
    ". .\\stage2.ps1; & '.\\stage2.ps1'; stage2.ps1; .\\tool.exe; . { 1 }; & { 2 }",
    "Start-Job { 1 }; Start-ThreadJob { 2 }; Invoke-Command { 3 }; Invoke-Command -NoNewScope { 4 }",
    "Register-EngineEvent x -Action { 1 }; Invoke-History 1; Register-ObjectEvent $o E -Action { }",
    "$env:PATHEXT = '.X'; $env:PSModulePath += ';x'; $env:Other = 1",
    "Set-Item env:PATHEXT '.x'; Copy-Item $a $b; Set-Content -Path $p 1; 'x' | Set-Item",
    "[Environment]::SetEnvironmentVariable('PATHEXT', 'x'); [Environment]::SetEnvironmentVariable($n, 'x')",
    "$ExecutionContext.SessionState.PSVariable.Set('env:PATHEXT', 1); $ExecutionContext.SessionState.Drive",
    "$ExecutionContext.SessionState.Path.SetLocation('env:'); $PSCmdlet.SessionState.Module; $x = $ExecutionContext",
    "Set-Location $p; Set-Location env:; Push-Location -Path 'Env:\\'; Set-Item env:P* 1; Set-Item env:Q* 2",
    "Set-Alias Get-Item iex; item; Set-Alias gci Foo; gci",
    "Set-Alias zzq Write-Output; Set-Alias global:x y; x; global:x",
    "New-Alias zzq Write-Output; New-Alias zzq Write-Host; zzq",
    "function f { param() }; function g { [Alias('q', 'r')] param() }; function h { [AliasAttribute(('s'), 't')] param() }",
    "Import-Alias file.csv; Remove-Alias x; Set-Alias x y; Write-Host 1",
    # worldflow
    "$Null = [Math]::Sqrt(144); Invoke-Expression $c; $Null = [Math]::Sqrt(9)",
    "$Null = Get-Random -Maximum 88175\nfunction Get-Random { Start-Process calc }\nGet-Random",
    "Write-Host 1; Set-Alias zzq Write-Output; Write-Host 2; zzq 3",
    "Write-Host 1; Set-Alias zzq Write-Output; Write-Host 2",
    "if ($x) { iex $c }; Write-Host 1",
    "while ($true) { Write-Host 1; iex $c }",
    "trap { continue }; Write-Host 1; iex $c; Write-Host 2",
    "iex ([string]::Join(' ', $b)); Write-Host 2",
    "& { iex $c }; Write-Host 1; 1..3 | % { Write-Host $_ }",
    "1..3 | ForEach-Object { [Math]::Abs(1) }; iex $c; 1..3 | ForEach-Object { [Math]::Abs(2) }",
    "function ForEach-Object { $args }; 1..3 | ForEach-Object { [Math]::Abs(2) }; iex $c",
    "$b = { iex $c }; Write-Host 1; & $b",
    "function f { iex $c }; Write-Host 1; f; Write-Host 2",
    "param($a = (iex $c)); Write-Host 1",
    "begin { 1 } process { iex $c } end { Write-Host 2 }",
    "Write-Host $MyInvocation; iex $c",
    "Write-Host 'x$PSCommandPath'; iex $c",
    "[Environment]::GetCommandLineArgs(); iex $c",
    "class C { }; Write-Host 1; Get-Command wr*",
    "Get-Command wr*; Set-Item $p x; Get-Command wr*",
    "Get-Command wrnte; Set-Alias wrnte Get-Date; Get-Command wrnte",
    "Get-Date; function Get-Date { 1 }; Get-Date; & { function Get-Date { 2 } }; Get-Date",
    "Get-Date; $b = { function Get-Date { 2 } }; Get-Date",
    "Write-Host 1; Add-Type -TypeDefinition $c; Write-Host 2; [Math]::Abs(1)",
    "& (gcm 'wr?te') 'a'; Write-Host 1",
    "gci; Set-Alias Get-ChildItem iex; gci",
    "try { iex $c } catch { Write-Host 1 }; Write-Host 2",
    "switch ($x) { 1 { iex $c } default { Write-Host 1 } }; Write-Host 2",
    "for ($i = 0; $i -lt 3; $i++) { Write-Host $i }; iex $c; do { Write-Host 1 } while ($x)",
]

NAMES_FIXED = ['write-host', 'get-random', 'get-date', 'foreach-object', 'zzq']
PATTERN_SETS = [['*'], ['get-*'], ['wr?te*', 'zz*'], ['[']]
SWEEP_KEYS = ['env:path', 'env:pathext', 'env:x', 'env:psmodulepath', 'env:p']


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


def opt(trust: bool):
    return Ps1DeobfuscationOptions(trust_eval=True) if trust else None


def dump_naming(text: str, tree) -> dict:
    ix = Index(tree)
    nodes = []
    for k, node in enumerate(ix.nodes):
        facts = {}
        refs = sorted(
            [r.key, r.role.name, r.target.name, ix(r.node), r.hands_out, r.constrains]
            for r in N.named_references(node))
        if refs:
            facts['refs'] = refs
        sweeps = [
            [s.pattern, s.role.name, s.key, s.writes, ix(s.node), [s.matches(key) for key in SWEEP_KEYS]]
            for s in N.environment_sweeps(node)]
        if sweeps:
            facts['sweeps'] = sweeps
        target = N.unreadable_name_target(node)
        if target is not None:
            facts['target'] = target.name
        if N.reads_unreadable_name(node):
            facts['reads'] = True
        if N.looks_up_unreadable_name(node):
            facts['looks'] = True
        if isinstance(node, Ps1InvokeMember):
            method = N.environment_method(node)
            if method is not None:
                facts['envm'] = method
        if writes_nobody_can_attribute(node):
            facts['nobody'] = True
        if runs_unreadable_code(node):
            facts['unreadable'] = True
        if isinstance(node, Ps1CommandInvocation):
            alias = extract_alias_definition(node)
            if alias is not None:
                facts['alias'] = [
                    alias.name, alias.target, ix(alias.node), alias.refuse, alias.wildcard,
                    alias.throws_if_bound, names_the_scope_it_binds_in(alias)]
        if facts:
            nodes.append([k, facts])
    return {'src': text, 'nodes': nodes}


def measurement_row(ix, m, trust: bool) -> dict:
    w = m.world
    return {
        'trust': trust,
        'ts': w.type_system_closed,
        'ct': w.command_table_closed,
        'cba': w.closed_but_for_alias_bindings,
        'whole': w.closed_for_the_whole_run,
        'shadowed': sorted(w.shadowed_names),
        'openers': [ix(n) for n in m.openers],
        'type_openers': [ix(n) for n in m.type_openers],
        'command_openers': [ix(n) for n in m.command_openers],
        'table_writers': [ix(n) for n in m.table_writers],
        'sites': [[s.name, ix(s.site)] for s in m.shadow_sites],
        'invoked': sorted(m.invoked_command_names),
        'data': W.runs_code_supplied_as_data(m),
    }


def dump_world(text: str, tree) -> dict:
    ix = Index(tree)
    rows = [measurement_row(ix, W.measure_world(tree, opt(trust)), trust) for trust in (False, True)]
    nodes = []
    for k, node in enumerate(ix.nodes):
        facts = {}
        redefined = W._identity_redefinitions(node)
        role = W._opens_world(node, redefined)
        if role is not W.WorldRole.NONE:
            facts['role'] = role.name
            facts['ns'] = W._opens_command_namespace(node, role)
            facts['ts'] = W._opens_type_system(role)
            facts['ru'] = W._runs_unreadable_code(node, role)
        if redefined:
            facts['redef'] = [[r.name, r.body.name] for r in redefined]
        if W.runs_code_it_cannot_read(node):
            facts['cannot'] = True
        if W.assigns_an_alias_name(node):
            facts['assigns'] = True
        if isinstance(node, Ps1CommandInvocation):
            name = get_command_name(node)
            if name is not None:
                facts['crole'] = W.command_role(name).name
            bound = W.opens_command_table_only_by_binding(node)
            if bound is not None:
                facts['bound'] = bound
            facts['touch'] = [
                W.touches_identity_provider(node),
                W.may_touch_identity_provider(node),
                W.runs_another_script_file(node),
                W.runs_code_in_the_calling_scope(node, resolve_command_name(node)),
                W.runs_code_in_the_calling_scope(node, None),
            ]
            binding = W.command_definition_keyword_binding(node)
            if binding is not None:
                facts['keyword'] = [binding[0], ix(binding[1])]
            facts['listing'] = W._writes_the_listing(node, resolve_command_name(node)).name
        elif isinstance(node, W._LISTING_WRITER_NODES):
            listing = W._writes_the_listing(node)
            if listing is not W._ListingWrite.NONE:
                facts['listing'] = listing.name
        if facts:
            nodes.append([k, facts])
    return {
        'src': text,
        'measure': rows,
        'taken': sorted(W.names_taken_over(tree)),
        'nodes': nodes,
    }


def dump_flow(text: str) -> list[dict]:
    rows = []
    for trust in (False, True):
        tree = parse(text)
        ix = Index(tree)
        names = list(NAMES_FIXED)
        for node in ix.nodes:
            if isinstance(node, Ps1CommandInvocation):
                for name in (get_command_name(node), resolve_command_name(node)):
                    if name is not None and name not in names and len(names) < 10:
                        names.append(name)
        built = []
        reach = build_world_reach(
            W.measure_world(tree, opt(trust)),
            lambda: built.append(1) or build_control_flow_model(tree))
        nodes = []
        for k, node in enumerate(ix.nodes):
            facts = [
                int(reach.closed_at(node)),
                ''.join(str(int(reach.may_trust_command_name_at(name, node))) for name in names),
                ''.join(str(int(reach.may_read_the_command_table_at(node, ps))) for ps in PATTERN_SETS),
            ]
            if isinstance(node, Ps1CommandInvocation):
                facts.append(int(reach.may_trust_invocation(node)))
            nodes.append(facts)
        rows.append({
            'src': text,
            'trust': trust,
            'whole': reach.closed_for_the_whole_run,
            'shadowed': sorted(reach.shadowed_names),
            'built': bool(built),
            'names': names,
            'nodes': nodes,
        })
    return rows


def main() -> None:
    sys.setrecursionlimit(10000)
    wanted = set(sys.argv[1:]) or {'naming', 'world', 'flow'}
    texts = snippets()
    outputs = {}
    for name in wanted:
        outputs[name] = open(HERE / 'core' / F'scripts_ps1_world_{name}.jsonl', 'w', encoding='utf8', newline='\n')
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
        if 'naming' in wanted:
            emit('naming', [dump_naming(text, tree)])
        if 'world' in wanted:
            emit('world', [dump_world(text, tree)])
        if 'flow' in wanted:
            emit('flow', dump_flow(text))
    for out in outputs.values():
        out.close()
    print(counts)


if __name__ == '__main__':
    main()
