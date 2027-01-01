"""
Per-pass differential vectors for `Ps1WildcardResolution`
(`refinery.lib.scripts.ps1.deobfuscation.wildcards`), compared by
`tests/scripts_ps1_pass_wildcards.rs` against `src/scripts/ps1/deobfuscation/wildcards.rs`.

The harness is `scripts_ps1_pass_deobcore_common.py`: parse, one `Ps1ModelCache`, one run of the
pass as the pipeline runs it, the record of `changed` and the synthesized tree (or the exception).
Snippets: the string constants of the Python tests of the pass and of the listing analysis, a
sample of the `dps1` corpus that names a lookup, and own snippets for each fold and refusal.
"""
from __future__ import annotations

import re
import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scripts_ps1_pass_deobcore_common import DEOB_TESTS, TESTS, generate  # noqa: E402

from refinery.lib.scripts.ps1.deobfuscation.wildcards import Ps1WildcardResolution  # noqa: E402
from refinery.lib.scripts.ps1.options import Ps1DeobfuscationOptions  # noqa: E402


def own_snippets() -> list[str]:
    return [
        "(Get-Command ???t?-Host).Name",
        "(Get-Command 'wr?te-h*').Name",
        "& (Get-Command 'wr?te-h*') hello",
        ". (Get-Command 'wr?te-h*') hello",
        "& (Get-Command Write-Host) hello",
        "& (Get-Command 'zz?zz') hello",
        "& (Get-Command 'W*-Host' -CommandType Cmdlet) hi",
        "& (Get-Command -Name 'Wr*-Host') hi",
        "& (Get-Command 'Wr*-Host' | Select -First 1) hi",
        "& ((Get-Command 'Wr*-Host')) hi",
        "& (Get-Command 'Wr*-Host' 2>$null) hi",
        "function Write-Hostile { }\n& (Get-Command 'Wr*-Host*') hi",
        "function Write-Host { }\n(Get-Command 'Wr*-Host').Name",
        "Set-Alias Get-Command Write-Output\n(Get-Command 'Wr*-Host').Name",
        "Get-Command | ? { $_.Name -like 'Write-H*' }",
        "Get-Command | ? { $_.Name -clike 'Write-H*' }",
        "Get-Command | Where-Object { $_.Name -like '*-Hos?' }",
        "Get-Command -CommandType Cmdlet | ? { $_.Name -like 'Write-H*' }",
        "Get-Command | ? Name -like 'Write-H*'",
        "Get-Command | ? { $_.Name -match 'Write-H' }",
        "(Get-Command | ? { $_.Name -like 'Write-H*' }).Name",
        "& (Get-Command | ? { $_.Name -like 'Write-H*' }) hi",
        "Get-Command | ? { $_.Name -like 'Write-H*' } > out.txt",
        "$ExecutionContext.InvokeCommand.GetCommand('Wr*-Host', 'Cmdlet')",
        "& $ExecutionContext.InvokeCommand.GetCommand('Wr*-Host', 'Cmdlet') hi",
        "& ($ExecutionContext.InvokeCommand.GetCommand('Wr*-Host', 'All')) hi",
        "$ExecutionContext.InvokeCommand.GetCommandName('Wr*-Host', $true, $true)",
        "$ExecutionContext.InvokeCommand.GetCommandName('Wr*-Host', $false, $true)",
        "$ExecutionContext.InvokeCommand.GetCmdlet('Write-Host')",
        "& $ExecutionContext.InvokeCommand.GetCmdlet('Wr*-Host') hi",
        "& $ExecutionContext.InvokeCommand.GetCmdlets('Wr*-Host') hi",
        "($ExecutionContext.InvokeCommand.GetCmdlets('Wr*-Host')).Name",
        "$ExecutionContext.InvokeCommand.GetCommand($ExecutionContext.InvokeCommand.GetCommandName('Wr*-Host', 1, 1), 'All')",
        "& $ExecutionContext.InvokeCommand.GetCmdlet.Invoke('Wr*-Host') hi",
        "$x = $ExecutionContext.InvokeCommand\n& $x.GetCmdlet('Wr*-Host') hi",
        "$ExecutionContext.InvokeCommand.GetCommandName('Wr*-Host', $true, $true) | % { & $_ hi }",
        "([string] | Get-Member -Static | ? { $_.Name -like 'Conc?t' }).Name",
        "('' | Get-Member | ? { $_.Name -like 'Tri?' }).Name",
        "('' | Get-Member -MemberType Method | ? { $_.Name -like 'Tri?' }).Name",
        "([string] | Get-Member -Static | ? { $_.Name -like 'C*' }).Name",
        "('' | gm | ? { $_.Name -like 'Sp?it' }).Name",
        "($x | Get-Member | ? { $_.Name -like 'Tri?' }).Name",
        "('' | Get-Member | ? { $_.Name -like 'Tri?' } 2>&1).Name",
        "(Get-Item Variable:E*t).Value",
        "(Get-Item Variable:ExecutionContext).Value",
        "(Get-Item Variable:/ExecutionContext).Value",
        "(Get-Item 'Variable:\\ExecutionContext').Value",
        "(Get-Item Variable:E*t).Name",
        "(Get-ChildItem Variable:E*t).Value",
        "(gci Variable:E*t).Value",
        "(Get-Item -Path Variable:E*t).Value",
        "(Get-Item Variable:x).Value",
        "$x = 1\n(Get-Item Variable:x).Value",
        "(Get-Variable x).Value",
        "(Get-Variable -Name x).Value",
        "(Get-Variable x -Scope Global).Value",
        "(Get-Variable x -Scope Script).Value",
        "(Get-Variable x -Scope Local).Value",
        "(Get-Variable x -Scope Private).Value",
        "(Get-Variable x -Scope 1).Value",
        "(Get-Variable x -Scope 1).Name",
        "(Get-Variable global:x).Value",
        "(Get-Variable global:x -Scope Script).Value",
        "(Get-Variable env:x).Value",
        "(Get-Variable 'global:').Value",
        "(Get-Variable x -ValueOnly).Value",
        "(Get-Variable x -ValueOnly:$false).Value",
        "(Get-Variable x -Exclude x).Value",
        "(Get-Variable @a).Value",
        "'x' | Get-Variable | % Value",
        "('x' | Get-Variable).Value",
        "(Get-Variable executioncontext).Value",
        "(Get-Variable executioncontext).Name",
        "(Get-Variable 'E*t').Value",
        "(Get-Variable 'Ex*Con*').Value",
        "(Get-Variable '*').Value",
        "(Get-Variable 'Ma*').Value",
        "Get-Variable x -ValueOnly",
        "$y = Get-Variable x -ValueOnly",
        "(Get-Variable x -ValueOnly).Count",
        "@(Get-Variable x -ValueOnly).Count",
        "Write-Output (Get-Variable ExecutionContext -ValueOnly)",
        "Get-Variable ExecutionContext -ValueOnly",
        "Get-Variable Host -ValueOnly",
        "Get-Variable PSVersionTable -ValueOnly",
        "Get-Variable 'E*t' -ValueOnly",
        "Get-Variable x -ValueOnly -Scope Global",
        "$ExecutionContext = 5\nGet-Variable ExecutionContext -ValueOnly",
        "Set-Variable x 5",
        "Set-Variable -Name x -Value 5",
        "Set-Variable x -Value 5",
        "Set-Variable -Value 5 x",
        "Set-Variable x 5 6",
        "Set-Variable x",
        "Set-Variable x 5 -Scope Global",
        "Set-Variable x 5 -Scope 1",
        "Set-Variable global:x 5",
        "Set-Variable global:x 5 -Scope Global",
        "Set-Variable env:x 5",
        "Set-Variable x* 5",
        "Set-Variable x 5 -Option ReadOnly",
        "Set-Variable x 5 -PassThru",
        "Set-Variable x 5 -ErrorAction SilentlyContinue",
        "Set-Variable x 5 -ea 0",
        "Set-Variable x 5 -WhatIf",
        "Set-Variable x --% 5",
        "Set-Variable executioncontext 5",
        "Write-Output (Set-Variable x 5)",
        "$y = Set-Variable x 5",
        "Set-Variable x 5 | Out-Null",
        "5 | Set-Variable x",
        "Set-Variable x $env:Path",
        "Set-Variable x 5 -Description $env:Path",
        "Set-Variable ($n) 5",
        "Set-Variable 'x' (1 + 2)",
        "Set-Variable 7 5",
        "Set-Item Variable:x 5",
        "Set-Item -Path Variable:x -Value 5",
        "Set-Item Variable:/x 5",
        "Set-Item 'Variable:\\x' 5",
        "Set-Item Variable:x* 5",
        "Set-Item Variable:global:x 5",
        "Set-Item Variable:x 5 -Force",
        "Set-Item Variable:x",
        "Set-Item Env:x 5",
        "Set-Item variable:ExecutionContext 5",
        "si Variable:x 5",
        "sv x 5",
        "if ($true) { Set-Variable x 5 }",
        "function f { Set-Variable x 5 }",
        "$a = 1, 2\n(Get-Variable a).Value",
        "Get-Command 'Wr*-Host' | % { & $_ hi }",
        "$c = Get-Command 'Wr*-Host'\n& $c hi",
    ]


SELECT = re.compile(r'(?i)get-command|gcm\b|invokecommand|get-member|\bgm\b|get-variable|gv\b|variable:|set-variable|\bsv\b|set-item|get-item|get-childitem|gci\b')


def main():
    options = [
        Ps1DeobfuscationOptions(),
        Ps1DeobfuscationOptions(preserve_bare_output=True, trust_eval=True, preserve_environment=True),
    ]
    tests = [DEOB_TESTS / 'test_wildcards.py']
    listing = TESTS / 'analysis' / 'test_listing.py'
    if listing.exists():
        tests.append(listing)
    generate(
        'wildcards',
        Ps1WildcardResolution,
        tests,
        own_snippets(),
        lambda text: SELECT.search(text) is not None,
        800,
        options,
    )


if __name__ == '__main__':
    main()
