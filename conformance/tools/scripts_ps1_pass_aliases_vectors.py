"""
Vectors for `Ps1AliasInlining` (`refinery.lib.scripts.ps1.deobfuscation.aliases`), compared by
`tests/scripts_ps1_pass_aliases.rs`. See `scripts_ps1_pass_deobcore_common.py`.
"""
from __future__ import annotations

import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scripts_ps1_pass_deobcore_common import DEOB_TESTS, SHAPES, calibrate, generate  # noqa: E402

from refinery.lib.scripts.ps1.deobfuscation.aliases import Ps1AliasInlining  # noqa: E402

OWN = [
    "gci; ls; dir; iex 'x'; % { $_ }; ? { $_ }; select -first 1",
    "get-childitem; GET-CONTENT x; write-host 1",
    "Set-Alias x Write-Host; x 1",
    "Set-Alias x Write-Host; x 1; $?",
    "Set-Alias -Name x -Value Write-Host; x 1",
    "New-Alias x Write-Host; x 1",
    "Set-Alias x Write-Host > out.txt; x 1",
    "Set-Alias x Write-Host; Get-Alias x; x 1",
    "Set-Alias x Write-Host; Set-Alias y Write-Output; x 1; y 2",
    "Set-Alias x 'a b'; x",
    "Set-Alias x Write-Host -Force; x 1",
    "Set-Alias x Write-Host -Scope Global; x 1",
    "function f { Set-Alias x Write-Host; x 1 }; f",
    "Set-Alias x Write-Host; Export-ModuleMember -Alias x; x 1",
    "Set-Alias gc Write-Host; gc 1",
    "Set-Alias x Invoke-Expression; x 'Write-Host hi'",
    "Set-Alias x Write-Host; & x 1; . x 2",
    "Set-Alias x Write-Host; x 1; Set-Alias x Write-Output; x 2",
    "sal x Write-Host; x 1",
    "Set-Alias x Write-Host; ${function:y} = { 1 }; x 1",
    "Set-Alias x Write-Host; $x = Get-Command x; x 1",
    "Set-Alias 'x y' Write-Host; & 'x y' 1",
    "Set-Alias x '1abc'; x",
    "foreach-object { 1 }; where-object { 1 }",
]

TESTS = [
    DEOB_TESTS / 'test_aliases.py',
    DEOB_TESTS / 'test_command_trust_name_precision.py',
    DEOB_TESTS / 'test_command_definition_keywords.py',
]


def select(text: str) -> bool:
    return True


if __name__ == '__main__':
    if 'calibrate' in sys.argv[1:]:
        calibrate('aliases', Ps1AliasInlining, SHAPES)
        sys.exit(0)
    generate('aliases', Ps1AliasInlining, TESTS, OWN, select, 0)
