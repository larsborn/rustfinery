"""
Vectors for `Ps1Simplifications` (`refinery.lib.scripts.ps1.deobfuscation.simplify`), compared by
`tests/scripts_ps1_pass_simplify.rs`. See `scripts_ps1_pass_deobcore_common.py`.
"""
from __future__ import annotations

import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scripts_ps1_pass_deobcore_common import DEOB_TESTS, SHAPES, calibrate, generate  # noqa: E402

from refinery.lib.scripts.ps1.deobfuscation.simplify import Ps1Simplifications  # noqa: E402

OWN = [
    "$e`x`a = 1; ${simple} = 2; ${not simple} = 3; $TRUE; $null; $PsHoMe",
    "$env:path; $ENV:windir; $env:NotKnown; $env:comspec",
    "function f`o`o { 1 }; class C`l { }",
    "('abc'); (1); (1.5); ([int]); ($x); [byte[]](0x80); [int](5)",
    "$($x); $([int]$s); $('a'); $(5); $([int]); $(1;2); \"$(1)\"",
    "\"a$('b')c\"; \"$(0xFF)\"; \"$([char]65)\"; \"$(1,2,3)\"; \"$x$('y')\"",
    "$x.'ToString'(); $x.\"Len`gth\"; $x.'not simple'; $x.('a'+'b')",
    "1 -EQ 2; 'a' -IMATCH 'b'; -NOT $x; -bnot 5; 1 -bAnD 2",
    "Get-ChildItem -recurse -fi *.txt; gci -Recurse; dir -erroraction silentlycontinue",
    "Add-Member -Type NoteProperty; Remove-Item -ea 0; openssl -in x",
    "function Remove-Item { param($EA) }; Remove-Item -ea 0",
    "Write-Host -foregroundcolor red -nonewline 'x'; Write-Host -f`oregroundcolor red",
    "[system.string]::Empty; [STRING]$x; [System.Text.Encoding]::UTF8; [int[]]$a",
    "&('Write-Host') 1; &(\"Write-Host\") 2; & 'Get-Date'; . 'Get-Date'; . helper",
    "& \"Write-Host\" 'x'; &'Get-ChildItem'; & 'a b'; & 'Get-*'; & $x",
    "function g { }; . g; . Get-Process; & ('g')",
    "'Write-Host' | Out-Null; & (\"iex\") 'x'",
    "New-Object system.net.webclient; New-Object -TypeName system.text.stringbuilder",
    "New-Object -ComObject wscript.shell; Get-WmiObject -Class win32_process; Get-CimInstance win32_bios",
    "New-Object 'system.collections.arraylist'; New-Object -Class 'x'",
    "Get-WmiObject -class 'win32_operatingsystem'; gwmi win32_service",
    "$x = $(Get-Date); $y = $($a.b)",
    "$a = \"$($b = 1)\"; \"$(\"inner\")\"",
    "Invoke-Expression -command 'x'; iex -c 'y'",
    "Start-Process -windowstyle hidden -filepath powershell -argumentlist '-nop'",
]

TESTS = [
    DEOB_TESTS / 'test_simplify.py',
    DEOB_TESTS / 'test_typenames.py',
]


def select(text: str) -> bool:
    return True


if __name__ == '__main__':
    if 'calibrate' in sys.argv[1:]:
        calibrate('simplify', Ps1Simplifications, SHAPES)
        sys.exit(0)
    generate('simplify', Ps1Simplifications, TESTS, OWN, select, 0)
