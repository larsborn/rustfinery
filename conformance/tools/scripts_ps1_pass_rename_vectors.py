"""
Vectors for `Ps1VariableRenaming` (`refinery.lib.scripts.ps1.deobfuscation.rename`), compared by
`tests/scripts_ps1_pass_rename.rs`. See `scripts_ps1_pass_deobcore_common.py`.
"""
from __future__ import annotations

import re
import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scripts_ps1_pass_deobcore_common import DEOB_TESTS, SHAPES, calibrate, generate  # noqa: E402

from refinery.lib.scripts.ps1.deobfuscation.rename import Ps1VariableRenaming  # noqa: E402

A = 'a' * 85
B = 'b' * 90
C = 'c' * 81
D = 'D' * 82

OWN = [
    F"${A} = 1; ${B} = ${A}; Write-Host ${B}",
    F"${A} = 1; $short = 2",
    F"${{{A}}} = 1; $global:{B} = 2; $script:{A}; $env:{C}",
    F"Write-Host ${C}; ${A} = 1",
    F"Set-Variable '{A}' 1; ${A}; ${B} = 2",
    F"${A} = 1; $h = @{{ {B} = 1 }}; ${B} = 2",
    F"${A}.{B}; ${B} = 1",
    F"function f {{ param(${A}) ${A} }}; f -{A} 1; ${B} = 2",
    F"function f {{ param(${A}) ${A} }}; f -{A[:10]} 1",
    F"function f {{ param(${A}) ${A} }}; g -{A} 1",
    F"function f {{ param(${A}) ${A} }}; Write-Host -{A} 1",
    F"foreach (${A} in 1..3) {{ ${B} += ${A} }}",
    F"class K {{ [int]${A} }}; ${B} = 1",
    F"${D} = 1; ${D.lower()} = 2; $_ ; $true; $args",
    F"${A}, ${B} = 1, 2; [int]${C} = 3",
    F"Get-Variable; ${A} = 1",
    F"${A} = 1; iex '${A}'",
    F"${{{A}:x}} = 1",
    F"$using:{A}; $private:{B} = 1; $local:{C}",
    F"${A} = 1; ${C} = 2; ${B} = 3; Write-Host ${C} ${B} ${A}",
]

TESTS = [
    DEOB_TESTS / 'test_rename.py',
]

LONG = re.compile(r'\$\{?[\w:]{81,}')


def select(text: str) -> bool:
    return LONG.search(text) is not None


VARIABLE = re.compile(r'\$(\w+)')
SKIP = {'_', 'true', 'false', 'null', 'args', 'input', 'psitem', 'this', 'env', 'pshome', 'ofs', 'error'}


def lengthened(text: str) -> str:
    def sub(match):
        name = match.group(1)
        if name.lower() in SKIP:
            return match.group(0)
        return '$' + name + '_' + 'q' * 80
    return VARIABLE.sub(sub, text)


def derived() -> list[str]:
    """
    The test snippets of the reference with every variable name lengthened past the threshold,
    so that the pass activates on them.
    """
    from scripts_ps1_pass_deobcore_common import all_test_strings, usable
    seen = set()
    found = []
    for text in all_test_strings():
        if '$' not in text or len(text) >= 1500 or not usable(text):
            continue
        variant = lengthened(text)
        if variant not in seen:
            seen.add(variant)
            found.append(variant)
    return found


if __name__ == '__main__':
    if 'calibrate' in sys.argv[1:]:
        calibrate('rename', Ps1VariableRenaming, SHAPES)
        sys.exit(0)
    generate('rename', Ps1VariableRenaming, TESTS, OWN + derived(), select, 0)
