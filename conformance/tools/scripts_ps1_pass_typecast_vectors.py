"""
Vectors for `Ps1TypeCasts` (`refinery.lib.scripts.ps1.deobfuscation.typecast`), compared by
`tests/scripts_ps1_pass_typecast.rs`. See `scripts_ps1_pass_deobcore_common.py`.
"""
from __future__ import annotations

import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scripts_ps1_pass_deobcore_common import DEOB_TESTS, SHAPES, calibrate, generate  # noqa: E402

from refinery.lib.scripts.ps1.deobfuscation.typecast import Ps1TypeCasts  # noqa: E402

OWN = [
    "[int]'5'; [int]'abc'; [byte]300; [char]65; [string]5; [double]'1.5'",
    "'5' -as [int]; 'abc' -as [int]; 300 -as [byte]; 65 -as [char]",
    "[type]'System.String'; [type]'Foo]Bar'; [type]'a b'; [type]$x",
    "[string](1,2,3); [string]@(1,2); $OFS = '-'; [string](1,2)",
    "[char[]](72,105); [byte[]](1,2); [int[]]'1'",
    "[bool]1; [bool]''; [bool]'a'; [long]5; [decimal]'1.5'",
    "[int]5; [string]'a'; [int]$x; [unknowntype]5",
    "[Text.Encoding]5; [System.Type]'int'; [type]'int[]'",
    "$x = [int]'7'; Write-Host ([char]0x41)",
    "[int](1 + 2); [string]([char]65 + [char]66)",
    "[char]'ab'; [int]'0x10'; [int]' 5 '; [int]''",
    "[string]$null; [int]$null; [bool]$null",
    "[version]'1.2'; [guid]'x'; [regex]'a'",
]

TESTS = [
    DEOB_TESTS / 'test_typecast.py',
    DEOB_TESTS / 'test_open_world_cast_folding.py',
]


def select(text: str) -> bool:
    return '[' in text


if __name__ == '__main__':
    if 'calibrate' in sys.argv[1:]:
        calibrate('typecast', Ps1TypeCasts, SHAPES)
        sys.exit(0)
    generate('typecast', Ps1TypeCasts, TESTS, OWN, select, 0)
