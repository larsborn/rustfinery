"""
Vectors for `Ps1ExpandableStringHoist` (`refinery.lib.scripts.ps1.deobfuscation.expandable`),
compared by `tests/scripts_ps1_pass_expandable.rs`. See `scripts_ps1_pass_deobcore_common.py`.
"""
from __future__ import annotations

import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scripts_ps1_pass_deobcore_common import DEOB_TESTS, SHAPES, calibrate, generate  # noqa: E402

from refinery.lib.scripts.ps1.deobfuscation.expandable import Ps1ExpandableStringHoist  # noqa: E402

OWN = [
    "\"a$($x = 1)b\"",
    "Write-Host \"a$($x = 1)b\"",
    "$y = \"a$($x = 1)b$($z = 2)c\"",
    "\"$()\"; \"a$()b\"",
    "\"a$($x = 1; $y = 2)b\"",
    "\"a$(Get-Date)b\"",
    "\"$env:APPDATA$($z=1)\\dropper.exe\"",
    "if ($c) { \"a$($x = 1)b\" }",
    "if (\"a$($x = 1)b\") { 1 }",
    "$c -and \"a$($x = 1)b\"",
    "f \"a$($x = 1)b\"",
    "Write-Host 1 \"a$($x = 1)b\"",
    "Write-Host 'k' \"a$($x = 1)b\"",
    "$x | f \"a$($y = 1)b\"",
    "\"a$($x = 1 > out.txt)b\"",
    "\"a$([void]1)b\"; \"a$($null = f)b\"",
    "{ \"a$($x = 1)b\" }",
    "\"o$(\"i$($x = 1)j\")p\"",
    "trap { continue }; \"a$($x = 1; $y = f)b\"",
    "while ($true) { \"a$($x = 1)b\"; break }",
    "$a = @(\"a$($x = 1)b\", \"c$($y = 2)d\")",
    "\"$($x = 1)\" + \"$($y = 2)\"",
    "$h = @{ k = \"a$($x = 1)b\" }",
]

STRINGS = [
    '"a$($x = 1)b"',
    '"$($x = 1; $y = 2)"',
    '"a$()b"',
    '"a$(f)b"',
    '"x$($null = f)y"',
    '"a$([void](g))b"',
    '"a$($x = 1 > o.txt)b"',
    '"o$("i$($x = 1)j")p"',
    '"a$($x++)b"',
    '"$($x += 1)$env:x"',
    '"a$($x = 1)b$($y = $x)c"',
]

CONTEXTS = [
    '{s}', 'Write-Host {s}', '$v = {s}', 'f 1 {s}', "f 'k' {s}", 'f $z {s}', 'f -p {s}',
    '$c -and {s}', '{s} -and $c', 'if ({s}) {{ 1 }}', 'if ($c) {{ {s} }}', '@({s}, 1)',
    '1, {s}', '$a[{s}]', '{s} | f', '$q | f {s}', 'return {s}', 'foreach ($i in 1) {{ {s} }}',
    'trap {{ continue }}; {s}', 'trap {{ continue }}; f {s}', '$h = @{{ k = {s} }}', '({s})',
    '$({s})', '[string]{s}', '{s}.Length', '$x.M({s})', '& {{ {s} }}', '$y = 1; {s}; $y',
    '(1 + 2) + {s}', '$x + {s}', "'a' + {s}", 'f (g) {s}', '-not {s}',
]


def combos() -> list[str]:
    return [context.format(s=string) for string in STRINGS for context in CONTEXTS]


TESTS = [
    DEOB_TESTS / 'test_expandable.py',
]


def select(text: str) -> bool:
    return '$(' in text


if __name__ == '__main__':
    if 'calibrate' in sys.argv[1:]:
        calibrate('expandable', Ps1ExpandableStringHoist, SHAPES)
        sys.exit(0)
    generate('expandable', Ps1ExpandableStringHoist, TESTS, OWN + combos(), select, 0)
