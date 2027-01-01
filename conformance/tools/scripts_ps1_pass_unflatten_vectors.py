"""
Per-pass differential vectors for `Ps1ControlFlowDeflattening`
(`refinery.lib.scripts.ps1.deobfuscation.unflatten`), compared by
`tests/scripts_ps1_pass_unflatten.rs` against `src/scripts/ps1/deobfuscation/unflatten.rs`.

The harness is `scripts_ps1_pass_deobcore_common.py`: parse, one `Ps1ModelCache`, one run of the
pass as the pipeline runs it, the record of `changed` and the synthesized tree (or the exception).
Snippets: the string constants of the Python tests, a sample of the `dps1` corpus holding a
`while` over a `switch`, and own state machines (linear, branching, loops that unroll and loops
that do not, pattern switches, string and hexadecimal states, refusals).
"""
from __future__ import annotations

import re
import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scripts_ps1_pass_deobcore_common import DEOB_TESTS, generate  # noqa: E402

from refinery.lib.scripts.ps1.deobfuscation.unflatten import Ps1ControlFlowDeflattening  # noqa: E402
from refinery.lib.scripts.ps1.options import Ps1DeobfuscationOptions  # noqa: E402


def machine(cases: list[tuple[str, str]], init='1', cond='$s -ne 0', var='$s', switch='switch', before='', after='') -> str:
    lines = []
    if before:
        lines.append(before)
    lines.append(F'{var} = {init}')
    lines.append(F'while ({cond}) {{')
    lines.append(F'    {switch} ({var}) {{')
    for label, body in cases:
        lines.append(F'        {label} {{ {body} }}')
    lines.append('    }')
    lines.append('}')
    if after:
        lines.append(after)
    return '\n'.join(lines)


def own_snippets() -> list[str]:
    out = [
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 3"), ('3', "Write-Host c; $s = 0")]),
        machine([('1', "Write-Host a; $s = 2; break"), ('2', "Write-Host b; $s = 0; break")]),
        machine([('1', "Write-Host a; $s = 3"), ('3', "Write-Host c; $s = 2"), ('2', "Write-Host b; $s = 0")]),
        machine([('1', "if ($x -eq 1) { $s = 2 } else { $s = 3 }"), ('2', "Write-Host two; $s = 4"),
                 ('3', "Write-Host three; $s = 4"), ('4', "Write-Host end; $s = 0")]),
        machine([('1', "if ($x) { Write-Host t; $s = 2 } else { Write-Host f; $s = 0 }"), ('2', "Write-Host two; $s = 0")]),
        machine([('1', "if ($x) { $s = 2 } else { $s = 3 }"), ('2', "Write-Host two; $s = 0"), ('3', "Write-Host three; $s = 0")]),
        machine([('1', "if ($x) { $s = 2 } else { $s = 2 }"), ('2', "$s = 0")]),
        machine([('1', "if ($x) { $s = 0 } else { $s = 0 }")]),
        # Loops.
        machine([('1', "$i = 0; $s = 2"), ('2', "if ($i -lt 3) { $s = 3 } else { $s = 4 }"),
                 ('3', "Write-Host $i; $i = $i + 1; $s = 2"), ('4', "Write-Host done; $s = 0")]),
        machine([('1', "$i = 0; $s = 2"), ('2', "if ($i -lt 3) { $s = 3 } else { $s = 4 }"),
                 ('3', "Write-Host step; $i = $i + 1; $s = 2"), ('4', "Write-Host done; $s = 0")]),
        machine([('1', "$s = 2"), ('2', "if ($y -lt 3) { $s = 3 } else { $s = 4 }"),
                 ('3', "Write-Host step; $y = $y + 1; $s = 2"), ('4', "Write-Host done; $s = 0")]),
        machine([('1', "$s = 2"), ('2', "if ($y -ge 3) { $s = 4 } else { $s = 3 }"),
                 ('3', "Write-Host step; $s = 2"), ('4', "Write-Host done; $s = 0")]),
        machine([('1', "$s = 2"), ('2', "Write-Host forever; $s = 2")]),
        machine([('1', "$s = 2"), ('2', "Write-Host a; $s = 3"), ('3', "Write-Host b; $s = 2")]),
        machine([('1', "$i = 0; $s = 2"), ('2', "if ($i -lt 2) { $s = 3 } else { $s = 0 }"),
                 ('3', "if ($q) { $s = 5 } else { $s = 6 }"), ('5', "Write-Host q; $i = $i + 1; $s = 2"),
                 ('6', "Write-Host nq; $i = $i + 1; $s = 2")]),
        machine([('1', "$i = 0; $s = 2"), ('2', "if ($i -lt 2) { $s = 3 } else { $s = 0 }"),
                 ('3', "if ($q) { $s = 5 } else { $s = 0 }"), ('5', "Write-Host q; $i = $i + 1; $s = 2")]),
        machine([('1', "$i = 0; $s = 2"), ('2', "if ($i -lt 600) { $s = 3 } else { $s = 0 }"),
                 ('3', "$i = $i + 1; $s = 2")]),
        # States of other types and spellings.
        machine([("'a'", "Write-Host a; $s = 'b'"), ("'b'", "Write-Host b; $s = 'z'")], init="'a'", cond="$s -ne 'z'"),
        machine([("'a'", "Write-Host a; $s = 'B'"), ("'b'", "Write-Host b; $s = 'z'")], init="'a'", cond="$s -ne 'z'"),
        machine([("'a'", "Write-Host a; $s = 'b'"), ("'A'", "Write-Host A; $s = 'z'")], init="'a'", cond="$s -ne 'z'"),
        machine([("'a'", "Write-Host a; $s = 'b'"), ("'b'", "Write-Host b; $s = 'z'")], init="'a'", cond="$s -ne 'z'",
                switch='switch -regex'),
        machine([("'ab'", "Write-Host a; $s = 'b'"), ("'b'", "Write-Host b; $s = 'z'")], init="'ab'", cond="$s -ne 'z'",
                switch='switch -regex'),
        machine([("'a'", "Write-Host a; $s = 'b'"), ("'b'", "Write-Host b; $s = 'z'")], init="'a'", cond="$s -ne 'z'",
                switch='switch -wildcard'),
        machine([("'a*'", "Write-Host a; $s = 'b'"), ("'b'", "Write-Host b; $s = 'z'")], init="'a*'", cond="$s -ne 'z'",
                switch='switch -wildcard'),
        machine([("'a'", "Write-Host a; $s = 'b'"), ("'b'", "Write-Host b; $s = 'z'")], init="'a'", cond="$s -ne 'z'",
                switch='switch -casesensitive'),
        machine([("'a'", "Write-Host a; $s = 'A'"), ("'A'", "Write-Host A; $s = 'z'")], init="'a'", cond="$s -cne 'z'",
                switch='switch -casesensitive'),
        machine([('0xFFFFFFFF', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0")], init='0xFFFFFFFF'),
        machine([('-1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0")], init='0xFFFFFFFF'),
        machine([('1', "Write-Host a; $s = 2"), ('2.0', "Write-Host b; $s = 0")]),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0"), ('2.0', "Write-Host c; $s = 0")]),
        machine([('1', "Write-Host a; $s = 2"), ('1', "Write-Host b; $s = 0")]),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0"), ('default', "Write-Host d; $s = 0")]),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0")], cond='$s -gt 0'),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 5")], cond='$s -lt 5'),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0")], cond='$s'),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0")], cond='$s -ne (Get-Random)'),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0")], cond='$s -ne $t'),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0")], var='$script:s', cond='$script:s -ne 0'),
        machine([('1', "Write-Host a; $local:s = 2"), ('2', "Write-Host b; $s = 0")], var='$local:s', cond='$s -ne 0'),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0")], init='(1)'),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0")], init='3'),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host $s; $s = 0")]),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host $_; $s = 0")]),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host $switch; $s = 0")]),
        machine([('1', "Write-Host a; $s = 2"), ('2', "break outer; $s = 0")]),
        machine([('1', "Write-Host a; continue; $s = 2"), ('2', "$s = 0")]),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0")], after='Write-Host $s'),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0")], after='Write-Host after'),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0")], before='$s = 9; Write-Host before'),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0")], before='function f { $s }'),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; f; $s = 0")], before='function f { $s }'),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0")], after='Get-Variable s'),
        machine([('1', "Write-Host a; $s = 2"), ('2', "Write-Host b; $s = 0")], after='Invoke-Expression $code'),
        machine([('1', "Write-Host a; $s += 1"), ('2', "Write-Host b; $s = 0")]),
        machine([('1', "$t = 5; $s = 2"), ('2', "Write-Host $t; $s = 0")]),
        "$s = 1\nWrite-Host between\n" + machine([('1', "Write-Host a; $s = 2"), ('2', "$s = 0")], init='1')[7:],
        "$s = 1\n$s = 2\nwhile ($s -ne 0) { switch ($s) { 2 { Write-Host two; $s = 0 } } }",
        "$s = 1\nSet-Variable s 3\nwhile ($s -ne 0) { switch ($s) { 1 { Write-Host one; $s = 0 } } }",
        "$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { Write-Host one; $s = 0 } } }\n$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { Write-Host again; $s = 0 } } }",
        "function g {\n$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { Write-Host one; $s = 0 } } }\n}",
        "function g {\nWrite-Host $s\n$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { Write-Host one; $s = 0 } } }\n}",
        "function g {\n$s = 7\nWrite-Host $s\n$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { Write-Host one; $s = 0 } } }\n}",
        "$x = $(\n$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { 'one'; $s = 0 } } }\n)",
        "& {\n$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { 'one'; $s = 0 } } }\n}",
        "$s = 1\nwhile ($s -ne 0) { switch -file ($s) { 1 { 'one'; $s = 0 } } }",
        "$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { 'one'; $s = 0 } }; Write-Host extra }",
        "$s = 1\nwhile ($s -ne 0) { switch ($t) { 1 { 'one'; $s = 0 } } }",
        "$s = 1\nwhile ($s -ne 0 -and $t) { switch ($s) { 1 { 'one'; $s = 0 } } }",
        "$s = 1\n:outer while ($s -ne 0) { switch ($s) { 1 { 'one'; $s = 0 } } }",
        "$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { 'one'; $s = 0 } 2 { } } }",
        "$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { 'one'; $s = 0 } 2 { 'two'; $s = 1; break } } }",
        "$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { if ($x) { 'a'; $s = 2; break } else { 'b'; $s = 0; break } } 2 { $s = 0 } } }",
        "$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { if ($x) { $s = 2 } elseif ($y) { $s = 0 } else { $s = 0 } } 2 { $s = 0 } } }",
        "$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { if ($_) { $s = 2 } else { $s = 0 } } 2 { $s = 0 } } }",
        "$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { if ($x) { } else { $s = 0 } } } }",
        "$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { if (-not $x) { 'n'; $s = 0 } else { $s = 0 } } } }",
        "$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { if ($x) { $s = 0 } else { 'f'; $s = 0 } } } }",
        "$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { if ($a -eq $b) { $s = 0 } else { 'f'; $s = 0 } } } }",
        "$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { if (!$a) { $s = 0 } else { 'f'; $s = 0 } } } }",
        "$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { if (($a -gt 1)) { $s = 0 } else { 'f'; $s = 0 } } } }",
        "$s = 1\nwhile ($s -ne 0) { switch ($s) { 1 { if ($a -like 'x') { $s = 0 } else { 'f'; $s = 0 } } } }",
    ]
    return out


SELECT = re.compile(r'(?is)while\s*\(.*switch')


def main():
    options = [
        Ps1DeobfuscationOptions(),
        Ps1DeobfuscationOptions(preserve_bare_output=True, trust_eval=True, preserve_environment=True),
    ]
    generate(
        'unflatten',
        Ps1ControlFlowDeflattening,
        [DEOB_TESTS / 'test_unflatten.py'],
        own_snippets(),
        lambda text: SELECT.search(text) is not None,
        800,
        options,
    )


if __name__ == '__main__':
    main()
