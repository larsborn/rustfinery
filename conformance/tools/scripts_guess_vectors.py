"""
Generator of `conformance/core/scripts_guess.jsonl`: what `refinery.lib.scripts.guess` computes
for a corpus of small benign scripts written for this purpose (no third-party or malware corpus).

Each line holds the input (`h:` hex of UTF-8 or arbitrary bytes), and

- `guess`: `guess_language(bytes)`, the language name or `null`;
- `name`, `errors`: the name and the error count of `select_backend` over the default backends
  (ps1, vba, js) on the decoded text, or `null` for both where it returns `None`.

The corpus (`corpus()`) is also used by `temp/defu/questions.py` to ask the reference unit `defu`.

usage: scripts_guess_vectors.py [output.jsonl]
"""
from __future__ import annotations

import codecs
import json
import sys

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

PS1 = [
    "Write-Host 'hello'",
    "$name = 'world'\nWrite-Output \"Hello, $name\"",
    "$items = 1..5 | ForEach-Object { $_ * 2 }\n$items -join ','",
    "function Get-Square([int]$n) { return $n * $n }\nGet-Square 7",
    "$s = [char]72 + [char]105\nWrite-Host $s",
    "if ($env:USERNAME -eq 'x') { 'a' } else { 'b' }",
    "$h = @{ a = 1; b = 2 }\n$h.Keys | Sort-Object | ForEach-Object { \"$_=$($h[$_])\" }",
    "Get-ChildItem -Path . -Filter *.txt | Where-Object { $_.Length -gt 10 } | Select-Object Name",
    "$x = 'abc'.ToUpper()\n$y = $x.Replace('B', 'b')\n$y",
    "param([string]$Path = '.')\nforeach ($f in Get-ChildItem $Path) { $f.Name }",
    "$a = 'h','e','l','l','o'\n-join $a",
    "try { 1/0 } catch { Write-Warning $_.Exception.Message } finally { 'done' }",
    "$t = \"{0}-{1}\" -f 'left', 'right'\n$t",
    "switch (3) { 1 { 'one' } 3 { 'three' } default { 'other' } }",
    "[string]::Join('+', @(1, 2, 3))",
    "$i = 0\nwhile ($i -lt 3) { $i++ }\n$i",
]

VBA = [
    "Sub Hello()\n    MsgBox \"Hello\"\nEnd Sub",
    "Option Explicit\n\nFunction Add(a As Integer, b As Integer) As Integer\n    Add = a + b\nEnd Function",
    "Dim s As String\ns = \"a\" & \"b\" & Chr(67)\nDebug.Print s",
    "Sub Loop1()\n    Dim i As Long\n    For i = 1 To 10\n        Debug.Print i\n    Next i\nEnd Sub",
    "Private Sub Test()\n    If x > 1 Then\n        y = 2\n    ElseIf x = 0 Then\n        y = 3\n    Else\n        y = 4\n    End If\nEnd Sub",
    "Sub W()\n    Dim n\n    n = 0\n    Do While n < 5\n        n = n + 1\n    Loop\nEnd Sub",
    "Public Const Greeting As String = \"hi\"\n' a comment\nSub Show()\n    MsgBox Greeting, vbOKOnly, \"Title\"\nEnd Sub",
    "Sub Sel()\n    Select Case v\n        Case 1\n            r = \"one\"\n        Case Else\n            r = \"many\"\n    End Select\nEnd Sub",
    "Function Rev(t As String) As String\n    Dim k As Integer\n    For k = Len(t) To 1 Step -1\n        Rev = Rev & Mid(t, k, 1)\n    Next\nEnd Function",
    "Sub Arr()\n    Dim a(3) As Integer\n    a(0) = 1: a(1) = 2\n    ReDim Preserve a(5)\nEnd Sub",
    "Attribute VB_Name = \"Module1\"\nSub Auto()\n    Call Helper(1, 2)\nEnd Sub\nSub Helper(x, y)\nEnd Sub",
    "Sub With1()\n    With Application\n        .ScreenUpdating = False\n    End With\nEnd Sub",
    "Dim d\nSet d = CreateObject(\"Scripting.Dictionary\")\nd.Add \"k\", 1\nWScript.Echo d.Count",
    "Sub E()\n    On Error Resume Next\n    x = 1 / 0\n    On Error GoTo 0\nEnd Sub",
]

JS = [
    "var x = 1; console.log(x);",
    "function add(a, b) { return a + b; }\nconsole.log(add(2, 3));",
    "const f = (a) => a * 2;\nlet r = [1, 2, 3].map(f);",
    "var o = { name: 'n', value: 42, nested: { k: [1, 2] } };\nconsole.log(o.nested.k[1]);",
    "for (var i = 0; i < 10; i++) { if (i % 2 === 0) continue; total += i; }",
    "class Point { constructor(x, y) { this.x = x; this.y = y; } norm() { return Math.hypot(this.x, this.y); } }",
    "var s = `value: ${1 + 2}`;\nvar re = /ab+c/gi;\nre.test(s);",
    "(function () { 'use strict'; var a = []; a.push(1); return a.length; })();",
    "try { JSON.parse('{}'); } catch (e) { console.error(e); } finally { done = true; }",
    "var t = typeof undefined === 'undefined' ? null : void 0;",
    "async function go() { const v = await Promise.resolve(3); return v ?? 0; }",
    "var m = new Map(); m.set('a', 1); for (const [k, v] of m) { console.log(k, v); }",
    "switch (n) { case 1: s = 'one'; break; default: s = 'other'; }",
    "var str = String.fromCharCode(72, 105) + 'x'.repeat(3);\ndocument.write(str);",
    "let {a, b: [c, ...d]} = obj;\nexport default a;",
    "do { n >>>= 1; } while (n !== 0 && !stop);",
]

SHORT = [
    "", " ", "\n", "x", "1", "a = 1", "a = 1;", "f()", "f(1, 2)", "'text'", "\"text\"", "x.y",
    "Sub A()\nEnd Sub", "var a", "Write-Host x", "{}", "[]", "()", "a + b", "#", "//", "'", "\"",
    "Rem x", "@", "$", "$x", "%", "a::b", "<>", "=>", "x =", "if", "End", "End If", ";;;;",
]

GARBAGE = [
    ")))) a", "]]]] }}}} text", ")(", ")\n", "}}}}}}}}}} x y z", "@@@@ ))))", "\\\\\\\\ ))) aaa",
    ") ) ) ) ) ) ) ) ) ) ) ) a", "))))))))))))))))))))))))))))))) x", "?:?:?: )))) ]]]] x",
    "} x = 1", "} } } var a = 1", ") Sub A()\nEnd Sub", "]]] Write-Host 1", "`` )) x",
]

#: Inputs that no grammar reads to more than half (found by a search over punctuation), and
#: their neighbours at and around the threshold of one half.
UNREAD = [
    "))\n", ")) ", ">>\n", "!)\n", ")>\n", ")))\n", "))> ", "!))\n", "+))\n", "-))\n", ">);>!",
    "+)>!\n", ">))=\n", ")>,>\n", "*>)*\n", "%))>\n", ">;>,\n", "+);!\n", "))))))))))\n",
    ")\n", ") ", ")\n\n", ")) \n", "))  ", ")))  \n", "))\n\n\n", ")))\n\n", ")))\nx",
    ")))\n\n\n", "))))\n\n\n\n", ")))))\n\n\n\n", ")))\n1", "))\nab", ">>>>\n", "}}}}\n",
    "]]]]\n", "))))))\nWrite-Host 1", "))))))\nvar a = 1;", "))\r\n", "))\t", "éé)\n",
]


def truncations(text: str):
    n = len(text)
    seen = set()
    for cut in (1, 2, 3, n // 4, n // 3, n // 2, 2 * n // 3, 3 * n // 4, n - 3, n - 2, n - 1):
        if 0 < cut < n and cut not in seen:
            seen.add(cut)
            yield text[:cut]


def corpus() -> list[bytes]:
    out: list[bytes] = []

    def add(item: str | bytes):
        if isinstance(item, str):
            item = item.encode('utf8')
        if item not in out:
            out.append(item)

    for group in (PS1, VBA, JS, SHORT, GARBAGE, UNREAD):
        for text in group:
            add(text)
    for group in (PS1, VBA, JS):
        for text in group:
            for cut in truncations(text):
                add(cut)
            add(text.replace('\n', '\r\n'))
            add(text + '\n)')
            add(')\n' + text)
            add(text + ' ]]]] ')
    # mixtures of the languages
    for a in PS1[:6]:
        for b in VBA[:4] + JS[:4]:
            add(a + '\n' + b)
            add(b + '\n' + a)
    for a in VBA[:6]:
        for b in JS[:6]:
            add(a + '\n' + b)
    # non-ASCII text and bytes that are no text
    for text in (
        "Write-Host 'grüße'", "MsgBox \"été\"\nEnd Sub", "var s = '☃';",
        "éééé ))))", "))))) éé", "x = \"\U0001F600\"", "é))))))",
        "Sub A()\n    s = \"中文\"\nEnd Sub\n)))",
    ):
        add(text)
    for raw in (
        b"\xff\xfe\xfd", b"var a = '\xff';", b"Write-Host '\x80\x81'", b"\x00\x01\x02 ))))", b"\xff))))))",
        b"))))))\xff", b"\xef\xbb\xbfWrite-Host 1", b"Sub A()\n\x9c\nEnd Sub", b"\x00" * 8,
    ):
        add(raw)
    return out


def main():
    from refinery.lib.scripts.guess import ScriptBackend, guess_language, select_backend
    from refinery.lib.scripts.js.model import JsErrorNode
    from refinery.lib.scripts.js.parser import JsParser
    from refinery.lib.scripts.ps1.model import Ps1ErrorNode
    from refinery.lib.scripts.ps1.parser import Ps1Parser
    from refinery.lib.scripts.vba.model import VbaErrorNode
    from refinery.lib.scripts.vba.parser import VbaParser

    backends = (
        ScriptBackend('ps1', Ps1Parser, Ps1ErrorNode),
        ScriptBackend('vba', VbaParser, VbaErrorNode),
        ScriptBackend('js', JsParser, JsErrorNode),
    )
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'conformance' / 'core' / 'scripts_guess.jsonl'
    count = 0
    with path.open('w', encoding='utf8', newline='\n') as fd:
        for data in corpus():
            text = codecs.decode(data, 'utf8', 'surrogateescape')
            sel = select_backend(text, backends)
            record = {
                'input': 'h:' + data.hex(),
                'guess': guess_language(data),
                'name': None if sel is None else sel.name,
                'errors': None if sel is None else sel.errors,
            }
            fd.write(json.dumps(record) + '\n')
            count += 1
    print(F'{count} vectors written to {path}')


if __name__ == '__main__':
    main()
