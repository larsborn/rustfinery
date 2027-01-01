"""
Vectors for the shared modules of the PowerShell passes `helpers`, `removal` and `substitution`
(`refinery.lib.scripts.ps1.deobfuscation.{helpers,removal,substitution}`), compared by
`tests/scripts_ps1_deobcore_helpers.rs`. A node is named by its index in `walk_in_order` of the
parsed root. Writes `conformance/core/scripts_ps1_deobcore_helpers.jsonl`, one row per snippet:

- `names`: `is_bare_command_name` of names (the snippet's command names and string values);
- `texts`: per text, `read_code` (None / parses), `runs_as_nothing`;
- `nodes`: per node, a list of facts (see `node_facts`);
- `switch`: `switch_clause_body` of every switch clause body;
- `rename`: `set_command_name(first command, name)` for a few names, with the result and the text;
- `plan`: a `Ps1RemovalPlan` over the script body proposing the removal of every statement;
- `plans`: a `Ps1RemovalPlans` proposing the removal of every expression statement in the tree;
- `subst`: `substitute_statement` of every statement of the script body by itself after a copy.
"""
from __future__ import annotations

import json
import sys
import threading

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scripts_ps1_pass_deobcore_common import DEOB_TESTS, all_test_strings, test_strings, usable  # noqa: E402

from refinery.lib.scripts import _clone_node  # noqa: E402
from refinery.lib.scripts.ps1.analysis import Ps1ModelCache  # noqa: E402
from refinery.lib.scripts.ps1.deobfuscation import helpers as H  # noqa: E402
from refinery.lib.scripts.ps1.deobfuscation import removal as R  # noqa: E402
from refinery.lib.scripts.ps1.deobfuscation import substitution as S  # noqa: E402
from refinery.lib.scripts.ps1.model import (  # noqa: E402
    Ps1CommandInvocation,
    Ps1ExpressionStatement,
    Ps1HereString,
    Ps1InvokeMember,
    Ps1StringLiteral,
    Ps1SwitchStatement,
)
from refinery.lib.scripts.ps1.options import Ps1DeobfuscationOptions  # noqa: E402
from refinery.lib.scripts.ps1.parser import Ps1Parser  # noqa: E402
from refinery.lib.scripts.ps1.synth import Ps1Synthesizer  # noqa: E402

HERE = Path(__file__).resolve().parents[1]

OWN = [
    "Write-Host 1 > out.txt; Get-Item x 2>&1; $a = 1",
    "trap { continue }; $x = 1; Write-Host 2; throw 'e'",
    "try { $a = 1 } catch { Write-Host $_ }",
    "try { 1 } finally { 2 }",
    "switch ($x) { 1 { 'a'; break } 2 { $_ } default { $switch } }",
    "switch ($x) { 1 { 1..3 | % { $_ } } 2 { continue } 3 { break outer } }",
    "function f { $_ }; switch (1) { 1 { f } }",
    "1, 2 | % { $_ * 2 }; 1 | foreach { 1 }; 1 | ForEach-Object -Process { 1 }",
    "[Text.Encoding]::UTF8.GetString($b); [System.Text.Encoding]::ASCII.GetString($b); [Convert]::FromBase64String('')",
    "$PSItem; $_; $global:_; ${_}",
    "$y = if ($c) { 1 } else { 2 }; $z = $(1); @(1); { 2 }",
    "Get-Variable x -Bogus; Write-Host",
    "Set-Alias x y; x; $?",
    "iex 'x' > C:\\o.txt",
    "$Null = Get-Date; [void](Get-Date); Get-Date | Out-Null",
    "if ($true) { trap { 'x' }; 1 }",
    "$x = 1; $x; $y",
]

NAMES = [
    'Write-Host', 'a b', '#x', 'if', 'foreach', "'x'", '\u2018x', 'x;y', 'x|y', 'x>y', '1abc',
    'x$', 'x`y', 'Get-ChildItem', '%', '?', 'iex', '.\\x.ps1', 'C:\\x', 'x(y)', 'x{y}', 'x,y',
    '-x', '--', '@x', '$x', '&', 'x&y', 'a.b', 'x[1]', 'x=1', 'x#', 'function', 'filter', 'class',
    'x\u00a0y', 'x\ty', '', 'Ñ', 'x"y', "x'y", '[x]', 'x::y',
]

TEXTS = [
    '', ' ', '# c', '<# c #>', ' # c\n', '\n\n', 'x', '}{', "Write-Host 'abc", '# c\n x', '<# c',
    '<# a #> <# b #>', '\t# x', 'param($a)', 'begin { }', '#requires -version 2',
]


def node_facts(cache, root, nodes, index):
    facts = []
    for node in nodes:
        row = [
            H.is_pipeline_item(node),
            H.inside_value_producing_context(node),
            len(S.carried_redirections(node)),
            len(S.carried_binding_failures(node)),
            S.may_substitute(node, None),
        ]
        if isinstance(node, Ps1InvokeMember):
            row.append(H.detect_encoding_chain(node))
            row.append(H.is_static_type_call(node, 'System.Convert'))
        else:
            row.append(None)
            row.append(None)
        block = H.extract_foreach_scriptblock(node)
        row.append(None if block is None else index[id(block)])
        row.append(H.unwrap_single_paren(node) is not node)
        facts.append(row)
    return facts


def synth(root):
    return Ps1Synthesizer().convert(root)


def parse(src):
    return Ps1Parser(src).parse()


def compute(src: str) -> dict:
    options = Ps1DeobfuscationOptions()
    root = parse(src)
    nodes = list(root.walk_in_order())
    index = {id(n): k for k, n in enumerate(nodes)}
    cache = Ps1ModelCache(root, options)
    row: dict = {'src': src}
    names = list(NAMES)
    for n in nodes:
        if isinstance(n, (Ps1StringLiteral, Ps1HereString)) and len(n.value) < 40:
            names.append(n.value)
    row['names'] = [[name, H.is_bare_command_name(name)] for name in dict.fromkeys(names)]
    texts = list(TEXTS)
    for n in nodes:
        if isinstance(n, (Ps1StringLiteral, Ps1HereString)) and len(n.value) < 200:
            texts.append(n.value)
    text_rows = []
    for text in dict.fromkeys(texts):
        read = H.read_code(text)
        text_rows.append([
            text,
            None if read is None else read.parses,
            H.runs_as_nothing(text),
            None if read is None else H.holds_no_statement(read.script),
        ])
    row['texts'] = text_rows
    row['nodes'] = node_facts(cache, root, nodes, index)
    switch = []
    for n in nodes:
        if isinstance(n, Ps1SwitchStatement):
            for _, body in n.clauses:
                result = H.switch_clause_body(
                    body.body, cache.dispatch, cache.call_graph, cache.closed_world.shadowed_names)
                switch.append(None if result is None else [[index[id(s)] for s in result[0]], result[1]])
    row['switch'] = switch
    rename = []
    for name in ('Write-Host', 'a b', 'x y z', "it's", 'Get-Date'):
        r = parse(src)
        commands = [n for n in r.walk_in_order() if isinstance(n, Ps1CommandInvocation)]
        if not commands:
            break
        done = H.set_command_name(commands[0], name)
        rename.append([done, synth(r)])
    row['rename'] = rename
    # a plan over the script body
    r = parse(src)
    c = Ps1ModelCache(r, options)
    ix = {id(n): k for k, n in enumerate(r.walk_in_order())}
    plan = R.Ps1RemovalPlan(r, 'body', handlers=c.handlers, under_the_world=False, error_state=c.error_state)
    for stmt in r.body:
        plan.propose(stmt)
    row['plan'] = {
        'survivors': [ix[id(s)] for s in plan.survivors],
        'allowed': [ix[id(p.statement)] for p in plan._allowed()],
    }
    row['plan']['moved'] = plan.commit()
    row['plan']['out'] = synth(r)
    # plans over the tree
    r = parse(src)
    c = Ps1ModelCache(r, options)
    ix = {id(n): k for k, n in enumerate(r.walk_in_order())}
    plans = R.Ps1RemovalPlans(handlers=c.handlers, under_the_world=True, error_state=c.error_state)
    proposed = []
    for n in list(r.walk_in_order()):
        if isinstance(n, Ps1ExpressionStatement):
            proposed.append([ix[id(n)], plans.propose(n)])
    row['plans'] = {
        'proposed': proposed,
        'accepted': sorted(ix[id(s)] for s in plans.accepted),
    }
    row['plans']['moved'] = plans.commit()
    row['plans']['out'] = synth(r)
    # substitutions of each statement by a copy of itself and itself
    subst = []
    r = parse(src)
    for stmt in list(r.body):
        try:
            copy = _clone_node(stmt)
        except RecursionError:
            break
        subst.append(S.substitute_statement(r, stmt, [copy, stmt]))
    row['subst'] = [subst, synth(r)]
    return row


def main():
    snippets = []
    seen = set()
    for text in OWN + test_strings([DEOB_TESTS / 'test_helpers.py', DEOB_TESTS / 'test_removal.py',
                                    DEOB_TESTS / 'test_substitution.py']) + all_test_strings():
        if text in seen or not usable(text) or len(text) > 1500:
            continue
        seen.add(text)
        snippets.append(text)
    snippets = snippets[:1200]
    rows = []

    def work():
        for src in snippets:
            try:
                rows.append(compute(src))
            except BaseException as e:
                rows.append({'src': src, 'exc': type(e).__name__})

    sys.setrecursionlimit(100000)
    threading.stack_size(0x0C800000)
    thread = threading.Thread(target=work)
    thread.start()
    thread.join()
    path = HERE / 'core' / 'scripts_ps1_deobcore_helpers.jsonl'
    with open(path, 'w', encoding='utf8', newline='\n') as fd:
        for row in rows:
            fd.write(json.dumps(row, ensure_ascii=False) + '\n')
    print(F'{path.name}: {len(rows)} rows, {sum(1 for r in rows if "exc" in r)} errors')


if __name__ == '__main__':
    main()
