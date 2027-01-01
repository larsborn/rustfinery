"""
Dumps what Pygments computes into `conformance/core/pygments_*.jsonl`, for `tests/pygments.rs`:

- `pygments_tokens.jsonl`: `get_tokens` of every lexer class on several inputs (snippets in many
  languages, a generic snippet, edge cases, and a "literal soup" built from the literals in the
  lexer's own regular expressions);
- `pygments_misc.jsonl`: `get_lexer_by_name`, `guess_lexer`, `analyse_text` of every lexer
  that defines one, and the output of the formatters that `hl` uses.

    oracle/.venv/Scripts/python.exe -I conformance/tools/pygments_vectors.py
"""
import json
import os
import random
import re
import re._parser as sre_parse
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pygments
import pygments.lexers as L
import pygments.formatters
from pygments.lexers._mapping import LEXERS
from pygments.lexer import RegexLexer
from pygments.util import ClassNotFound

from pygments_snippets import SNIPPETS, GENERIC, EDGE
from pygments_extra_inputs import EXTRA_INPUTS
try:
    from pygments_analyse_inputs import ANALYSE_INPUTS
except ImportError:
    ANALYSE_INPUTS = []

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'core')


def tpath(t):
    s = str(t)
    return '' if s == 'Token' else s[6:]


def literals(cls):
    out = set()

    def walk(items):
        run = []
        for op, av in items:
            if op is sre_parse.LITERAL:
                run.append(chr(av))
                continue
            if run:
                out.add(''.join(run))
                run = []
            if op is sre_parse.SUBPATTERN:
                walk(av[3])
            elif op is sre_parse.BRANCH:
                for b in av[1]:
                    walk(b)
            elif op in (sre_parse.MAX_REPEAT, sre_parse.MIN_REPEAT, sre_parse.POSSESSIVE_REPEAT):
                walk(av[2])
            elif op is sre_parse.ATOMIC_GROUP:
                walk(av)
        if run:
            out.add(''.join(run))

    try:
        inst = cls()
    except Exception:
        return []
    tokens = getattr(inst, '_tokens', None) or {}
    for rules in tokens.values():
        for rex, _, _ in rules:
            p = rex.__self__
            try:
                walk(sre_parse.parse(p.pattern, p.flags))
            except Exception:
                pass
    return sorted(w for w in out if 1 < len(w) <= 24 and w.isprintable())


SEPARATORS = [' ', ' ', ' ', '\n', '(', ')', ' = ', '"', "'", ';', '{', '}', '  ', '\t', ', ', '\n    ', '<', '>', '#', '/']


def soup(cls, seed):
    words = literals(cls)
    if not words:
        return None
    rng = random.Random(seed)
    parts = []
    for _ in range(min(80, 4 * len(words))):
        parts.append(rng.choice(words))
        parts.append(rng.choice(SEPARATORS))
    return ''.join(parts)


def reset_class_state():
    """
    Some lexers keep their state in class attributes that their callbacks mutate, so it leaks
    from one text to the next (temp/bugs/misc2.md). Every vector starts from the state of a
    fresh process, which the Rust port reproduces.
    """
    L.CsoundOrchestraLexer.user_defined_opcodes.clear()
    L.HaxeLexer.preproc_stack.clear()
    L.XQueryLexer.xquery_parse_state.clear()


M2_SAMPLE = ('MODULE M;\nIMPORT Storage;\nVAR x : INTEGER; p : ADDRESS;\nBEGIN\n  IF x # 0 THEN x := x * 2 END;\n'
             '  IF x <= 1 THEN END; IF x >= 1 THEN END; y := a == b; z := p *. q;\n  x := 0x1F + 17B + 1.0E3 + 0FFH;\n'
             '  NEW(p); DISPOSE(p); ABS(x); (*$R-*) <* pragma *> // line\n  s := Strings; t := BCD; u := LONGBCD\nEND M.\n')

# inputs with lexer options: (class name, options, text)
OPTION_INPUTS = [
    ('Modula2Lexer', {'dialect': 'm2pim'}, M2_SAMPLE),
    ('Modula2Lexer', {'dialect': 'm2iso'}, M2_SAMPLE),
    ('Modula2Lexer', {'dialect': 'm2r10'}, M2_SAMPLE),
    ('Modula2Lexer', {'dialect': 'objm2'}, M2_SAMPLE),
    ('Modula2Lexer', {'dialect': 'bogus m2iso+aglet'}, M2_SAMPLE),
    ('Modula2Lexer', {'dialect': ['m2pim+gm2']}, M2_SAMPLE),
    ('Modula2Lexer', {'dialect': 'm2iso+p1'}, M2_SAMPLE),
    ('Modula2Lexer', {'dialect': 'm2iso+xds'}, M2_SAMPLE),
    ('Modula2Lexer', {'style': 'algol'}, M2_SAMPLE),
    ('Modula2Lexer', {'style': 'algol_nu', 'dialect': 'm2r10'}, M2_SAMPLE),
    ('Modula2Lexer', {'treat_stdlib_adts_as_builtins': False, 'dialect': 'm2r10'}, M2_SAMPLE),
    ('Modula2Lexer', {'dialect': 'm2pim', 'style': 'algol'}, '(*!m2r10*)\n' + M2_SAMPLE),
    ('RobotFrameworkLexer', {'tabsize': 8}, '*** Test Cases ***\nCase\n\tLog\tx\t\ty\n'),
]


def run_tokens(cls, text, options=None):
    reset_class_state()
    try:
        toks = list(cls(**(options or {})).get_tokens(text))
    except Exception as e:
        return {'error': type(e).__name__, 'message': str(e)[:200]}
    return {'tokens': [[tpath(t), v] for t, v in toks]}


def all_classes():
    seen = {}
    for key in sorted(LEXERS):
        seen[key] = getattr(L, key)
    return seen


def main():
    os.makedirs(OUT, exist_ok=True)
    classes = all_classes()
    names = sorted(SNIPPETS)
    n = 0
    with open(os.path.join(OUT, 'pygments_tokens.jsonl'), 'w', encoding='utf8', newline='\n') as f:
        for key, cls in classes.items():
            seed = zlib.crc32(key.encode())
            inputs = []
            for name in names:
                if name in cls.aliases or name in (cls.name or '').lower().split():
                    inputs.append(SNIPPETS[name])
            rng = random.Random(seed)
            inputs.append(SNIPPETS[rng.choice(names)])
            inputs.append(GENERIC)
            inputs.append(rng.choice(EDGE))
            inputs.append(rng.choice(EDGE))
            s = soup(cls, seed)
            if s:
                inputs.append(s)
            inputs.extend(EXTRA_INPUTS.get(key, []))
            done = set()
            for text in inputs:
                if text in done:
                    continue
                done.add(text)
                rec = {'lexer': key, 'input': text}
                rec.update(run_tokens(cls, text))
                f.write(json.dumps(rec, ensure_ascii=True, sort_keys=True) + '\n')
                n += 1
        for key, options, text in OPTION_INPUTS:
            rec = {'lexer': key, 'input': text, 'options': options}
            rec.update(run_tokens(classes[key], text, options))
            f.write(json.dumps(rec, ensure_ascii=True, sort_keys=True) + '\n')
            n += 1
    print(f'{n} token vectors')

    m = 0
    with open(os.path.join(OUT, 'pygments_misc.jsonl'), 'w', encoding='utf8', newline='\n') as f:
        def put(rec):
            nonlocal m
            f.write(json.dumps(rec, ensure_ascii=True, sort_keys=True) + '\n')
            m += 1

        aliases = set()
        for key, cls in classes.items():
            aliases.update(cls.aliases)
        probes = sorted(aliases) + [a.upper() for a in sorted(aliases)[::7]] + [
            '', 'nonexistent', 'JavaScript', 'Python', 'VisualBasic', 'txt', 'bin', 'vba', 'vbs', 'ps1',
            'htm', 'eml', 'vbe', 'rtf', 'plist', 'utf16', 'utf32', 'ascii', 'py', 'js', 'c', 'h']
        for alias in probes:
            try:
                res = type(L.get_lexer_by_name(alias)).__name__
            except ClassNotFound:
                res = None
            put({'by_name': alias, 'result': res})

        texts = list(SNIPPETS.values()) + [GENERIC] + EDGE
        texts += [
            '#!/usr/bin/env python\nprint(1)\n',
            '#!/bin/sh\necho hi\n',
            '#!/usr/bin/perl\nprint 1;\n',
            '<?xml version="1.0"?><a/>',
            '<?php echo 1; ?>',
            '# vim: set ft=ruby:\nputs 1\n',
            '-*- mode: lua -*-\nprint(1)\n',
            '{"a": 1}',
            'import Foundation\nlet x = 1\n',
            '\\documentclass{article}',
            '%PDF-1.4',
            'diff --git a/x b/x\n',
        ]
        for text in texts + ANALYSE_INPUTS + [x for v in EXTRA_INPUTS.values() for x in v]:
            try:
                res = type(L.guess_lexer(text)).__name__
            except ClassNotFound:
                res = None
            put({'guess': text, 'result': res})

        analysers = {}
        for key, cls in classes.items():
            owner = None
            for c in cls.__mro__:
                if 'analyse_text' in c.__dict__:
                    owner = c
                    break
            if owner is None or owner.__name__ == 'Lexer':
                continue
            analysers[key] = cls
        for key, cls in analysers.items():
            for text in texts + ANALYSE_INPUTS:
                put({'analyse': key, 'input': text, 'value': cls.analyse_text(text)})

        fmts = [
            ('terminal-light', pygments.formatters.TerminalFormatter(bg='light')),
            ('terminal-dark', pygments.formatters.TerminalFormatter(bg='dark')),
        ]
        for style in ['default', 'github-dark', 'solarized-dark', 'solarized-light',
                      'gruvbox-dark', 'gruvbox-light', 'monokai', 'emacs']:
            fmts.append((f'256-{style}', pygments.formatters.Terminal256Formatter(style=style)))
        for lexer_key in ['PythonLexer', 'JavascriptLexer', 'HtmlLexer', 'XmlLexer', 'CssLexer',
                          'PowerShellLexer', 'VbNetLexer', 'BashLexer', 'BatchLexer', 'DiffLexer']:
            cls = classes[lexer_key]
            for name, fmt in fmts:
                for text in [SNIPPETS['python'], SNIPPETS['html'], 'x\n\ny  z\r\n\x0b\x0c end']:
                    put({'format': name, 'lexer': lexer_key, 'input': text,
                         'output': pygments.highlight(text, cls(), fmt)})
    print(f'{m} misc vectors')


if __name__ == '__main__':
    main()
