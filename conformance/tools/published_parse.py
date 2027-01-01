"""
Parse level of the published pipelines: for every pipeline in `conformance/pipelines/catalog.jsonl`
this records how the Python reference splits the command line into stages, and for every stage
(1) which parameter its argument parser assigns each token to (type conversion switched off, as in
`argparse_vectors.py`), and (2) whether the unit can be assembled from these arguments with type
conversion, i.e. whether the command line is accepted. The records are written to
`conformance/pipelines/parse.jsonl` and checked by `tests/published_pipelines.rs`.

The stage splitting is that of `refinery.lib.loader.load_pipeline`, which is what a shell plus the
refinery entry points amount to for a pipeline that does not use shell features (redirections,
globbing, variables).

usage: published_parse.py
"""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import shlex
import sys
import warnings

from pathlib import Path

warnings.simplefilter('ignore')
sys.path.insert(0, str(Path(__file__).parent))

from argparse_vectors import CONST, DEFAULT, plain  # noqa: E402

from refinery.__unit__ import UNITS  # noqa: E402
from refinery.lib.loader import get_entry_point as load, load_pipeline  # noqa: E402

ROOT = Path(__file__).parent.parent / 'pipelines'


OPERATORS = '|<>;&'


def shell_tokens(commandline: str) -> list[tuple[str, str]]:
    """
    Splits a command line like a POSIX shell (bash) does, without expansions. Returns pairs
    (`w`, word) for words and (`o`, operator) for unquoted operators (`|`, `>`, `2>`, `;`, ...).
    """
    tokens: list[tuple[str, str]] = []
    word: list[str] = []
    active = False
    k = 0
    n = len(commandline)

    def flush():
        nonlocal active
        if active:
            tokens.append(('w', ''.join(word)))
            word.clear()
            active = False

    while k < n:
        c = commandline[k]
        if c.isspace():
            flush()
        elif c == "'":
            end = commandline.find("'", k + 1)
            if end < 0:
                raise ValueError('No closing quotation')
            word.append(commandline[k + 1:end])
            active = True
            k = end
        elif c == '"':
            active = True
            k += 1
            while True:
                if k >= n:
                    raise ValueError('No closing quotation')
                c = commandline[k]
                if c == '"':
                    break
                if c == '\\' and k + 1 < n and commandline[k + 1] in '"\\$`':
                    word.append(commandline[k + 1])
                    k += 2
                    continue
                word.append(c)
                k += 1
        elif c == '\\':
            if k + 1 >= n:
                raise ValueError('No escaped character')
            word.append(commandline[k + 1])
            active = True
            k += 1
        elif c in OPERATORS:
            op = c
            if word == ['2'] and c == '>':
                word.clear()
                active = False
                op = '2>'
            flush()
            following = commandline[k + 1] if k + 1 < n else ''
            if (c == '>' and following in ('>', '&')) or (c in '|&' and following == c):
                k += 1
                op += following
            tokens.append(('o', op))
        else:
            word.append(c)
            active = True
        k += 1
    flush()
    return tokens


def shell_stages(commandline: str) -> tuple[list[list[str]], list[str]]:
    """
    The stages of a pipeline as a shell passes them to the units, and the list of other shell
    operators that occur (redirections and command separators; the part of the command line
    after a command separator is not part of the pipeline and is dropped).
    """
    stages: list[list[str]] = [[]]
    other: list[str] = []
    tokens = shell_tokens(commandline)
    k = 0
    while k < len(tokens):
        kind, text = tokens[k]
        if kind == 'w':
            stages[-1].append(text)
        elif text == '|':
            stages.append([])
        elif text in ('<', '>', '>>', '2>', '2>>', '>&', '2>&'):
            other.append(text)
            k += 1
        else:
            other.append(text)
            break
        k += 1
    return [s for s in stages if s], other


def loader_stages(commandline: str, pipe='|', stem=True) -> list[list[str]]:
    """
    The stage splitting of `refinery.lib.loader.load_pipeline`, without loading the units.
    """
    stages = []
    command = []
    for parsed, token in zip(
        shlex.split(commandline, posix=True),
        shlex.split(commandline, posix=False)
    ):
        if token == parsed and pipe in token:
            tail, *rest = token.split(pipe)
            *rest, parsed = rest
            if tail:
                command.append(tail)
            stages.append(list(command))
            command.clear()
            for name in rest:
                stages.append([pathlib.Path(name).stem if stem else name])
            if not parsed:
                continue
        if not command:
            parsed = pathlib.Path(parsed).stem if stem else parsed
        command.append(parsed)
    if command:
        stages.append(command)
    return stages


def unit_name(command: str) -> str:
    """
    The unit that a command word runs: refinery's entry points can be installed with a prefix
    (`REFINERY_PREFIX`, e.g. `r.` on REMnux) and are `.exe` launchers on Windows.
    """
    name = command
    if name.lower().endswith('.exe'):
        name = name[:-4]
    if name.startswith('r.') and name[2:].replace('-', '_') in UNITS:
        name = name[2:]
    return name


def raw_values(name: str, argv: list[str]) -> dict:
    cls = load(name)
    parser = cls.argparser()
    for action in parser._actions:
        inner = getattr(action, '__wrapped__', action)
        if type(inner).__name__ == 'HelpAction':
            continue
        inner.type = None
        inner.choices = None
        kind = type(inner).__name__
        if kind == '_StoreAction':
            inner.default = DEFAULT
            inner.const = CONST
        elif kind == '_AppendAction':
            inner.default = None
        elif kind == '_CountAction':
            inner.default = 0
        parser.set_defaults(**{inner.dest: inner.default})
    try:
        parsed = parser.parse_args_with_nesting(argv)
    except SystemExit:
        return {'error': 'SystemExit'}
    except Exception as error:
        return {'error': str(error)[:200]}
    namespace = vars(parsed)
    return {'values': {k: plain(v) for k, v in namespace.items() if k not in ('help', 'H', '?')}}


def assemble(name: str, argv: list[str]) -> dict:
    try:
        load(name).assemble(*argv)
    except SystemExit as error:
        return {'accepted': False, 'error': F'SystemExit: {error}'[:200]}
    except BaseException as error:
        return {'accepted': False, 'error': F'{type(error).__name__}: {error}'[:200]}
    return {'accepted': True}


def main():
    records = []
    with open(ROOT / 'catalog.jsonl', encoding='utf8') as stream:
        catalog = [json.loads(line) for line in stream if line.strip()]
    for entry in catalog:
        command = entry['command']
        record = {'id': entry['id'], 'command': command}
        try:
            stages, other = shell_stages(command)
        except ValueError as error:
            record['split_error'] = str(error)
            records.append(record)
            continue
        if other:
            record['shell_ops'] = other
        try:
            loaded = loader_stages(command)
        except ValueError:
            loaded = None
        normalized = [[pathlib.Path(s[0]).stem, *s[1:]] for s in stages]
        record['loader_agrees'] = loaded == normalized
        try:
            record['loader'] = loader_stages(command, stem=False)
        except ValueError:
            record['loader'] = None
        record['stages'] = []
        for argv in stages:
            stage = {'argv': argv}
            name = unit_name(argv[0])
            if name != argv[0]:
                stage['unit'] = name
            if name.replace('-', '_') not in UNITS:
                stage['external'] = True
            else:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    stage.update(raw_values(name, argv[1:]))
                    if stage.get('error') == 'SystemExit':
                        stage['help'] = True
                        del stage['error']
                    else:
                        stage.update(assemble(name, argv[1:]))
            record['stages'].append(stage)
        try:
            load_pipeline.cache_clear()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                load_pipeline(command)
        except BaseException as error:
            record['pipeline_error'] = F'{type(error).__name__}: {error}'[:200]
        records.append(record)
    with open(ROOT / 'parse.jsonl', 'w', encoding='utf8', newline='\n') as stream:
        for record in records:
            stream.write(json.dumps(record, sort_keys=True, ensure_ascii=True) + '\n')
    stages = [s for r in records for s in r.get('stages', [])]
    print(F'{len(records)} pipelines, {len(stages)} stages, '
          F'{sum(1 for s in stages if s.get("external"))} external, '
          F'{sum(1 for s in stages if s.get("accepted") is False)} rejected by the reference, '
          F'{sum(1 for r in records if not r.get("loader_agrees", True))} split differently by load_pipeline')


if __name__ == '__main__':
    main()
