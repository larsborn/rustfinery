"""
Execution level of the published pipelines: drives catalogued pipelines (see
`conformance/pipelines/catalog.jsonl`) with benign inputs constructed in
`published_inputs.py`, and records what the Python reference outputs as stream vectors in
`conformance/vectors/pipeline/published.jsonl`.

How a published command line becomes a vector:
- the command line is split into stages like a POSIX shell does (`published_parse.shell_stages`);
  a trailing redirection is dropped;
- every argument that names a file of the publication (`emit sample.exe`, `push key.bin`) is
  replaced by the multibin literal `h:<hex>` of the constructed benign stand-in;
- `dump` stages, which would write files, are replaced by `nop` (keeping frame brackets), so the
  vector records the data that would have been written;
- the pipeline is run in-process like `conformance/tools/pipeline_fuzz.py` does.

The `tests` field of each vector names the catalog id, the source and what was replaced. The
status of every catalogued pipeline (driven, or why not) goes to
`conformance/pipelines/execution.json`, from which `published_catalog.py` amends the notes.

usage: published_exec.py
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import sys
import threading
import time
import warnings

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

warnings.simplefilter('ignore')
sys.path.insert(0, str(Path(__file__).parent))

from published_parse import shell_stages, unit_name  # noqa: E402
from rf_recorder import enc  # noqa: E402

from refinery.lib.loader import get_entry_point  # noqa: E402
from refinery.units import LogLevel, Unit  # noqa: E402

BASE = Path(__file__).parent.parent.parent
CATALOG = BASE / 'conformance' / 'pipelines' / 'catalog.jsonl'
TARGET = BASE / 'conformance' / 'vectors' / 'pipeline' / 'published.jsonl'
STATUS = BASE / 'conformance' / 'pipelines' / 'execution.json'

CURRENT: list = [None, 0.0]
# seconds one pipeline may run in Python (the CRC32 brute force of the Flare-On 10 notebook takes about 35)
LIMIT = 120


@dataclass
class Drive:
    source: str
    contains: str | None = None
    files: Callable[[], dict[str, bytes]] | dict[str, bytes] | None = None
    input: Callable[[], bytes] | bytes = b''
    rewrite: Callable[[list[list[str]]], list[list[str]]] | None = None
    note: str = ''
    extra: list[str] = field(default_factory=list)
    shell: str = 'posix'


def cmd_stages(commandline: str) -> list[list[str]]:
    """
    Splits a command line as Windows CMD does into pipeline stages (an unquoted `|` separates
    stages, `^` escapes the next character) and each stage into arguments by the rules of the
    Microsoft C runtime: double quotes group, backslashes are literal unless they precede a
    double quote, single quotes are ordinary characters.
    """
    stages = []
    current = []
    quoted = False
    k = 0
    while k < len(commandline):
        c = commandline[k]
        if c == '"':
            quoted = not quoted
        elif c == '^' and not quoted and k + 1 < len(commandline):
            k += 1
            current.append(commandline[k])
            k += 1
            continue
        elif c == '|' and not quoted:
            stages.append(''.join(current))
            current = []
            k += 1
            continue
        current.append(c)
        k += 1
    stages.append(''.join(current))
    result = []
    for stage in stages:
        args = []
        word = []
        active = False
        inside = False
        j = 0
        while j < len(stage):
            c = stage[j]
            if c == '\\':
                n = 0
                while j < len(stage) and stage[j] == '\\':
                    n += 1
                    j += 1
                if j < len(stage) and stage[j] == '"':
                    word.append('\\' * (n // 2))
                    if n % 2:
                        word.append('"')
                        j += 1
                else:
                    word.append('\\' * n)
                active = True
                continue
            if c == '"':
                inside = not inside
                active = True
            elif c in ' \t' and not inside:
                if active:
                    args.append(''.join(word))
                    word = []
                    active = False
            else:
                word.append(c)
                active = True
            j += 1
        if active:
            args.append(''.join(word))
        if args:
            result.append(args)
    return result


def is_bracket(token: str) -> bool:
    return bool(token) and not token.strip('[]')


def transform(stages: list[list[str]], files: dict[str, bytes]) -> tuple[list[list[str]], list[str]]:
    import unicodedata
    files = {unicodedata.normalize('NFC', k): v for k, v in files.items()}
    changes = []
    out = []
    for stage in stages:
        stage = [unicodedata.normalize('NFC', t) if unicodedata.normalize('NFC', t) in files else t for t in stage]
        if unit_name(stage[0]) == 'dump':
            brackets = [t for t in stage[1:] if is_bracket(t)]
            out.append(['nop', *brackets])
            changes.append(F'`{" ".join(stage)}` -> `nop{"".join(" " + b for b in brackets)}`')
            continue
        new = [unit_name(stage[0])]
        if new[0] != stage[0]:
            changes.append(F"command word {stage[0]} -> unit {new[0]}")
        for token in stage[1:]:
            if token in files and new[0] in ('emit', 'push'):
                new.append('h:' + files[token].hex())
                changes.append(F'file {token} -> constructed stand-in ({len(files[token])} bytes)')
            else:
                new.append(token)
        out.append(new)
    return out, changes


def run(stages: list[list[str]], data: bytes) -> dict:
    record = {'kind': 'stream', 'pipeline': stages, 'input': enc(data)}
    try:
        unit = None
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            for name, *argv in stages:
                stage = get_entry_point(name).assemble(*argv)
                stage.log_level = LogLevel.DETACHED
                unit = stage if unit is None else unit | stage
            assert isinstance(unit, Unit)
            output = data | unit | bytes
    except BaseException as error:
        record['error'] = type(error).__name__
        record['message'] = str(error)[:200]
    else:
        record['output'] = enc(output)
    return record


def watchdog():
    while True:
        time.sleep(1)
        current, started = CURRENT
        if current is not None and time.monotonic() - started > LIMIT:
            print(F'does not terminate: {current}', file=sys.stderr)
            os._exit(3)


def main():
    import published_inputs
    catalog = [json.loads(line) for line in CATALOG.read_text(encoding='utf8').splitlines() if line.strip()]

    def lookup(drive: Drive) -> dict:
        hits = [e for e in catalog if e['source'] == drive.source and (drive.contains is None or drive.contains in e['command'])]
        if len(hits) > 1:
            hits = [e for e in hits if e['command'] == drive.contains] or hits
        if len(hits) != 1:
            raise LookupError(F'{len(hits)} catalog entries for {drive.source} / {drive.contains}')
        return hits[0]

    threading.Thread(target=watchdog, daemon=True).start()
    records = []
    status = {}
    drives = list(published_inputs.DRIVES)
    # Pipelines whose input is a literal on the command line need no constructed input: every
    # such pipeline whose stages are all refinery units is driven as published.
    from refinery.__unit__ import UNITS
    from published_catalog import input_note
    driven = {lookup(d)['id'] for d in drives}
    for entry in catalog:
        if entry['id'] in driven or not input_note(entry['command']).startswith('self-contained'):
            continue
        try:
            stages, other = shell_stages(entry['command'])
        except ValueError:
            continue
        if other or not all(unit_name(s[0]).replace('-', '_') in UNITS for s in stages):
            continue
        if any(unit_name(s[0]) == 'ef' for s in stages):
            continue
        drives.append(Drive(entry['source'], contains=entry['command'], note='self-contained, driven as published'))
    # Pipelines that start with `echo`/`printf` of a literal and may end in a hex viewer (`xxd`):
    # the literal becomes the input, the viewer is dropped.
    for entry in catalog:
        if entry['id'] in driven:
            continue
        try:
            stages, other = shell_stages(entry['command'])
        except ValueError:
            continue
        if other or len(stages) < 2 or stages[0][0] not in ('echo', 'printf'):
            continue
        tail = stages[1:]
        dropped = []
        if tail[-1][0] == 'xxd':
            dropped.append('xxd')
            tail = tail[:-1]
        if not tail or not all(unit_name(s[0]).replace('-', '_') in UNITS for s in tail):
            continue
        words = stages[0][1:]
        if stages[0][0] == 'echo':
            newline = '-n' not in words
            text = ' '.join(w for w in words if w != '-n') + ('\n' if newline else '')
        else:
            if len(words) != 1 or '%' in words[0] or '\\' in words[0]:
                continue
            text = words[0]

        def rewrite(_, tail=tail):
            return [[unit_name(s[0]), *s[1:]] for s in tail]

        drives.append(Drive(
            entry['source'], contains=entry['command'], input=text.encode('utf8'), rewrite=rewrite,
            note=F'the output of `{" ".join(stages[0])}` is the input'
                 + (F'; the trailing {", ".join(dropped)} is dropped' if dropped else '')))
    for drive in drives:
        entry = lookup(drive)
        if drive.shell == 'cmd':
            stages = cmd_stages(entry['command'])
        else:
            stages, _ = shell_stages(entry['command'])
        files = drive.files() if callable(drive.files) else (drive.files or {})
        data = drive.input() if callable(drive.input) else drive.input
        stages, changes = transform(stages, files)
        if drive.rewrite is not None:
            stages = drive.rewrite(stages)
            changes.append('rewritten: ' + drive.note)
        if drive.shell == 'cmd':
            changes.append('split into arguments like Windows CMD and the Microsoft C runtime do')
        if data:
            changes.append(F'constructed input on standard input ({len(data)} bytes)')
        CURRENT[:] = entry['id'], time.monotonic()
        record = run(stages, data)
        CURRENT[0] = None
        key = json.dumps([stages, record['input']])
        record['id'] = 'q' + hashlib.sha256(key.encode()).hexdigest()[:11]
        record['tests'] = [F'published {entry["id"]} {entry["source"]}', *changes, *drive.extra]
        if drive.note:
            record['tests'].append(drive.note)
        twin = next((r for r in records if r['id'] == record['id']), None)
        if twin is not None:
            # the same stages and input reached from another publication
            twin['tests'].append(record['tests'][0])
        else:
            records.append(record)
        outcome = record.get('error') or F'{len(bytes.fromhex(record["output"][2:])) if record["output"].startswith("h:") else len(record["output"]) - 2} bytes'
        print(F'{entry["id"]} {entry["source"]:<50.50} {outcome}')
        status.setdefault(entry['id'], [])
        status[entry['id']].append(record['id'])
    # pipelines that read the working directory (ef) run in the fixture harness instead
    # (published_fixtures.py, tests/published_fixtures.rs)
    fixtures = BASE / 'conformance' / 'fixtures' / 'published' / 'vectors.jsonl'
    if fixtures.exists():
        for line in fixtures.read_text(encoding='utf8').splitlines():
            if not line.strip():
                continue
            vector = json.loads(line)
            entry_id = vector['tests'][0].split()[1]
            if entry_id not in status or isinstance(status[entry_id], tuple):
                folder = vector['cwd']
                ids = status.get(entry_id, ('fixture', folder, []))[2]
                ids.append(vector['id'])
                status[entry_id] = ('fixture', folder, ids)
    for entry_id, reason in published_inputs.UNDRIVEN.items():
        status.setdefault(entry_id, reason)
    for entry in catalog:
        if entry['id'] in status:
            continue
        try:
            stages, other = shell_stages(entry['command'])
        except ValueError as error:
            status[entry['id']] = F'the command line does not split ({error})'
            continue
        foreign = sorted({s[0] for s in stages if unit_name(s[0]).replace('-', '_') not in UNITS})
        if foreign:
            status[entry['id']] = F'uses commands that are not refinery units: {", ".join(foreign)}'
        elif any(unit_name(s[0]) == 'ef' for s in stages):
            status[entry['id']] = 'enumerates files on disk with ef; the result depends on the directory'
        else:
            status[entry['id']] = 'needs the original input of the publication, no benign stand-in was built ' \
                F'(input: {input_note(entry["command"])})'
    TARGET.parent.mkdir(parents=True, exist_ok=True)
    with open(TARGET, 'w', encoding='utf8', newline='\n') as stream:
        for record in records:
            stream.write(json.dumps(record, sort_keys=True) + '\n')
    notes = {}
    for entry in catalog:
        value = status.get(entry['id'])
        if isinstance(value, list):
            notes[entry['id']] = F'driven with a constructed benign input, vectors {", ".join(value)}'
        elif isinstance(value, tuple):
            notes[entry['id']] = (F'driven in the fixture directory {value[1]} (tests/published_fixtures.rs), '
                                  F'vectors {", ".join(value[2])}')
        elif value:
            notes[entry['id']] = F'not driven: {value}'
    STATUS.write_text(json.dumps(notes, indent=1, sort_keys=True), encoding='utf8')
    print(F'{len(records)} vectors, {sum(1 for r in records if "error" in r)} of them record an error')


if __name__ == '__main__':
    main()
