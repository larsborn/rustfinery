"""
Fixture directories for the published pipelines that start with `ef` (read files from the working
directory), and the vectors that the Python reference produces when it runs them inside those
directories.

- `EF_FIXTURES` maps catalog ids to the files (relative path -> content) of the directory that the
  pipeline is run in; the files are benign stand-ins from `published_inputs*.py`.
- `published_fixtures.py write` (the default) writes every directory to
  `conformance/fixtures/published/<id>/` and the vectors to
  `conformance/fixtures/published/vectors.jsonl`. Every vector has the usual stream-vector fields
  and in addition `"cwd": "conformance/fixtures/published/<id>"`: the harness must run the
  pipeline with that directory as the base for relative paths of `ef`. The vectors live outside
  `conformance/vectors/` so that a harness that does not know `cwd` does not run them.

`dump` stages are replaced by `nop` as in `published_exec.py`, so nothing is written.

usage: published_fixtures.py [write]
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import published_inputs  # noqa: E402,F401  (registers all stand-ins)

from published_exec import run, transform  # noqa: E402
from published_inputs import tiny_pe  # noqa: E402
from published_inputs3 import encrypted_pngs, pngs, tree, verilog  # noqa: E402
from published_inputs2 import CATALOG  # noqa: E402
from published_parse import shell_stages  # noqa: E402

BASE = Path(__file__).parent.parent.parent
ROOT = BASE / 'conformance' / 'fixtures' / 'published'


def oxygen() -> dict[str, bytes]:
    from published_inputs2 import oxy_files
    files = dict(oxy_files())
    del files['compiled']
    return files


def oxygen_pyc() -> dict[str, bytes]:
    from published_inputs2 import oxy_pyc
    return oxy_pyc()


def machos() -> dict[str, bytes]:
    from published_inputs3 import macho_variants
    return macho_variants()


def pdfs() -> dict[str, bytes]:
    from published_inputs3 import flare12_pdf
    return flare12_pdf()


def exes() -> dict[str, bytes]:
    from published_inputs3 import flare12_exe
    return flare12_exe()


EF_FIXTURES = {
    'p690cab1c31': tree, 'p932dcec579': tree, 'p9326c25154': tree, 'pd432272135': tree, 'p39437e543a': tree, 'pd09780e07b': tree,
    'pc066cfe643': pngs, 'p65a74a0a30': encrypted_pngs, 'p48ee1cdcfc': verilog,
    'p5121388e64': pdfs, 'p312a7b9a4a': pdfs, 'p31abe14dc1': pdfs, 'p216694ef54': pdfs, 'p23a812109d': pdfs,
    'p81045c8436': exes, 'paaca93d568': exes, 'pf54c92b151': exes,
    'p120fb582a3': machos, 'p4ee0ad8929': machos, 'p6dfa53a374': machos, 'pb30b2178f4': machos, 'paf9c5cf38b': machos,
    'p070ca11db2': lambda: {'stripped/43_85_73.EXE': tiny_pe()},
}


def cfmt_to_pf(stages):
    # cfmt was renamed to pf (refinery CHANGELOG)
    return [['pf', *s[1:]] if s[0] == 'cfmt' else s for s in stages]


EF_FIXTURES['p9f32a5957f'] = tree
REWRITES = {
    'p9f32a5957f': (cfmt_to_pf, 'cfmt (the former name of pf, CHANGELOG) is run as pf'),
}


def add_oxygen():
    for pid, entry in CATALOG.items():
        if entry['source'].startswith('https://oxygen28.github.io/'):
            EF_FIXTURES[pid] = oxygen_pyc if '| pyc |' in entry['command'] else oxygen


add_oxygen()


def write():
    if ROOT.exists():
        shutil.rmtree(ROOT)
    records = []
    cwd = os.getcwd()
    for pid, make in sorted(EF_FIXTURES.items()):
        entry = CATALOG[pid]
        folder = ROOT / pid
        for name, data in make().items():
            path = folder / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        stages, _ = shell_stages(entry['command'])
        stages, changes = transform(stages, {})
        if pid in REWRITES:
            rewrite, note = REWRITES[pid]
            stages = rewrite(stages)
            changes.append('rewritten: ' + note)
        os.chdir(folder)
        try:
            record = run(stages, b'')
        finally:
            os.chdir(cwd)
        relative = folder.relative_to(BASE).as_posix()
        record['cwd'] = relative
        key = json.dumps([stages, relative])
        record['id'] = 'f' + hashlib.sha256(key.encode()).hexdigest()[:11]
        record['tests'] = [F'published {pid} {entry["source"]}', F'run in the fixture directory {relative}', *changes]
        records.append(record)
        outcome = record.get('error') or F'{len(record["output"])} chars'
        print(pid, outcome)
    with open(ROOT / 'vectors.jsonl', 'w', encoding='utf8', newline='\n') as stream:
        for record in records:
            stream.write(json.dumps(record, sort_keys=True) + '\n')
    print(F'{len(records)} fixture directories and vectors')


if __name__ == '__main__':
    write()
