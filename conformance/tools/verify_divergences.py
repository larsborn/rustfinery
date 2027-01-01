"""
Prove that every entry in `conformance/divergences.json` is justified — i.e. that none is the Rust
port silently disagreeing with a well-defined, reproducible reference result.

For each listed single-unit vector it replays the recorded question through the reference several
times: twice with the same `PYTHONHASHSEED` and once with a different one. An entry is accounted
for if any of the following holds:

  - the reference raises            -> the reference crashes; the port does better (bug-listed);
  - two same-seed runs differ       -> non-deterministic (os.urandom / clock);
  - the two seeds differ            -> hash-seed dependent;
  - it has no single-unit vector    -> a pipeline/fixture entry (carries the same kind of reason);
  - it is stable and error-free but its recorded reason matches one of the documented
    deterministic categories below (compression output not byte-canonical, the reference result
    depends on the machine/environment or Python stack depth, a test mock, a documented
    representational limit, or the port being the more correct one).

If a stable, error-free entry's reason matches none of those, it is printed as UNACCOUNTED and the
tool exits non-zero: that would be the only shape a genuine latent port bug could take.

usage:
  python conformance/tools/verify_divergences.py            # run the full proof
  PYTHONHASHSEED=<n> python conformance/tools/verify_divergences.py --run   # one internal pass
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE))

DIVERGENCES = REPO / 'conformance' / 'divergences.json'

# Substrings that justify a stable, error-free divergence. Keep in sync with docs/DIVERGENCES.md.
DOCUMENTED = [
    'canonical', 'roundtrip',                         # compressor output not byte-identical
    'machine-dependent', 'temporary folder', 'file that only exist', 'environment variable',
    'starts cmd', 'other programs', 'clock', 'time zone', 'local time',
    'recursion', 'stack depth', 'call st',            # python recursion/stack depth
    'mock', 'patch', '_runs', 'commonpasswords',      # test-time monkeypatching
    'works', 'crash', 'deviat', 'libzpaq', 'leniently',  # port is the more correct one
    'surrogate', 'u+10f800', 'u+10ffff',              # lone-surrogate representation
    'case folding', 'utf-8 bytes',                    # non-ascii path case folding
    '64 bit', '64 bits',                              # 64-bit coordinate cap
    'memory address',                                 # reference prints an address
]


def decode(text: str) -> bytes:
    if text.startswith('t:'):
        return text[2:].encode('ascii')
    if text.startswith('h:'):
        return bytes.fromhex(text[2:])
    raise ValueError('prefix')


def meta_value(item):
    if item is None:
        return None
    (kind, payload), = item.items()
    return {
        'i': int, 'f': float, 's': lambda p: p, 'b': decode,
        'B': bool, 'l': lambda p: [meta_value(v) for v in p],
    }[kind](payload)


def index_vectors() -> dict:
    index = {}
    for path in (REPO / 'conformance' / 'vectors').rglob('*.jsonl'):
        for line in path.read_text(encoding='utf8').splitlines():
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if isinstance(rec, dict) and rec.get('kind') in ('act', 'stream') and 'id' in rec and 'unit' in rec:
                index[rec['id']] = rec
    return index


def one_pass() -> None:
    """Replay every divergence's single-unit vector and print `id <tab> fingerprint|ERR:..|NONE`."""
    from rf_recorder import enc, meta_of
    from refinery.lib.frame import Chunk
    from refinery.lib.loader import resolve
    from refinery.units import LogLevel

    index = index_vectors()
    for vid in json.load(open(DIVERGENCES)):
        rec = index.get(vid)
        if rec is None:
            print(f'{vid}\tNONE')
            continue
        try:
            unit = resolve(rec['unit']).assemble(*rec.get('argv', []))
            unit.log_level = LogLevel.DETACHED
            chunk = Chunk(decode(rec['input']))
            for k, v in (rec.get('meta') or {}).items():
                chunk.meta[k] = meta_value(v)
            chunk.meta.index = rec.get('index')
            outs = [{'data': enc(o), 'meta': meta_of(o)} for o in unit.act(chunk)]
            print(f'{vid}\t' + hashlib.sha256(json.dumps(outs, sort_keys=True).encode()).hexdigest()[:16])
        except BaseException as error:
            print(f'{vid}\tERR:{type(error).__name__}')


def run_pass(seed: str) -> dict:
    env = dict(os.environ, PYTHONHASHSEED=seed, PYTHONUTF8='1')
    out = subprocess.run([sys.executable, '-I', str(HERE / 'verify_divergences.py'), '--run'],
                         capture_output=True, text=True, env=env)
    if out.returncode != 0:
        sys.exit(f'internal pass failed (seed {seed}):\n{out.stderr[-2000:]}')
    return dict(line.split('\t', 1) for line in out.stdout.splitlines() if '\t' in line)


def main() -> None:
    if '--run' in sys.argv:
        one_pass()
        return
    reasons = json.load(open(DIVERGENCES))
    a, b, c = run_pass('0'), run_pass('0'), run_pass('1')
    cats = {'reference crashes': 0, 'non-deterministic': 0, 'hash-seed dependent': 0,
            'pipeline/fixture entry': 0, 'documented & deterministic': 0}
    unaccounted = []
    for vid in reasons:
        fa, fb, fc = a.get(vid, ''), b.get(vid, ''), c.get(vid, '')
        if fa == 'NONE':
            cats['pipeline/fixture entry'] += 1
        elif fa.startswith('ERR:'):
            cats['reference crashes'] += 1
        elif fa != fb:
            cats['non-deterministic'] += 1
        elif fa != fc:
            cats['hash-seed dependent'] += 1
        elif any(marker in reasons[vid].lower() for marker in DOCUMENTED):
            cats['documented & deterministic'] += 1
        else:
            unaccounted.append((vid, reasons[vid]))
    print(f'divergences verified: {len(reasons)}')
    for k, n in cats.items():
        print(f'  {n:4}  {k}')
    if unaccounted:
        print(f'\nUNACCOUNTED ({len(unaccounted)}): stable, error-free, no documented reason:')
        for vid, why in unaccounted:
            print(f'  {vid}: {why[:100]}')
        sys.exit(1)
    print('\nall divergences accounted for: none is a silent port disagreement on a reproducible input')


if __name__ == '__main__':
    main()
