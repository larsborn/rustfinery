"""
Show what changed in the Python reference (binary refinery) since the commit rustfinery is synced
to, as a port work-list. The sync point is recorded in `conformance/upstream.txt` (first line: the
refinery commit hash).

This reads the refinery checkout; it never writes to it. Point `--refinery` at that checkout
(default: the sibling `refinery` of this repo, i.e. `../refinery`). Use `--fetch` to update its
remote-tracking refs first (a fetch does not touch its working tree), and `--rev` to compare
against something other than the checkout's current `HEAD` (e.g. `upstream/master`).

For every changed file under `refinery/` (the package) and `test/`, it prints the change type and
the rustfinery path that most likely owns it, so an agent can be briefed file by file. It does not
port anything itself. After a port is done and verified, run `--set <commit>` to advance the
recorded sync point.

usage:
  upstream_sync.py                       # work-list from baseline..HEAD
  upstream_sync.py --fetch --rev upstream/master
  upstream_sync.py --set <commit>        # record a new sync point (after porting)
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
BASELINE = REPO / 'conformance' / 'upstream.txt'


def git(repo: Path, *args: str) -> str:
    out = subprocess.run(['git', '-C', str(repo), *args], capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f'git {" ".join(args)} failed:\n{out.stderr.strip()}')
    return out.stdout.strip()


def target_for(path: str) -> str:
    """Best-guess rustfinery location that owns a changed refinery file."""
    p = path.replace('\\', '/')
    if p.startswith('refinery/units/'):
        rest = p[len('refinery/units/'):].removesuffix('.py')
        return f'src/units/{rest}.rs (unit)'
    if p.startswith('refinery/lib/'):
        rest = p[len('refinery/lib/'):].removesuffix('.py')
        return f'src/{rest}.rs (library) — grep for the ported name'
    if p.startswith('refinery/'):
        return 'src/** (core) — locate the port by name'
    if p.startswith('test/'):
        return 'conformance vectors — re-record affected units (ask.py / record.sh / rerecord)'
    return '(unclassified)'


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('--refinery', default=str((REPO.parent / 'refinery')), help='refinery checkout')
    ap.add_argument('--rev', default='HEAD', help='compare baseline against this revision')
    ap.add_argument('--fetch', action='store_true', help='git fetch the refinery checkout first')
    ap.add_argument('--set', metavar='COMMIT', help='record COMMIT as the new sync point and exit')
    args = ap.parse_args()

    refinery = Path(args.refinery)
    if not (refinery / '.git').exists():
        sys.exit(f'no refinery checkout at {refinery} (pass --refinery)')

    if args.set:
        commit = git(refinery, 'rev-parse', args.set)
        described = git(refinery, 'describe', '--tags', commit)
        BASELINE.write_text(f'{commit}\n{described}\n', encoding='utf8', newline='\n')
        print(f'sync point set to {commit} ({described})')
        return

    if args.fetch:
        print('fetching...', file=sys.stderr)
        git(refinery, 'fetch', '--all', '--tags')

    baseline = BASELINE.read_text(encoding='utf8').splitlines()[0].strip()
    head = git(refinery, 'rev-parse', args.rev)
    if baseline == head:
        print(f'up to date: refinery {args.rev} is the recorded sync point ({baseline[:12]})')
        return

    log = git(refinery, 'log', '--oneline', '--no-decorate', f'{baseline}..{head}')
    changes = git(refinery, 'diff', '--name-status', f'{baseline}..{head}', '--', 'refinery', 'test')

    print(f'# Upstream port work-list\n')
    print(f'sync point : {baseline[:12]}')
    print(f'{args.rev:11}: {head[:12]}')
    print(f'\n## Commits ({len(log.splitlines()) if log else 0})\n')
    print(log or '(none touching refinery/ or test/)')
    print('\n## Changed files -> likely rustfinery target\n')
    units, libs, tests, other = [], [], [], []
    for line in changes.splitlines():
        status, _, path = line.partition('\t')
        path = path.strip()
        tgt = target_for(path)
        row = f'{status:3} {path}\n      -> {tgt}'
        if '(unit)' in tgt:
            units.append(row)
        elif '(library)' in tgt:
            libs.append(row)
        elif 'vectors' in tgt:
            tests.append(row)
        else:
            other.append(row)
    for title, rows in [('Units', units), ('Libraries', libs), ('Tests / vectors', tests), ('Other', other)]:
        if rows:
            print(f'### {title} ({len(rows)})')
            print('\n'.join(rows))
            print()
    print('When each change is ported and the suite is green, advance the sync point:')
    print(f'  python conformance/tools/upstream_sync.py --set {head}')


if __name__ == '__main__':
    main()
