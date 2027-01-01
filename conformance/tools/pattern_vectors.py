"""
Dumps the named regular expressions of refinery.lib.patterns to conformance/core/patterns.jsonl.

Each line is one member of one of the pattern collections (formats, indicators, checks, wallets,
defanged), including aliases:

    {"collection": "formats", "name": "b64", "canonical": "base64", "pattern": "<hex>",
     "flags": 0, "compiles": true, "description": "..."}

`pattern` is `member.value.bin_pattern`, `flags` are the flags that the pattern object was built
with, and `compiles` tells whether `member.value.bin` (the pattern in a group) can be compiled.
Lines with `"collection": "sized"` record `pattern_with_size_limits(formats[name], lower, upper)`.

Usage (from the root of the repository):

    oracle/.venv/Scripts/python.exe -I conformance/tools/pattern_vectors.py
"""
from __future__ import annotations

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, 'refinery')

from refinery.lib import patterns  # noqa: E402

SIZES = [
    (None, None), (0, 0), (1, 0), (2, 0), (3, 0), (4, 0), (5, 0), (6, 0), (7, 0), (8, 0), (9, 0),
    (0, 1), (0, 2), (0, 3), (0, 5), (0, 7), (0, 8), (0, 20), (4, 4), (5, 9), (6, 7), (10, 20),
    (16, 16), (17, 33), (32, 64), (100, 1), (3, 100), (1, 1), (2, 2), (7, 7), (-4, -4), (13, 0),
]


def compiles(p: patterns.pattern):
    try:
        re.compile(B'(%s)' % p.bin_pattern, flags=p.flags)
    except Exception:
        return False
    else:
        return True


def main():
    out = ROOT / 'conformance' / 'core' / 'patterns.jsonl'
    with out.open('w', encoding='ascii', newline='\n') as fd:
        def emit(**kw):
            fd.write(json.dumps(kw))
            fd.write('\n')
        for collection in ('formats', 'indicators', 'checks', 'wallets', 'defanged'):
            enum = getattr(patterns, collection)
            for name, member in enum.__members__.items():
                p: patterns.pattern = member.value
                emit(
                    collection=collection,
                    name=name,
                    canonical=member.name,
                    pattern=p.bin_pattern.hex(),
                    flags=int(p.flags),
                    compiles=compiles(p),
                    description=p.description,
                )
        seen = set()
        for name, member in patterns.formats.__members__.items():
            if member.name in seen:
                continue
            seen.add(member.name)
            for lower, upper in SIZES:
                p = patterns.pattern_with_size_limits(member.value, lower, upper)
                emit(
                    collection='sized',
                    name=member.name,
                    lower=lower,
                    upper=upper,
                    pattern=p.bin_pattern.hex(),
                    flags=int(p.flags),
                    compiles=compiles(p),
                )
        emit(collection='other', name='AnsiColor',
            pattern=patterns.AnsiColor.bin_pattern.hex(), flags=int(patterns.AnsiColor.flags), compiles=True)
        for size in (1, 2, 4, 8):
            emit(collection='other', name=F'hexline{size}',
                pattern=patterns.make_hexline_pattern(size).encode('ascii').hex(), flags=0, compiles=True)
        emit(collection='other', name='vbastr_token',
            pattern=patterns.pattern_vbastr_token.encode('ascii').hex(), flags=0, compiles=True)


if __name__ == '__main__':
    main()
