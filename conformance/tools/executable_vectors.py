"""
Generates differential test vectors for `refinery.lib.executable`: for every file of a corpus, what
the reference implementation reports about it as an executable.

The corpus is chosen by the caller: files and directories given on the command line (directories
are walked). Only the buffers are chosen here; every expected result is computed by the reference
implementation. No file is executed.

The output is a JSON lines file with one record per buffer:

- `src`: the name of the file (without its directory), `data`: its content in hexadecimal.
- `load`: `null`, or `{"error": class name}` if `Executable.Load` fails; nothing else follows then.
- `type`, `bo`, `ib`: `Executable.type`, `byte_order()`, `image_defined_base()`.
- `arch`: the name of the member of `Arch`, or `{"error": class name}`.
- `runs`: a list with one record per base address that was tried:
  - `base`: the base address passed to `Executable.Load`, or `null`.
  - `sections`: `[name, physical lower, physical upper, virtual lower, virtual upper, synthetic]`.
  - `segments`: `[name, physical lower, upper, virtual lower, upper, sections or null]` for
    `segments(populate_sections=True)`.
  - `symbols`, `relocations`: `{"count", "digest", "head", "error"}`. Every item is rendered as one
    line of text (see `symbol_line` and `relocation_line`); `digest` is the SHA-256 of all lines,
    each followed by a line feed, `head` are the first lines, and `error` is the class name of
    the exception that ended the generator, or `null`.
  - `size`, `space`: `image_defined_size()` and `image_defined_address_space()`.
  - `va`, `off`: lists of `[location, result]` for `location_from_address` and
    `location_from_offset`, where the result is `[physical box lower, upper, position, virtual box
    lower, upper, position]` or `{"error": class name}`.
  - `read`: lists of `[address, size, result]` for `read_integer`.

All integers are written as decimal strings, because they can exceed 64 bits.

usage: executable_vectors.py <output.jsonl> <file or directory>...
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import warnings

from refinery.lib.executable import Executable

warnings.simplefilter('ignore')

HEAD = 200


def err(e: BaseException):
    return {'error': type(e).__name__}


def n(value):
    return None if value is None else str(int(value))


def section_item(s):
    return [s.name, n(s.physical.lower), n(s.physical.upper), n(s.virtual.lower), n(s.virtual.upper), bool(s.synthetic)]


def symbol_line(s) -> str:
    section = '-'
    if s.section is not None:
        section = ','.join(str(x) for x in section_item(s.section))
    name = '~' if s.name is None else s.name
    return F'{s.address}|{name}|{s.size}|{int(s.function)}|{int(s.exported)}|{int(s.imported)}|{int(s.is_entry)}|{section}'


def relocation_line(r) -> str:
    return F'{r.address}|{r.value}|{r.size}'


def generated(generator, line):
    lines = []
    error = None
    try:
        for item in generator:
            lines.append(line(item))
    except Exception as e:
        error = type(e).__name__
    digest = hashlib.sha256()
    for text in lines:
        digest.update(text.encode('utf8', 'surrogatepass'))
        digest.update(b'\n')
    return {'count': len(lines), 'digest': digest.hexdigest(), 'head': lines[:HEAD], 'error': error}


def attempt(function):
    try:
        return function()
    except Exception as e:
        return err(e)


def location(loc):
    return [
        n(loc.physical.box.lower), n(loc.physical.box.upper), n(loc.physical.position),
        n(loc.virtual.box.lower), n(loc.virtual.box.upper), n(loc.virtual.position),
    ]


def run(data: bytes, base):
    exe = Executable.Load(data, base)
    out: dict = {'base': n(base)}
    sections = list(exe.sections())
    segments = list(exe.segments(populate_sections=True))
    out['sections'] = [section_item(s) for s in sections]
    out['segments'] = [[
        s.name, n(s.physical.lower), n(s.physical.upper), n(s.virtual.lower), n(s.virtual.upper),
        None if s.sections is None else [section_item(x) for x in s.sections]
    ] for s in segments]
    out['symbols'] = generated(exe.symbols(), symbol_line)
    out['relocations'] = generated(exe.relocations(), relocation_line)
    out['size'] = attempt(lambda: n(exe.image_defined_size()))
    out['space'] = attempt(lambda: [n(x) for x in exe.image_defined_address_space()])
    addresses = {0, 1, exe.base, exe.image_defined_base(), len(data)}
    offsets = {0, 1, len(data) - 1, len(data), len(data) // 2}
    parts = sections + segments
    for k, part in enumerate(parts):
        if k > 24:
            break
        v, p = part.virtual, part.physical
        addresses.update((v.lower - 1, v.lower, v.upper - 1, v.upper, (v.lower + v.upper) // 2))
        offsets.update((p.lower - 1, p.lower, p.upper - 1, p.upper, (p.lower + p.upper) // 2))
    out['va'] = [[n(a), attempt(lambda: location(exe.location_from_address(a)))] for a in sorted(addresses)]
    out['off'] = [[n(a), attempt(lambda: location(exe.location_from_offset(a)))] for a in sorted(offsets)]
    reads = []
    for a in sorted(addresses)[:40]:
        for size in (None, 1, 4):
            reads.append([n(a), n(size), attempt(lambda: n(exe.read_integer(a, size)))])
    out['read'] = reads
    return out


def record(src: str, data: bytes) -> dict:
    out: dict = {'src': src, 'data': data.hex()}
    try:
        exe = Executable.Load(data)
    except Exception as e:
        out['load'] = err(e)
        return out
    out['load'] = None
    out['type'] = exe.type.value
    out['bo'] = exe.byte_order().value
    out['ib'] = n(exe.image_defined_base())
    out['arch'] = attempt(lambda: exe.arch().id)
    ib = exe.image_defined_base()
    out['runs'] = [attempt(lambda: run(data, base)) for base in (None, 0x10000, ib + 0x1230000)]
    return out


def main():
    target = sys.argv[1]
    paths = []
    for arg in sys.argv[2:]:
        if os.path.isdir(arg):
            for root, _, names in os.walk(arg):
                paths.extend(os.path.join(root, name) for name in sorted(names))
        else:
            paths.append(arg)
    count = 0
    with open(target, 'w', encoding='utf8', newline='\n') as stream:
        for path in paths:
            with open(path, 'rb') as f:
                data = f.read()
            stream.write(json.dumps(record(os.path.basename(path), data), sort_keys=True))
            stream.write('\n')
            count += 1
    print(F'{count} buffers written to {target}')


if __name__ == '__main__':
    main()
