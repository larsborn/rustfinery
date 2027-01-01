"""
Dumps what refinery.lib.inno.ifps computes for the compiled scripts in temp/inno/corpus/ifps (the
scripts of the real installers in temp/inno/corpus/real and the synthetic ones of
temp/inno/I/synth.py) into conformance/core/inno_ifps.jsonl: the whole model of IFPSFile (types,
globals, functions, declarations, instructions with their stack depth, basic blocks, strings,
dialect, platform) for several combinations of the parameters of IFPSFile.Parse, and the tables
of refinery.lib.inno.symbols into conformance/core/inno_ifps_symbols.jsonl. Compared by
tests/inno_ifps.rs.

    oracle/.venv/Scripts/python.exe -I conformance/tools/inno_ifps_vectors.py
"""
from __future__ import annotations

import json
import pathlib

from refinery.lib.inno.ifps import IFPSFile, TClass, TRecord, TSet
from refinery.lib.inno.symbols import IFPSAPI, IFPSClasses, IFPSEvents

ROOT = pathlib.Path(__file__).parent.parent.parent
CORPUS = ROOT / 'temp' / 'inno' / 'corpus' / 'ifps'
OUT = ROOT / 'conformance' / 'core'

PARAMS = [
    ('cp1252', None, None),
    ('cp1252', True, 2),
    ('cp1252', False, None),
    ('latin1', True, 0),
    ('cp1252', None, 1),
]

# large scripts: only the default parameters and no disassembly text (the unit vectors have it)
LARGE = {'CakewalkSetup', 'Greenshot-INSTALLER-1.3.328-RELEASE'}


def safe(f, *a):
    try:
        return f(*a)
    except Exception as e:
        return {'error': type(e).__name__}


def tstr(t):
    return None if t is None else str(t)


def decl_dump(d):
    if d is None:
        return None
    return {
        'void': d.void,
        'name': d.name,
        'calling_convention': d.calling_convention,
        'return_type': tstr(d.return_type),
        'module': d.module,
        'classname': d.classname,
        'method': d.method,
        'delay_load': d.delay_load,
        'vtable_index': d.vtable_index,
        'load_with_altered_search_path': d.load_with_altered_search_path,
        'parameters': [[p.const, tstr(p.type), p.name] for p in d.parameters],
        'repr': repr(d),
        'type': str(d.type),
    }


def type_dump(t):
    out = {
        'code': t.code.name,
        'str': str(t),
        'display': t.display(),
        'display1': t.display(1),
        'simple': t.simple(),
        'primitive': t.primitive,
        'container': t.container,
        'boolean': t.boolean,
        'attributes': None if t.attributes is None else [repr(a) for a in t.attributes],
    }
    if isinstance(t, TClass):
        out['class'] = t.name
    if isinstance(t, TSet):
        out['size_in_bytes'] = t.size_in_bytes
    if isinstance(t, TRecord):
        out['size'] = t.size
    return out


def insn_dump(i):
    return {
        'offset': i.offset,
        'opcode': i.opcode.name,
        'encoded': i.encoded.hex(),
        'stack': i.stack,
        'repr': safe(repr, i),
        'jumptarget': i.jumptarget,
        'size': i.size,
        'branches': i.branches,
        'jumps': i.jumps,
        'stack_delta': i.stack_delta,
        'operator': None if i.operator is None else str(i.operator),
    }


def function_dump(f):
    out = {
        'symbol': f.symbol,
        'name': f.name,
        'repr': repr(f),
        'reference': f.reference(),
        'reference_rel': f.reference(True),
        'type': str(f.type),
        'attributes': None if f.attributes is None else [repr(a) for a in f.attributes],
        'decl': decl_dump(f.decl),
    }
    try:
        bbs = f.get_basic_blocks()
        out['bbs'] = [
            [bb.offset, bb.stack, [i.offset for i in bb.body], list(bb.sources), list(bb.targets)]
            for bb in bbs.values()
        ]
    except Exception as e:
        out['bbs'] = {'error': type(e).__name__}
    body = f.body
    if body is not None and not isinstance(body, list):
        body = list(body)
    out['body'] = None if body is None else [insn_dump(i) for i in body]
    return out


def dump(data: bytes, codec, unicode, load_flags, text: bool):
    try:
        f = IFPSFile.Parse(data, codec, unicode, load_flags)
    except Exception as e:
        return {'error': type(e).__name__}
    out = {}
    if text:
        out['disassembly'] = safe(f.disassembly)
        out['disassembly_b'] = safe(f.disassembly, True, 7)
    else:
        safe(f.disassembly)
    out.update({
        'version': f.version,
        'count_types': f.count_types,
        'count_functions': f.count_functions,
        'count_variables': f.count_variables,
        'entry': f.entry,
        'import_size': f.import_size,
        'unicode': f.unicode,
        'dialect': f.dialect.value,
        'platform': f.platform.value,
        'strings': [repr(s) for s in f.strings],
        # The types that the parser adds for missing names come in the iteration order of a set
        # of strings, which depends on the hash seed (temp/bugs/inno_I.md); they are sorted.
        'types': [type_dump(t) for t in f.types[:f.count_types]] + sorted(
            (type_dump(t) for t in f.types[f.count_types:]), key=lambda d: json.dumps(d, sort_keys=True)),
        'types_by_name': sorted([k, str(v)] for k, v in f.types_by_name.items()),
        'globals': [str(g) for g in f.globals],
        'functions': [function_dump(fn) for fn in f.functions],
    })
    return out


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    count = 0
    with open(OUT / 'inno_ifps.jsonl', 'w', encoding='utf8', newline='\n') as stream:
        for path in sorted(CORPUS.glob('*.bin')):
            data = path.read_bytes()
            large = path.stem in LARGE
            for codec, unicode, load_flags in PARAMS[:1] if large else PARAMS:
                record = {
                    'name': path.stem,
                    'input': data.hex(),
                    'codec': codec,
                    'unicode': unicode,
                    'load_flags': load_flags,
                    'expected': dump(data, codec, unicode, load_flags, not large),
                }
                stream.write(json.dumps(record, sort_keys=True))
                stream.write('\n')
                count += 1
    with open(OUT / 'inno_ifps_symbols.jsonl', 'w', encoding='utf8', newline='\n') as stream:
        def sig(s):
            return {
                'name': s.name, 'kind': s.kind, 'return_type': s.return_type, 'void': s.void,
                'parameters': [[p.name, p.type, p.const] for p in s.parameters],
            }
        for key, s in IFPSAPI.items():
            stream.write(json.dumps({'table': 'api', 'key': key, 'lookup': key.upper(), 'sig': sig(s)}) + '\n')
        for key, s in IFPSEvents.items():
            stream.write(json.dumps({'table': 'events', 'key': key, 'lookup': key.lower(), 'sig': sig(s)}) + '\n')
        for key, c in IFPSClasses.Classes.items():
            members = [[k, sig(m)] for k, m in c.members.items()]
            stream.write(json.dumps({'table': 'classes', 'key': key, 'lookup': key.lower(), 'name': c.name, 'members': members}) + '\n')
        stream.write(json.dumps({'table': 'types', 'items': list(IFPSClasses.Types.items())}) + '\n')
    print(F'{count} records')


if __name__ == '__main__':
    main()
