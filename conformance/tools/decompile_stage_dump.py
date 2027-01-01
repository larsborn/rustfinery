"""
Dumps the intermediate results of decompyle3 for the differential tests of the single stages of
the port: for every pyc file of a vector set written by decompile_vectors.py, the calls of the
scanner (`ingest`), of the parser (`parsers.main.parse`) and of `SourceWalker.build_ast` in the
order in which decompyle3 makes them while it decompiles the file, with their inputs and results.

    decompile_stage_dump.py <vector set> [<output name>]

for instance `decompile_stage_dump.py py38 d3_38` reads conformance/core/decompile_py38.jsonl and
writes conformance/core/decompile_stage_d3_38.jsonl. Each line:

    {"id": ..., "input": <pyc hex>,
     "ingest": [{"code": <code path>, "tokens": [<token>...], "customize": {...}, "insts": [<inst>...],
                 "offset2inst_index": [[offset, index]...]} | {"error": ...}],
     "parse": [{"is_lambda": bool, "tokens": [...], "customize": {...}, "tree": <node>} | {..., "error": ...}],
     "build_ast": [{"code": <code path>, "is_lambda": bool, "tree": <node>} | {..., "error": ...}],
     "result": {"output": <decompyle3 output>} | {"error": <class>, "message": <str>}}

A token is {"kind", "attr", "pattr", "offset", "linestart", "op", "has_arg", "optype", "tos_str",
"start_offset", "format"} where attr and pattr are encoded values and "format" is
`token.format()`. An inst is the xdis Instruction with the fields of `scan::Inst`. A tree node is {"kind": ..., "children": [...]} or {"token": <token>}.
Encoded values: null, {"b": bool}, {"i": "<int>"}, {"f": "<repr>"}, {"c": [re, im]},
{"s": str}, {"y": hex}, {"t": [...]}, {"l": [...]}, {"fs": [...]}, {"set": [...]},
{"d": [[k, v]...]}, {"code": <path>}, {"ellipsis": true}, {"repr": str, "type": str}.
A code path is the list of indices into co_consts from the top level code object.

Run with the oracle interpreter.
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import sys

from pathlib import Path

ROOT = Path(__file__).absolute().parent.parent.parent
CORE = ROOT / 'conformance' / 'core'

sys.setrecursionlimit(5000)


def code_paths(top):
    paths = {}

    def walk(co, path):
        paths[id(co)] = path
        for k, c in enumerate(getattr(co, 'co_consts', ()) or ()):
            if hasattr(c, 'co_code'):
                walk(c, path + [k])
    walk(top, [])
    return paths


PATHS: dict = {}


def enc(o):
    if o is None:
        return None
    if o is ...:
        return {'ellipsis': True}
    if isinstance(o, bool):
        return {'b': o}
    if isinstance(o, int):
        return {'i': str(int(o))}
    if isinstance(o, float):
        return {'f': repr(o)}
    if isinstance(o, complex):
        return {'c': [repr(o.real), repr(o.imag)]}
    if isinstance(o, str) and type(o) is str:
        return {'s': o}
    if isinstance(o, bytes):
        return {'y': o.hex()}
    if isinstance(o, tuple):
        return {'t': [enc(x) for x in o]}
    if isinstance(o, list):
        return {'l': [enc(x) for x in o]}
    if isinstance(o, frozenset):
        return {'fs': [enc(x) for x in o]}
    if isinstance(o, set):
        return {'set': [enc(x) for x in o]}
    if isinstance(o, dict):
        return {'d': [[enc(k), enc(v)] for k, v in o.items()]}
    if hasattr(o, 'co_code'):
        return {'code': PATHS.get(id(o))}
    return {'repr': repr(o), 'type': type(o).__name__}


def enc_token(t):
    try:
        fmt = t.format()
    except Exception as e:
        fmt = {'error': type(e).__name__, 'message': str(e)}
    return {
        'kind': t.kind, 'attr': enc(t.attr), 'pattr': enc(t.pattr),
        'offset': t.offset if isinstance(t.offset, (int, str)) else repr(t.offset),
        'linestart': t.linestart if isinstance(t.linestart, int) else None,
        'op': t.op, 'has_arg': t.has_arg, 'optype': t.optype, 'tos_str': t.tos_str,
        'start_offset': t.start_offset, 'format': fmt,
    }


def enc_inst(i):
    return {
        'opname': i.opname, 'opcode': i.opcode, 'arg': i.arg, 'argval': enc(i.argval), 'argrepr': enc(i.argrepr),
        'offset': i.offset, 'starts_line': i.starts_line, 'is_jump_target': i.is_jump_target,
        'has_arg': i.has_arg, 'optype': i.optype, 'inst_size': i.inst_size,
        'has_extended_arg': i.has_extended_arg, 'tos_str': i.tos_str, 'start_offset': i.start_offset,
    }


def enc_node(n):
    from decompyle3.scanners.tok import Token
    if isinstance(n, Token):
        return {'token': enc_token(n)}
    if n is None:
        return None
    return {'kind': n.kind, 'children': [enc_node(c) for c in n]}


def main():
    src = sys.argv[1]
    name = sys.argv[2] if len(sys.argv) > 2 else 'd3_' + src
    import decompyle3.main
    import decompyle3.parsers.main as pmain
    import decompyle3.semantics.pysource as pysource
    from decompyle3.scanners.scanner37 import Scanner37
    from decompyle3.scanners.scanner38 import Scanner38
    from refinery.lib.py import extract_code_from_buffer

    record = {}

    def wrap_ingest(cls):
        original = cls.ingest

        def ingest(self, co, *a, **k):
            entry = {'code': PATHS.get(id(co))}
            try:
                tokens, customize = original(self, co, *a, **k)
            except Exception as e:
                entry['error'] = type(e).__name__
                entry['message'] = str(e)
                record['ingest'].append(entry)
                raise
            entry['tokens'] = [enc_token(t) for t in tokens]
            entry['customize'] = {k: v for k, v in customize.items()}
            entry['insts'] = [enc_inst(i) for i in self.insts]
            entry['offset2inst_index'] = [[k, v] for k, v in self.offset2inst_index.items()]
            record['ingest'].append(entry)
            return tokens, customize
        cls.ingest = ingest

    wrap_ingest(Scanner37)
    wrap_ingest(Scanner38)

    original_parse = pmain.parse

    def parse(p, tokens, customize, is_lambda):
        entry = {'is_lambda': is_lambda, 'tokens': [enc_token(t) for t in tokens],
                 'customize': dict(customize)}
        try:
            tree = original_parse(p, tokens, customize, is_lambda)
        except Exception as e:
            entry['error'] = type(e).__name__
            entry['message'] = str(e)
            record['parse'].append(entry)
            raise
        entry['tree'] = enc_node(tree)
        entry['customize_after'] = dict(customize)
        record['parse'].append(entry)
        return tree
    pmain.parse = parse
    pysource.python_parser.parse = parse

    original_build = pysource.SourceWalker.build_ast

    def build_ast(self, tokens, customize, code, is_lambda=False, noneInNames=False, is_top_level_module=False):
        entry = {'code': PATHS.get(id(code)), 'is_lambda': is_lambda}
        try:
            tree = original_build(self, tokens, customize, code, is_lambda=is_lambda, noneInNames=noneInNames,
                is_top_level_module=is_top_level_module)
        except Exception as e:
            entry['error'] = type(e).__name__
            entry['message'] = str(e)
            record['build_ast'].append(entry)
            raise
        entry['tree'] = enc_node(tree) if hasattr(tree, 'kind') else {'repr': repr(tree)}
        record['build_ast'].append(entry)
        return tree
    pysource.SourceWalker.build_ast = build_ast

    out = []
    for line in open(CORE / F'decompile_{src}.jsonl', encoding='utf8'):
        v = json.loads(line)
        data = bytes.fromhex(v['input'])
        record.clear()
        record.update(ingest=[], parse=[], build_ast=[])
        result = {}
        try:
            codes = list(extract_code_from_buffer(data))
        except Exception:
            continue
        c = codes[0]
        PATHS.clear()
        PATHS.update(code_paths(c.container))
        sink = io.StringIO()
        output = io.StringIO()
        try:
            with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                decompyle3.main.decompile(co=c.container, bytecode_version=c.version, out=output,
                    timestamp=c.timestamp, code_objects=c.code_objects, is_pypy=c.is_pypi, magic_int=c.magic)
        except Exception as e:
            result = {'error': type(e).__name__, 'message': str(e)}
        else:
            result = {'output': output.getvalue()}
        out.append(json.dumps({'id': v['id'], 'input': v['input'], **record, 'result': result}, sort_keys=True, default=enc))
    chunks, current, size = [], [], 0
    for line in out:
        if current and size + len(line) > 9_000_000:
            chunks.append(current)
            current, size = [], 0
        current.append(line)
        size += len(line) + 1
    chunks.append(current)
    for k, chunk in enumerate(chunks):
        path = CORE / (F'decompile_stage_{name}.jsonl' if k == 0 else F'decompile_stage_{name}_{k}.jsonl')
        path.write_text('\n'.join(chunk) + '\n', encoding='utf8', newline='\n')
        print(F'{path.name}: {len(chunk)} files, {path.stat().st_size} bytes')


if __name__ == '__main__':
    main()
