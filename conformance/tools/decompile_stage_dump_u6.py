"""
The uncompyle6 counterpart of decompile_stage_dump.py (same output format, same helpers): dumps
the calls of the scanner (`ingest`), of the parser (`uncompyle6.parser.parse`) and of
`SourceWalker.build_ast` that uncompyle6 makes while it decompiles each pyc file of a vector set.

    decompile_stage_dump_u6.py <vector set> [<output name>]

for instance `decompile_stage_dump_u6.py py27 u6_27` reads conformance/core/decompile_py27.jsonl and
writes conformance/core/decompile_stage_u6_27*.jsonl. A parse entry has no "is_lambda" but
"code" (the path of the code object that uncompyle6 passes to parse). Files on which uncompyle6
takes longer than 20 seconds are written with "timeout": true and nothing else.

Run with the oracle interpreter.
"""
from __future__ import annotations

import contextlib
import importlib
import io
import json
import pkgutil
import subprocess
import sys

from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

import decompile_stage_dump as base  # noqa: E402

CORE = base.CORE
TIMEOUT = 20


def enc_token(t):
    try:
        fmt = t.format()
    except Exception as e:
        fmt = {'error': type(e).__name__, 'message': str(e)}
    return {
        'kind': t.kind, 'attr': base.enc(t.attr), 'pattr': base.enc(t.pattr),
        'offset': t.offset if isinstance(t.offset, (int, str)) else repr(t.offset),
        'linestart': t.linestart if isinstance(t.linestart, int) else None,
        'op': getattr(t, 'op', None), 'has_arg': getattr(t, 'has_arg', None),
        'optype': getattr(t, 'optype', None), 'tos_str': getattr(t, 'tos_str', None),
        'start_offset': getattr(t, 'start_offset', None), 'format': fmt,
    }


def enc_inst(i):
    return {
        'opname': i.opname, 'opcode': i.opcode, 'arg': i.arg, 'argval': base.enc(i.argval),
        'argrepr': base.enc(i.argrepr), 'offset': i.offset, 'starts_line': i.starts_line,
        'is_jump_target': i.is_jump_target, 'has_arg': i.has_arg, 'optype': getattr(i, 'optype', None),
        'inst_size': getattr(i, 'inst_size', None), 'has_extended_arg': getattr(i, 'has_extended_arg', None),
        'tos_str': getattr(i, 'tos_str', None), 'start_offset': getattr(i, 'start_offset', None),
    }


def enc_node(n):
    from uncompyle6.scanners.tok import Token
    if isinstance(n, Token):
        return {'token': enc_token(n)}
    if n is None:
        return None
    if not hasattr(n, 'kind'):
        return {'repr': repr(n)}
    return {'kind': n.kind, 'children': [enc_node(c) for c in n]}


def dump_one(v: dict) -> str | None:
    import uncompyle6.main
    import uncompyle6.parser as uparser
    import uncompyle6.scanners
    import uncompyle6.semantics.pysource as pysource
    from refinery.lib.py import extract_code_from_buffer

    record = dict(ingest=[], parse=[], build_ast=[])

    for info in pkgutil.iter_modules(uncompyle6.scanners.__path__):
        try:
            module = importlib.import_module(F'uncompyle6.scanners.{info.name}')
        except Exception:
            continue
        for obj in list(vars(module).values()):
            if isinstance(obj, type) and 'ingest' in vars(obj) and not getattr(obj.ingest, '_wrapped', False):
                original = obj.ingest

                def ingest(self, co, *a, __original=original, **k):
                    entry = {'code': base.PATHS.get(id(co))}
                    try:
                        tokens, customize = __original(self, co, *a, **k)
                    except Exception as e:
                        entry['error'] = type(e).__name__
                        entry['message'] = str(e)
                        record['ingest'].append(entry)
                        raise
                    entry['tokens'] = [enc_token(t) for t in tokens]
                    entry['customize'] = dict(customize)
                    insts = getattr(self, 'insts', None)
                    if insts is not None:
                        entry['insts'] = [enc_inst(i) for i in insts]
                    o2i = getattr(self, 'offset2inst_index', None)
                    if o2i is not None:
                        entry['offset2inst_index'] = [[k, v] for k, v in o2i.items()]
                    record['ingest'].append(entry)
                    return tokens, customize
                ingest._wrapped = True
                obj.ingest = ingest

    original_parse = uparser.parse

    def parse(p, tokens, customize, code):
        entry = {'code': base.PATHS.get(id(code)), 'tokens': [enc_token(t) for t in tokens],
                 'customize': dict(customize)}
        try:
            tree = original_parse(p, tokens, customize, code)
        except Exception as e:
            entry['error'] = type(e).__name__
            entry['message'] = str(e)
            record['parse'].append(entry)
            raise
        entry['tree'] = enc_node(tree)
        entry['customize_after'] = dict(customize)
        record['parse'].append(entry)
        return tree
    uparser.parse = parse
    pysource.parse = parse

    original_build = pysource.SourceWalker.build_ast

    def build_ast(self, tokens, customize, code, *a, **k):
        entry = {'code': base.PATHS.get(id(code)), 'is_lambda': bool(k.get('is_lambda', a[0] if a else False))}
        try:
            tree = original_build(self, tokens, customize, code, *a, **k)
        except Exception as e:
            entry['error'] = type(e).__name__
            entry['message'] = str(e)
            record['build_ast'].append(entry)
            raise
        entry['tree'] = enc_node(tree)
        record['build_ast'].append(entry)
        return tree
    pysource.SourceWalker.build_ast = build_ast

    data = bytes.fromhex(v['input'])
    try:
        codes = list(extract_code_from_buffer(data))
    except Exception:
        return None
    c = codes[0]
    base.PATHS.clear()
    base.PATHS.update(base.code_paths(c.container))
    sink = io.StringIO()
    output = io.StringIO()
    try:
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            uncompyle6.main.decompile(co=c.container, bytecode_version=c.version, out=output,
                timestamp=c.timestamp, code_objects=c.code_objects, is_pypy=c.is_pypi, magic_int=c.magic)
    except Exception as e:
        result = {'error': type(e).__name__, 'message': str(e)}
    else:
        result = {'output': output.getvalue()}
    return json.dumps({'id': v['id'], 'input': v['input'], **record, 'result': result}, sort_keys=True,
        default=base.enc)


def main():
    src = sys.argv[1]
    name = sys.argv[2] if len(sys.argv) > 2 else 'u6_' + src
    import concurrent.futures
    lines = [json.loads(line) for line in open(CORE / F'decompile_{src}.jsonl', encoding='utf8')]

    def run(v):
        try:
            p = subprocess.run([sys.executable, '-I', __file__, '--one'], input=json.dumps(v).encode(),
                capture_output=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            return json.dumps({'id': v['id'], 'input': v['input'], 'timeout': True})
        out = p.stdout.decode('utf8').strip()
        return out or None

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        out = [r for r in pool.map(run, lines) if r]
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
    sys.setrecursionlimit(5000)
    if sys.argv[1:] == ['--one']:
        r = dump_one(json.load(sys.stdin))
        if r:
            sys.stdout.write(r)
    else:
        main()
