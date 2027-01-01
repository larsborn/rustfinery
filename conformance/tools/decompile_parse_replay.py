"""
Replays the parser calls of a decompyle3 stage dump (written by decompile_stage_dump.py) with the
parsers of another Python version, and writes the results in the same format, as differential test
data for parsers that have no bytecode of their own to test with (there is no Python 3.7 on this
machine to compile 3.7 code, but the 3.7 parsers run fine on the token streams of 3.8 code).

    decompile_parse_replay.py <stage dump name> <version>[pypy] <output name>

for instance `decompile_parse_replay.py d3_38 3.7 d3_replay37` reads
conformance/core/decompile_stage_d3_38*.jsonl and writes conformance/core/decompile_stage_d3_replay37.jsonl.

Per file, one exec parser persists over all parse calls and the lambda parser is created on first
use and persists too, as in SourceWalker. Parse k gets the instructions of ingest entry 2k + 1
(every code object is ingested twice before its parse). The exec parser gets `opc` (the xdis
opcode module of the version); the lambda parser does not, as in pysource. For a PyPy version
(`3.8pypy`) the parsers are the PyPy ones and every customize dictionary gets the entry "PyPy"
that the PyPy scanner adds. Output lines keep
"id", "input" and "ingest" and replace "parse" by the replayed results.

Run with the oracle interpreter.
"""
from __future__ import annotations

import contextlib
import importlib
import importlib.util
import io
import json
import sys

from pathlib import Path

ROOT = Path(__file__).absolute().parent.parent.parent
CORE = ROOT / 'conformance' / 'core'

sys.setrecursionlimit(5000)

spec = importlib.util.spec_from_file_location('stage_dump', Path(__file__).parent / 'decompile_stage_dump.py')
stage_dump = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage_dump)


def code_at(root, path):
    co = root
    for k in path:
        co = co.co_consts[k]
    return co


def dec(j, root):
    if j is None:
        return None
    (key, v), = j.items()
    if key == 'ellipsis':
        return ...
    if key == 'b':
        return v
    if key == 'i':
        return int(v)
    if key == 'f':
        return float(v)
    if key == 'c':
        return complex(float(v[0]), float(v[1]))
    if key == 's':
        return v
    if key == 'y':
        return bytes.fromhex(v)
    if key == 't':
        return tuple(dec(x, root) for x in v)
    if key == 'l':
        return [dec(x, root) for x in v]
    if key == 'fs':
        return frozenset(dec(x, root) for x in v)
    if key == 'set':
        return {dec(x, root) for x in v}
    if key == 'd':
        return {dec(a, root): dec(b, root) for a, b in v}
    if key == 'code':
        return code_at(root, v)
    raise ValueError(key)


def dec_plain(j, root):
    if isinstance(j, list):
        return tuple(dec_plain(x, root) for x in j)
    if isinstance(j, dict):
        return dec(j, root)
    return j


class Inst:
    def __init__(self, **kw):
        self.__dict__.update(kw)

    def is_jump(self):
        return self.optype in ('jabs', 'jrel')


def main():
    src, version, name = sys.argv[1], sys.argv[2], sys.argv[3]
    is_pypy = version.endswith('pypy')
    version = tuple(int(x) for x in version.removesuffix('pypy').split('.'))
    from decompyle3.parsers.main import get_python_parser, parse
    from decompyle3.scanners.tok import Token
    from refinery.lib.py import extract_code_from_buffer
    opc = importlib.import_module('xdis.opcodes.opcode_%d%d%s' % (*version, 'pypy' if is_pypy else ''))
    files = sorted(
        p for p in CORE.glob(F'decompile_stage_{src}*.jsonl')
        if p.stem == F'decompile_stage_{src}' or p.stem[len(F'decompile_stage_{src}_'):].isdigit()
    )
    out = []
    for f in files:
        for line in open(f, encoding='utf8'):
            v = json.loads(line)
            root = list(extract_code_from_buffer(bytes.fromhex(v['input'])))[0].container
            stage_dump.PATHS.clear()
            stage_dump.PATHS.update(stage_dump.code_paths(root))
            exec_parser = None
            lambda_parser = None
            entries = []
            for k, entry in enumerate(v['parse']):
                is_lambda = entry['is_lambda']
                ing = v['ingest'][2 * k + 1]
                insts = [Inst(**{**i, 'argval': dec(i['argval'], root), 'argrepr': dec(i['argrepr'], root)})
                    for i in ing['insts']]
                tokens = []
                for t in entry['tokens']:
                    tok = Token(t['kind'], attr=dec(t['attr'], root), pattr=dec(t['pattr'], root), offset=t['offset'],
                        linestart=t['linestart'], op=t['op'], has_arg=t['has_arg'], opc=opc, tos_str=t['tos_str'],
                        start_offset=t['start_offset'], optype=t['optype'])
                    tokens.append(tok)
                customize = {key: dec_plain(x, root) for key, x in entry['customize'].items()}
                customize_json = dict(entry['customize'])
                if is_pypy:
                    # the PyPy scanner always sets this
                    customize['PyPy'] = 0
                    customize_json['PyPy'] = 0
                sink = io.StringIO()
                with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                    if is_lambda:
                        if lambda_parser is None:
                            lambda_parser = get_python_parser(version, compile_mode='lambda', is_pypy=is_pypy)
                        p = lambda_parser
                    else:
                        if exec_parser is None:
                            exec_parser = get_python_parser(version, compile_mode='exec', is_pypy=is_pypy)
                        p = exec_parser
                        p.opc = opc
                    p.insts = insts
                    p.offset2inst_index = {a: b for a, b in ing['offset2inst_index']}
                    result = {'is_lambda': is_lambda, 'tokens': entry['tokens'], 'customize': customize_json}
                    try:
                        tree = parse(p, tokens, customize, is_lambda)
                    except Exception as e:
                        result['error'] = type(e).__name__
                        result['message'] = str(e)
                    else:
                        result['tree'] = stage_dump.enc_node(tree)
                        result['customize_after'] = dict(customize)
                entries.append(result)
            out.append(json.dumps({'id': v['id'], 'input': v['input'], 'ingest': v['ingest'], 'parse': entries},
                sort_keys=True, default=stage_dump.enc))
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
