"""
Replays the parser calls of an uncompyle6 stage dump (written by decompile_stage_dump_u6.py) with
the uncompyle6 parser of another Python version, and writes the results in a compact format, as
differential test data for the parsers of versions that have no bytecode of their own to test
with (the 3.0 to 3.7 parsers run on the token streams of 3.8 code, the 1.x to 2.6 parsers on
those of 2.7 code). For 3.0 to 3.5 the operands of MAKE_FUNCTION tokens lose their fourth number
(the closure flag), as those parsers expect three.

    decompile_u6_parser_replay.py <stage dump name> <version>[pypy] <output name> [<compile mode>]

for instance `decompile_u6_parser_replay.py u6_38 3.6 u6r_36` reads
conformance/core/decompile_stage_u6_38*.jsonl and writes conformance/core/decompile_stage_u6r_36.jsonl.

Per file one parser persists over all parse calls, as in SourceWalker; unlike uncompyle6 the
replay goes on after a failed parse. The ingest entry of parse k is found as in the Rust harness:
the next one whose token offsets the parse tokens start with. Tokens get the xdis opcode module
of the replayed version. For a PyPy version (`3.8pypy`) every customize dictionary gets the entry
"PyPy" that the PyPy scanners add (uncompyle6 picks the same parser classes for PyPy).

The compile mode (default "exec") picks the parser class ("single" gives the PythonXYParserSingle
classes). Each output line: {"id", "input", "version": [major, minor], "mode", "parse": [entry...]},
an entry:
{"tokens": [[kind, attr, pattr, offset, linestart, op, has_arg, optype]...], "customize": {...}, "insts": [[opname, arg, argval,
offset]...], "o2i": [[offset, index]...], "customize_after": {...}} plus "tree" (nodes
{"k": kind, "c": [...]}, tokens {"t": <index into "tokens">, "k": <kind at the end>}) or
"error"/"message".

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

spec = importlib.util.spec_from_file_location('parse_replay', Path(__file__).parent / 'decompile_parse_replay.py')
parse_replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(parse_replay)



class ReprObj:
    """A value that the stage dump wrote as {"repr", "type"}; equal by its repr."""

    def __init__(self, r):
        self.r = r

    def __repr__(self):
        return self.r

    def __eq__(self, other):
        return isinstance(other, ReprObj) and other.r == self.r

    def __hash__(self):
        return hash(self.r)


def dec(j, root):
    if isinstance(j, dict) and 'repr' in j:
        return ReprObj(j['repr'])
    return parse_replay.dec(j, root)


def dec_plain(j, root):
    if isinstance(j, list):
        return tuple(dec_plain(x, root) for x in j)
    if isinstance(j, dict):
        return dec(j, root)
    return j


Inst = parse_replay.Inst


def offsets(tokens):
    v = [t['offset'] for t in tokens]
    while v and v[-1] == -1:
        v.pop()
    return v


def find_ingest(ingest, start, parse):
    want = offsets(parse['tokens'])
    for k in range(start, len(ingest)):
        e = ingest[k]
        if 'tokens' not in e:
            continue
        have = offsets(e['tokens'])
        if len(want) <= len(have) <= len(want) + 2 and have[:len(want)] == want:
            return k
    return None


def enc_tree(n, index):
    from uncompyle6.scanners.tok import Token
    if isinstance(n, Token):
        return {'t': index[id(n)], 'k': n.kind}
    return {'k': n.kind, 'c': [enc_tree(c, index) for c in n]}


def main():
    src, version, name = sys.argv[1], sys.argv[2], sys.argv[3]
    mode = sys.argv[4] if len(sys.argv) > 4 else 'exec'
    is_pypy = version.endswith('pypy')
    version = tuple(int(x) for x in version.removesuffix('pypy').split('.'))
    from uncompyle6.parser import get_python_parser, parse
    from uncompyle6.scanners.tok import Token
    from refinery.lib.py import extract_code_from_buffer
    opc = importlib.import_module('xdis.opcodes.opcode_%d%d' % version)
    files = sorted(
        p for p in CORE.glob(F'decompile_stage_{src}*.jsonl')
        if p.stem == F'decompile_stage_{src}' or p.stem[len(F'decompile_stage_{src}_'):].isdigit()
    )
    out = []
    for f in files:
        for line in open(f, encoding='utf8'):
            v = json.loads(line)
            if v.get('timeout'):
                continue
            root = list(extract_code_from_buffer(bytes.fromhex(v['input'])))[0].container
            stage_dump.PATHS.clear()
            stage_dump.PATHS.update(stage_dump.code_paths(root))
            with contextlib.redirect_stdout(io.StringIO()):
                p = get_python_parser(version, compile_mode=mode, is_pypy=is_pypy)
            entries = []
            next_ingest = 0
            for entry in v['parse']:
                k = find_ingest(v['ingest'], next_ingest, entry)
                if k is None:
                    break
                next_ingest = k + 1
                ing = v['ingest'][k]
                insts = [Inst(**{**i, 'argval': dec(i['argval'], root), 'argrepr': dec(i['argrepr'], root)})
                    for i in ing['insts']]
                tokens = []
                if version < (3, 6) and version >= (3, 0):
                    # the 3.0 to 3.5 parsers expect MAKE_FUNCTION operands of three numbers
                    def three(t):
                        a = t['attr']
                        if t['kind'].startswith('MAKE_FUNCTION') and isinstance(a, dict):
                            for key in ('t', 'l'):
                                if len(a.get(key, ())) == 4:
                                    return {**t, 'attr': {key: a[key][:3]}}
                        return t
                    entry['tokens'] = [three(t) for t in entry['tokens']]
                for t in entry['tokens']:
                    tok = Token(t['kind'], attr=dec(t['attr'], root), pattr=dec(t['pattr'], root), offset=t['offset'],
                        linestart=t['linestart'], op=t['op'], has_arg=t['has_arg'], opc=opc, optype=t['optype'])
                    tok.attr = dec(t['attr'], root)
                    tok.pattr = dec(t['pattr'], root)
                    tokens.append(tok)
                index = {id(t): i for i, t in enumerate(tokens)}
                customize = {key: dec_plain(x, root) for key, x in entry['customize'].items()}
                customize_json = dict(entry['customize'])
                if is_pypy:
                    customize['PyPy'] = 0
                    customize_json['PyPy'] = 0
                result = {
                    'tokens': [[t['kind'], t['attr'], t['pattr'], t['offset'], t['linestart'], t['op'], t['has_arg'],
                        t['optype']] for t in entry['tokens']],
                    'customize': customize_json,
                    'insts': [[i['opname'], i['arg'], i['argval'], i['offset']] for i in ing['insts']],
                    'o2i': ing['offset2inst_index'],
                }
                p.insts = insts
                p.offset2inst_index = {a: b for a, b in ing['offset2inst_index']}
                p.opc = opc
                sink = io.StringIO()
                with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                    try:
                        tree = parse(p, tokens, customize, None)
                    except Exception as e:
                        result['error'] = type(e).__name__
                        result['message'] = str(e)
                    else:
                        result['tree'] = enc_tree(tree, index)
                try:
                    result['customize_after'] = json.loads(json.dumps(customize, default=stage_dump.enc))
                except Exception:
                    result['customize_after'] = None
                entries.append(result)
            out.append(json.dumps({'id': v['id'], 'input': v['input'], 'version': list(version), 'mode': mode,
                'parse': entries},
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
