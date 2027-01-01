"""
Generator for the Python bytecode library port (`src/pylib`).

    pylib_vectors.py tables   writes src/pylib/tables.rs from the installed xdis package and the
                              running interpreter (magic numbers, opcode tables, CPython 3.13
                              opcode deoptimization, str.isprintable ranges)
    pylib_vectors.py vectors  writes conformance/core/pylib_*.jsonl: what refinery.lib.py and
                              xdis compute for a corpus of marshal streams and pyc files

Run with the oracle interpreter: oracle/.venv/Scripts/python.exe -I conformance/tools/pylib_vectors.py
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

from pathlib import Path

ROOT = Path(__file__).absolute().parent.parent.parent


def rs_str(s: str) -> str:
    def esc(c):
        if c in '"\\':
            return '\\' + c
        if 0x20 <= ord(c) < 0x7F:
            return c
        return F'\\u{{{ord(c):x}}}'
    return '"' + ''.join(esc(c) for c in s) + '"'


FMT_NAMES = {
    'xdis.opcodes.format.basic.format_CALL_FUNCTION_pos_name_encoded': 'CallFunctionPosNameEncoded',
    'xdis.opcodes.format.basic.format_MAKE_FUNCTION_10_27': 'MakeFunction1027',
    'xdis.opcodes.format.basic.format_RAISE_VARARGS_older': 'RaiseVarargsOlder',
    'xdis.opcodes.format.basic.format_ROT_FOUR': 'RotFour',
    'xdis.opcodes.format.basic.format_ROT_THREE': 'RotThree',
    'xdis.opcodes.format.basic.format_ROT_TWO': 'RotTwo',
    'xdis.opcodes.format.basic.format_extended_arg': 'ExtendedArg',
    'xdis.opcodes.opcode_2x.format_PRINT_NEWLINE': 'PrintNewline',
    'xdis.opcodes.opcode_311.format_BINARY_OP': 'BinaryOp',
    'xdis.opcodes.opcode_311.format_SWAP_OP': 'SwapOp',
    'xdis.opcodes.opcode_312.format_CALL_INTRINSIC_1': 'CallIntrinsic1',
    'xdis.opcodes.opcode_312.format_CALL_INTRINSIC_2': 'CallIntrinsic2',
    'xdis.opcodes.opcode_35.format_BUILD_MAP_UNPACK_WITH_CALL': 'BuildMapUnpackWithCall35',
    'xdis.opcodes.opcode_36.format_BUILD_MAP_UNPACK_WITH_CALL': 'BuildMapUnpackWithCall36',
    'xdis.opcodes.opcode_36.format_CALL_FUNCTION': 'CallFunction36',
    'xdis.opcodes.opcode_36.format_CALL_FUNCTION_EX': 'CallFunctionEx36',
    'xdis.opcodes.opcode_36.format_CALL_FUNCTION_KW': 'CallFunctionKw36',
    'xdis.opcodes.opcode_36.format_MAKE_FUNCTION_36': 'MakeFunction36',
    'xdis.opcodes.opcode_36.format_extended_arg36': 'ExtendedArg36',
    'xdis.opcodes.opcode_36.format_value_flags': 'ValueFlags',
    'xdis.opcodes.opcode_36pypy.format_CALL_METHOD': 'CallMethod',
    'xdis.opcodes.opcode_37.format_RAISE_VARARGS': 'RaiseVarargs37',
    'xdis.opcodes.opcode_39.format_CONTAINS_OP': 'ContainsOp',
    'xdis.opcodes.opcode_39.format_IS_OP': 'IsOp',
    'xdis.opcodes.opcode_3x.format_MAKE_FUNCTION_30_35': 'MakeFunction3035',
}

CATEGORIES = [
    'CONST_OPS', 'NAME_OPS', 'JREL_OPS', 'JABS_OPS', 'LOCAL_OPS', 'FREE_OPS', 'COMPARE_OPS',
    'NARGS_OPS', 'VARGS_OPS', 'ENCODED_ARG_OPS',
]


def deopt_table_313():
    """
    Measure what the CPython 3.13 code object constructor and `co_code` do to each opcode: the
    deoptimized opcode and the number of cache entries that are zeroed after it.
    """
    # The probe runs in a subprocess because some opcodes crash the interpreter; it is restarted
    # after the opcode that crashed it. The code is CO_OPTIMIZED so that the constructor does
    # not check the operands of LOAD_FAST_AND_CLEAR.
    probe = R'''
import sys, inspect
from types import CodeType
params = list(inspect.signature(CodeType).parameters)
for op in range(int(sys.argv[1]), 256):
    print('start', op, flush=True)
    code = bytes([op, 0x11]) + b'\xff\xff' * 30
    a = dict(argcount=0, posonlyargcount=0, kwonlyargcount=0, nlocals=0, stacksize=1, flags=3,
        codestring=code, constants=(), names=(), varnames=(), filename='f', name='n', qualname='q',
        firstlineno=1, linetable=b'', exceptiontable=b'', freevars=(), cellvars=())
    try:
        out = CodeType(*[a[p] for p in params]).co_code
    except Exception:
        print('error', op, flush=True)
        continue
    caches = 0
    for k in range(2, len(out), 2):
        if out[k:k+2] == b'\0\0':
            caches += 1
        else:
            break
    print('done', op, out[0], out[1], caches, flush=True)
'''
    table = [None] * 256
    op = 0
    while op < 256:
        p = subprocess.run([sys.executable, '-I', '-c', probe, str(op)], capture_output=True, text=True)
        last = op
        for line in p.stdout.splitlines():
            kind, *values = line.split()
            values = [int(v) for v in values]
            last = values[0]
            if kind == 'done':
                assert values[2] == 0x11
                table[values[0]] = (values[1], values[3])
        if p.returncode == 0:
            break
        op = last + 1
    return table


def tables():
    import xdis
    import xdis.magics as magics
    import xdis.std
    from xdis.op_imports import op_imports
    import xdis.opcodes.opcode_311 as o311
    import xdis.opcodes.opcode_312 as o312
    import xdis.opcodes.opcode_36 as o36
    import xdis.cross_dis as cross_dis
    import xdis.wordcode as wordcode
    import decompyle3.scanner as d3
    import uncompyle6.scanner as u6
    from refinery.lib.py import version2tuple

    out = []
    w = out.append
    w('//! Generated by `conformance/tools/pylib_vectors.py tables` from xdis %s and Python %s;'
      % (xdis.__version__, '.'.join(map(str, sys.version_info[:3]))))
    w('//! do not edit.')
    w('#![allow(clippy::all)]')
    w('use super::dis::{Fmt, LabelFinder, LineFinder, OpModule};')
    w('')
    w(F'pub const PYTHON_MAGIC_INT: u32 = {magics.PYTHON_MAGIC_INT};')
    w(F'pub const SYS_VERSION: (u32, u32, u32) = ({sys.version_info[0]}, {sys.version_info[1]}, {sys.version_info[2]});')

    # magic numbers
    w('/// `(magic_int, magicint2version[magic_int], magic_int2tuple(magic_int))`')
    w('pub static MAGICS: &[(u32, &str, Option<&[u32]>)] = &[')
    for mi, v in sorted(magics.magicint2version.items()):
        try:
            t = magics.magic_int2tuple(mi)
        except Exception:
            t = None
        ts = 'None' if t is None else 'Some(&[%s])' % ', '.join(map(str, t))
        w(F'    ({mi}, {rs_str(v)}, {ts}),')
    w('];')
    w('/// `xdis.magics.by_version`: version string to magic bytes.')
    w('pub static BY_VERSION: &[(&str, [u8; 4])] = &[')
    for v, m in sorted(magics.by_version.items()):
        w(F'    ({rs_str(v)}, [{", ".join(map(str, m))}]),')
    w('];')
    for name in ('GRAAL3_MAGICS', 'JYTHON_MAGICS', 'PYPY3_MAGICS', 'RUSTPYTHON_MAGICS'):
        w(F'pub static {name}: &[u32] = &[{", ".join(map(str, getattr(magics, name)))}];')

    # the versions that refinery's Marshal class knows
    pv = set()
    for v in magics.by_version:
        try:
            pv.add(tuple(version2tuple(v)))
        except Exception:
            continue
    w('/// `Marshal._py_versions`')
    w('pub static PY_VERSIONS: &[(u32, u32, u32)] = &[')
    for t in sorted(pv):
        w(F'    ({t[0]}, {t[1]}, {t[2]}),')
    w('];')

    # opcode modules
    modules = {}
    for k, m in op_imports.items():
        modules.setdefault(m.__name__, m)
    names = sorted(modules)
    index = {n: i for i, n in enumerate(names)}
    w('/// `xdis.op_imports.op_imports` for string keys: the index into `OP_MODULES`.')
    w('pub static OP_IMPORTS: &[(&str, usize)] = &[')
    for k, m in sorted((k, m) for k, m in op_imports.items() if isinstance(k, str)):
        w(F'    ({rs_str(k)}, {index[m.__name__]}),')
    w('];')
    w(F'/// The opcode module of the running interpreter, `xdis.std._std_api.opc`.')
    w(F'pub const DEFAULT_OP_MODULE: usize = {index[xdis.std._std_api.opc.__name__]};')
    w('pub static OP_MODULES: &[OpModule] = &[')
    for n in names:
        m = modules[n]
        fmt = getattr(m, 'opcode_arg_fmt', {})
        cats = []
        fmts = []
        for op, opname in enumerate(m.opname):
            bits = 0
            for k, cat in enumerate(CATEGORIES):
                if op in getattr(m, cat):
                    bits |= 1 << k
            cats.append(bits)
            f = fmt.get(opname)
            if f is not None:
                fmts.append((op, FMT_NAMES[F'{f.__module__}.{f.__qualname__}']))
        fl = m.findlabels
        if fl is wordcode.findlabels:
            fl = 'Wordcode'
        elif fl is cross_dis.findlabels:
            fl = 'CrossDis'
        else:
            raise RuntimeError(F'{n} findlabels {fl}')
        fs = m.findlinestarts
        fsn = F'{fs.__module__}.{fs.__qualname__}'
        fs = {
            'xdis.cross_dis.findlinestarts': 'CrossDis',
            'xdis.opcodes.opcode_14.findlinestarts': 'SetLineno',
            'xdis.opcodes.opcode_313.findlinestarts_313': 'CoLines313',
        }[fsn]
        if fs == 'SetLineno':
            set_lineno = m.opmap['SET_LINENO']
        else:
            set_lineno = 0
        ea = getattr(m, 'EXTENDED_ARG', None)
        w('    OpModule {')
        w(F'        name: {rs_str(n.split(".")[-1])},')
        w(F'        version: ({m.version_tuple[0]}, {m.version_tuple[1]}),')
        w(F'        python_version: ({m.python_version[0]}, {m.python_version[1]}),')
        w(F'        is_pypy: {"true" if m.is_pypy else "false"},')
        w(F'        have_argument: {m.HAVE_ARGUMENT},')
        w(F'        extended_arg: {"None" if ea is None else F"Some({ea})"},')
        w(F'        opname: &[{", ".join(rs_str(x) for x in m.opname)}],')
        w(F'        categories: &[{", ".join(map(str, cats))}],')
        w(F'        cmp_op: &[{", ".join(rs_str(x) for x in m.cmp_op)}],')
        w(F'        fmt: &[{", ".join(F"({op}, Fmt::{f})" for op, f in fmts)}],')
        w(F'        findlabels: LabelFinder::{fl},')
        w(F'        findlinestarts: LineFinder::{fs},')
        w(F'        set_lineno: {set_lineno},')
        w('    },')
    w('];')
    w(F'pub static NB_OPS: &[&str] = &[{", ".join(rs_str(x[1]) for x in o311._nb_ops)}];')
    w(F'pub static INTRINSIC_1: &[&str] = &[{", ".join(rs_str(x) for x in o312._intrinsic_1_descs)}];')
    w(F'pub static INTRINSIC_2: &[&str] = &[{", ".join(rs_str(x) for x in o312._intrinsic_2_descs)}];')
    w(F'pub static MAKE_FUNCTION_FLAGS: &[&str] = &[{", ".join(rs_str(x) for x in o36.MAKE_FUNCTION_FLAGS)}];')

    w('/// The `(major, minor)` versions that decompyle3 and uncompyle6 attempt to decompile.')
    w('pub static DECOMPYLE3_VERSIONS: &[(u32, u32)] = &[%s];' % ', '.join(
        F'({a}, {b})' for a, b in sorted(d3.PYTHON_VERSIONS)))
    w('pub static UNCOMPYLE6_VERSIONS: &[(u32, u32)] = &[%s];' % ', '.join(
        F'({a}, {b})' for a, b in sorted(u6.PYTHON_VERSIONS)))

    # CPython 3.13 deoptimization
    deopt = deopt_table_313()
    w('/// What the CPython 3.13 `co_code` getter does with each opcode: `(deoptimized opcode,')
    w('/// number of cache entries)`, or `None` where the interpreter crashes.')
    w('pub static DEOPT_313: [Option<(u8, u8)>; 256] = [')
    for row in range(0, 256, 8):
        w('    ' + ' '.join(('None,' if e is None else F'Some(({e[0]}, {e[1]})),') for e in deopt[row:row + 8]))
    w('];')

    # str.isprintable
    ranges = []
    start = None
    for cp in range(0x110000):
        np = not chr(cp).isprintable()
        if np and start is None:
            start = cp
        if not np and start is not None:
            ranges.append((start, cp - 1))
            start = None
    if start is not None:
        ranges.append((start, 0x10FFFF))
    w('/// Ranges of code points for which `str.isprintable` is false.')
    w('pub static NOT_PRINTABLE: &[(u32, u32)] = &[')
    for k in range(0, len(ranges), 6):
        w('    ' + ' '.join(F'(0x{a:X}, 0x{b:X}),' for a, b in ranges[k:k + 6]))
    w('];')

    path = ROOT / 'src' / 'pylib' / 'tables.rs'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('\n'.join(out) + '\n', encoding='utf8', newline='\n')
    print(F'wrote {path}')


# --------------------------------------------------------------------------------------------
# vectors

CORPUS = ROOT / 'temp' / 'pylib' / 'corpus'
ADDRESS = re.compile(r'at 0x[0-9A-Fa-f]+')


def normalize(text: str) -> str:
    return ADDRESS.sub('at 0xADDR', text)


def dump(o, seen=None):
    """
    A canonical text form of an unmarshalled object; tests/pylib.rs computes the same. Sets are
    sorted because their order depends on string hashing.
    """
    from types import CodeType
    from xdis.codetype.base import CodeBase
    from xdis.cross_types import LongTypeForPython3, UnicodeForPython3
    seen = seen or set()
    if o is None:
        return 'N'
    if o is StopIteration:
        return 'S'
    if o is ...:
        return '.'
    if o is True:
        return 'T'
    if o is False:
        return 'F'
    if isinstance(o, LongTypeForPython3):
        return F'L{int(o)}'
    if isinstance(o, int):
        return F'i{o}'
    if isinstance(o, float):
        return 'f' + repr(o)
    if isinstance(o, complex):
        return 'c' + repr(o)
    if isinstance(o, UnicodeForPython3):
        return 'U' + o.value.hex()
    if isinstance(o, str):
        return 's' + o.encode('utf8', 'surrogatepass').hex()
    if isinstance(o, (bytes, bytearray)):
        return 'b' + bytes(o).hex()
    if id(o) in seen:
        return '...'
    seen = seen | {id(o)}
    if isinstance(o, tuple):
        return '(' + ','.join(dump(x, seen) for x in o) + ')'
    if isinstance(o, list):
        return '[' + ','.join(dump(x, seen) for x in o) + ']'
    if isinstance(o, frozenset):
        return 'z{' + ','.join(sorted(dump(x, seen) for x in o)) + '}'
    if isinstance(o, set):
        return 'x{' + ','.join(sorted(dump(x, seen) for x in o)) + '}'
    if isinstance(o, dict):
        return '{' + ','.join(dump(k, seen) + ':' + dump(v, seen) for k, v in o.items()) + '}'
    if isinstance(o, slice):
        return 'slice(' + ','.join(dump(x, seen) for x in (o.start, o.stop, o.step)) + ')'
    if isinstance(o, (CodeType, CodeBase)):
        native = isinstance(o, CodeType)
        cls = 'code' if native else type(o).__name__
        lt = 'co_linetable' if native or cls in ('Code310', 'Code311') else 'co_lnotab'
        fields = [
            'co_argcount', 'co_posonlyargcount', 'co_kwonlyargcount', 'co_nlocals', 'co_stacksize',
            'co_flags', 'co_code', 'co_consts', 'co_names', 'co_varnames', 'co_freevars', 'co_cellvars',
            'co_filename', 'co_name', 'co_qualname', 'co_firstlineno', lt, 'co_exceptiontable']
        parts = []
        for f in fields:
            if not hasattr(o, f):
                parts.append('-')
                continue
            v = getattr(o, f)
            parts.append(dump(v, seen))
        return cls + '<' + ';'.join(parts) + '>'
    return '?' + type(o).__name__


def listing(code):
    from refinery.lib.py import disassemble_code
    from refinery.lib.tools import normalize_word_separators
    instructions = list(disassemble_code(code.container, code.version))
    width_offset = max(len(str(i.offset)) for i in instructions)
    out = []
    argvals = []
    for i in instructions:
        opname = normalize_word_separators(i.opname, '.').lower()
        offset = F'{i.offset:0{width_offset}d}'
        out.append(F'# {offset:>5} {opname:<25} {i.argrepr}\n')
        argvals.append(dump(i.argval))
    return normalize(''.join(out)), argvals


def load_vector(data: bytes, filename=None):
    import decompyle3.scanner as d3
    import uncompyle6.scanner as u6
    from refinery.lib.py import decompile_buffer, extract_code_from_buffer
    v = {'kind': 'load', 'input': data.hex()}
    if os.environ.get('PYLIB_TRACE'):
        sys.stderr.write('load %s\n' % data[:40].hex())
        sys.stderr.flush()
    if filename is not None:
        v['filename'] = filename
    try:
        codes = list(extract_code_from_buffer(data, filename))
    except Exception as E:
        v['error'] = type(E).__name__
        return v
    v['version'] = list(codes[0].version)
    v['timestamp'] = codes[0].timestamp
    v['magic'] = codes[0].magic
    v['pypy'] = codes[0].is_pypi
    rc = []
    for code in codes:
        c = {'dump': normalize(dump(code.container))}
        try:
            c['listing'], c['argvals'] = listing(code)
        except Exception as E:
            c['listing_error'] = type(E).__name__
        v2 = tuple(code.version[:2])
        if v2 not in d3.PYTHON_VERSIONS and v2 not in u6.PYTHON_VERSIONS:
            try:
                c['decompile'] = normalize(decompile_buffer(code).decode('utf8'))
            except Exception as E:
                c['decompile_error'] = type(E).__name__
        rc.append(c)
    v['codes'] = rc
    return v


def marshal_vector(data: bytes, dumpcode: bool, version=None):
    from refinery.lib.py import Marshal
    v = {'kind': 'marshal', 'input': data.hex(), 'dumpcode': dumpcode}
    if os.environ.get('PYLIB_TRACE'):
        sys.stderr.write('marshal %s\n' % data[:40].hex())
        sys.stderr.flush()
    if version is not None:
        v['version'] = version
    m = Marshal(memoryview(data), dumpcode=dumpcode, version=version)
    try:
        o = m.object()
    except BaseException as E:
        if isinstance(E, (KeyboardInterrupt, SystemExit)):
            raise
        v['error'] = type(E).__name__
    else:
        v['dump'] = normalize(dump(o))
    v['strings'] = [s.encode('utf8', 'surrogatepass').hex() for s in m.strings]
    v['buffers'] = [bytes(b).hex() for b in m.buffers]
    v['min'] = list(m._min_version)
    v['max'] = list(m._max_version)
    return v


def corpus_files(*patterns):
    out = []
    for pattern in patterns:
        out.extend(sorted(CORPUS.glob(pattern)))
    return out


def mutations(data: bytes, rng, count: int):
    """Truncations and byte flips of a buffer."""
    n = len(data)
    if n == 0:
        return
    cuts = sorted({1, 3, 4, 8, 12, 16, 17, 20, n // 4, n // 2, (3 * n) // 4, n - 1, n - 2})
    for c in cuts:
        if 0 < c < n:
            yield 'cut%d' % c, data[:c]
    for k in range(count):
        b = bytearray(data)
        pos = rng.randrange(n)
        b[pos] = rng.randrange(256)
        yield 'flip%d' % k, bytes(b)


def jobs():
    """
    The list of vectors to compute: `(group, id, kind, data, options)`.
    """
    import random
    rng = random.Random(0x5EED)
    out = []

    def add(group, tag, kind, data, **options):
        out.append({'group': group, 'id': tag, 'kind': kind, 'data': data.hex(), **options})

    pycs = corpus_files('venv/*.pyc', 'py3*/*.pyc')
    synth = corpus_files('synth/*.pyc')
    for p in pycs:
        add('load_real', p.parent.name + '/' + p.name, 'load', p.read_bytes())
    for p in synth:
        add('load_synth', 'synth/' + p.name, 'load', p.read_bytes())
    for p in pycs[::4] + synth[::3]:
        data = p.read_bytes()
        for name, mutated in mutations(data, rng, 6):
            add('load_mut', p.parent.name + '/' + p.name + ':' + name, 'load', mutated)
    from xdis.magics import magicint2version
    for mi in sorted(magicint2version):
        head = mi.to_bytes(2, 'little') + b'\r\n'
        add('load_mut', F'magic{mi}', 'load', head + b'\0' * 12 + b'N')
    for special in (b'', b'\x03', b'abc', b'\x42\x0d\x0d\x0a', b'0\x00\r\n' + b'\0' * 12 + b'N'):
        add('load_mut', 'special:' + special.hex(), 'load', special)
    for p in pycs[:12]:
        add('load_mut', 'pypy38name:' + p.name, 'load', p.read_bytes(), filename='x.pypy38.pyc')

    marshals = corpus_files('py3*/*.marshal', 'synth/*.marshal')
    for p in marshals:
        data = p.read_bytes()
        tag = p.parent.name + '/' + p.name
        add('marshal', tag + ':dump', 'marshal', data, dumpcode=True)
        add('marshal', tag + ':obj', 'marshal', data, dumpcode=False)
    for p in pycs[::3]:
        add('marshal', p.parent.name + '/' + p.name + ':body', 'marshal', p.read_bytes()[16:], dumpcode=True)
    for p in marshals[::5]:
        data = p.read_bytes()
        for version in ('3.13', '3.8', '2.7', '3.11.2', '1.5'):
            add('marshal_ver', p.parent.name + '/' + p.name + ':' + version, 'marshal', data, dumpcode=True,
                version=version)
    for p in marshals[::6]:
        data = p.read_bytes()
        for name, mutated in mutations(data, rng, 4):
            add('marshal_mut', p.parent.name + '/' + p.name + ':' + name, 'marshal', mutated, dumpcode=True)
    payloads = [b'', b'\x00', b'\x01\x00\x00\x00', b'\x01\x00\x00\x00N', b'\x02\x00\x00\x00ab',
                b'\x03abc', b'\x01N', b'NN0', b'\xff\xff\xff\xff', b'\x00\x00\x00\x00\x00\x00\xf0\x3f' * 2]
    for code in range(256):
        for k, payload in enumerate(payloads):
            data = bytes([code]) + payload
            add('marshal_types', F'type{code:02x}:{k}', 'marshal', data, dumpcode=True)
            add('load_types', F'type{code:02x}:{k}', 'load', b'\x6f\x0d\x0d\x0a' + b'\0' * 12 + data)
            add('load_types', F'native{code:02x}:{k}', 'load', b'\xf3\x0d\x0d\x0a' + b'\0' * 12 + data)
    return out


def compute(job):
    data = bytes.fromhex(job['data'])
    if job['kind'] == 'load':
        v = load_vector(data, job.get('filename'))
    else:
        v = marshal_vector(data, job['dumpcode'], job.get('version'))
    v['id'] = job['id']
    return v


def worker(path: str, start: int):
    with open(path, encoding='utf8') as f:
        todo = json.load(f)
    for job in todo[start:]:
        sys.stdout.write(json.dumps(compute(job)) + '\n')
        sys.stdout.flush()


def run_jobs(todo, seed: str):
    """
    Computes all jobs in worker processes. Some inputs make CPython 3.13 crash, possibly only
    later (code objects with inline caches past the end of the code corrupt the heap); after a
    crash, a new worker continues with the job at which the previous one died, and a job that
    kills a fresh worker immediately is dropped.
    """
    import tempfile
    with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False, encoding='utf8') as f:
        json.dump(todo, f)
        path = f.name
    results = []
    crashed = []
    start = 0
    fresh_failures = 0
    env = dict(os.environ, PYTHONHASHSEED=seed)
    try:
        while start < len(todo):
            p = subprocess.run([sys.executable, '-I', __file__, 'worker', path, str(start)], env=env,
                capture_output=True)
            lines = [line for line in p.stdout.decode('utf8').splitlines() if line.strip()]
            results.extend(json.loads(line) for line in lines)
            start += len(lines)
            if p.returncode == 0:
                break
            if not lines:
                crashed.append(todo[start]['id'])
                results.append(None)
                start += 1
    finally:
        os.unlink(path)
    return results, crashed


def vectors():
    """
    Computes the vectors twice with different hash seeds and marks the vectors whose results
    differ as random.
    """
    todo = jobs()
    a, crashed_a = run_jobs(todo, '0')
    b, crashed_b = run_jobs(todo, '1')
    groups = {}
    for job, va, vb in zip(todo, a, b):
        if va is None or vb is None:
            continue
        if json.dumps(va, sort_keys=True) != json.dumps(vb, sort_keys=True):
            va['random'] = True
        groups.setdefault(job['group'], []).append(va)
    # keep every file below 10 MB
    for group in list(groups):
        items = groups[group]
        if group.startswith('load') and len(items) > 2500:
            groups[group], groups[group + '2'] = items[:2500], items[2500:]
    total = 0
    for group, items in groups.items():
        path = ROOT / 'conformance' / 'core' / F'pylib_{group}.jsonl'
        with path.open('w', encoding='utf8', newline='\n') as f:
            for v in items:
                f.write(json.dumps(v, sort_keys=True) + '\n')
                total += 1
        print(F'{path.name}: {len(items)} vectors, {path.stat().st_size} bytes')
    print(F'{total} vectors; inputs that crash the reference: {sorted(set(crashed_a) | set(crashed_b))}')


if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'vectors'
    if cmd == 'tables':
        tables()
    elif cmd == 'worker':
        worker(sys.argv[2], int(sys.argv[3]))
    else:
        vectors()
