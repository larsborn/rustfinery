"""
Generates differential test vectors for `refinery.lib.dotnet`: what the reference implementation
computes for a corpus of benign .NET files, resource files and BinaryFormatter streams.

The corpus is chosen by the caller: files and directories given on the command line (directories
are walked). Only the buffers are chosen here; every expected result is computed by the reference
implementation. No file is executed. Each buffer is given to every parser that applies to it, so
that a resource file given to the PE parser checks its failure, and so on.

The output is a JSON lines file with one record per buffer:

- `src`: the name of the buffer, `data`: its content in hexadecimal.
- `header`: the result of `DotNetHeader(data)`: `{"error": class name}`, or
  - `json`: `{"sha", "size", "text"}` for the JSON that `dnhdr -r` would show (`text` only when it
    is short), or `{"error": ...}`.
  - `imagebase`: the image base that LIEF reports.
  - `methods`: one entry per row of the MethodDef table with a non-zero RVA and IL code type:
    `[rva, offset, body, spec, path]` where `body` is `{"error": class}` or
    `[fat, max_stack, init_locals, more_sections, local_var_sig_tok, code hex, disassembly]`, and
    `disassembly` is `{"lines", "error"}` with the lines of the listing (with `il_refs`), and
    `spec`, `path` are what `CodePath.method_spec` and `method_path` return for the offset (or an
    error class).
  - `signatures`: `[table, column, row, blob hex, result]` for every signature blob, where the
    result is the rendering of `sig_text` or `{"error": class}`.
  - `resources`: for each manifest resource, `[name, result]` where result is what
    `NetStructuredResources` computes for its data (see `rsrc_entries`).
- `rsrc`: what `NetStructuredResources(data)` computes for the buffer itself.
- `bf`: for the option combinations `[keep_meta, dereference, ignore_errors]`, the result of
  `BinaryFormatterParser`: `{"error": class, "msg": message}` or `{"entries": [[type, json]],
  "warnings": [...]}`.

usage: dotnet_vectors.py <output.jsonl> [--max-size N] [--no-pe] [--no-bf] <file or directory>...
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import sys
import warnings

from refinery.lib import json as libjson
from refinery.lib.dotnet.deserialize import BinaryFormatterParser
from refinery.lib.dotnet.disassembler import Disassembler
from refinery.lib.dotnet.disassembler.factory import OutputFactory
from refinery.lib.dotnet.header import DotNetHeader, MethodBodyInfo, MethodCodeType
from refinery.lib.dotnet.resources import NetStructuredResources
from refinery.lib.dotnet.signatures import (
    ArrayTypeSig,
    ByRefTypeSig,
    CustomModTypeSig,
    FieldSig,
    FnPtrTypeSig,
    GenericInstMethodSig,
    GenericInstTypeSig,
    GenericMVarSig,
    GenericVarSig,
    LocalVarSig,
    MethodSig,
    PinnedTypeSig,
    PointerTypeSig,
    PrimitiveTypeSig,
    PropertySig,
    SentinelTypeSig,
    SzArrayTypeSig,
    TypeDefOrRefSig,
    parse_signature,
)
from refinery.lib.structures import struct_to_json
from refinery.lib.types import isbuffer
from refinery.units.formats.pe.dotnet import CodePath

warnings.simplefilter('ignore')
sys.setrecursionlimit(1000)

TEXT_LIMIT = 4000
BF_OPTIONS = [
    (False, True, False),
    (True, True, False),
    (True, False, False),
    (False, False, True),
    (True, True, True),
]


def err(e: BaseException):
    return {'error': type(e).__name__}


def to_json_text(obj) -> str:
    def default(o):
        if isbuffer(o):
            import codecs
            return codecs.decode(o, encoding='latin1')
        return libjson.standard_conversions(o)
    return libjson.dumps(obj, tojson=default).decode('utf8')


def digest(text: str):
    data = text.encode('utf8')
    out = {'sha': hashlib.sha256(data).hexdigest(), 'size': len(data)}
    if len(data) <= TEXT_LIMIT:
        out['text'] = text
    return out


def type_text(t) -> str:
    name = t.name
    size = t.byte_size
    size = '-' if size is None else str(size)
    if isinstance(t, PrimitiveTypeSig):
        inner = str(int(t.element_type))
    elif isinstance(t, TypeDefOrRefSig):
        inner = F'{int(t.element_type)},{t.table_id},{t.row_index}'
    elif isinstance(t, (SzArrayTypeSig, PointerTypeSig, ByRefTypeSig, PinnedTypeSig)):
        inner = type_text(t.element)
    elif isinstance(t, ArrayTypeSig):
        inner = F'{type_text(t.element)};{t.rank};{t.sizes};{t.lower_bounds}'
    elif isinstance(t, GenericInstTypeSig):
        inner = type_text(t.generic_type) + ';' + ','.join(type_text(a) for a in t.type_arguments)
    elif isinstance(t, (GenericVarSig, GenericMVarSig)):
        inner = str(t.index)
    elif isinstance(t, CustomModTypeSig):
        inner = F'{type_text(t.modifier)};{t.required};{type_text(t.inner)}'
    elif isinstance(t, FnPtrTypeSig):
        inner = sig_text(t.method)
    elif isinstance(t, SentinelTypeSig):
        inner = ''
    else:
        raise TypeError(type(t).__name__)
    return F'{type(t).__name__}<{name}|{size}|{inner}>'


def types_text(ts) -> str:
    return '[' + ','.join(type_text(t) for t in ts) + ']'


def sig_text(s) -> str:
    a = s.attributes
    if isinstance(s, FieldSig):
        return F'Field({a};{type_text(s.field_type)})'
    if isinstance(s, MethodSig):
        return F'Method({a};{s.generic_param_count};{type_text(s.return_type)};{types_text(s.param_types)})'
    if isinstance(s, PropertySig):
        return F'Property({a};{type_text(s.property_type)};{types_text(s.param_types)})'
    if isinstance(s, LocalVarSig):
        return F'Local({a};{types_text(s.variable_types)})'
    if isinstance(s, GenericInstMethodSig):
        return F'GenericInst({a};{types_text(s.type_arguments)})'
    raise TypeError(type(s).__name__)


def value_text(v):
    if v is None:
        return ['None', '']
    if isinstance(v, bool):
        return ['bool', str(v)]
    if isinstance(v, int):
        return ['int', str(v)]
    if isinstance(v, float):
        return ['float', repr(v)]
    if isinstance(v, str):
        return ['str', v]
    if isbuffer(v):
        return ['bytes', bytes(v).hex()]
    if isinstance(v, datetime.datetime):
        return ['datetime', v.isoformat(' ', 'seconds')]
    if isinstance(v, datetime.timedelta):
        return ['timedelta', str(v.days * 86400_000000 + v.seconds * 1000000 + v.microseconds)]
    return [type(v).__name__, repr(v)]


def rsrc_entries(data):
    try:
        entries = NetStructuredResources(data)
    except BaseException as e:
        return err(e)
    out = []
    for e in entries:
        out.append({
            'name': e.Name,
            'offset': e.Offset,
            'size': e.Size,
            'type': getattr(e, 'TypeName', None),
            'error': e.Error,
            'data': bytes(e.Data).hex() if len(e.Data) <= 512 else hashlib.sha256(e.Data).hexdigest(),
            'value': value_text(e.Value) if len(bytes(e.Data)) <= 512 or not isbuffer(e.Value) else ['bytes#', hashlib.sha256(e.Value).hexdigest()],
        })
    return out


def disassembly(code: bytes):
    factory = OutputFactory(il_refs=True)
    lines = []
    error = None
    try:
        for ins in Disassembler().disasm(code):
            lines.append(factory.instruction(ins))
    except BaseException as e:
        error = type(e).__name__
    return {'lines': lines, 'error': error}


SIGNATURE_COLUMNS = [
    ('Field', 'Signature'),
    ('MethodDef', 'Signature'),
    ('MemberRef', 'Signature'),
    ('StandAloneSig', 'Signature'),
    ('Property', 'Type'),
    ('TypeSpec', 'Signature'),
    ('MethodSpec', 'Instantiation'),
]


def header_record(data: bytes):
    try:
        dn = DotNetHeader(data)
    except BaseException as e:
        return err(e)
    out = {}
    try:
        out['json'] = digest(to_json_text({
            'Head': struct_to_json(dn.head),
            'Meta': struct_to_json(dn.meta),
            'RSRC': struct_to_json(dn.resources),
        }))
    except BaseException as e:
        out['json'] = err(e)
    out['imagebase'] = dn.pe.imagebase
    try:
        tables = dn.meta.Streams.Tables
    except BaseException as e:
        out['tables'] = err(e)
        return out
    try:
        cp = CodePath(dn)
    except BaseException as e:
        cp = None
        out['codepath'] = err(e)
    methods = []
    view = memoryview(data)
    for method in tables.MethodDef:
        if method.RVA == 0 or method.CodeType != MethodCodeType.IL:
            continue
        offset = dn.pe.rva_to_offset(method.RVA)
        try:
            body = MethodBodyInfo.Parse(view[offset:])
        except BaseException as e:
            b = err(e)
        else:
            code = bytes(body.code)
            b = [body.fat, body.max_stack, body.init_locals, body.more_sections, body.local_var_sig_tok,
                code.hex(), disassembly(code)]
        spec = path = None
        if cp is not None:
            try:
                spec = cp.method_spec(offset)
            except BaseException as e:
                spec = err(e)
            try:
                path = cp.method_path(offset)
            except BaseException as e:
                path = err(e)
        methods.append([method.RVA, offset, b, spec, path])
    out['methods'] = methods
    sigs = []
    for table, column in SIGNATURE_COLUMNS:
        for k, row in enumerate(tables[table]):
            blob = bytes(getattr(row, column))
            try:
                result = sig_text(parse_signature(blob))
            except BaseException as e:
                result = err(e)
            sigs.append([table, column, k, blob.hex(), result])
    out['signatures'] = sigs
    out['resources'] = [[r.Name, rsrc_entries(r.Data)] for r in dn.resources]
    return out


def bf_record(data: bytes):
    results = []
    for keep_meta, dereference, ignore_errors in BF_OPTIONS:
        warnings_list = []
        try:
            bf = BinaryFormatterParser(
                data, keep_meta=keep_meta, dereference=dereference, ignore_errors=ignore_errors,
                log_warn=warnings_list.append)
            entries = []
            for record in bf:
                try:
                    text = digest(to_json_text(struct_to_json(record)))
                except BaseException as e:
                    text = err(e)
                entries.append([repr(record) if keep_meta else type(record).__name__, text])
            results.append({'entries': entries, 'warnings': warnings_list})
        except BaseException as e:
            results.append({'error': type(e).__name__, 'msg': str(e)})
    return results


def main():
    args = sys.argv[1:]
    output = args.pop(0)
    max_size = 1 << 20
    pe = bf = rsrc = True
    paths = []
    while args:
        a = args.pop(0)
        if a == '--max-size':
            max_size = int(args.pop(0))
        elif a == '--no-pe':
            pe = False
        elif a == '--no-bf':
            bf = False
        elif a == '--no-rsrc':
            rsrc = False
        else:
            paths.append(a)
    files = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                for name in sorted(names):
                    files.append(os.path.join(root, name))
        else:
            files.append(p)
    with open(output, 'w', encoding='utf8', newline='\n') as out:
        for path in files:
            with open(path, 'rb') as f:
                data = bytearray(f.read())
            if len(data) > max_size:
                continue
            record = {'src': os.path.basename(path), 'data': data.hex()}
            if pe:
                record['header'] = header_record(data)
            if rsrc:
                record['rsrc'] = rsrc_entries(data)
            if bf:
                record['bf'] = bf_record(data)
            out.write(json.dumps(record, ensure_ascii=False) + '\n')
            print(path, file=sys.stderr)


if __name__ == '__main__':
    main()
