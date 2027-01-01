"""
Helper of decompile_vectors.py: compiles Python sources with the CPython 3.8 compiler of an
installed python38.dll, loaded through ctypes and initialized without its standard library
(core initialization only, which is enough for the compiler and marshal).

    decompile_compile38.py <path to python38.dll>

Reads a JSON list of [name, source] pairs from standard input and writes a JSON list with the
hex encoded `marshal.dumps(compile(source, name, 'exec'), 4)` of each, or null for a source that
does not compile.
"""
import ctypes
import json
import struct
import sys

from ctypes import c_char_p, c_int, c_ssize_t, c_void_p


class PyStatus(ctypes.Structure):
    _fields_ = [('_type', c_int), ('func', c_char_p), ('err_msg', c_char_p), ('exitcode', c_int)]


# offset of PyConfig._init_main in the 64 bit Windows build of CPython 3.8
INIT_MAIN_OFFSET = 356


def main():
    py = ctypes.CDLL(sys.argv[1])
    config = ctypes.create_string_buffer(8192)
    py.PyConfig_InitIsolatedConfig(config)
    assert struct.unpack_from('<ii', config, INIT_MAIN_OFFSET - 4) == (1, 1)
    struct.pack_into('<i', config, INIT_MAIN_OFFSET, 0)
    py.Py_InitializeFromConfig.restype = PyStatus
    status = py.Py_InitializeFromConfig(config)
    if status._type != 0:
        raise RuntimeError(status.err_msg)
    py.Py_CompileString.restype = c_void_p
    py.Py_CompileString.argtypes = [c_char_p, c_char_p, c_int]
    py.PyMarshal_WriteObjectToString.restype = c_void_p
    py.PyMarshal_WriteObjectToString.argtypes = [c_void_p, c_int]
    py.PyBytes_Size.restype = c_ssize_t
    py.PyBytes_Size.argtypes = [c_void_p]
    py.PyBytes_AsString.restype = c_void_p
    py.PyBytes_AsString.argtypes = [c_void_p]
    py.PyErr_Clear.restype = None
    out = []
    for name, source in json.load(sys.stdin):
        code = py.Py_CompileString(source.encode('utf8'), name.encode('utf8'), 257)
        if not code:
            py.PyErr_Clear()
            out.append(None)
            continue
        data = py.PyMarshal_WriteObjectToString(code, 4)
        out.append(ctypes.string_at(py.PyBytes_AsString(data), py.PyBytes_Size(data)).hex())
    json.dump(out, sys.stdout)


if __name__ == '__main__':
    main()
