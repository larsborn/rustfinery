"""
Builds small synthetic PE32 files for the published-pipeline vectors: sections at chosen virtual
addresses with chosen content, and optionally a resource section. Nothing here is executable code
of any meaning; the files only have to parse.

The resource directory builder follows `temp/exe/pemeta/scripts/mkpe.py` (copied, not imported).
"""
from __future__ import annotations

import struct


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


def build_rsrc(tree: dict, base_rva: int) -> bytes:
    """
    `tree` maps type ids (int) or names (str) to dicts of name ids to dicts of language ids to
    bytes. A bytes value at the second level is a data entry directly below the name.
    """
    dir_list = []
    queue = [tree]
    while queue:
        node = queue.pop(0)
        dir_list.append(node)
        for v in node.values():
            if isinstance(v, dict):
                queue.append(v)
    dir_offsets = {}
    off = 0
    for node in dir_list:
        dir_offsets[id(node)] = off
        off += 16 + 8 * len(node)
    names = {}
    name_blob = bytearray()
    name_base = off
    for node in dir_list:
        for k in node:
            if isinstance(k, str) and k not in names:
                names[k] = name_base + len(name_blob)
                enc = k.encode('utf-16le')
                name_blob += struct.pack('<H', len(enc) // 2) + enc
    off = _align(name_base + len(name_blob), 4)
    data_entries = []
    for node in dir_list:
        for v in node.values():
            if not isinstance(v, dict):
                data_entries.append(v)
    entry_base = off
    off += 16 * len(data_entries)
    data_base = off
    blob = bytearray()
    data_rvas = []
    for payload in data_entries:
        data_rvas.append(data_base + len(blob))
        blob += payload
        blob += b'\0' * (_align(len(blob), 4) - len(blob))
    out = bytearray()
    for node in dir_list:
        named = sorted((k for k in node if isinstance(k, str)))
        ids = sorted((k for k in node if not isinstance(k, str)))
        out += struct.pack('<IIHHHH', 0, 0, 0, 0, len(named), len(ids))
        for k in named + ids:
            v = node[k]
            key = (names[k] | 0x80000000) if isinstance(k, str) else k
            if isinstance(v, dict):
                ptr = dir_offsets[id(v)] | 0x80000000
            else:
                ptr = next(entry_base + 16 * j for j, d in enumerate(data_entries) if d is v)
            out += struct.pack('<II', key, ptr)
    out += name_blob
    out += b'\0' * (entry_base - len(out))
    for j, payload in enumerate(data_entries):
        out += struct.pack('<IIII', base_rva + data_rvas[j], len(payload), 0, 0)
    out += blob
    return bytes(out)


def build_pe(
    sections: list[tuple[str, bytes]] | None = None,
    resources: dict | None = None,
    imagebase: int = 0x400000,
    dll: bool = False,
    entry_section: int = 0,
    timestamp: int = 0x5F000000,
    virtual_sizes: dict[str, int] | None = None,
) -> bytes:
    """
    Sections are laid out one after the other at section alignment 0x1000 starting at RVA 0x1000,
    in the given order; a `.rsrc` section is appended if resources are given. Returns the file.
    Use `section_rva` to compute where a section ends up.
    """
    file_align = 0x200
    sect_align = 0x1000
    sections = list(sections or [])
    virtual_sizes = virtual_sizes or {}
    layout = []
    rva = 0x1000
    for name, data in sections:
        vsize = max(virtual_sizes.get(name, len(data)), 1)
        layout.append((name, data, rva, vsize))
        rva += _align(vsize, sect_align)
    rsrc_rva = None
    if resources is not None:
        rsrc_rva = rva
        data = build_rsrc(resources, rsrc_rva)
        layout.append(('.rsrc', data, rva, max(len(data), 1)))
        rva += _align(max(len(data), 1), sect_align)
    image_size = rva
    headers_size = 0x400
    headers = bytearray(headers_size)
    pe_off = 0x80
    struct.pack_into('<H', headers, 0, 0x5A4D)
    struct.pack_into('<I', headers, 0x3C, pe_off)
    headers[0x40:0x40 + 39] = b'This program cannot be run in DOS mode.'
    headers[pe_off:pe_off + 4] = b'PE\0\0'
    characteristics = 0x0102 | (0x2000 if dll else 0)
    struct.pack_into('<HHIIIHH', headers, pe_off + 4, 0x14C, len(layout), timestamp, 0, 0, 0xE0, characteristics)
    opt = pe_off + 0x18
    entry = layout[entry_section][2] if layout else 0
    struct.pack_into('<HBBIIIIII', headers, opt, 0x10B, 14, 0, 0x200, 0, 0, entry, 0x1000, 0x1000)
    struct.pack_into('<III', headers, opt + 28, imagebase, sect_align, file_align)
    struct.pack_into('<HHHHHH', headers, opt + 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into('<IIII', headers, opt + 52, 0, image_size, headers_size, 0)
    struct.pack_into('<HH', headers, opt + 68, 2, 0x8140)
    struct.pack_into('<IIIIII', headers, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = opt + 96
    if rsrc_rva is not None:
        struct.pack_into('<II', headers, dirs + 8 * 2, rsrc_rva, len(layout[-1][1]))
    body = bytearray()
    sec = opt + 0xE0
    for k, (name, data, rva, vsize) in enumerate(layout):
        raw_size = _align(len(data), file_align) if data else 0
        pointer = headers_size + len(body) if data else 0
        flags = 0x60000020 if name == '.text' else 0x40000040
        if name == '.bss':
            flags = 0xC0000040
        entry_off = sec + 40 * k
        headers[entry_off:entry_off + 8] = name.encode('latin1')[:8].ljust(8, b'\0')
        struct.pack_into('<IIIIIIHHI', headers, entry_off + 8, vsize, rva, raw_size, pointer, 0, 0, 0, 0, flags)
        body += data + b'\0' * (raw_size - len(data))
    return bytes(headers) + bytes(body)


def section_rva(sections: list[tuple[str, bytes]], name: str, virtual_sizes: dict[str, int] | None = None) -> int:
    virtual_sizes = virtual_sizes or {}
    rva = 0x1000
    for n, data in sections:
        if n == name:
            return rva
        rva += _align(max(virtual_sizes.get(n, len(data)), 1), 0x1000)
    raise KeyError(name)
