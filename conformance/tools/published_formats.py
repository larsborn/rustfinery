"""
Writers for the container formats that the benign stand-ins of `published_inputs2.py` need and
that the Python standard library cannot produce: OLE compound files (with Word documents whose
text `doctxt` can read), PE32+ images, Mach-O and ELF images, SIMH magtapes, Unix `compress`
(LZW) streams, Windows shell links and PNG images. Every writer produces only the structures that
the respective refinery unit reads; nothing here is executable code of any meaning.
"""
from __future__ import annotations

import struct
import zlib


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


# -------------------------------------------------------------------------------------------------
# OLE compound file (CFB version 3, 512-byte sectors)

FREESECT, ENDOFCHAIN, FATSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD


def ole(streams: dict[str, bytes], clsid: bytes = bytes(16)) -> bytes:
    """
    Builds a compound file from a mapping of stream paths (`/` separates storages) to contents.
    Streams below 4096 bytes go to the mini stream, as the specification requires.
    """
    SS, MSS, CUTOFF = 512, 64, 4096
    # directory tree
    nodes = [{'name': 'Root Entry', 'type': 5, 'children': [], 'data': b''}]
    index = {'': 0}
    for path in streams:
        parts = path.split('/')
        for k in range(1, len(parts) + 1):
            p = '/'.join(parts[:k])
            if p in index:
                continue
            is_stream = k == len(parts)
            nodes.append({'name': parts[k - 1], 'type': 2 if is_stream else 1, 'children': [],
                          'data': streams[path] if is_stream else b''})
            index[p] = len(nodes) - 1
            nodes[index['/'.join(parts[:k - 1])]]['children'].append(index[p])
    # mini stream
    mini = bytearray()
    minifat: list[int] = []
    for node in nodes:
        node['left'] = node['right'] = node['child'] = FREESECT
        data = node['data']
        if node['type'] == 2 and len(data) < CUTOFF:
            node['start'] = len(minifat) if data else ENDOFCHAIN
            n = _align(len(data), MSS) // MSS
            for j in range(n):
                minifat.append(len(minifat) + 1 if j < n - 1 else ENDOFCHAIN)
            mini += data + b'\0' * (n * MSS - len(data))
            node['mini'] = True
        else:
            node['mini'] = False
    # siblings: a right-leaning chain sorted by the CFB name order (all nodes black)
    for node in nodes:
        kids = sorted(node['children'], key=lambda i: (len(nodes[i]['name']), nodes[i]['name'].upper()))
        if kids:
            node['child'] = kids[0]
            for a, b in zip(kids, kids[1:]):
                nodes[a]['right'] = b
    nodes[0]['data'] = bytes(mini)
    # sector allocation
    big = [n for n in nodes if (n['type'] == 2 and not n['mini']) or n is nodes[0]]
    dir_sectors = _align(len(nodes) * 128, SS) // SS
    minifat_sectors = _align(len(minifat) * 4, SS) // SS
    data_sectors = sum(_align(len(n['data']), SS) // SS for n in big)
    fat_sectors = 1
    while True:
        total = fat_sectors + dir_sectors + minifat_sectors + data_sectors
        if fat_sectors * (SS // 4) >= total:
            break
        fat_sectors += 1
    assert fat_sectors <= 109
    fat = [FATSECT] * fat_sectors

    def chain(count: int) -> int:
        if count == 0:
            return ENDOFCHAIN
        start = len(fat)
        for j in range(count):
            fat.append(len(fat) + 1 if j < count - 1 else ENDOFCHAIN)
        return start

    dir_start = chain(dir_sectors)
    minifat_start = chain(minifat_sectors) if minifat_sectors else ENDOFCHAIN
    for node in big:
        data = node['data']
        node['start'] = chain(_align(len(data), SS) // SS) if data else ENDOFCHAIN
    # directory entries
    entries = bytearray()
    for node in nodes:
        name = node['name'].encode('utf-16le') + b'\0\0'
        size = len(node['data']) if node['type'] != 1 else 0
        start = node.get('start', ENDOFCHAIN) if node['type'] != 1 else 0
        if node['type'] == 2 and not node['data']:
            start = ENDOFCHAIN
        entry = name.ljust(64, b'\0') + struct.pack('<HBBIII', len(name), node['type'], 1, node['left'], node['right'], node['child'])
        entry += (clsid if node['type'] == 5 else bytes(16)) + struct.pack('<IQQIQ', 0, 0, 0, start, size)
        assert len(entry) == 128
        entries += entry
    entries += b'\0' * (dir_sectors * SS - len(entries))
    for k in range(len(nodes), dir_sectors * 4):
        off = k * 128
        entries[off + 68:off + 80] = struct.pack('<III', FREESECT, FREESECT, FREESECT)
    body = bytearray()
    fat += [FREESECT] * (fat_sectors * (SS // 4) - len(fat))
    body += struct.pack(F'<{len(fat)}I', *fat)
    body += entries
    if minifat_sectors:
        mf = minifat + [FREESECT] * (minifat_sectors * (SS // 4) - len(minifat))
        body += struct.pack(F'<{len(mf)}I', *mf)
    for node in big:
        data = node['data']
        body += data + b'\0' * (_align(len(data), SS) - len(data))
    header = bytearray(512)
    header[0:8] = bytes.fromhex('D0CF11E0A1B11AE1')
    struct.pack_into('<HHHHH', header, 0x18, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into('<IIIIIIII', header, 0x2C, fat_sectors, dir_start, 0, CUTOFF, minifat_start, minifat_sectors, ENDOFCHAIN, 0)
    difat = list(range(fat_sectors)) + [FREESECT] * (109 - fat_sectors)
    struct.pack_into('<109I', header, 0x4C, *difat)
    return bytes(header) + bytes(body)


def word_document(text: str, extra: dict[str, bytes] | None = None, prefix: bytes = b'') -> bytes:
    """
    A Word 97 document as far as `doctxt` reads it: a `WordDocument` stream with a FIB that points
    (fcClx/lcbClx at 0x1A2) into the `1Table` stream, whose piece table has one ANSI piece holding
    the text. `prefix` is put into the stream before the text, for content that is not text.
    """
    raw = text.encode('cp1252')
    fib = bytearray(0x400)
    struct.pack_into('<HH', fib, 0, 0xA5EC, 0xC1)
    fib[11] = 0x02  # fWhichTblStm: 1Table
    fib += prefix
    fc = len(fib)
    plc = struct.pack('<II', 0, len(raw)) + struct.pack('<HIH', 0, (fc * 2) | 0x40000000, 0)
    clx = b'\x02' + struct.pack('<I', len(plc)) + plc
    table = b'\0' * 32 + clx
    struct.pack_into('<II', fib, 0x1A2, 32, len(clx))
    doc = bytes(fib) + raw + b'\0' * 64
    streams = {'WordDocument': doc, '1Table': table, '\x05SummaryInformation': b'\xfe\xff' + b'\0' * 46}
    streams.update(extra or {})
    return ole(streams, clsid=bytes.fromhex('0609020000000000C000000000000046'))


# -------------------------------------------------------------------------------------------------
# PE32+

def build_pe64(sections: list[tuple[str, bytes]], imagebase: int = 0x140000000, virtual_sizes: dict | None = None,
               resources: dict | None = None, overlay: bytes = b'', dll: bool = False, rvas: dict | None = None) -> bytes:
    """
    Like `published_pe.build_pe`, but a PE32+ (x64) image. `rvas` may fix the RVA of a section
    (it must not be lower than where the previous section ends).
    """
    from published_pe import build_rsrc
    file_align, sect_align = 0x200, 0x1000
    virtual_sizes = virtual_sizes or {}
    rvas = rvas or {}
    layout = []
    rva = 0x1000
    for name, data in sections:
        rva = max(rva, rvas.get(name, rva))
        vsize = max(virtual_sizes.get(name, len(data)), 1)
        layout.append((name, data, rva, vsize))
        rva += _align(vsize, sect_align)
    rsrc_rva = None
    if resources is not None:
        rsrc_rva = rva
        data = build_rsrc(resources, rsrc_rva)
        layout.append(('.rsrc', data, rva, len(data)))
        rva += _align(len(data), sect_align)
    headers_size = 0x400
    headers = bytearray(headers_size)
    pe_off = 0x80
    struct.pack_into('<H', headers, 0, 0x5A4D)
    struct.pack_into('<I', headers, 0x3C, pe_off)
    headers[0x40:0x40 + 39] = b'This program cannot be run in DOS mode.'
    headers[pe_off:pe_off + 4] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', headers, pe_off + 4, 0x8664, len(layout), 0x5F000000, 0, 0, 0xF0, 0x0022 | (0x2000 if dll else 0))
    opt = pe_off + 0x18
    entry = layout[0][2] if layout else 0
    struct.pack_into('<HBBIIIII', headers, opt, 0x20B, 14, 0, 0x200, 0, 0, entry, 0x1000)
    struct.pack_into('<QII', headers, opt + 24, imagebase, sect_align, file_align)
    struct.pack_into('<HHHHHH', headers, opt + 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into('<IIII', headers, opt + 52, 0, rva, headers_size, 0)
    struct.pack_into('<HH', headers, opt + 68, 3, 0x8160)
    struct.pack_into('<QQQQII', headers, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = opt + 112
    if rsrc_rva is not None:
        struct.pack_into('<II', headers, dirs + 16, rsrc_rva, len(layout[-1][1]))
    body = bytearray()
    sec = opt + 0xF0
    for k, (name, data, rva, vsize) in enumerate(layout):
        raw_size = _align(len(data), file_align) if data else 0
        pointer = headers_size + len(body) if data else 0
        flags = 0x60000020 if name == '.text' else 0x40000040
        off = sec + 40 * k
        headers[off:off + 8] = name.encode('latin1')[:8].ljust(8, b'\0')
        struct.pack_into('<IIIIIIHHI', headers, off + 8, vsize, rva, raw_size, pointer, 0, 0, 0, 0, flags)
        body += data + b'\0' * (raw_size - len(data))
    return bytes(headers) + bytes(body) + overlay


# -------------------------------------------------------------------------------------------------
# Mach-O (64-bit, little endian)

def macho(segments: list[tuple[str, int, list[tuple[str, bytes]]]], cputype: int = 0x0100000C, uuid: bytes = bytes(range(16)),
          linkedit: bytes = b'') -> bytes:
    """
    `segments` lists (segment name, virtual address, [(section name, data), ...]); a `__PAGEZERO`
    segment, a `__LINKEDIT` segment holding `linkedit`, and an `LC_UUID` command are added.
    """
    cmds = []
    # first pass for sizes
    header_size = 32
    nsects = sum(len(s[2]) for s in segments)
    seg_count = len(segments) + 2
    sizeofcmds = seg_count * 72 + nsects * 80 + 24
    offset = _align(header_size + sizeofcmds, 0x1000)
    data = bytearray()
    cmds.append(struct.pack('<II16sQQQQIIII', 0x19, 72, b'__PAGEZERO', 0, 0x100000000, 0, 0, 0, 0, 0, 0))
    for name, vmaddr, sects in segments:
        start = offset + len(data)
        sect_cmds = b''
        for sname, sdata in sects:
            pos = offset + len(data)
            addr = vmaddr + (pos - start)
            sect_cmds += struct.pack('<16s16sQQIIIIIIII', sname.encode(), name.encode(), addr, len(sdata), pos, 0, 0, 0, 0, 0, 0, 0)
            data += sdata
            data += b'\0' * (_align(len(data), 16) - len(data))
        size = offset + len(data) - start
        cmds.append(struct.pack('<II16sQQQQIIII', 0x19, 72 + 80 * len(sects), name.encode(), vmaddr, _align(max(size, 1), 0x1000),
                                start, size, 5, 5, len(sects), 0) + sect_cmds)
        data += b'\0' * (_align(len(data), 0x1000) - len(data))
    le_off = offset + len(data)
    cmds.append(struct.pack('<II16sQQQQIIII', 0x19, 72, b'__LINKEDIT', 0x100000000 + le_off, _align(max(len(linkedit), 1), 0x1000),
                            le_off, len(linkedit), 1, 1, 0, 0))
    cmds.append(struct.pack('<II16s', 0x1B, 24, uuid))
    blob = b''.join(cmds)
    assert len(blob) == sizeofcmds, (len(blob), sizeofcmds)
    header = struct.pack('<IiiIIIII', 0xFEEDFACF, cputype, 0, 2, len(cmds), len(blob), 0x00200085, 0)
    out = header + blob
    out += b'\0' * (offset - len(out))
    return out + bytes(data) + linkedit


# -------------------------------------------------------------------------------------------------
# ELF (64-bit, little endian, x86-64)

def elf(code: bytes, vaddr: int = 0x400000, machine: int = 0x3E) -> bytes:
    """
    An ELF executable with one loadable segment that holds `code` after the headers.
    """
    eh = 64
    ph = 56
    offset = eh + ph
    header = b'\x7fELF' + bytes([2, 1, 1, 0]) + bytes(8)
    header += struct.pack('<HHIQQQIHHHHHH', 2, machine, 1, vaddr + offset, eh, 0, 0, eh, ph, 1, 64, 0, 0)
    phdr = struct.pack('<IIQQQQQQ', 1, 5, 0, vaddr, vaddr, offset + len(code), offset + len(code), 0x1000)
    return header + phdr + code


# -------------------------------------------------------------------------------------------------
# SIMH magtape and Unix compress

def magtape(files: list[bytes], record: int = 512) -> bytes:
    out = bytearray()
    for data in files:
        for k in range(0, len(data), record):
            chunk = data[k:k + record]
            head = struct.pack('<I', len(chunk))
            out += head + chunk + (b'\0' if len(chunk) % 2 else b'') + head
        out += b'\0\0\0\0'
    out += b'\0\0\0\0'
    return bytes(out)


def unix_compress(data: bytes) -> bytes:
    """
    LZW as `compress -b 16` writes it, for inputs short enough that every code fits in 9 bits
    (no code width change and hence none of the padding quirks at width changes).
    """
    table = {bytes([k]): k for k in range(256)}
    free = 257
    codes = []
    w = b''
    for b in data:
        wc = w + bytes([b])
        if wc in table:
            w = wc
            continue
        codes.append(table[w])
        assert free < 512, 'input too long for 9-bit codes'
        table[wc] = free
        free += 1
        w = bytes([b])
    if w:
        codes.append(table[w])
    assert free <= 512
    acc = nbits = 0
    out = bytearray(b'\x1f\x9d\x90')
    for c in codes:
        acc |= c << nbits
        nbits += 9
        while nbits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            nbits -= 8
    if nbits:
        out.append(acc & 0xFF)
    return bytes(out)


# -------------------------------------------------------------------------------------------------
# Windows shell link

def shell_link(target: str, arguments: str = '', icon: str = '', working_dir: str = '') -> bytes:
    """
    A shell link with a relative path, working directory, arguments and icon location as
    Unicode string data (no ID list, no link info).
    """
    flags = 0x80  # IsUnicode
    strings = b''
    for bit, value in ((0x8, target), (0x10, working_dir), (0x20, arguments), (0x40, icon)):
        if value:
            flags |= bit
            strings += struct.pack('<H', len(value)) + value.encode('utf-16le')
    header = struct.pack('<I16sIIQQQIIIHHII', 0x4C, bytes.fromhex('0114020000000000C000000000000046'), flags, 0x20,
                         0x01D79F1A2B3C4D00, 0x01D79F1A2B3C4D00, 0x01D79F1A2B3C4D00, 0, 0, 1, 0, 0, 0, 0)
    return header + strings + b'\0\0\0\0'


# -------------------------------------------------------------------------------------------------
# PNG

def png(width: int, height: int, pixels: bytes, mode: str = 'RGB') -> bytes:
    """
    A PNG of 8-bit RGB or RGBA pixels (rows top to bottom), filter type 0 on every row.
    """
    channels = {'RGB': 3, 'RGBA': 4, 'L': 1}[mode]
    color = {'RGB': 2, 'RGBA': 6, 'L': 0}[mode]
    stride = width * channels
    assert len(pixels) == stride * height
    raw = b''.join(b'\0' + pixels[k * stride:(k + 1) * stride] for k in range(height))

    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack('>I', len(body)) + kind + body + struct.pack('>I', zlib.crc32(kind + body))

    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, color, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b''))
