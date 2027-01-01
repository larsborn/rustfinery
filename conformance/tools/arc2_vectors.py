"""
Corpus generators and question files for the units xtiso, xtvhd, xtdmg, xtwim, xtchm, xtsim,
xtdmp, xtsql and xtrpa: the concatenation of temp/arc2/<unit>/gen.py. Run from the root of the
repository; each unit writes temp/arc2/<unit>/corpus and a question file (queries.jsonl for
xtiso, q.jsonl for the others) for conformance/tools/ask.py:

    oracle/.venv/Scripts/python.exe -I conformance/tools/arc2_vectors.py [unit ...]
"""
from __future__ import annotations

import bz2
import hashlib
import heapq
import json
import lzma
import os
import pickle
import plistlib
import random
import re
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import time
import zlib

from pathlib import Path


# =============================================================================================
# xtiso
# =============================================================================================

XTISO_BS = 2048


def xtiso_b32(n: int) -> bytes:
    return struct.pack('<I', n) + struct.pack('>I', n)


def xtiso_b16(n: int) -> bytes:
    return struct.pack('<H', n) + struct.pack('>H', n)


def xtiso_date7(y=2020, mo=1, d=2, h=3, mi=4, s=5, tz=0) -> bytes:
    return bytes([(y - 1900) & 0xFF, mo, d, h, mi, s, tz & 0xFF])


def xtiso_rec(lba: int, size: int, name: bytes, flags: int = 0, date: bytes | None = None, su: bytes = b'',
              idlen: int | None = None, reclen: int | None = None) -> bytes:
    """
    A directory record. The length of the identifier and the length of the record can be given
    to write values that do not fit the record.
    """
    if date is None:
        date = xtiso_date7()
    rec = bytearray()
    rec += bytes([0, 0])
    rec += xtiso_b32(lba)
    rec += xtiso_b32(size)
    rec += date
    rec += bytes([flags, 0, 0])
    rec += xtiso_b16(1)
    rec += bytes([len(name) if idlen is None else idlen])
    rec += name
    if len(name) % 2 == 0:
        rec += b'\0'
    rec += su
    if len(rec) % 2:
        rec += b'\0'
    rec[0] = len(rec) if reclen is None else reclen
    return bytes(rec)


def xtiso_dots(lba: int, size: int, parent_lba: int, parent_size: int, su: bytes = b'') -> list[bytes]:
    return [
        xtiso_rec(lba, size, b'\x00', 2, su=su),
        xtiso_rec(parent_lba, parent_size, b'\x01', 2),
    ]


def xtiso_dir(records: list[bytes], size: int = XTISO_BS) -> bytes:
    """
    The content of a directory. A record that would cross the end of a block starts in the next
    one, as the standard demands.
    """
    out = bytearray()
    for rec in records:
        room = XTISO_BS - len(out) % XTISO_BS
        if len(rec) > room:
            out += bytes(room)
        out += rec
    assert len(out) <= size, len(out)
    return bytes(out) + bytes(size - len(out))


def xtiso_vd(kind: int, root: bytes = b'', escape: bytes = b'', volume: bytes = b'RUSTFINERY', blocks: int = 64) -> bytes:
    vd = bytearray(XTISO_BS)
    vd[0] = kind
    vd[1:6] = b'CD001'
    vd[6] = 1
    if kind in (1, 2):
        vd[8:40] = b'SYSTEM'.ljust(32)
        vd[40:72] = volume.ljust(32)
        vd[80:88] = xtiso_b32(blocks)
        vd[88:88 + len(escape)] = escape
        vd[120:124] = xtiso_b16(1)
        vd[124:128] = xtiso_b16(1)
        vd[128:132] = xtiso_b16(XTISO_BS)
        vd[156:156 + len(root)] = root
        vd[881] = 1
    return bytes(vd)


def xtiso_bootrec(catalog: int, system: bytes = b'EL TORITO SPECIFICATION') -> bytes:
    vd = bytearray(xtiso_vd(0))
    vd[7:7 + len(system)] = system
    vd[71:75] = struct.pack('<I', catalog)
    return bytes(vd)


def xtiso_vrs(ident: bytes) -> bytes:
    vd = bytearray(XTISO_BS)
    vd[1:6] = ident
    vd[6] = 1
    return bytes(vd)


class xtiso_Blocks:
    """
    Collects the blocks of an image.
    """
    def __init__(self, first: int, unit: int = XTISO_BS):
        self.unit = unit
        self.blocks: dict[int, bytes] = {}
        self.next = first

    def put(self, lba: int, data: bytes) -> int:
        for k in range(0, max(len(data), 1), self.unit):
            assert lba + k // self.unit not in self.blocks, lba
            self.blocks[lba + k // self.unit] = data[k:k + self.unit]
        return lba

    def add(self, data: bytes) -> int:
        lba = self.next
        self.put(lba, data)
        self.next += max(1, (len(data) + self.unit - 1) // self.unit)
        return lba

    def image(self, pad: bool = False) -> bytes:
        last = max(self.blocks)
        out = bytearray(last * self.unit)
        for lba, data in self.blocks.items():
            if lba != last:
                out[lba * self.unit:lba * self.unit + len(data)] = data
        out += self.blocks[last]
        if pad and len(out) % self.unit:
            out += bytes(self.unit - len(out) % self.unit)
        return bytes(out)


def xtiso_small() -> bytes:
    """
    A minimal image: two files in the root directory and one in a subdirectory.
    """
    b = xtiso_Blocks(20)
    root, sub = 18, 19
    f1 = b.add(b'Hello from the root directory.\n'.ljust(XTISO_BS, b'.'))
    f2 = b.add(b'A file in a subdirectory.\n')
    b.put(root, xtiso_dir([
        *xtiso_dots(root, XTISO_BS, root, XTISO_BS),
        xtiso_rec(f1, 31, b'HELLO.TXT;1', date=xtiso_date7(2001, 2, 3, 4, 5, 6, 4)),
        xtiso_rec(f1 , 2048, b'README.MD;1', date=xtiso_date7(1999, 12, 31, 23, 59, 59, -32)),
        xtiso_rec(sub, XTISO_BS, b'SUB', 2),
    ]))
    b.put(sub, xtiso_dir([
        *xtiso_dots(sub, XTISO_BS, root, XTISO_BS),
        xtiso_rec(f2, 26, b'INNER.TXT;1'),
    ]))
    b.put(16, xtiso_vd(1, xtiso_rec(root, XTISO_BS, b'\x00', 2)))
    b.put(17, xtiso_vd(255))
    return b.image()


def xtiso_plain() -> bytes:
    """
    Plain ISO 9660 with everything that the directory walk distinguishes.
    """
    b = xtiso_Blocks(22)
    root, sub, sub2 = 18, 20, 21
    f1 = b.add(b'Hello ISO 9660\n')
    f2 = b.add(bytes(range(256)) * 8)
    f3 = b.add(b'B' * 100)
    f4 = b.add(b'the last block of the image, which is not complete')
    last = b.next - 1
    D = xtiso_date7
    first = [
        *xtiso_dots(root, 2 * XTISO_BS, root, 2 * XTISO_BS),
        xtiso_rec(f1, 15, b'FILE.TXT;1', date=D(tz=0)),
        xtiso_rec(f1, 0, b'EMPTY.;1', date=D(tz=4)),
        xtiso_rec(f1, 5, b'NOVER', date=D(tz=-20)),
        xtiso_rec(f1, 6, b'A;B'),
        xtiso_rec(f1, 7, b'X.Y;12'),
        xtiso_rec(f1, 8, b'\xe4\xf6.TXT;1'),
        xtiso_rec(f1, 9, b'SUP;\xb2\xb3'),
        xtiso_rec(f1, 9, b'SEMI;'),
        xtiso_rec(f2, 2048, b'BIG.DAT;1', 0x80),
        xtiso_rec(f3, 100, b'BIG.DAT;1', 0),
        xtiso_rec(f1, 4, b'ME3.DAT;1', 0x80),
        xtiso_rec(f3, 4, b'ME3.DAT;1', 0x80),
        xtiso_rec(f1, 4, b'ME3.DAT;1', 0x00),
        xtiso_rec(f1, 3, b'ME3.DAT;1', 0x00),
        xtiso_rec(f1, 2, b'SWITCH.A;1', 0x80),
        xtiso_rec(f3, 2, b'SWITCH.B;1', 0x80),
        xtiso_rec(f1, 2, b'SWITCH.C;1', 0x00),
        xtiso_rec(sub, XTISO_BS, b'SUB', 2),
        xtiso_rec(f1, 3, b'HIDDEN.TXT;1', 0x01),
        xtiso_rec(f1, 3, b'ASSOC.TXT;1', 0x04),
        xtiso_rec(f1, 3, b'', 0),
        xtiso_rec(f1, 3, b';1', 0),
        xtiso_rec(f1, 3, b'.', 0),
    ]
    second = [
        xtiso_rec(5000, 10, b'ZEROS.BIN;1'),
        xtiso_rec(last, 5000, b'CUT.BIN;1'),
        xtiso_rec(f1, 15, b'DUP.TXT;1'),
        xtiso_rec(f3, 10, b'DUP.TXT;1'),
        xtiso_rec(sub, XTISO_BS, b'SUBDUP', 2),
        xtiso_rec(root, 2 * XTISO_BS, b'LOOP', 2),
        xtiso_rec(sub2, XTISO_BS, b'NFDIR', 0x82),
        xtiso_rec(f1, 1, b'BADMON', date=D(mo=0)),
        xtiso_rec(f1, 1, b'BADDAY', date=D(mo=2, d=31)),
        xtiso_rec(f1, 1, b'DAY32', date=D(d=32)),
        xtiso_rec(f1, 1, b'BADHOUR', date=D(h=24)),
        xtiso_rec(f1, 1, b'BADSEC', date=D(s=60)),
        xtiso_rec(f1, 1, b'TZ95', date=D(tz=95)),
        xtiso_rec(f1, 1, b'TZ96', date=D(tz=96)),
        xtiso_rec(f1, 1, b'TZM95', date=D(tz=-95)),
        xtiso_rec(f1, 1, b'TZM96', date=D(tz=-96)),
        xtiso_rec(f1, 1, b'TZM1', date=D(tz=-1)),
        xtiso_rec(f1, 1, b'Y2155', date=D(y=2155)),
        xtiso_rec(f1, 1, b'Y1900', date=D(y=1900, mo=12, d=31, h=23, mi=59, s=59)),
        xtiso_rec(f1, 1, b'LEAP', date=D(y=2024, mo=2, d=29)),
        xtiso_rec(f4, 50, b'LAST.TXT;1'),
        xtiso_rec(f1, 2, b'ORPHAN.DAT;1', 0x80),
    ]
    rootdir = xtiso_dir(first) + xtiso_dir(second)
    b.put(root, rootdir)
    b.put(sub, xtiso_dir([
        *xtiso_dots(sub, XTISO_BS, root, 2 * XTISO_BS),
        xtiso_rec(f3, 100, b'DEEP.BIN;1'),
        xtiso_rec(sub2, XTISO_BS, b'SUB2', 2),
        xtiso_rec(f1, 15, b'FILE.TXT;1'),
    ]))
    b.put(sub2, xtiso_dir([
        *xtiso_dots(sub2, XTISO_BS, sub, XTISO_BS),
        xtiso_rec(f1, 15, b'LEAF.TXT;1'),
        xtiso_rec(sub, XTISO_BS, b'BACK', 2),
    ]))
    b.put(16, xtiso_vd(1, xtiso_rec(root, 2 * XTISO_BS, b'\x00', 2)))
    b.put(17, xtiso_vd(255))
    return b.image()


def xtiso_deep(levels: int) -> bytes:
    """
    A chain of nested directories with a file in the last one.
    """
    b = xtiso_Blocks(18)
    dirs = [b.add(b'') for _ in range(levels)]
    f1 = b.add(b'bottom')
    for k, lba in enumerate(dirs):
        parent = dirs[max(k - 1, 0)]
        records = xtiso_dots(lba, XTISO_BS, parent, XTISO_BS)
        records.append(xtiso_rec(f1, k, b'F%d.TXT;1' % k))
        if k + 1 < levels:
            records.append(xtiso_rec(dirs[k + 1], XTISO_BS, b'D%d' % k, 2))
        del b.blocks[lba]
        b.put(lba, xtiso_dir(records))
    b.put(16, xtiso_vd(1, xtiso_rec(dirs[0], XTISO_BS, b'\x00', 2)))
    b.put(17, xtiso_vd(255))
    return b.image()


def xtiso_u16(text: str) -> bytes:
    return text.encode('utf-16-be')


def xtiso_joliet(escape: bytes = b'%/E', boot: bool = False) -> bytes:
    """
    A primary volume with short names and a Joliet volume with long ones; optionally with a boot
    image that no file refers to.
    """
    b = xtiso_Blocks(24)
    root, jroot, jsub = 21, 22, 23
    f1 = b.add(b'first file\n')
    f2 = b.add(b'second file\n')
    bootimg = b.add(b'\xEB\xFEboot code'.ljust(512, b'\x90')) if boot else 0
    catalog = b.add(xtiso_catalog([xtiso_boot_entry(0x88, 0, 1, bootimg)])) if boot else 0
    U = xtiso_u16
    b.put(root, xtiso_dir([
        *xtiso_dots(root, XTISO_BS, root, XTISO_BS),
        xtiso_rec(f1, 11, b'FIRST.TXT;1'),
        xtiso_rec(f2, 12, b'SECOND.TXT;1'),
    ]))
    b.put(jroot, xtiso_dir([
        *xtiso_dots(jroot, XTISO_BS, jroot, XTISO_BS),
        xtiso_rec(f1, 11, U('The First File.txt;1')),
        xtiso_rec(f2, 12, U('\xdcn\xef☃ second.txt')),
        xtiso_rec(f1, 10, U('emoji \U0001F600.bin;1')),
        xtiso_rec(f1, 9, b'\x00A\x00B\x43'),
        xtiso_rec(f1, 8, b'\xd8\x00\x00A'),
        xtiso_rec(f1, 8, b'\x00B\xdc\x00;1'),
        xtiso_rec(f1, 7, U('dots.;1')),
        xtiso_rec(f1, 6, U('trail..')),
        xtiso_rec(f1, 5, U('a;1;2')),
        xtiso_rec(f1, 4, U('f;١٢')),
        xtiso_rec(f1, 3, U('g;\xb2\xb3')),
        xtiso_rec(f1, 3, U('k;①')),
        xtiso_rec(f1, 3, U('m;½')),
        xtiso_rec(f1, 2, U('h;')),
        xtiso_rec(f1, 1, U(';1')),
        xtiso_rec(jsub, XTISO_BS, U('Sub Dir'), 2),
    ]))
    b.put(jsub, xtiso_dir([
        *xtiso_dots(jsub, XTISO_BS, jroot, XTISO_BS),
        xtiso_rec(f2, 12, U('inner file.txt;1')),
    ]))
    b.put(16, xtiso_vd(1, xtiso_rec(root, XTISO_BS, b'\x00', 2)))
    b.put(17, xtiso_vd(2, xtiso_rec(jroot, XTISO_BS, b'\x00', 2), escape=escape))
    b.put(18, xtiso_vd(2, xtiso_rec(jsub, XTISO_BS, b'\x00', 2), escape=b'%/G'))
    b.put(19, xtiso_bootrec(catalog) if boot else xtiso_vd(3))
    b.put(20, xtiso_vd(255))
    return b.image()


def xtiso_su(tag: bytes, body: bytes, length: int | None = None) -> bytes:
    return tag + bytes([len(body) + 4 if length is None else length, 1]) + body


def xtiso_sp(skip: int = 0) -> bytes:
    return xtiso_su(b'SP', bytes([0xBE, 0xEF, skip]))


def xtiso_rr() -> bytes:
    return xtiso_su(b'RR', b'\x89')


def xtiso_px(mode: int = 0o100644) -> bytes:
    return xtiso_su(b'PX', xtiso_b32(mode) + xtiso_b32(1) + xtiso_b32(0) + xtiso_b32(0))


def xtiso_nm(name: bytes, flags: int = 0) -> bytes:
    return xtiso_su(b'NM', bytes([flags]) + name)


def xtiso_ce(block: int, offset: int, length: int) -> bytes:
    return xtiso_su(b'CE', xtiso_b32(block) + xtiso_b32(offset) + xtiso_b32(length))


def xtiso_tf() -> bytes:
    return xtiso_su(b'TF', bytes([0x0E]) + xtiso_date7() * 3)


def xtiso_sl(target: bytes) -> bytes:
    return xtiso_su(b'SL', b'\0' + bytes([0, len(target)]) + target)


def xtiso_rockridge(root_su: bytes | None = None, prefix: bytes = b'', hang: bool = False) -> bytes:
    """
    Rock Ridge names in all the arrangements of `NM` and `CE` entries that the parser handles.
    `prefix` is put in front of every system use area, like the fields of CD-ROM XA.
    """
    b = xtiso_Blocks(21)
    root, sub, cont = 18, 19, 20
    f1 = b.add(b'rock ridge file\n')
    f2 = b.add(b'another one\n')

    areas = bytearray()

    def area(data: bytes) -> bytes:
        """
        Places a continuation area and returns the entry that refers to it.
        """
        offset = len(areas)
        areas.extend(data)
        return xtiso_ce(cont, offset, len(data))

    def loop() -> bytes:
        offset = len(areas)
        data = xtiso_nm(b'-again', 1) + xtiso_ce(cont, offset, 39)
        assert len(data) == 39
        areas.extend(data)
        return xtiso_ce(cont, offset, len(data))

    def rec(lba, size, name, su, flags=0):
        return xtiso_rec(lba, size, name, flags, su=prefix + su)

    chain3 = area(xtiso_nm(b'z.txt'))
    chain2 = area(xtiso_nm(b'y', 1) + chain3)
    if root_su is None:
        root_su = xtiso_sp() + xtiso_rr() + xtiso_px(0o40755)
    records = [
        xtiso_rec(root, XTISO_BS, b'\x00', 2, su=prefix + root_su),
        xtiso_rec(root, XTISO_BS, b'\x01', 2, su=prefix + xtiso_px(0o40755)),
        rec(f1, 16, b'FILE.TXT;1', xtiso_rr() + xtiso_nm(b'file.txt') + xtiso_px() + xtiso_tf()),
        rec(f1, 15, b'LONGNAME.TXT;1', xtiso_nm(b'a_very_long_name_part1_', 1) + xtiso_nm(b'part2.txt')),
        rec(f1, 14, b'CONT.TXT;1', xtiso_nm(b'continued_', 1) + area(xtiso_nm(b'in_continuation_area.txt') + xtiso_px())),
        rec(f1, 13, b'CHAIN.TXT;1', xtiso_px() + xtiso_nm(b'x', 1) + chain2),
        rec(f1, 12, b'CELOOP.TXT;1', xtiso_nm(b'loop', 1) + loop()),
        rec(f1, 11, b'CEBAD.TXT;1', xtiso_nm(b'bad', 1) + xtiso_ce(60000, 0, 16)),
        rec(f1, 11, b'CEEND.TXT;1', xtiso_nm(b'end', 1) + xtiso_ce(cont, XTISO_BS - 8, 9) + xtiso_nm(b'-more')),
        rec(f1, 11, b'CESHORT.TXT;1', xtiso_nm(b'short', 1) + xtiso_su(b'CE', bytes(8)) + xtiso_nm(b'-ce')),
        rec(f1, 10, b'NONM.TXT;1', xtiso_px()),
        rec(f1, 9, b'EMPTYNM.TXT;1', xtiso_nm(b'')),
        rec(f1, 8, b'DOT', xtiso_nm(b'', 2)),
        rec(f1, 7, b'UTF8.TXT;1', xtiso_nm('\xfcn\xef-☃.txt'.encode('utf8'))),
        rec(f1, 6, b'BADUTF.TXT;1', xtiso_nm(b'bad\xff\xe0\x80name\xf0\x90')),
        rec(f1, 0, b'SLINK.;1', xtiso_nm(b'symlink') + xtiso_sl(b'file.txt') + xtiso_px(0o120777)),
        rec(f1, 5, b'NMSHORT', xtiso_su(b'NM', b'') + xtiso_nm(b'ignored')),
        rec(f1, 4, b'THREE.TXT;1', xtiso_rr() + xtiso_nm(b'p1', 1) + xtiso_nm(b'p2', 1) + xtiso_nm(b'p3')),
        rec(f1, 4, b'THREEB.TXT;1', xtiso_px() + xtiso_nm(b'q1', 1) + xtiso_nm(b'q2-is-longer', 1) + xtiso_nm(b'q3')),
        rec(f1, 3, b'ZEROLEN.TXT;1', xtiso_su(b'XX', b'', length=0) + xtiso_nm(b'unreachable')),
        rec(f1, 3, b'OVERRUN.TXT;1', xtiso_su(b'XX', b'ab', length=200) + xtiso_nm(b'unreachable')),
        rec(f1, 3, b'SLASH.TXT;1', xtiso_nm(b'dir/in/name.txt')),
        rec(f1, 3, b'DOTDOT.TXT;1', xtiso_nm(b'../up.txt')),
        rec(sub, XTISO_BS, b'SUBDIR', xtiso_nm(b'subdir') + xtiso_px(0o40755), flags=2),
    ]
    if len(prefix) > 8:
        # a long prefix in every system use area does not leave room for all records in one block
        records = records[:14] + records[-1:]
    if hang:
        records.append(rec(f1, 2, b'HANG.TXT;1', xtiso_nm(b'ab', 1) + xtiso_nm(b'cd', 1) + xtiso_nm(b'ef')))
    b.put(root, xtiso_dir(records))
    b.put(sub, xtiso_dir([
        *xtiso_dots(sub, XTISO_BS, root, XTISO_BS),
        rec(f2, 12, b'INNER.TXT;1', xtiso_nm(b'inner file.txt')),
    ]))
    b.put(cont, bytes(areas).ljust(XTISO_BS, b'\0'))
    b.put(16, xtiso_vd(1, xtiso_rec(root, XTISO_BS, b'\x00', 2)))
    b.put(17, xtiso_vd(255))
    return b.image()


def xtiso_rr_at_zero() -> bytes:
    """
    A continuation area at the very start of the image: there, the reference finds the position
    of a name entry by searching for its bytes.
    """
    b = xtiso_Blocks(20)
    root = 18
    f1 = b.add(b'data')
    # The bytes of the second entry also occur inside the first one.
    second = xtiso_nm(b'B', 1)
    area = xtiso_nm(b'A' + second + b'C', 1) + second + xtiso_nm(b'-tail')
    b.put(0, area.ljust(XTISO_BS, b'\0'))
    b.put(root, xtiso_dir([
        xtiso_rec(root, XTISO_BS, b'\x00', 2, su=xtiso_sp() + xtiso_rr()),
        xtiso_rec(root, XTISO_BS, b'\x01', 2),
        xtiso_rec(f1, 4, b'ZERO.TXT;1', su=xtiso_nm(b'start-', 1) + xtiso_ce(0, 0, len(area))),
        xtiso_rec(f1, 4, b'ZERO2.TXT;1', su=xtiso_nm(b'again-', 1) + xtiso_ce(0, 0, len(area) - 9)),
    ]))
    b.put(16, xtiso_vd(1, xtiso_rec(root, XTISO_BS, b'\x00', 2)))
    b.put(17, xtiso_vd(255))
    return b.image()


def xtiso_boot_entry(indicator: int, media: int, count: int, rba: int) -> bytes:
    return struct.pack('<BBHBBHI', indicator, media, 0, 0, 0, count, rba).ljust(32, b'\0')


def xtiso_catalog(entries: list[bytes], platform: int = 0, checksum: bool = True) -> bytes:
    head = bytearray(32)
    head[0] = 1
    head[1] = platform
    head[4:14] = b'RUSTFINERY'
    head[30] = 0x55
    head[31] = 0xAA
    if checksum:
        total = sum(struct.unpack('<16H', head)) & 0xFFFF
        head[28:30] = struct.pack('<H', -total & 0xFFFF)
    return (bytes(head) + b''.join(entries)).ljust(XTISO_BS, b'\0')


def xtiso_fat_entry(name: bytes, ext: bytes, attr: int, cluster: int, size: int, date: int = 0x5A8E, time: int = 0x6C20) -> bytes:
    e = bytearray(32)
    e[0:8] = name.ljust(8)
    e[8:11] = ext.ljust(3)
    e[11] = attr
    e[22:24] = struct.pack('<H', time)
    e[24:26] = struct.pack('<H', date)
    e[26:28] = struct.pack('<H', cluster)
    e[28:32] = struct.pack('<I', size)
    return bytes(e)


def xtiso_fat(fat16: bool = False, bps: int = 512, files: bool = True) -> bytes:
    """
    A FAT volume with 9 clusters of one sector; it has 12-bit entries unless the number of
    sectors in its boot sector claims that it is large.
    """
    boot = bytearray(512)
    boot[0:3] = b'\xEB\x3C\x90'
    boot[3:11] = b'MSDOS5.0'
    boot[11:13] = struct.pack('<H', bps)
    boot[13] = 1
    boot[14:16] = struct.pack('<H', 1)
    boot[16] = 1
    boot[17:19] = struct.pack('<H', 16)
    if fat16:
        boot[32:36] = struct.pack('<I', 5000)
    else:
        boot[19:21] = struct.pack('<H', 40)
    boot[22:24] = struct.pack('<H', 1)
    boot[510:512] = b'\x55\xAA'
    chain = {2: 3, 3: 0xFFFF, 4: 0xFFFF, 5: 0xFFFF, 6: 6, 7: 8, 8: 30, 9: 0xFFFF, 10: 0xFFFF}
    fat = bytearray(512)
    if fat16:
        fat[0:4] = b'\xF8\xFF\xFF\xFF'
        for c, n in chain.items():
            fat[2 * c:2 * c + 2] = struct.pack('<H', n)
    else:
        fat[0:3] = b'\xF8\xFF\xFF'
        for c, n in chain.items():
            n &= 0xFFF
            off = c * 3 // 2
            val = struct.unpack_from('<H', fat, off)[0]
            val = (val & 0xF000) | n if c % 2 == 0 else (val & 0x000F) | (n << 4)
            fat[off:off + 2] = struct.pack('<H', val)
    E = xtiso_fat_entry
    root = b''.join([
        E(b'VOLUME', b'LBL', 0x08, 0, 0),
        E(b'README', b'TXT', 0x20, 2, 700),
        E(b'\xE5ELETED', b'TXT', 0x20, 2, 10),
        E(b'A\x00l\x00o\x00n\x00', b'g\x00n', 0x0F, 0, 0),
        E(b'SUBDIR', b'', 0x10, 4, 0),
        E(b'\x80BC', b'TXT', 0x20, 5, 10),
        E(b'ASCII', b'\x99', 0x20, 5, 10),
        E(b'NODATE', b'TXT', 0x20, 5, 10, date=0),
        E(b'BADDATE', b'TXT', 0x20, 5, 10, date=(41 << 9) | (15 << 5) | 1),
        E(b'SEC60', b'TXT', 0x20, 5, 10, time=(1 << 11) | (2 << 5) | 30),
        E(b'NOEXT', b'', 0x20, 5, 10, date=(127 << 9) | (12 << 5) | 31, time=(23 << 11) | (59 << 5) | 29),
        E(b'BEYOND', b'BIN', 0x20, 20, 10),
        E(b'LOOP', b'BIN', 0x20, 6, 2000),
        E(b'BROKEN', b'BIN', 0x21, 7, 2000),
        E(b'BIGSIZE', b'BIN', 0x20, 9, 5000),
        E(b'MiXeD', b'cAs', 0x20, 5, 3),
    ]) if files else b''
    root = root.ljust(512, b'\0')
    sub = b''.join([
        E(b'.', b'', 0x10, 4, 0),
        E(b'..', b'', 0x10, 0, 0),
        E(b'INNER', b'BIN', 0x20, 5, 10),
        E(b'SELF', b'', 0x10, 4, 0),
        E(b'DEEPER', b'', 0x10, 10, 0),
        E(b'ZERO', b'', 0x20, 0, 0),
    ]).ljust(512, b'\0')
    deeper = b''.join([
        E(b'LEAF', b'TXT', 0x20, 9, 4),
        E(b'ROOTAGN', b'', 0x10, 4, 0),
    ]).ljust(512, b'\0')
    clusters = {
        2: b'readme, first cluster. '.ljust(512, b'r'),
        3: b'readme, second cluster. '.ljust(512, b'R'),
        4: sub,
        5: b'0123456789'.ljust(512, b'-'),
        6: b'looping cluster '.ljust(512, b'l'),
        7: b'first of a broken chain '.ljust(512, b'b'),
        8: b'second of a broken chain '.ljust(512, b'B'),
        9: b'leaf'.ljust(512, b'!'),
        10: deeper,
    }
    data = b''.join(clusters[c] for c in sorted(clusters))
    return bytes(boot) + bytes(fat) + root + data


def xtiso_eltorito(checksum: bool = True, fat: bytes | None = None, catalog_lba: int | None = None,
                   system: bytes = b'EL TORITO SPECIFICATION') -> bytes:
    b = xtiso_Blocks(21)
    root, catalog = 19, 20
    noemul = b.add(b'\xEB\xFEno emulation boot image '.ljust(XTISO_BS, b'\x90'))
    kernel = b.add(b'kernel file that is also a boot image\n')
    if fat is None:
        fat = xtiso_fat()
    floppy = b.add(fat)
    E = xtiso_boot_entry
    b.put(catalog, xtiso_catalog([
        E(0x88, 0, 4, noemul),
        struct.pack('<BBH', 0x90, 0xEF, 3).ljust(32, b'\0'),
        E(0x88, 0x20, 1, kernel),
        struct.pack('<BB', 0x44, 0x20).ljust(32, b'x'),
        struct.pack('<BB', 0x44, 0x00).ljust(32, b'y'),
        E(0x00, 0, 4, noemul),
        E(0x88, 4, 2, noemul),
        struct.pack('<BBH', 0x91, 0x77, 4).ljust(32, b'\0'),
        E(0x88, 2, 0, floppy),
        E(0x88, 7, 1, 70000),
        E(0x88, 0x13, 3, noemul),
        E(0x88, 1, 0, kernel + 500),
        struct.pack('<BBH', 0x90, 0, 1).ljust(32, b'\0'),
        E(0x88, 0, 4, noemul),
    ], checksum=checksum))
    b.put(root, xtiso_dir([
        *xtiso_dots(root, XTISO_BS, root, XTISO_BS),
        xtiso_rec(kernel, 38, b'KERNEL.BIN;1'),
    ]))
    b.put(16, xtiso_vd(1, xtiso_rec(root, XTISO_BS, b'\x00', 2)))
    b.put(17, xtiso_bootrec(catalog if catalog_lba is None else catalog_lba, system))
    b.put(18, xtiso_vd(255))
    return b.image()


def xtiso_raw(image: bytes, size: int = 2352, mode: int = 1) -> bytes:
    out = bytearray()
    for k in range(0, len(image), XTISO_BS):
        sector = k // XTISO_BS + 150
        head = b'\x00' + b'\xFF' * 10 + b'\x00' + bytes([sector // 4500, sector // 75 % 60, sector % 75, mode])
        if mode == 2:
            head += bytes([0, 0, 8, 0]) * 2
        chunk = image[k:k + XTISO_BS].ljust(XTISO_BS, b'\0')
        out += (head + chunk).ljust(size, b'\xEC')
    return bytes(out)


def xtiso_crc16(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021 if crc & 0x8000 else crc << 1) & 0xFFFF
    return crc


def xtiso_tagged(tag_id: int, body: bytes, location: int = 0) -> bytes:
    tag = bytearray(struct.pack('<HHBBHHHI', tag_id, 2, 0, 0, 1, xtiso_crc16(body), len(body), location))
    tag[4] = sum(tag) & 0xFF
    return bytes(tag) + body


def xtiso_ts(y=2021, mo=6, d=7, h=8, mi=9, s=10, tz=0, kind=1) -> bytes:
    return struct.pack('<Hh8B', (kind << 12) | (tz & 0xFFF), y, mo, d, h, mi, s, 0, 0, 0)[:12]


def xtiso_short_ad(block: int, length: int) -> bytes:
    return struct.pack('<II', length, block)


def xtiso_long_ad(block: int, length: int, part: int = 0) -> bytes:
    return struct.pack('<IIH6x', length, block, part)


def xtiso_ext_ad(block: int, length: int, part: int = 0) -> bytes:
    return struct.pack('<IIIIH2x', length, length, length, block, part)


def xtiso_fe(ftype: int, desc: int, info: int, ads: bytes, ea: bytes = b'', mtime: bytes | None = None,
             layout: str = 'fe', location: int = 0, adlen: int | None = None) -> bytes:
    """
    A file entry; `layout` is `fe` for a file entry, `efe` for an extended file entry as the
    standard defines it, and `efe-py` for an extended file entry with the offsets that the
    reference uses (4 bytes less in front of the allocation descriptors).
    """
    if mtime is None:
        mtime = xtiso_ts()
    icb = struct.pack('<IHHHBB6xH', 0, 4, 0, 1, 0, ftype, desc)
    body = bytearray(icb)
    body += struct.pack('<IIIHBBI', 0, 0, 0x7FFF, 1, 0, 0, 0)
    body += struct.pack('<Q', info)
    if layout != 'fe':
        body += struct.pack('<Q', info)
    body += struct.pack('<Q', 1)
    body += xtiso_ts(2001, 1, 1, 1, 1, 1)
    body += mtime
    if layout != 'fe':
        body += xtiso_ts(2002, 2, 2, 2, 2, 2)
    body += xtiso_ts(2003, 3, 3, 3, 3, 3)
    body += struct.pack('<I', 1)
    if layout != 'fe':
        body += bytes(4)
    body += bytes(16)
    if layout != 'fe':
        body += bytes(16)
    body += b'\0*rustfinery'.ljust(32, b'\0')
    body += struct.pack('<Q', 7)[:4 if layout == 'efe-py' else 8]
    body += struct.pack('<II', len(ea), len(ads) if adlen is None else adlen)
    assert 16 + len(body) == {'fe': 176, 'efe': 216, 'efe-py': 212}[layout]
    body += ea
    body += ads
    return xtiso_tagged(261 if layout == 'fe' else 266, bytes(body), location)


def xtiso_fid(name: bytes, icb: int, part: int = 0, char: int = 0, iu: bytes = b'', version: int = 1,
              namelen: int | None = None) -> bytes:
    body = struct.pack('<HBB', version, char, len(name) if namelen is None else namelen)
    body += xtiso_long_ad(icb, 512, part)
    body += struct.pack('<H', len(iu))
    body += iu
    body += name
    body += bytes(-(16 + len(body)) % 4)
    return xtiso_tagged(257, body)


def xtiso_c8(name: str) -> bytes:
    return b'\x08' + name.encode('latin1')


def xtiso_c16(name: str) -> bytes:
    return b'\x10' + name.encode('utf-16-be')


class xtiso_Udf:
    """
    A UDF volume with sectors of the given size. The first partition starts at sector `p0` and
    the second one at `p1`; blocks are handed out from the first one.
    """
    def __init__(self, ss: int, vds: int, p0: int, p1: int):
        self.ss = ss
        self.vds = vds
        self.p0 = p0
        self.p1 = p1
        self.s = xtiso_Blocks(p0, ss)

    def add(self, data: bytes) -> int:
        """
        Stores data in the first partition and returns its block number there.
        """
        count = max(1, (len(data) + self.ss - 1) // self.ss)
        if self.s.next <= 256 < self.s.next + count:
            # the anchor volume descriptor pointer lives in sector 256
            self.s.next = 257
        return self.s.add(data) - self.p0

    def file(self, data: bytes, **kw) -> int:
        """
        Stores a file with a short allocation descriptor and returns the block of its entry.
        """
        block = self.add(data)
        return self.add(xtiso_fe(5, 0, len(data), xtiso_short_ad(block, len(data)), **kw))

    def finish(self, root_icb: int, numbers=(0, 1), anchor: bytes | None = None, lvds: int = 1,
               vds_length: int | None = None, fsd_tag: int = 256) -> None:
        ss = self.ss
        fsd = bytearray(512 - 16)
        fsd[400 - 16:416 - 16] = xtiso_long_ad(root_icb, ss)
        fsd_block = self.add(xtiso_tagged(fsd_tag, bytes(fsd)))
        sequence = []
        pvd = bytearray(512 - 16)
        pvd[24 - 16:24 - 16 + 11] = b'\x08RUSTFINERY'
        sequence.append(xtiso_tagged(1, bytes(pvd)))
        for number, start in zip(numbers, (self.p0, self.p1)):
            pd = bytearray(512 - 16)
            pd[20 - 16:24 - 16] = struct.pack('<HH', 1, number)
            pd[24 - 16:24 - 16 + 8] = b'\0+NSR02'
            pd[188 - 16:196 - 16] = struct.pack('<II', start, 4096)
            sequence.append(xtiso_tagged(5, bytes(pd)))
        for _ in range(lvds):
            lvd = bytearray(512 - 16)
            lvd[212 - 16:216 - 16] = struct.pack('<I', ss)
            lvd[216 - 16:216 - 16 + 20] = b'\0*OSTA UDF Compliant'
            lvd[248 - 16:264 - 16] = xtiso_long_ad(fsd_block, 512)
            sequence.append(xtiso_tagged(6, bytes(lvd)))
        sequence.append(xtiso_tagged(8, bytes(512 - 16)))
        for k, descriptor in enumerate(sequence):
            self.s.put(self.vds + k, descriptor)
        if anchor is None:
            length = len(sequence) * ss if vds_length is None else vds_length
            anchor = xtiso_tagged(2, struct.pack('<IIII', length, self.vds, length, self.vds).ljust(512 - 16, b'\0'))
        self.s.put(256, anchor)


def xtiso_udf_rich(u: xtiso_Udf) -> int:
    """
    Fills the volume with every kind of file entry and file identifier that the parser
    distinguishes and returns the block of the file entry of the root directory.
    """
    ss = u.ss
    T = xtiso_ts
    root_icb = u.add(b'')
    del u.s.blocks[u.p0 + root_icb]

    inline = b'inline data in the file entry\n'
    d1 = u.add(b'first extent '.ljust(ss, b'1'))
    d2 = u.add(b'second extent '.ljust(ss, b'2'))
    u.s.put(u.p1 + 3, b'data in the second partition '.ljust(ss, b'3'))
    fids = [
        xtiso_fid(b'', root_icb, char=0x0A),
        xtiso_fid(xtiso_c8('inline.txt'), u.add(xtiso_fe(5, 3, len(inline), inline, mtime=T(tz=60)))),
        xtiso_fid(xtiso_c8('inline-cut.txt'), u.add(xtiso_fe(5, 3, 5, inline))),
        xtiso_fid(xtiso_c8('inline-long.txt'), u.add(xtiso_fe(5, 3, 1000, inline))),
        xtiso_fid(xtiso_c8('inline-adlen.txt'), u.add(xtiso_fe(5, 3, 1000, inline, adlen=60000))),
        xtiso_fid(xtiso_c8('short.bin'), u.add(xtiso_fe(
            5, 0, ss + 100, xtiso_short_ad(d1, ss) + xtiso_short_ad(d2, 100), mtime=T(tz=-300)))),
        xtiso_fid(xtiso_c8('short-cut.bin'), u.add(xtiso_fe(
            5, 0, ss + 9, xtiso_short_ad(d1, ss | 0x40000000) + xtiso_short_ad(d2, ss | 0x80000000)))),
        xtiso_fid(xtiso_c8('short-term.bin'), u.add(xtiso_fe(
            5, 0, 3 * ss, xtiso_short_ad(d1, 10) + xtiso_short_ad(d2, 0) + xtiso_short_ad(d2, 10) + b'xyz'))),
        xtiso_fid(xtiso_c8('long.bin'), u.add(xtiso_fe(
            5, 1, 60, xtiso_long_ad(d1, 30) + xtiso_long_ad(3, 30, 1) + b'0123456789abcde'))),
        xtiso_fid(xtiso_c8('ext.bin'), u.add(xtiso_fe(
            5, 2, 40, xtiso_ext_ad(d2, 20) + xtiso_ext_ad(u.p0 + d1, 20, 7)))),
        xtiso_fid(xtiso_c8('type4.bin'), u.add(xtiso_fe(5, 4, 40, xtiso_short_ad(d1, 20)))),
        xtiso_fid(xtiso_c8('ea.txt'), u.add(xtiso_fe(5, 3, 7, b'with ea', ea=b'ATTRIBUTES..'))),
        xtiso_fid(xtiso_c8('ea-huge.txt'), u.add(bytes(xtiso_fe(5, 3, 7, b'with ea'))[:168] + struct.pack(
            '<II', 0xFFFFFF00, 7) + b'with ea')),
        xtiso_fid(xtiso_c16('snow☃man \U0001F600.txt'), u.file(b'unicode name\n')),
        xtiso_fid(b'\x10\x00a\x00b\x63', u.file(b'odd name\n')),
        xtiso_fid(b'\x10\x00a\xd8\x00\x00b\xdc\x00\xd8\x00', u.file(b'surrogates\n')),
        xtiso_fid(b'\x10\x00a\xd8\x00\x63', u.file(b'cut pair\n')),
        xtiso_fid(xtiso_c16('nul\0hidden'), u.file(b'nul 16\n')),
        xtiso_fid(xtiso_c8('c8nul\0hidden'), u.file(b'nul 8\n')),
        xtiso_fid(xtiso_c8('\0'), u.file(b'only nul\n')),
        xtiso_fid(b'Araw-name\xe4\0x', u.file(b'no compression id\n')),
        xtiso_fid(b'\x08', u.file(b'no characters\n')),
        xtiso_fid(xtiso_c8('deleted.txt'), u.file(b'deleted\n'), char=0x04),
        xtiso_fid(xtiso_c8('with-iu.txt'), u.file(b'implementation use\n'), iu=b'IMPL-USE'),
        xtiso_fid(xtiso_c8('hidden.txt'), u.file(b'hidden\n'), char=0x01, version=7),
        xtiso_fid(xtiso_c8('noicb.txt'), u.add(b'not a file entry')),
        xtiso_fid(xtiso_c8('faricb.txt'), 100000),
        xtiso_fid(xtiso_c8('efe-py.txt'), u.add(xtiso_fe(5, 3, 15, b'python layout.\n', layout='efe-py', mtime=T(y=1999)))),
        xtiso_fid(xtiso_c8('efe-py-short.bin'), u.add(xtiso_fe(5, 0, 12, xtiso_short_ad(d2, 12), layout='efe-py'))),
        xtiso_fid(xtiso_c8('efe-spec.txt'), u.add(xtiso_fe(5, 3, 17, b'standard layout.\n', layout='efe'))),
        xtiso_fid(xtiso_c8('efe-spec-short.bin'), u.add(xtiso_fe(5, 0, 12, xtiso_short_ad(d2, 12), layout='efe'))),
        xtiso_fid(xtiso_c8('zeros.bin'), u.add(xtiso_fe(5, 0, 16, xtiso_short_ad(50000, 16)))),
        xtiso_fid(xtiso_c8('zeros-mixed.bin'), u.add(xtiso_fe(
            5, 0, 30, xtiso_short_ad(d1, 5) + xtiso_short_ad(50000, 6) + xtiso_short_ad(d2, 5) + xtiso_short_ad(50000, 60)))),
        xtiso_fid(xtiso_c8('partial.bin'), u.add(xtiso_fe(5, 0, 2 * ss, xtiso_short_ad(256 - u.p0, 2 * ss)))),
        xtiso_fid(xtiso_c8('tz-unspecified'), u.file(b'x', mtime=T(tz=0x801))),
        xtiso_fid(xtiso_c8('tz-1440'), u.file(b'x', mtime=T(tz=1440))),
        xtiso_fid(xtiso_c8('tz-minus-1440'), u.file(b'x', mtime=T(tz=-1440))),
        xtiso_fid(xtiso_c8('tz-1439'), u.file(b'x', mtime=T(tz=1439))),
        xtiso_fid(xtiso_c8('tz-minus-1439'), u.file(b'x', mtime=T(tz=-1439))),
        xtiso_fid(xtiso_c8('tz-1441'), u.file(b'x', mtime=T(tz=1441))),
        xtiso_fid(xtiso_c8('tz-minus-1'), u.file(b'x', mtime=T(tz=-1, kind=0))),
        xtiso_fid(xtiso_c8('badmonth'), u.file(b'x', mtime=T(mo=13))),
        xtiso_fid(xtiso_c8('badday'), u.file(b'x', mtime=T(mo=4, d=31))),
        xtiso_fid(xtiso_c8('year0'), u.file(b'x', mtime=T(y=0))),
        xtiso_fid(xtiso_c8('year-neg'), u.file(b'x', mtime=T(y=-5))),
        xtiso_fid(xtiso_c8('year1'), u.file(b'x', mtime=T(y=1))),
        xtiso_fid(xtiso_c8('year9999'), u.file(b'x', mtime=T(y=9999, mo=12, d=31, h=23, mi=59, s=59, tz=-60))),
        xtiso_fid(xtiso_c8('year10000'), u.file(b'x', mtime=T(y=10000))),
        xtiso_fid(xtiso_c8('sec60'), u.file(b'x', mtime=T(s=60))),
        xtiso_fid(b'', u.file(b'no name\n')),
        xtiso_fid(xtiso_c8('inline.txt'), u.file(b'the second file of this name\n')),
    ]

    # a directory in a file entry, with a directory that leads back to the root
    nested = b''.join([
        xtiso_fid(b'', root_icb, char=0x0A),
        xtiso_fid(xtiso_c8('leaf.txt'), u.file(b'leaf\n')),
        xtiso_fid(xtiso_c8('cycle'), root_icb, char=0x02),
        xtiso_fid(xtiso_c8('after-cycle.txt'), u.file(b'after\n')),
    ])
    nested_icb = u.add(xtiso_fe(4, 3, len(nested), nested))
    # a directory that is shorter than its extents
    cut = xtiso_fid(xtiso_c8('kept.txt'), u.file(b'kept\n'))
    cut_all = cut + xtiso_fid(xtiso_c8('lost.txt'), u.file(b'lost\n')) + xtiso_fid(xtiso_c8('lost2.txt'), 0)
    cut_data = u.add(cut_all)
    cut_icb = u.add(xtiso_fe(4, 0, len(cut) + 40, xtiso_short_ad(cut_data, len(cut_all))))
    # a directory with an extent behind the end of the image in the middle
    gap_a = xtiso_fid(xtiso_c8('before-gap.txt'), u.file(b'before\n'))
    gap_b = xtiso_fid(xtiso_c8('after-gap.txt'), u.file(b'after\n'))
    gap_icb = u.add(xtiso_fe(4, 0, 4 * ss, (
        xtiso_short_ad(u.add(gap_a), len(gap_a)) + xtiso_short_ad(60000, 64) + xtiso_short_ad(u.add(gap_b), len(gap_b)))))
    # a file identifier that continues in an extent behind the end of the image
    half = bytes(xtiso_fid(xtiso_c8('split-name-') + b'\0' * 8, u.file(b'split\n')))
    split_icb = u.add(xtiso_fe(4, 0, len(half), xtiso_short_ad(u.add(half[:-10]), len(half) - 10) + xtiso_short_ad(60000, 10)))
    sub = b''.join([
        xtiso_fid(b'', root_icb, char=0x0A),
        xtiso_fid(xtiso_c8('inner.txt'), u.file(b'inner\n', mtime=T(2010, 10, 10, 10, 10, 10, 120))),
        xtiso_fid(xtiso_c8('nested'), nested_icb, char=0x02),
        xtiso_fid(xtiso_c8('nested-again'), nested_icb, char=0x02),
        xtiso_fid(xtiso_c8('cut'), cut_icb, char=0x02),
        xtiso_fid(xtiso_c8('gap'), gap_icb, char=0x02),
        xtiso_fid(xtiso_c8('split'), split_icb, char=0x02),
        xtiso_fid(xtiso_c8('nodir'), u.add(b'not a file entry'), char=0x02),
        xtiso_fid(xtiso_c8('filedir'), u.file(b'\0' * 64), char=0x02),
        xtiso_fid(xtiso_c8('badtag.txt'), u.file(b'x')).replace(b'\x01\x01\x02\x00', b'\x02\x01\x02\x00', 1),
        xtiso_fid(xtiso_c8('unreachable.txt'), u.file(b'x')),
    ])
    sub_data = u.add(sub)
    sub_icb = u.add(xtiso_fe(4, 0, len(sub), xtiso_short_ad(sub_data, len(sub))))
    fids.append(xtiso_fid(xtiso_c8('sub'), sub_icb, char=0x02))
    fids.append(xtiso_fid(xtiso_c8('sub'), sub_icb, char=0x02))
    fids.append(xtiso_fid(xtiso_c8('last.txt'), u.file(b'the last complete entry\n')))
    fids.append(xtiso_fid(xtiso_c8('overrun-name.txt'), u.file(b'x'), namelen=200)[:44])
    rootdir = b''.join(fids)
    root_data = u.add(rootdir)
    u.s.put(u.p0 + root_icb, xtiso_fe(4, 0, len(rootdir), xtiso_short_ad(root_data, len(rootdir))))
    return root_icb


def xtiso_udf_simple(u: xtiso_Udf, levels: int = 0) -> int:
    root_icb = u.add(b'')
    del u.s.blocks[u.p0 + root_icb]
    fids = [
        xtiso_fid(b'', root_icb, char=0x0A),
        xtiso_fid(xtiso_c8('readme.txt'), u.file(b'A file in a UDF volume.\n')),
        xtiso_fid(xtiso_c16('ümläut.txt'), u.add(xtiso_fe(5, 3, 7, b'inline\n', mtime=xtiso_ts(tz=-480)))),
    ]
    inner = xtiso_fid(b'', root_icb, char=0x0A) + xtiso_fid(xtiso_c8('inner.bin'), u.file(bytes(range(256)) * 3))
    fids.append(xtiso_fid(xtiso_c8('dir'), u.add(xtiso_fe(4, 3, len(inner), inner)), char=0x02))
    if levels:
        icbs = [u.add(b'') for _ in range(levels)]
        for k, icb in enumerate(icbs):
            content = xtiso_fid(xtiso_c8('f%d' % k), icbs[0] - 1)
            if k + 1 < levels:
                content += xtiso_fid(xtiso_c8('d'), icbs[k + 1], char=0x02)
            del u.s.blocks[u.p0 + icb]
            u.s.put(u.p0 + icb, xtiso_fe(4, 3, len(content), content))
        fids.append(xtiso_fid(xtiso_c8('deep'), icbs[0], char=0x02))
    rootdir = b''.join(fids)
    u.s.put(u.p0 + root_icb, xtiso_fe(4, 3, len(rootdir), rootdir))
    return root_icb


def xtiso_bridge(u: xtiso_Udf) -> None:
    """
    Adds an ISO 9660 volume with Rock Ridge names, a Joliet volume and the volume recognition
    sequence of UDF to a volume with sectors of 512 bytes. They use the blocks 16 to 24.
    """
    assert u.ss == 512
    s = xtiso_Blocks(0)
    root, jroot, f1 = 22, 23, 24
    s.put(16, xtiso_vd(1, xtiso_rec(root, XTISO_BS, b'\x00', 2)))
    s.put(17, xtiso_vd(2, xtiso_rec(jroot, XTISO_BS, b'\x00', 2), escape=b'%/E'))
    s.put(18, xtiso_vd(255))
    s.put(19, xtiso_vrs(b'BEA01'))
    s.put(20, xtiso_vrs(b'NSR02'))
    s.put(21, xtiso_vrs(b'TEA01'))
    s.put(root, xtiso_dir([
        xtiso_rec(root, XTISO_BS, b'\x00', 2, su=xtiso_sp() + xtiso_rr()),
        xtiso_rec(root, XTISO_BS, b'\x01', 2),
        xtiso_rec(f1, 20, b'HYBRID.TXT;1', su=xtiso_nm(b'hybrid-rock-ridge.txt')),
    ]))
    s.put(jroot, xtiso_dir([
        *xtiso_dots(jroot, XTISO_BS, jroot, XTISO_BS),
        xtiso_rec(f1, 20, xtiso_u16('Hybrid Joliet.txt;1')),
    ]))
    s.put(f1, b'bridge file content\n'.ljust(XTISO_BS, b'\0'))
    for lba, data in s.blocks.items():
        u.s.put(4 * lba, data.ljust(XTISO_BS, b'\0'))


def xtiso_hybrid(bridge: bool = True, rich: bool = True, **kw) -> bytes:
    u = xtiso_Udf(512, 100, 112, 300)
    root = xtiso_udf_rich(u) if rich else xtiso_udf_simple(u)
    if bridge:
        xtiso_bridge(u)
    u.finish(root, **kw)
    return u.s.image()


def xtiso_udf_image(ss: int, levels: int = 0) -> bytes:
    """
    A UDF volume with sectors of the given size and without an ISO 9660 volume.
    """
    start = {512: 76, 2048: 19, 4096: 10}[ss]
    u = xtiso_Udf(ss, start, start + 8, start + 100)
    root = xtiso_udf_simple(u, levels)
    for k, ident in enumerate((b'BEA01', b'NSR03', b'TEA01')):
        offset = (16 + k) * XTISO_BS
        if offset % ss == 0:
            u.s.put(offset // ss, xtiso_vrs(ident)[:ss])
        else:
            block = bytearray(u.s.blocks.get(offset // ss, bytes(ss)).ljust(ss, b'\0'))
            block[offset % ss:offset % ss + 7] = xtiso_vrs(ident)[:7]
            u.s.blocks[offset // ss] = bytes(block)
    u.finish(root)
    return u.s.image()


def xtiso_patch(image: bytes, offset: int, data: bytes) -> bytes:
    assert offset + len(data) <= len(image)
    return image[:offset] + data + image[offset + len(data):]


def xtiso_find(image: bytes, needle: bytes, start: int = 0) -> int:
    offset = image.find(needle, start)
    assert offset >= 0, needle
    return offset


def xtiso_mutants(image: bytes, lo: int, hi: int, count: int, seed: int) -> list[bytes]:
    """
    Copies of the image with a few bytes changed in the given range.
    """
    rng = random.Random(seed)
    out = []
    for _ in range(count):
        m = bytearray(image)
        for _ in range(rng.randint(1, 6)):
            k = rng.randrange(lo, min(hi, len(m)))
            m[k] = rng.choice((0, 1, 2, 0x22, 0x80, 0xFF, rng.randrange(256), m[k] ^ (1 << rng.randrange(8))))
        out.append(bytes(m))
    return out


def xtiso_corpus() -> dict[str, bytes]:
    """
    The named images of the corpus.
    """
    c: dict[str, bytes] = {}
    small = c['small.iso'] = xtiso_small()
    c['plain.iso'] = xtiso_plain()
    c['deep.iso'] = xtiso_deep(12)
    c['joliet.iso'] = joliet = xtiso_joliet()
    c['joliet-ucs2-level1.iso'] = xtiso_joliet(b'%/@')
    c['joliet-ucs2-level2.iso'] = xtiso_joliet(b'%/C')
    c['joliet-other-escape.iso'] = xtiso_joliet(b'%/F')
    c['joliet-boot.iso'] = xtiso_joliet(boot=True)
    c['rr.iso'] = rr = xtiso_rockridge()
    c['rr-px-only.iso'] = xtiso_rockridge(xtiso_sp() + xtiso_px(0o40755))
    c['rr-sp-only.iso'] = xtiso_rockridge(xtiso_sp() + xtiso_tf())
    c['rr-no-sp.iso'] = xtiso_rockridge(xtiso_rr() + xtiso_px(0o40755))
    c['rr-bad-sp.iso'] = xtiso_rockridge(xtiso_su(b'SP', bytes([0xBE, 0xEE, 0])) + xtiso_rr())
    c['rr-short-sp.iso'] = xtiso_rockridge(xtiso_su(b'SP', bytes([0xBE, 0xEF])) + xtiso_rr())
    c['rr-skip5.iso'] = xtiso_rockridge(xtiso_sp(5) + xtiso_rr() + xtiso_px(0o40755))
    c['rr-skip3.iso'] = xtiso_rockridge(xtiso_sp(3) + b'xyz' + xtiso_rr(), prefix=b'xyz')
    c['rr-xa-skip0.iso'] = xtiso_rockridge(xtiso_sp(0) + xtiso_rr(), prefix=b'\0' * 6 + b'XA' + b'\0' * 6)
    c['rr-xa-skip14.iso'] = xtiso_rockridge(xtiso_sp(14) + xtiso_rr(), prefix=b'\0' * 6 + b'XA' + b'\0' * 6)
    c['eltorito.iso'] = xtiso_eltorito()
    c['eltorito-fat16.iso'] = xtiso_eltorito(fat=xtiso_fat(fat16=True))
    c['eltorito-nofat.iso'] = xtiso_eltorito(fat=xtiso_fat(bps=513))
    c['eltorito-emptyfat.iso'] = xtiso_eltorito(fat=xtiso_fat(files=False))
    c['eltorito-shortfat.iso'] = xtiso_eltorito(fat=xtiso_fat()[:1200])
    c['eltorito-tinyfat.iso'] = xtiso_eltorito(fat=xtiso_fat()[:500])
    c['eltorito-checksum.iso'] = xtiso_eltorito(checksum=False)
    c['eltorito-far-catalog.iso'] = xtiso_eltorito(catalog_lba=9000)
    c['eltorito-padded-id.iso'] = xtiso_eltorito(system=b'EL TORITO SPECIFICATION   \0\0')
    c['eltorito-other-id.iso'] = xtiso_eltorito(system=b'EL TORITO SPECIFICATION\0 ')
    c['raw-2352-mode1.bin'] = xtiso_raw(small, 2352, 1)
    c['raw-2352-mode2.bin'] = xtiso_raw(rr, 2352, 2)
    c['raw-2448-mode1.bin'] = xtiso_raw(small, 2448, 1)
    c['raw-2352-mode1-cut.bin'] = xtiso_raw(small, 2352, 1)[:-2352 + 16 + 20]
    c['raw-2352-mode3.bin'] = xtiso_raw(small, 2352, 3)
    c['raw-2352-mode2-joliet.bin'] = xtiso_raw(joliet, 2352, 2)
    c['hybrid.iso'] = xtiso_hybrid()
    c['hybrid-numbers.iso'] = xtiso_hybrid(numbers=(5,))
    c['hybrid-two-lvd.iso'] = xtiso_hybrid(rich=False, lvds=2)
    c['hybrid-no-vds.iso'] = xtiso_hybrid(rich=False, vds_length=511)
    c['hybrid-short-vds.iso'] = xtiso_hybrid(rich=False, vds_length=2 * 512)
    c['hybrid-long-vds.iso'] = xtiso_hybrid(rich=False, vds_length=0xFFFFFE00)
    c['hybrid-bad-fsd.iso'] = xtiso_hybrid(rich=False, fsd_tag=255)
    c['hybrid-bad-anchor.iso'] = xtiso_hybrid(rich=False, anchor=bytes(xtiso_tagged(2, bytes(496)))[:4] + b'\xFF' + bytes(507))
    c['hybrid-anchor-tag3.iso'] = xtiso_hybrid(rich=False, anchor=xtiso_tagged(3, bytes(496)))
    c['udf-only-512.iso'] = xtiso_hybrid(bridge=False, rich=False)
    c['udf-512.iso'] = xtiso_udf_image(512)
    c['udf-2048.iso'] = xtiso_udf_image(2048)
    return c


def xtiso_local_corpus() -> dict[str, bytes]:
    """
    Images that are too large for recorded vectors; they are compared on this machine only.
    """
    return {
        'udf-4096.iso': xtiso_udf_image(4096),
        'udf-512-deep.iso': xtiso_udf_image(512, 262),
        'deep-260.iso': xtiso_deep(260),
        'rr-hang.iso': xtiso_rockridge(hang=True),
        # the reference hangs and exhausts the memory on this one
        'rr-at-zero.iso': xtiso_rr_at_zero(),
    }


def xtiso_queries(c: dict[str, bytes]) -> list[dict]:
    q: list[dict] = []

    def ask(data: bytes, *argv: str, meta: dict | None = None):
        entry: dict = {'unit': 'xtiso', 'argv': list(argv), 'input': 'h:' + data.hex()}
        if meta:
            entry['meta'] = meta
        q.append(entry)

    small = c['small.iso']
    # the options of the unit and of path extractors
    ask(small)
    ask(small, '-l')
    ask(small, 'HELLO.TXT')
    ask(small, 'hello.txt', 'SUB/*')
    ask(small, '*.TXT', '-l')
    ask(small, 'INNER.TXT')
    ask(small, '-e', 'INNER.TXT')
    ask(small, '-z', 'INNER.TXT')
    ask(small, '-zz', 'NNE', '-l')
    ask(small, '-r', 'S.B/I.*T$')
    ask(small, '-r', '.*\\.(TXT|MD)', '-l')
    ask(small, '-x', 'SUB/*')
    ask(small, '-x', '*.TXT', '-x', 'none')
    ask(small, '-d')
    ask(small, '-j', meta={'path': {'s': 'disc/image.iso'}})
    ask(small, '-P', 'name', '-D', 'stamp')
    ask(small, '-D', 'path')
    ask(small, '-p', 'secret', '-l')
    ask(small, 'nothing-matches')
    for fs in ('auto', 'iso', 'joliet', 'rr', 'udf', 'ISO', 'Joliet', 'RR'):
        ask(small, '-s', fs)
    ask(small, '-s', 'hfs')
    ask(small, '-s')

    plain = c['plain.iso']
    ask(plain)
    ask(plain, '-l')
    ask(plain, '-s', 'rr', '-l')
    ask(plain, 'BIG.DAT', 'ME3.DAT*', 'ZEROS.BIN', 'CUT.BIN', 'DUP.TXT*')
    ask(c['deep.iso'])

    joliet = c['joliet.iso']
    ask(joliet)
    ask(joliet, '-l')
    for fs in ('iso', 'joliet', 'rr', 'udf'):
        ask(joliet, '-s', fs)
    ask(c['joliet-ucs2-level1.iso'], '-l')
    ask(c['joliet-ucs2-level2.iso'], '-l')
    ask(c['joliet-other-escape.iso'], '-l')
    ask(c['joliet-other-escape.iso'], '-l', '-s', 'joliet')
    for fs in ('auto', 'iso', 'joliet', 'rr', 'udf'):
        ask(c['joliet-boot.iso'], '-s', fs)

    rr = c['rr.iso']
    ask(rr)
    ask(rr, '-l')
    for fs in ('iso', 'joliet', 'rr', 'udf'):
        ask(rr, '-s', fs, '-l')
    for name in c:
        if name.startswith('rr-'):
            ask(c[name], '-l')
    ask(c['rr-px-only.iso'], '-s', 'rr', '-l')
    ask(c['rr-sp-only.iso'], '-s', 'rr', '-l')

    for name in c:
        if name.startswith('eltorito'):
            ask(c[name])
    ask(c['eltorito.iso'], '-l')
    ask(c['eltorito.iso'], '-s', 'rr', '-l')
    ask(c['eltorito.iso'], '-s', 'iso', '-l')
    ask(c['eltorito.iso'], '[[]BOOT[]]*', '-l')
    ask(c['eltorito-fat16.iso'], '-l')

    for name in c:
        if name.startswith('raw-'):
            ask(c[name])
    ask(c['raw-2352-mode2.bin'], '-s', 'iso', '-l')
    ask(c['raw-2352-mode2-joliet.bin'], '-s', 'rr', '-l')

    hybrid = c['hybrid.iso']
    ask(hybrid)
    ask(hybrid, '-l')
    for fs in ('iso', 'joliet', 'rr', 'udf', 'UDF'):
        ask(hybrid, '-s', fs)
    ask(hybrid, 'sub/*', '-l')
    for name in c:
        if name.startswith('hybrid-') or name.startswith('udf-'):
            ask(c[name])
    ask(c['udf-only-512.iso'], '-s', 'iso')
    ask(c['udf-only-512.iso'], '-s', 'joliet', '-l')
    ask(c['hybrid-bad-anchor.iso'], '-s', 'udf', '-l')
    ask(c['hybrid-no-vds.iso'], '-s', 'udf', '-l')
    ask(xtiso_raw(c['udf-512.iso'], 2352, 1), '-l')

    # inputs that are no images, and cut images
    ask(b'')
    ask(b'hello')
    ask(bytes(0x8000) + b'\x01CD001')
    ask(bytes(0x8000) + small[0x8000:0x8800])
    for size in (0x8000, 0x8400, 0x8800, 0x9000, 0x9001, 0x9022, 0x9040, 0x9060, 0x9100, 0x9800, 0x9830, 0xA000, 0xA010):
        ask(small[:size])
    ask(plain[:0x9900])
    ask(plain[:0xB000], '-l')
    ask(joliet[:0xB100], '-l')
    ask(rr[:0xA010], '-l')
    ask(rr[:0x9200], '-l')
    ask(c['eltorito.iso'][:0xA040])
    ask(c['eltorito.iso'][:0xA800], '-l')
    ask(c['eltorito.iso'][:0xB900], '-l')
    ask(c['eltorito.iso'][:-2000], '-l')
    ask(c['eltorito.iso'][:-2700], '-l')
    for size in (0x20000, 0x2000F, 0x20010, 0x2001F, 0x20020, 0x201FF, 0x1C000, 0x12000, 0xE100):
        ask(hybrid[:size], '-l')
    ask(c['udf-512.iso'][:0xA000] + bytes(0x16000) + c['udf-512.iso'][0x20000:], '-l')

    # damaged volume descriptors
    pvd = 0x8000
    ask(xtiso_patch(small, pvd + 1, b'CD002'))
    ask(xtiso_patch(small, pvd, b'\x03'))
    ask(xtiso_patch(small, pvd, b'\x02'))
    ask(xtiso_patch(small, pvd, b'\x02') , '-s', 'iso')
    ask(xtiso_patch(small, pvd, b'\x00'))
    ask(xtiso_patch(small, pvd + 0x800, b'\x09'))
    ask(xtiso_patch(small, pvd + 0x800, b'\x01'))
    ask(xtiso_patch(small, pvd + 156 + 2, struct.pack('<I', 9000)))
    ask(xtiso_patch(small, pvd + 156 + 2, struct.pack('<I', 20)))
    ask(xtiso_patch(small, pvd + 156 + 2, struct.pack('<I', 19)))
    ask(xtiso_patch(small, pvd + 156 + 2, struct.pack('<I', 16)))
    ask(xtiso_patch(small, pvd + 156 + 10, struct.pack('<I', 0xFFFFFFFF)))
    ask(xtiso_patch(small, pvd + 156 + 10, struct.pack('<I', 100)))
    ask(xtiso_patch(small, pvd + 156 + 10, struct.pack('<I', 0)))
    ask(xtiso_patch(small, pvd + 156 + 32, b'\x09'))
    ask(xtiso_patch(small, pvd + 156, b'\x05'))

    # damaged directories
    root = 18 * XTISO_BS
    hello = xtiso_find(small, b'HELLO.TXT;1') - 33
    readme = xtiso_find(small, b'README.MD;1') - 33
    subrec = xtiso_find(small, b'\x03SUB', root) - 32
    ask(xtiso_patch(small, hello, b'\xF0'))
    ask(xtiso_patch(small, hello, b'\x22'))
    ask(xtiso_patch(small, hello, b'\x21'))
    ask(xtiso_patch(small, hello, b'\x01'))
    ask(xtiso_patch(small, hello, b'\x00'))
    ask(xtiso_patch(small, hello + 32, b'\xC8'))
    ask(xtiso_patch(small, hello + 32, b'\x00'))
    ask(xtiso_patch(small, hello + 32, b'\x01'))
    ask(xtiso_patch(small, hello + 32, b'\x0A'))
    ask(xtiso_patch(small, hello + 2, struct.pack('<I', 0xFFFFFFFF)))
    ask(xtiso_patch(small, hello + 10, struct.pack('<I', 70000)))
    ask(xtiso_patch(small, hello + 25, b'\x02'))
    ask(xtiso_patch(small, hello + 25, b'\x82'))
    ask(xtiso_patch(small, hello + 25, b'\x80'))
    ask(xtiso_patch(small, readme + 25, b'\x80'))
    ask(xtiso_patch(small, readme, b'\xFF'))
    ask(xtiso_patch(small, subrec + 2, struct.pack('<I', 18)))
    ask(xtiso_patch(small, subrec + 2, struct.pack('<I', 21)))
    ask(xtiso_patch(small, subrec + 10, struct.pack('<I', 0x10000)))
    ask(xtiso_patch(small, subrec + 10, struct.pack('<I', 40)))
    ask(xtiso_patch(small, subrec + 10, struct.pack('<I', 0x44)))
    ask(xtiso_patch(small, subrec + 25, b'\x00'))
    ask(small[:hello] + b'\x07\x08\x21' + small[hello:-3])
    ask(xtiso_patch(small, 19 * XTISO_BS, b'\0'))
    ask(xtiso_patch(small, 19 * XTISO_BS, b'\x10'))
    for m in xtiso_mutants(small, root, 20 * XTISO_BS, 24, 1):
        ask(m)
    for m in xtiso_mutants(small, pvd, pvd + 2 * XTISO_BS, 6, 2):
        ask(m, '-l')
    for m in xtiso_mutants(rr, 18 * XTISO_BS, 21 * XTISO_BS, 12, 3):
        ask(m, '-l')
    for m in xtiso_mutants(joliet, 22 * XTISO_BS, 24 * XTISO_BS, 6, 4):
        ask(m, '-l')
    for m in xtiso_mutants(c['eltorito.iso'], 20 * XTISO_BS, len(c['eltorito.iso']), 12, 5):
        ask(m, '-l')
    for m in xtiso_mutants(c['udf-512.iso'], 76 * 512, 100 * 512, 6, 6):
        ask(m, '-l')
    return q


def xtiso_main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('temp/arc2/xtiso')
    corpus = out / 'corpus'
    corpus.mkdir(parents=True, exist_ok=True)
    c = xtiso_corpus()
    for name, data in {**c, **xtiso_local_corpus()}.items():
        (corpus / name).write_bytes(data)
    queries = xtiso_queries(c)
    with open(out / 'queries.jsonl', 'w', encoding='utf8', newline='\n') as stream:
        for entry in queries:
            stream.write(json.dumps(entry))
            stream.write('\n')
    print(F'{len(c)} images, {len(queries)} queries, {sum(len(e["input"]) for e in queries) / 1e6:.1f} MB of input')


# =============================================================================================
# xtvhd
# =============================================================================================

xtvhd_OUT = Path('temp/arc2/xtvhd')


xtvhd_SECTOR = 512


class xtvhd_Disk:
    """
    A sparse disk: a dictionary from offsets to byte strings, of a given total size.
    """
    def __init__(self, size):
        self.size = size
        self.parts = {}

    def put(self, offset, data):
        assert offset + len(data) <= self.size, (offset, len(data), self.size)
        self.parts[offset] = bytes(data)
        return self

    def flat(self):
        out = bytearray(self.size)
        for offset, data in sorted(self.parts.items()):
            out[offset:offset + len(data)] = data
        return bytes(out)

    def blocks(self, block_size):
        """
        The blocks with any nonzero data, by index.
        """
        found = {}
        for offset, data in sorted(self.parts.items()):
            for k in range(offset // block_size, (offset + len(data) + block_size - 1) // block_size):
                found[k] = None
        flat = None
        result = {}
        for k in sorted(found):
            if flat is None:
                flat = self.flat()
            block = flat[k * block_size:(k + 1) * block_size]
            if any(block):
                result[k] = block.ljust(block_size, b'\0')
        return result

    def embed(self, offset, other):
        for o, data in other.parts.items():
            self.put(offset + o, data)
        return self


def xtvhd_checksum(footer):
    return (~sum(footer)) & 0xFFFFFFFF


def xtvhd_footer(size, kind, data_offset=0xFFFFFFFFFFFFFFFF):
    f = bytearray(512)
    f[0:8] = b'conectix'
    f[8:12] = struct.pack('>I', 2)
    f[12:16] = struct.pack('>I', 0x10000)
    f[16:24] = struct.pack('>Q', data_offset)
    f[24:28] = struct.pack('>I', 0x2A2A2A2A)
    f[28:32] = b'rsfy'
    f[32:36] = struct.pack('>I', 0x000A0000)
    f[36:40] = b'Wi2k'
    f[40:48] = struct.pack('>Q', size)
    f[48:56] = struct.pack('>Q', size)
    f[56:60] = struct.pack('>HBB', 1024, 16, 63)
    f[60:64] = struct.pack('>I', kind)
    f[68:84] = bytes(range(16))
    f[64:68] = struct.pack('>I', xtvhd_checksum(f))
    return bytes(f)


def xtvhd_fixed(disk, header_copy=False):
    data = disk.flat()
    footer = xtvhd_footer(disk.size, 2)
    return (footer if header_copy else b'') + data + footer


def xtvhd_dynamic(disk, block_size=4096, kind=3, max_entries=None, omit=(), bitmap=None, keep_zero=False,
                  bat_offset=None, cookie=b'cxsparse', front_footer=True, extra_bat=None, size=None):
    """
    A dynamic (kind 3) or differencing (kind 4) VHD. `bitmap` maps block indices to the sector
    bitmap that is written for them; sectors without a bit are not present.
    """
    if size is None:
        size = disk.size
    blocks = disk.blocks(block_size)
    if keep_zero:
        for k in range((disk.size + block_size - 1) // block_size):
            blocks.setdefault(k, bytes(block_size))
    count = (size + block_size - 1) // block_size if max_entries is None else max_entries
    spb = block_size // 512
    bitmap_size = ((spb + 4095) // 4096) * 512
    table = 512 + 1024 if bat_offset is None else bat_offset
    table_size = (count * 4 + 511) // 512 * 512
    position = table + table_size
    bat = [0xFFFFFFFF] * count
    body = bytearray()
    for k, block in sorted(blocks.items()):
        if k in omit or k >= count:
            continue
        bat[k] = (position + len(body)) // 512
        bm = bytearray(bitmap_size)
        if bitmap is not None and k in bitmap:
            bm[:len(bitmap[k])] = bitmap[k]
        else:
            for s in range(spb):
                bm[s >> 3] |= 0x80 >> (s & 7)
        body += bm + block
    if extra_bat:
        for k, v in extra_bat.items():
            bat[k] = v
    footer = xtvhd_footer(size, kind, 512)
    header = bytearray(1024)
    header[0:8] = cookie
    header[8:16] = b'\xff' * 8
    header[16:24] = struct.pack('>Q', table)
    header[24:28] = struct.pack('>I', 0x00010000)
    header[28:32] = struct.pack('>I', count)
    header[32:36] = struct.pack('>I', block_size)
    header[36:40] = struct.pack('>I', (~sum(header)) & 0xFFFFFFFF)
    out = bytearray(footer if front_footer else bytes(512))
    out += header
    out += bytes(table - len(out)) if table > len(out) else b''
    out[table:table + count * 4] = b''.join(struct.pack('>I', v) for v in bat)
    out += bytes(table + table_size - len(out)) if table + table_size > len(out) else b''
    out += body
    out += footer
    return bytes(out)


def xtvhd_crc32c(data):
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


xtvhd_GUID_BAT = bytes((0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08))


xtvhd_GUID_META = bytes((0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E))


xtvhd_GUID_FP = bytes((0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B))


xtvhd_GUID_VDS = bytes((0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8))


xtvhd_GUID_LSS = bytes((0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F))


def xtvhd_vhdx(disk, block_size=1 << 20, sector=512, flags=0, size=None, headers=None, region_ok=(True, True),
               bat_state=6, partial=(), omit_meta=(), meta_magic=b'metadata', log=False, missing_region=None,
               compact=False):
    """
    A VHDX image. Payload blocks are stored at the next multiple of 1 MiB from 1 MiB on, and the
    file ends after its last nonzero byte (the reader pads with zeros). In `compact` mode, the
    disk is the first MiB of the file itself: the BAT maps block 0 to the file offset 0. The disk
    then has an MBR in the creator field of the file identifier and its volume at 68 KiB, between
    the two headers; `disk` is that volume (at most 60 KiB).
    `headers` is a list of (sequence, valid) for the two header copies.
    """
    meta_at, bat_at = (0x21000, 0x22000) if compact else (0x50000, 0x60000)
    if compact:
        assert block_size == 1 << 20 and disk.size <= 60 * 1024
        volume = disk.flat()
        if size is None:
            size = 1 << 20
        blocks = {}
    else:
        if size is None:
            size = disk.size
        blocks = disk.blocks(block_size)
    chunk_ratio = (1 << 23) * sector // block_size
    data_blocks = (size + block_size - 1) // block_size
    chunks = (data_blocks + chunk_ratio - 1) // chunk_ratio
    entries = (chunks - 1) * (chunk_ratio + 1) + (data_blocks - (chunks - 1) * chunk_ratio)
    bat = bytearray(entries * 8)
    body = {}
    position = 1 << 20
    if compact:
        bat[0:8] = struct.pack('<Q', 7 if 0 in partial else bat_state)
    for k, block in sorted(blocks.items()):
        index = (k // chunk_ratio) * (chunk_ratio + 1) + (k % chunk_ratio)
        state = 7 if k in partial else bat_state
        bat[index * 8:index * 8 + 8] = struct.pack('<Q', position | state)
        body[position] = block
        position += (block_size + 0xFFFFF) & ~0xFFFFF
    out = bytearray(0x50000 if (compact and not region_ok[0]) or not compact else 0x40000)
    out[0:8] = b'vhdxfile'
    out[8:8 + 20] = 'rustfinery'.encode('utf-16le')
    if compact:
        out[0x1BE:0x200] = xtvhd_mbr([(0x01, 0x11000 // 512, len(volume) // 512)])[0x1BE:0x200]
        out[0x11000:0x11000 + len(volume)] = volume
    if headers is None:
        headers = [(1, True), (2, True)]
    for index, (sequence, valid) in enumerate(headers):
        if sequence is None:
            continue
        h = bytearray(4096)
        h[0:4] = b'head'
        h[8:16] = struct.pack('<Q', sequence)
        h[16:32] = bytes(range(16))
        h[32:48] = bytes(range(16, 32))
        if log:
            h[48:64] = bytes(range(32, 48))
        h[66:68] = struct.pack('<H', 1)
        h[68:72] = struct.pack('<I', 1 << 20 if log else 0)
        h[72:80] = struct.pack('<Q', 1 << 20)
        crc = xtvhd_crc32c(h)
        h[4:8] = struct.pack('<I', crc if valid else crc ^ 1)
        base = (1 + index) << 16
        out[base:base + 4096] = h
    regions = [(xtvhd_GUID_BAT, bat_at, len(bat)), (xtvhd_GUID_META, meta_at, 0x1000)]
    if missing_region is not None:
        regions = [r for r in regions if r[0] != missing_region]
    for index, ok in enumerate(region_ok):
        if compact and index == 1 and region_ok[0]:
            break
        r = bytearray(1 << 16)
        r[0:4] = b'regi'
        r[8:12] = struct.pack('<I', len(regions))
        for k, (guid, offset, length) in enumerate(regions):
            start = 16 + 32 * k
            r[start:start + 16] = guid
            r[start + 16:start + 24] = struct.pack('<Q', offset)
            r[start + 24:start + 28] = struct.pack('<I', length)
            r[start + 28:start + 32] = struct.pack('<I', 1)
        crc = xtvhd_crc32c(r)
        r[4:8] = struct.pack('<I', crc if ok else crc ^ 1)
        base = (3 + index) << 16
        out[base:base + len(r)] = r
    items = [
        (xtvhd_GUID_FP, struct.pack('<II', block_size, flags)),
        (xtvhd_GUID_VDS, struct.pack('<Q', size)),
        (xtvhd_GUID_LSS, struct.pack('<I', sector)),
    ]
    items = [i for i in items if i[0] not in omit_meta]
    m = bytearray(0x200)
    m[0:8] = meta_magic
    m[10:12] = struct.pack('<H', len(items))
    for k, (guid, value) in enumerate(items):
        start = 32 + 32 * k
        m[start:start + 16] = guid
        m[start + 16:start + 20] = struct.pack('<I', 0x100 + 8 * k)
        m[start + 20:start + 24] = struct.pack('<I', len(value))
        m[0x100 + 8 * k:0x100 + 8 * k + len(value)] = value
    out[meta_at:meta_at + len(m)] = m
    assert len(bat) <= 0x8000 or not compact
    out[bat_at:bat_at + len(bat)] = bat
    for offset, block in body.items():
        if len(out) < offset:
            out += bytes(offset - len(out))
        out[offset:offset + len(block)] = block
    if not compact:
        end = len(out)
        while end > bat_at + len(bat) and out[end - 1] == 0:
            end -= 1
        del out[end:]
    return bytes(out)


def xtvhd_mbr(entries, signature=0xAA55):
    """
    entries: list of (type, start_lba, count)
    """
    m = bytearray(512)
    for k, (kind, start, count) in enumerate(entries):
        e = 0x1BE + 16 * k
        m[e + 4] = kind
        m[e + 8:e + 12] = struct.pack('<I', start)
        m[e + 12:e + 16] = struct.pack('<I', count)
    m[0x1FE:0x200] = struct.pack('<H', signature)
    return bytes(m)


def xtvhd_gpt(parts, entry_count=128, entry_size=128, signature=b'EFI PART', entry_lba=2):
    """
    parts: list of (index, name or raw bytes, first_lba, last_lba, type_guid)
    Returns the bytes from LBA 1 on (header and table).
    """
    table = bytearray(entry_count * entry_size)
    for index, name, first, last, guid in parts:
        e = index * entry_size
        table[e:e + 16] = guid
        table[e + 16:e + 32] = bytes(range(index, index + 16))
        table[e + 32:e + 40] = struct.pack('<Q', first)
        table[e + 40:e + 48] = struct.pack('<Q', last)
        raw = name if isinstance(name, bytes) else name.encode('utf-16le')
        table[e + 56:e + 56 + min(72, len(raw), entry_size - 56)] = raw[:min(72, entry_size - 56)]
    h = bytearray(512)
    h[0:8] = signature
    h[8:12] = struct.pack('<I', 0x10000)
    h[12:16] = struct.pack('<I', 92)
    h[0x18:0x20] = struct.pack('<Q', 1)
    h[0x48:0x50] = struct.pack('<Q', entry_lba)
    h[0x50:0x54] = struct.pack('<I', entry_count)
    h[0x54:0x58] = struct.pack('<I', entry_size)
    h[0x58:0x5C] = struct.pack('<I', zlib.crc32(table))
    h[0x10:0x14] = struct.pack('<I', zlib.crc32(h[:92]))
    return bytes(h), bytes(table)


xtvhd_GUID_BASIC = bytes.fromhex('a2a0d0ebe5b9334487c068b6b72699c7')


def xtvhd_dosdate(y, mo, d):
    return ((y - 1980) << 9) | (mo << 5) | d


def xtvhd_dostime(h, mi, s):
    return (h << 11) | (mi << 5) | (s // 2)


def xtvhd_short_checksum(raw11):
    c = 0
    for b in raw11:
        c = (((c >> 1) | ((c & 1) << 7)) + b) & 0xFF
    return c


def xtvhd_dirent(raw11, attr, cluster, size, flags=0, cdate=None, mdate=None, adate=None, centis=0):
    e = bytearray(32)
    e[0:11] = raw11
    e[11] = attr
    e[12] = flags
    e[13] = centis
    if cdate is None:
        cdate = (xtvhd_dostime(10, 20, 30), xtvhd_dosdate(2019, 5, 6))
    if mdate is None:
        mdate = (xtvhd_dostime(11, 22, 34), xtvhd_dosdate(2020, 7, 8))
    if adate is None:
        adate = xtvhd_dosdate(2021, 9, 10)
    e[14:16] = struct.pack('<H', cdate[0])
    e[16:18] = struct.pack('<H', cdate[1])
    e[18:20] = struct.pack('<H', adate)
    e[20:22] = struct.pack('<H', cluster >> 16)
    e[22:24] = struct.pack('<H', mdate[0])
    e[24:26] = struct.pack('<H', mdate[1])
    e[26:28] = struct.pack('<H', cluster & 0xFFFF)
    e[28:32] = struct.pack('<I', size)
    return bytes(e)


def xtvhd_lfn(name, raw11, last_flag=True, checksum=None, drop=()):
    """
    The LFN entries for a name, in the order in which they precede the short entry.
    """
    units = name.encode('utf-16le')
    units = [units[k:k + 2] for k in range(0, len(units), 2)]
    if len(units) % 13:
        units.append(b'\0\0')
    while len(units) % 13:
        units.append(b'\xff\xff')
    count = len(units) // 13
    if checksum is None:
        checksum = xtvhd_short_checksum(raw11)
    out = []
    for k in range(count, 0, -1):
        if k in drop:
            continue
        part = units[(k - 1) * 13:k * 13]
        e = bytearray(32)
        e[0] = k | (0x40 if k == count and last_flag else 0)
        e[1:11] = b''.join(part[0:5])
        e[11] = 0x0F
        e[13] = checksum
        e[14:26] = b''.join(part[5:11])
        e[28:32] = b''.join(part[11:13])
        out.append(bytes(e))
    return out


def xtvhd_short(name):
    base, _, ext = name.partition('.')
    return base.encode('latin1').ljust(8, b' ')[:8] + ext.encode('latin1').ljust(3, b' ')[:3]


class xtvhd_Fat:
    """
    A FAT volume. Clusters are handed out in order; `frag` leaves a gap after every cluster of
    the next file so that its chain is fragmented.
    """
    def __init__(self, bits, total_sectors, bps=512, spc=1, reserved=None, nfats=2, root_entries=None, fat_size=None,
                 label=b'RUSTFINERY '):
        self.bits = bits
        self.bps = bps
        self.spc = spc
        self.reserved = reserved if reserved is not None else (32 if bits == 32 else 1)
        self.nfats = nfats
        self.root_entries = 0 if bits == 32 else (root_entries if root_entries is not None else 64)
        self.total = total_sectors
        root_sectors = (self.root_entries * 32 + bps - 1) // bps
        if fat_size is None:
            clusters = total_sectors // spc
            fat_size = (clusters * bits // 8 + 2 * bits + bps - 1) // bps
        self.fat_size = fat_size
        self.root_sector = self.reserved + nfats * fat_size
        self.data_sector = self.root_sector + root_sectors
        self.clusters = (total_sectors - self.data_sector) // spc
        self.fat = {0: 0x0FFFFFF8 & self.mask(), 1: self.mask()}
        self.next = 3 if bits == 32 else 2
        self.disk = xtvhd_Disk(total_sectors * bps)
        self.root = []
        self.label = label
        self.root_cluster = 2

    def mask(self):
        return (1 << self.bits) - 1 if self.bits != 32 else 0x0FFFFFFF

    @property
    def cs(self):
        return self.bps * self.spc

    def alloc(self, count, frag=False, link=True):
        chain = []
        for _ in range(max(count, 1)):
            chain.append(self.next)
            self.next += 2 if frag else 1
        if link:
            for a, b in zip(chain, chain[1:]):
                self.fat[a] = b
            self.fat[chain[-1]] = self.mask() if self.bits != 32 else 0x0FFFFFFF
        return chain

    def offset(self, cluster):
        return (self.data_sector + (cluster - 2) * self.spc) * self.bps

    def write_chain(self, chain, data):
        for k, c in enumerate(chain):
            piece = data[k * self.cs:(k + 1) * self.cs]
            if piece:
                self.disk.put(self.offset(c), piece)

    def file(self, data, frag=False):
        if not data:
            return 0
        chain = self.alloc((len(data) + self.cs - 1) // self.cs, frag)
        self.write_chain(chain, data)
        return chain[0]

    def directory(self, records, cluster=None, parent=0, dots=True, frag=False):
        """
        Writes a directory from a list of 32-byte records and returns its first cluster.
        """
        size = (len(records) + 2) * 32
        count = (size + self.cs - 1) // self.cs
        if cluster is None:
            chain = self.alloc(count, frag)
        else:
            chain = [cluster]
        first = chain[0]
        body = b''
        if dots:
            body += xtvhd_dirent(b'.          ', 0x10, first, 0)
            body += xtvhd_dirent(b'..         ', 0x10, parent, 0)
        body += b''.join(records)
        self.write_chain(chain, body)
        return first

    def image(self, boot_patch=None, root_records=None):
        bs = bytearray(512)
        bs[0:3] = b'\xEB\x3C\x90'
        bs[3:11] = b'MSDOS5.0'
        bs[11:13] = struct.pack('<H', self.bps)
        bs[13] = self.spc
        bs[14:16] = struct.pack('<H', self.reserved)
        bs[16] = self.nfats
        bs[17:19] = struct.pack('<H', self.root_entries)
        if self.total < 0x10000 and self.bits != 32:
            bs[19:21] = struct.pack('<H', self.total)
        else:
            bs[32:36] = struct.pack('<I', self.total)
        bs[21] = 0xF8
        if self.bits == 32:
            bs[36:40] = struct.pack('<I', self.fat_size)
            bs[44:48] = struct.pack('<I', self.root_cluster)
            bs[0x52:0x5A] = b'FAT32   '
        else:
            bs[22:24] = struct.pack('<H', self.fat_size)
            bs[0x36:0x3E] = (b'FAT12   ' if self.bits == 12 else b'FAT16   ')
        bs[0x1FE:0x200] = b'\x55\xAA'
        if boot_patch:
            for o, v in boot_patch.items():
                bs[o:o + len(v)] = v
        self.disk.put(0, bytes(bs))
        records = list(self.root if root_records is None else root_records)
        if self.label:
            records.insert(0, xtvhd_dirent(self.label, 0x08, 0, 0))
        body = b''.join(records)
        if self.bits == 32:
            chain = [self.root_cluster]
            if len(body) > self.cs:
                chain += self.alloc((len(body) - 1) // self.cs, link=False)
            for a, b in zip(chain, chain[1:]):
                self.fat[a] = b
            self.fat[chain[-1]] = 0x0FFFFFFF
            self.write_chain(chain, body)
        else:
            assert len(body) <= self.root_entries * 32, (len(body), self.root_entries)
            if body:
                self.disk.put(self.root_sector * self.bps, body)
        fat = bytearray(self.fat_size * self.bps)
        for c, v in self.fat.items():
            if self.bits == 12:
                o = c * 3 // 2
                if o + 2 > len(fat):
                    continue
                pair = int.from_bytes(fat[o:o + 2], 'little')
                if c & 1:
                    pair = (pair & 0x000F) | ((v & 0xFFF) << 4)
                else:
                    pair = (pair & 0xF000) | (v & 0xFFF)
                fat[o:o + 2] = pair.to_bytes(2, 'little')
            else:
                w = self.bits // 8
                if c * w + w <= len(fat):
                    fat[c * w:c * w + w] = (v & ((1 << self.bits) - 1)).to_bytes(w, 'little')
        fat = bytes(fat)
        for k in range(self.nfats):
            base = (self.reserved + k * self.fat_size) * self.bps
            for o in range(0, len(fat), 4096):
                piece = fat[o:o + 4096]
                if any(piece):
                    self.disk.put(base + o, piece)
        return self.disk


def xtvhd_named(fat, name, attr, cluster, size, raw11=None, lower=0, **kw):
    """
    The records for a file with a long name, or only a short name if the name fits.
    """
    if raw11 is None:
        raw11 = xtvhd_short(name.upper()[:12]) if '.' in name else xtvhd_short(name.upper()[:8])
    records = []
    simple = name.upper() == name and len(name.partition('.')[0]) <= 8 and len(name.partition('.')[2]) <= 3
    if not simple and not lower:
        records.extend(xtvhd_lfn(name, raw11))
    records.append(xtvhd_dirent(raw11, attr, cluster, size, flags=lower, **kw))
    return records


xtvhd_TEXT = b'The quick brown fox jumps over the lazy dog.\n'


def xtvhd_fat_tree(bits, total, spc=1, bps=512, frag=False, deleted=True, extras=True):
    """
    A FAT volume with a small tree: files with short and long names, a subdirectory with a
    nested directory, a fragmented file, an empty file and deleted entries.
    """
    f = xtvhd_Fat(bits, total, bps=bps, spc=spc)
    big = bytes((k * 7 + 3) & 0xFF for k in range(3 * f.cs + 100))
    root = []
    root += xtvhd_named(f, 'README.TXT', 0x20, f.file(xtvhd_TEXT), len(xtvhd_TEXT))
    root += xtvhd_named(f, 'A long file name.txt', 0x21, f.file(b'long name\n'), 10, raw11=b'ALONGF~1TXT')
    root += xtvhd_named(f, 'fragmented.bin', 0x20, f.file(big, frag=True), len(big), raw11=b'FRAGME~1BIN')
    root += xtvhd_named(f, 'EMPTY.DAT', 0x20, 0, 0)
    root += xtvhd_named(f, 'lower.txt', 0x20, f.file(b'lower case flags\n'), 17, raw11=b'LOWER   TXT', lower=0x18)
    root += xtvhd_named(f, 'MIXED.txt', 0x20, f.file(b'ext lower\n'), 10, raw11=b'MIXED   TXT', lower=0x10)
    root += xtvhd_named(f, 'ümläut 中文.txt', 0x20, f.file(b'unicode\n'), 8, raw11=b'UMLAUT~1TXT')
    root += [xtvhd_dirent(b'\x05SIGMA  TXT', 0x20, f.file(b'starts with e5\n'), 15)]
    if deleted:
        gone = f.file(b'deleted file content\n')
        root += [xtvhd_dirent(b'\xe5ELETED TXT', 0x20, gone, 21)]
        root += xtvhd_lfn('deleted long name.txt', b'\xe5ELETE~1TXT')[:1]
        root += [xtvhd_dirent(b'\xe5ELETE~1TXT', 0x20, gone, 21)]
        root += [xtvhd_dirent(b'\xe5ELDIR     ', 0x10, gone, 0)]
        root += [xtvhd_dirent(b'\xe5           ', 0x20, gone, 3)]
    sub = f.alloc(1)[0]
    inner = f.alloc(1)[0]
    f.directory(xtvhd_named(f, 'Deeper File.md', 0x20, f.file(b'# deep\n'), 7, raw11=b'DEEPER~1MD '), cluster=inner, parent=sub)
    records = []
    records += xtvhd_named(f, 'NESTED', 0x10, inner, 0)
    records += xtvhd_named(f, 'IN_SUB.TXT', 0x20, f.file(b'in a subdirectory\n'), 18)
    if extras:
        records += xtvhd_lfn('orphan long name', b'ORPHAN  TXT')[:1]
        records += [xtvhd_dirent(b'VOLUME  LBL', 0x08, 0, 0)]
        records += [xtvhd_dirent(b'ORPHAN  TXT', 0x20, f.file(b'orphan\n'), 7)]
        records += xtvhd_lfn('wrong checksum.txt', b'WRONGC~1TXT', checksum=0x12)
        records += [xtvhd_dirent(b'WRONGC~1TXT', 0x20, f.file(b'checksum\n'), 9)]
        records += xtvhd_lfn('a name with a missing part in the middle.txt', b'MISSIN~1TXT', drop=(2,))
        records += [xtvhd_dirent(b'MISSIN~1TXT', 0x20, f.file(b'missing\n'), 8)]
        records += [xtvhd_dirent(b'BADDATE TXT', 0x20, f.file(b'dates\n'), 6, cdate=(0xFFFF, 0xFFFF),
                                 mdate=(0, 0), adate=xtvhd_dosdate(2000, 13, 40), centis=199)]
        records += [xtvhd_dirent(b'CENTIS  TXT', 0x20, f.file(b'centis\n'), 7, centis=150)]
        records += [xtvhd_dirent(b'SIZEBIG TXT', 0x20, f.file(b'short\n'), 100000)]
        records += [xtvhd_dirent(b'BADCLUS TXT', 0x20, 1, 10)]
        records += [xtvhd_dirent(b'FARCLUS TXT', 0x20, 0x0FFFFF0, 10)]
        records += [xtvhd_dirent(b'SELFDIR    ', 0x10, sub, 0)]
    f.directory(records, cluster=sub, parent=0)
    root += xtvhd_named(f, 'SUBDIR', 0x10, sub, 0)
    f.root = root
    return f


def xtvhd_fat_simple(bits, total, spc=1, bps=512, **kw):
    f = xtvhd_Fat(bits, total, bps=bps, spc=spc, **kw)
    f.root = xtvhd_named(f, 'HELLO.TXT', 0x20, f.file(xtvhd_TEXT), len(xtvhd_TEXT))
    return f


def xtvhd_ft(y, mo=1, d=1, h=0, mi=0, s=0, us=0):
    """
    A FILETIME for a UTC date, computed without the datetime module's local time zone.
    """
    days = 0
    for year in range(1601, y):
        days += 366 if (year % 4 == 0 and year % 100 != 0) or year % 400 == 0 else 365
    months = [31, 29 if (y % 4 == 0 and y % 100 != 0) or y % 400 == 0 else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    days += sum(months[:mo - 1]) + d - 1
    return ((days * 86400 + h * 3600 + mi * 60 + s) * 1000000 + us) * 10


def xtvhd_lznt1(data):
    """
    A simple LZNT1 compressor (greedy, chunks of 4096 bytes).
    """
    out = bytearray()
    for start in range(0, len(data), 4096):
        chunk = data[start:start + 4096]
        body = bytearray()
        pos = 0
        while pos < len(chunk):
            flags = 0
            group = bytearray()
            for bit in range(8):
                if pos >= len(chunk):
                    break
                best_len = 0
                best_dist = 0
                if pos > 0:
                    db = 4
                    while ((pos - 1) >> db) != 0:
                        db += 1
                    max_len = (0xFFFF >> db) + 3
                    max_dist = 1 << (16 - db)
                    for dist in range(1, min(pos, max_dist) + 1):
                        n = 0
                        while n < max_len and pos + n < len(chunk) and chunk[pos + n - dist] == chunk[pos + n]:
                            n += 1
                        if n > best_len:
                            best_len, best_dist = n, dist
                if best_len >= 3:
                    db = 4
                    while ((pos - 1) >> db) != 0:
                        db += 1
                    token = ((best_dist - 1) << (16 - db)) | (best_len - 3)
                    group += struct.pack('<H', token)
                    flags |= 1 << bit
                    pos += best_len
                else:
                    group.append(chunk[pos])
                    pos += 1
            body.append(flags)
            body += group
        if len(body) < len(chunk):
            out += struct.pack('<H', 0xB000 | (len(body) - 1)) + body
        else:
            out += struct.pack('<H', 0x3000 | (len(chunk) - 1)) + chunk
    return bytes(out)


def xtvhd_runs(runs):
    """
    A runlist from (lcn or None, length) pairs with absolute cluster numbers.
    """
    out = bytearray()
    prev = 0
    for lcn, length in runs:
        lb = length.to_bytes((length.bit_length() + 8) // 8, 'little')
        if lcn is None:
            out.append(len(lb))
            out += lb
            continue
        delta = lcn - prev
        n = 1
        while not -(1 << (8 * n - 1)) <= delta < (1 << (8 * n - 1)):
            n += 1
        db = delta.to_bytes(n, 'little', signed=True)
        out.append((len(db) << 4) | len(lb))
        out += lb + db
        prev = lcn
    out.append(0)
    return bytes(out)


def xtvhd_attr_resident(kind, value, name=''):
    n = name.encode('utf-16le')
    header = 0x18
    name_off = header
    value_off = (header + len(n) + 7) & ~7
    length = (value_off + len(value) + 7) & ~7
    a = bytearray(length)
    a[0:4] = struct.pack('<I', kind)
    a[4:8] = struct.pack('<I', length)
    a[8] = 0
    a[9] = len(name)
    a[10:12] = struct.pack('<H', name_off)
    a[16:20] = struct.pack('<I', len(value))
    a[20:22] = struct.pack('<H', value_off)
    a[name_off:name_off + len(n)] = n
    a[value_off:value_off + len(value)] = value
    return bytes(a)


def xtvhd_attr_nonresident(kind, runlist, real, allocated=None, initialized=None, low=0, high=0, cu=0, name=''):
    n = name.encode('utf-16le')
    header = 0x40
    name_off = header
    runs_off = (header + len(n) + 7) & ~7
    length = (runs_off + len(runlist) + 7) & ~7
    a = bytearray(length)
    a[0:4] = struct.pack('<I', kind)
    a[4:8] = struct.pack('<I', length)
    a[8] = 1
    a[9] = len(name)
    a[10:12] = struct.pack('<H', name_off)
    a[0x10:0x18] = struct.pack('<Q', low)
    a[0x18:0x20] = struct.pack('<Q', high)
    a[0x20:0x22] = struct.pack('<H', runs_off)
    a[0x22] = cu
    a[0x28:0x30] = struct.pack('<Q', real if allocated is None else allocated)
    a[0x30:0x38] = struct.pack('<Q', real)
    a[0x38:0x40] = struct.pack('<Q', real if initialized is None else initialized)
    a[name_off:name_off + len(n)] = n
    a[runs_off:runs_off + len(runlist)] = runlist
    return bytes(a)


def xtvhd_si(created, modified, changed, accessed, attributes=0x20, short=False):
    v = struct.pack('<QQQQI', created, modified, changed, accessed, attributes)
    v = v + bytes(48 - len(v))
    return xtvhd_attr_resident(0x10, v[:16] if short else v)


def xtvhd_fn(parent, name, kind=1, times=None, attrib=0x20):
    if times is None:
        times = (xtvhd_ft(2018, 1, 2, 3, 4, 5),) * 4
    n = name.encode('utf-16le')
    v = struct.pack('<Q', parent | (1 << 48)) + struct.pack('<QQQQ', *times) + struct.pack('<QQII', 0, 0, attrib, 0)
    v += bytes([len(name), kind]) + n
    return xtvhd_attr_resident(0x30, v)


def xtvhd_record(attrs, size=1024, flags=1, usa=True, broken_fixup=False, magic=b'FILE', in_use_bytes=None,
                 attr_offset=0x38, sector=512):
    r = bytearray(size)
    r[0:4] = magic
    count = size // sector + 1
    r[4:6] = struct.pack('<H', 0x30)
    r[6:8] = struct.pack('<H', count if usa else 0)
    r[0x10:0x12] = struct.pack('<H', 1)
    r[0x12:0x14] = struct.pack('<H', 1)
    r[0x14:0x16] = struct.pack('<H', attr_offset)
    r[0x16:0x18] = struct.pack('<H', flags)
    body = b''.join(attrs) + struct.pack('<I', 0xFFFFFFFF) + bytes(4)
    r[attr_offset:attr_offset + len(body)] = body
    r[0x18:0x1C] = struct.pack('<I', attr_offset + len(body) if in_use_bytes is None else in_use_bytes)
    r[0x1C:0x20] = struct.pack('<I', size)
    usn = b'\x07\x00'
    r[0x30:0x32] = usn
    for k in range(1, count):
        tail = k * sector - 2
        r[0x30 + 2 * k:0x32 + 2 * k] = r[tail:tail + 2]
        r[tail:tail + 2] = usn if not (broken_fixup and k == count - 1) else b'\x08\x00'
    return bytes(r)


class xtvhd_Ntfs:
    """
    An NTFS volume: boot sector, an MFT at cluster `mft_cluster`, and data clusters that are
    handed out from `next`.
    """
    def __init__(self, clusters=256, spc=1, bps=512, record_size=1024, mft_cluster=16, mft_records=40,
                 record_descriptor=None):
        self.bps = bps
        self.spc = spc
        self.cs = bps * spc
        self.clusters = clusters
        self.record_size = record_size
        self.mft_cluster = mft_cluster
        self.mft_records = mft_records
        self.records = {}
        self.disk = xtvhd_Disk(clusters * self.cs)
        mft_clusters = (mft_records * record_size + self.cs - 1) // self.cs
        self.next = mft_cluster + mft_clusters
        if record_descriptor is None:
            if record_size >= self.cs:
                record_descriptor = (0x100 - (record_size.bit_length() - 1)) & 0xFF
            else:
                record_descriptor = record_size // self.cs
        self.record_descriptor = record_descriptor

    def alloc(self, count):
        lcn = self.next
        self.next += count
        return lcn

    def data(self, payload):
        """
        Stores data in fresh clusters; returns the runlist.
        """
        count = max(1, (len(payload) + self.cs - 1) // self.cs)
        lcn = self.alloc(count)
        self.disk.put(lcn * self.cs, payload)
        return [(lcn, count)]

    def put(self, index, attrs, **kw):
        self.records[index] = xtvhd_record(attrs, self.record_size, sector=self.bps, **kw)

    def image(self, boot_patch=None, mft_attr=None, mft_record=None):
        b = bytearray(512)
        b[0:3] = b'\xEB\x52\x90'
        b[3:11] = b'NTFS    '
        b[11:13] = struct.pack('<H', self.bps)
        b[13] = self.spc
        b[0x15] = 0xF8
        b[0x28:0x30] = struct.pack('<Q', self.clusters * self.spc)
        b[0x30:0x38] = struct.pack('<Q', self.mft_cluster)
        b[0x38:0x40] = struct.pack('<Q', 2)
        b[0x40:0x44] = struct.pack('<I', self.record_descriptor)
        b[0x44] = 1
        b[0x1FE:0x200] = b'\x55\xAA'
        if boot_patch:
            for o, v in boot_patch.items():
                b[o:o + len(v)] = v
        self.disk.put(0, bytes(b))
        mft_size = self.mft_records * self.record_size
        mft_clusters = (mft_size + self.cs - 1) // self.cs
        if mft_record is None:
            if mft_attr is None:
                mft_attr = xtvhd_attr_nonresident(0x80, xtvhd_runs([(self.mft_cluster, mft_clusters)]), mft_size,
                                                  high=mft_clusters - 1)
            mft_record = xtvhd_record([
                xtvhd_si(0, 0, 0, 0, 6), xtvhd_fn(5, '$MFT', 3, attrib=6), mft_attr], self.record_size, sector=self.bps)
        self.records[0] = mft_record
        base = self.mft_cluster * self.cs
        for index, rec in self.records.items():
            if index < self.mft_records:
                self.disk.put(base + index * self.record_size, rec)
        return self.disk


xtvhd_T1 = (xtvhd_ft(2020, 1, 2, 3, 4, 5, 600000), xtvhd_ft(2020, 2, 3, 4, 5, 6), xtvhd_ft(2020, 3, 4, 5, 6, 7),
            xtvhd_ft(2020, 4, 5, 6, 7, 8, 123456))


xtvhd_T2 = (xtvhd_ft(1999, 12, 31, 23, 59, 59), xtvhd_ft(2001, 1, 1), xtvhd_ft(2002, 2, 2), xtvhd_ft(2003, 3, 3))


def xtvhd_ntfs_tree(record_size=1024, spc=1, bps=512, clusters=256, extras=True):
    v = xtvhd_Ntfs(clusters=clusters, spc=spc, bps=bps, record_size=record_size)
    si = xtvhd_si(*xtvhd_T1)
    cs = v.cs
    # root directory record (5) is a system record and is not listed
    v.put(5, [xtvhd_si(*xtvhd_T1, 0x16), xtvhd_fn(5, '.', 3, attrib=0x16)], flags=3)
    v.put(16, [si, xtvhd_fn(5, 'resident.txt', 1, xtvhd_T1), xtvhd_attr_resident(0x80, xtvhd_TEXT)])
    big = bytes((k * 13 + 1) & 0xFF for k in range(5 * cs + 77))
    v.put(17, [si, xtvhd_fn(5, 'NONRES~1.BIN', 2), xtvhd_fn(5, 'nonresident.bin', 1, xtvhd_T2),
               xtvhd_attr_nonresident(0x80, xtvhd_runs(v.data(big)), len(big), allocated=6 * cs, high=5)])
    v.put(18, [si, xtvhd_fn(5, 'Folder', 3, attrib=0x10)], flags=3)
    v.put(19, [si, xtvhd_fn(18, 'inner file.txt', 1), xtvhd_attr_resident(0x80, b'inside the folder\n')])
    v.put(20, [si, xtvhd_fn(18, 'Sub', 1)], flags=3)
    v.put(21, [si, xtvhd_fn(20, 'deep.dat', 0), xtvhd_attr_resident(0x80, b'deep\n'),
               xtvhd_attr_resident(0x80, b'alternate stream\n', name='ads')])
    # sparse and fragmented runs
    a = v.data(b'A' * cs)
    v.alloc(3)
    b = v.data(b'B' * cs)
    runs = [a[0], (None, 2), b[0]]
    v.put(22, [si, xtvhd_fn(5, 'sparse.bin', 1), xtvhd_attr_nonresident(0x80, xtvhd_runs(runs), 4 * cs, high=3)])
    # compressed (LZNT1) with a compression unit of 16 clusters
    plain = (b'compressible text ' * 400)[:16 * cs + 300]
    comp = xtvhd_lznt1(plain[:16 * cs])
    ccount = (len(comp) + cs - 1) // cs
    c1 = v.data(comp)
    raw2 = plain[16 * cs:]
    c2 = v.data(raw2.ljust(16 * cs, b'\0'))
    v.put(23, [si, xtvhd_fn(5, 'compressed.txt', 1),
               xtvhd_attr_nonresident(0x80, xtvhd_runs([(c1[0][0], ccount), (None, 16 - ccount), (c2[0][0], 16)]),
                                      len(plain), high=31, cu=4)])
    # initialized size smaller than the real size
    d = v.data(b'I' * (2 * cs))
    v.put(24, [si, xtvhd_fn(5, 'uninit.bin', 1),
               xtvhd_attr_nonresident(0x80, xtvhd_runs(d), 2 * cs, initialized=cs + 10, high=1)])
    # two data attributes split by VCN in one record
    e1 = v.data(b'1' * cs)
    e2 = v.data(b'2' * cs)
    v.put(25, [si, xtvhd_fn(5, 'split.bin', 1),
               xtvhd_attr_nonresident(0x80, xtvhd_runs([(e2[0][0], 1)]), 0, low=1, high=1),
               xtvhd_attr_nonresident(0x80, xtvhd_runs([(e1[0][0], 1)]), 2 * cs, high=0)])
    # deleted records
    v.put(26, [si, xtvhd_fn(5, 'deleted.txt', 1), xtvhd_attr_resident(0x80, b'deleted but recoverable\n')], flags=0)
    v.put(27, [si, xtvhd_fn(18, 'deleted in folder.txt', 1), xtvhd_attr_resident(0x80, b'gone\n')], flags=0)
    v.put(28, [si, xtvhd_fn(33, 'orphan deleted.txt', 1), xtvhd_attr_resident(0x80, b'orphan\n')], flags=0)
    v.put(29, [si, xtvhd_fn(3, 'system parent.txt', 1), xtvhd_attr_resident(0x80, b'sys\n')], flags=0)
    v.put(30, [si, xtvhd_fn(30, 'self parent.txt', 1), xtvhd_attr_resident(0x80, b'self\n')], flags=0)
    v.put(31, [si, xtvhd_fn(5, 'deleted dir', 1)], flags=2)
    if extras:
        v.put(32, [xtvhd_si(*xtvhd_T2, short=True), xtvhd_fn(5, 'short si.txt', 1), xtvhd_attr_resident(0x80, b'x')])
        v.put(33, [si, xtvhd_fn(34, 'cycle-a', 1)], flags=3)
        v.put(34, [si, xtvhd_fn(33, 'cycle-b', 1)], flags=3)
        v.put(35, [si, xtvhd_fn(40, 'missing parent.txt', 1), xtvhd_attr_resident(0x80, b'?')])
        v.put(36, [si, xtvhd_fn(7, 'system parent.txt', 1), xtvhd_attr_resident(0x80, b'sys')])
        v.put(37, [si, xtvhd_fn(5, 'NODATA', 1)])
        v.put(38, [si, xtvhd_fn(5, 'dos only', 2), xtvhd_fn(5, 'posix', 0), xtvhd_attr_resident(0x80, b'names')])
        v.put(39, [si, xtvhd_attr_resident(0x80, b'no name')])
        v.put(15, [si, xtvhd_fn(5, 'system record', 1), xtvhd_attr_resident(0x80, b'sys')])
    return v


def xtvhd_ntfs_simple(**kw):
    v = xtvhd_Ntfs(**kw)
    v.put(16, [xtvhd_si(*xtvhd_T1), xtvhd_fn(5, 'hello.txt', 1), xtvhd_attr_resident(0x80, xtvhd_TEXT)])
    return v


def xtvhd_mbr_disk(volumes, size=None, kinds=None):
    """
    A disk with an MBR and the given volumes (sparse disks) at 1 MiB alignment... or tightly.
    """
    position = 64
    entries = []
    placed = []
    for k, vol in enumerate(volumes):
        count = vol.size // 512
        entries.append(((kinds[k] if kinds else 0x0C), position, count))
        placed.append((position, vol))
        position += count
    disk = xtvhd_Disk(size if size is not None else position * 512)
    disk.put(0, xtvhd_mbr(entries))
    for start, vol in placed:
        disk.embed(start * 512, vol)
    return disk


def xtvhd_gpt_disk(volumes, names, entry_count=128, entry_size=128, extra=()):
    position = 64
    parts = []
    placed = []
    for k, (vol, name) in enumerate(zip(volumes, names)):
        count = vol.size // 512
        parts.append((k, name, position, position + count - 1, xtvhd_GUID_BASIC))
        placed.append((position, vol))
        position += count
    parts.extend(extra)
    disk = xtvhd_Disk((position + 34) * 512)
    disk.put(0, xtvhd_mbr([(0xEE, 1, position + 33)]))
    header, table = xtvhd_gpt(parts, entry_count, entry_size)
    disk.put(512, header)
    disk.put(1024, table)
    for start, vol in placed:
        disk.embed(start * 512, vol)
    return disk


def xtvhd_corpus():
    c = {}
    fat12 = xtvhd_fat_tree(12, 200).image()
    fat16 = xtvhd_fat_tree(16, 4200 + 40).image()
    fat32 = xtvhd_fat_tree(32, 66000 + 1200).image()
    ntfs = xtvhd_ntfs_tree().image()
    c['fat12-fixed.vhd'] = xtvhd_fixed(fat12)
    c['fat12-fixed-headercopy.vhd'] = xtvhd_fixed(fat12, header_copy=True)
    c['fat12-dynamic.vhd'] = xtvhd_dynamic(fat12, 4096)
    c['fat12-dynamic-512.vhd'] = xtvhd_dynamic(fat12, 512)
    c['fat12-dynamic-64k.vhd'] = xtvhd_dynamic(fat12, 65536)
    c['fat12-diff.vhd'] = xtvhd_dynamic(fat12, 4096, kind=4)
    c['fat16-dynamic.vhd'] = xtvhd_dynamic(fat16, 4096)
    c['fat32-dynamic.vhd'] = xtvhd_dynamic(fat32, 4096)
    c['fat32-vhdx.vhdx'] = xtvhd_vhdx(fat32, 1 << 20)
    c['ntfs-fixed.vhd'] = xtvhd_fixed(ntfs)
    c['ntfs-dynamic.vhd'] = xtvhd_dynamic(ntfs, 4096)
    c['ntfs-vhdx.vhdx'] = xtvhd_vhdx(ntfs, 1 << 20)
    c['ntfs-2k-clusters.vhd'] = xtvhd_dynamic(xtvhd_ntfs_tree(spc=4, clusters=256).image(), 4096)
    c['ntfs-4k-records.vhd'] = xtvhd_dynamic(xtvhd_ntfs_tree(record_size=4096, spc=8, clusters=128).image(), 4096)
    c['ntfs-512-records.vhd'] = xtvhd_dynamic(xtvhd_ntfs_tree(record_size=1024, spc=4, clusters=128).image(), 4096)
    c['fat12-2k-sectors.vhd'] = xtvhd_dynamic(xtvhd_fat_tree(12, 1024, bps=2048).image(), 4096)
    c['fat16-4spc.vhd'] = xtvhd_dynamic(xtvhd_fat_tree(16, 4 * 4200 + 200, spc=4).image(), 4096)
    # partition tables
    small_fat = xtvhd_fat_simple(12, 300).image()
    small_ntfs = xtvhd_ntfs_simple(clusters=128).image()
    tiny = xtvhd_fat_simple(12, 112).image()
    c['mbr-two.vhd'] = xtvhd_fixed(xtvhd_mbr_disk([small_fat, small_ntfs], kinds=[0x01, 0x07]))
    c['mbr-one.vhd'] = xtvhd_dynamic(xtvhd_mbr_disk([fat12]), 4096)
    c['mbr-raw.vhd'] = xtvhd_fixed(xtvhd_mbr_disk([small_fat, xtvhd_Disk(8192).put(0, b'not a file system' * 30)]))
    c['mbr-empty-part.vhd'] = xtvhd_dynamic(xtvhd_mbr_disk([small_fat, xtvhd_Disk(1 << 20)]), 4096)
    c['mbr-huge-part.vhd'] = xtvhd_dynamic(xtvhd_mbr_disk(
        [small_fat, xtvhd_Disk(1 << 22).put(0, b'raw data ' * 100).put(3 << 20, b'more raw data')]), 4096)
    c['gpt-two.vhd'] = xtvhd_dynamic(xtvhd_gpt_disk([small_fat, small_ntfs], ['Basic data', 'Windows ü']), 4096)
    c['gpt-same-names.vhd'] = xtvhd_dynamic(xtvhd_gpt_disk([small_fat, small_ntfs, small_fat], ['Data', 'Data', '']), 4096)
    c['gpt-name-clash.vhd'] = xtvhd_dynamic(xtvhd_gpt_disk([small_fat, small_ntfs, small_fat], ['partition2', '', 'x']), 4096)
    c['gpt-bad-name.vhd'] = xtvhd_dynamic(xtvhd_gpt_disk([small_fat, small_ntfs], [b'\x00\xd8x\x00', b'full name' * 8]), 4096)
    c['gpt-small-entries.vhd'] = xtvhd_dynamic(xtvhd_gpt_disk([small_fat], ['short'], entry_count=4, entry_size=64), 4096)
    c['gpt-reversed.vhd'] = xtvhd_dynamic(xtvhd_gpt_disk([small_fat], ['ok'], extra=[(5, 'rev', 100, 50, xtvhd_GUID_BASIC)]), 4096)
    c['gpt-one-raw.vhdx'] = xtvhd_vhdx(xtvhd_gpt_disk([xtvhd_Disk(4096).put(0, b'raw partition')], ['Raw']), 1 << 20)
    nogpt = xtvhd_Disk(1 << 16).put(0, xtvhd_mbr([(0xEE, 1, 100)])).put(512, b'NOT GPT!')
    c['gpt-missing.vhd'] = xtvhd_fixed(nogpt)
    c['mbr-bad-signature.vhd'] = xtvhd_fixed(xtvhd_Disk(1 << 15).put(0, xtvhd_mbr([(0x0C, 1, 10)], 0x55AA)))
    c['blank.vhd'] = xtvhd_dynamic(xtvhd_Disk(1 << 20), 4096)
    c['blank-fixed.vhd'] = xtvhd_fixed(xtvhd_Disk(4096))
    c['raw-fixed.vhd'] = xtvhd_fixed(xtvhd_Disk(4096).put(100, b'some raw bytes'))
    c['raw-dyn-big.vhd'] = xtvhd_dynamic(xtvhd_Disk(1 << 24).put(0, b'first').put(1 << 23, b'middle').put((1 << 24) - 5, b'last!'), 4096)
    # container variants
    c['dyn-bitmap.vhd'] = xtvhd_dynamic(small_fat, 4096, bitmap={0: b'\xA0', 1: b'\x00', 2: b'\xff'})
    c['dyn-keepzero.vhd'] = xtvhd_dynamic(small_fat, 4096, keep_zero=True)
    c['dyn-omit.vhd'] = xtvhd_dynamic(fat12, 4096, omit=(3,))
    c['dyn-badcookie.vhd'] = xtvhd_dynamic(small_fat, 4096, cookie=b'cxsparsX')
    c['dyn-blocksize-3000.vhd'] = xtvhd_dynamic(small_fat, 4096)
    c['dyn-few-entries.vhd'] = xtvhd_dynamic(fat12, 4096, max_entries=20)
    c['dyn-bat-beyond.vhd'] = xtvhd_dynamic(small_fat, 4096, extra_bat={5: 0x00FFFFFF})
    c['dyn-no-front-footer.vhd'] = xtvhd_dynamic(small_fat, 4096, front_footer=False)
    c['dyn-big-virtual.vhd'] = xtvhd_dynamic(small_fat, 1 << 16, size=1 << 28)
    vh = bytearray(c['fat12-fixed.vhd'])
    vh[-512 + 60:-512 + 64] = struct.pack('>I', 5)
    c['vhd-type5.vhd'] = bytes(vh)
    db = bytearray(c['dyn-blocksize-3000.vhd'])
    db[512 + 32:512 + 36] = struct.pack('>I', 3000)
    c['dyn-blocksize-3000.vhd'] = bytes(db)
    db[512 + 32:512 + 36] = struct.pack('>I', 256)
    c['dyn-blocksize-256.vhd'] = bytes(db)
    c['vhdx-headers-21.vhdx'] = xtvhd_vhdx(tiny, compact=True, headers=[(2, True), (1, True)])
    c['vhdx-header-invalid.vhdx'] = xtvhd_vhdx(tiny, compact=True, headers=[(1, True), (9, False)])
    c['vhdx-headers-invalid.vhdx'] = xtvhd_vhdx(tiny, compact=True, headers=[(3, False), (2, False)])
    c['vhdx-one-header.vhdx'] = xtvhd_vhdx(tiny, compact=True, headers=[(None, True), (5, True)])
    c['vhdx-no-header.vhdx'] = xtvhd_vhdx(tiny, compact=True, headers=[(None, True), (None, True)])
    c['vhdx-log.vhdx'] = xtvhd_vhdx(tiny, compact=True, log=True)
    c['vhdx-parent.vhdx'] = xtvhd_vhdx(tiny, compact=True, flags=2)
    c['vhdx-region1-bad.vhdx'] = xtvhd_vhdx(tiny, compact=True, region_ok=(False, True))
    c['vhdx-regions-bad.vhdx'] = xtvhd_vhdx(tiny, compact=True, region_ok=(False, False))
    c['vhdx-no-bat.vhdx'] = xtvhd_vhdx(tiny, compact=True, missing_region=xtvhd_GUID_BAT)
    c['vhdx-bad-meta.vhdx'] = xtvhd_vhdx(tiny, compact=True, meta_magic=b'metadatx')
    c['vhdx-no-size.vhdx'] = xtvhd_vhdx(tiny, compact=True, omit_meta=(xtvhd_GUID_VDS,))
    c['vhdx-no-lss.vhdx'] = xtvhd_vhdx(tiny, compact=True, omit_meta=(xtvhd_GUID_LSS,))
    c['vhdx-partial.vhdx'] = xtvhd_vhdx(tiny, compact=True, partial=(0,))
    c['vhdx-state-zero.vhdx'] = xtvhd_vhdx(tiny, compact=True, bat_state=3)
    c['vhdx-big-virtual.vhdx'] = xtvhd_vhdx(tiny, compact=True, size=1 << 32)
    c['vhdx-compact.vhdx'] = xtvhd_vhdx(tiny, compact=True)
    c['vhdx-compact-4k.vhdx'] = xtvhd_vhdx(tiny, compact=True, sector=4096)
    c['vhdx-compact-ntfs.vhdx'] = xtvhd_vhdx(xtvhd_ntfs_simple(clusters=100).image(), compact=True)
    # file system variants
    c['fat-bad-sector-size.vhd'] = xtvhd_dynamic(xtvhd_fat_simple(12, 300).image(boot_patch={11: struct.pack('<H', 4096)}), 512)
    c['fat-bps-1000.vhd'] = xtvhd_dynamic(xtvhd_fat_simple(12, 300).image(boot_patch={11: struct.pack('<H', 1000)}), 512)
    c['fat-no-fats.vhd'] = xtvhd_dynamic(xtvhd_fat_simple(12, 300).image(boot_patch={16: b'\0'}), 512)
    c['fat-data-beyond.vhd'] = xtvhd_dynamic(xtvhd_fat_simple(12, 300).image(boot_patch={19: struct.pack('<H', 3)}), 512)
    c['fat-total32.vhd'] = xtvhd_dynamic(xtvhd_fat_simple(12, 300).image(boot_patch={19: b'\0\0', 32: struct.pack('<I', 300)}), 512)
    f = xtvhd_fat_simple(12, 300)
    loop = f.alloc(2)
    f.fat[loop[1]] = loop[0]
    f.directory(xtvhd_named(f, 'LOOPED.TXT', 0x20, f.file(b'loop'), 4), cluster=loop[0], parent=0)
    f.root += xtvhd_named(f, 'LOOPDIR', 0x10, loop[0], 0) + xtvhd_named(f, 'ALIAS', 0x10, loop[0], 0)
    c['fat-dir-loop.vhd'] = xtvhd_dynamic(f.image(), 512)
    f = xtvhd_fat_simple(12, 300)
    chain = f.alloc(3)
    f.fat[chain[2]] = chain[0]
    f.write_chain(chain, b'C' * 1536)
    f.root += xtvhd_named(f, 'CYCLE.BIN', 0x20, chain[0], 5000)
    c['fat-file-loop.vhd'] = xtvhd_dynamic(f.image(), 512)
    f = xtvhd_fat_simple(12, 600)
    parent = 0
    first = None
    for k in range(40):
        cl = f.alloc(1)[0]
        if first is None:
            first = cl
        nxt = cl + 1
        name = 'D' * 200 + '%03d' % k
        f.directory(xtvhd_lfn(name, b'DDDDDD~1   ') + [xtvhd_dirent(b'DDDDDD~1   ', 0x10, nxt, 0)]
                    + xtvhd_named(f, 'F%d.TXT' % k, 0x20, 0, 0), cluster=cl, parent=parent)
        parent = cl
    f.root += xtvhd_named(f, 'LONGPATH', 0x10, first, 0)
    c['fat-long-path.vhd'] = xtvhd_dynamic(f.image(), 4096)
    c['fat12-nolabel.vhd'] = xtvhd_dynamic(xtvhd_fat_simple(12, 300, label=None).image(), 512)
    c['fat16-fixed-small.vhd'] = xtvhd_dynamic(xtvhd_fat_simple(16, 4200 + 40).image(), 512)
    c['fat32-small-cluster-root.vhd'] = xtvhd_dynamic(xtvhd_fat_simple(32, 66000 + 1200).image(), 4096)
    c['ntfs-bad-sig.vhd'] = xtvhd_fixed(xtvhd_ntfs_simple(clusters=160).image(boot_patch={3: b'NTFX    '}))
    c['ntfs-zero-spc.vhd'] = xtvhd_fixed(xtvhd_ntfs_simple(clusters=160).image(boot_patch={13: b'\0'}))
    c['ntfs-bad-mft.vhd'] = xtvhd_fixed(xtvhd_ntfs_simple(clusters=160).image(
        mft_record=xtvhd_record([xtvhd_si(0, 0, 0, 0)], magic=b'BAAD')))
    c['ntfs-mft-nodata.vhd'] = xtvhd_fixed(xtvhd_ntfs_simple(clusters=160).image(
        mft_record=xtvhd_record([xtvhd_si(0, 0, 0, 0)])))
    c['ntfs-mft-huge.vhd'] = xtvhd_fixed(xtvhd_ntfs_simple(clusters=160).image(
        mft_attr=xtvhd_attr_nonresident(0x80, xtvhd_runs([(16, 1 << 20)]), 1 << 30, high=(1 << 20) - 1)))
    c['ntfs-mft-resident.vhd'] = xtvhd_fixed(xtvhd_ntfs_simple(clusters=160, mft_records=2).image(
        mft_attr=xtvhd_attr_resident(0x80, b'\0' * 64)))
    v = xtvhd_ntfs_simple(clusters=160)
    v.put(17, [xtvhd_si(*xtvhd_T2), xtvhd_fn(5, 'broken fixup.txt', 1), xtvhd_attr_resident(0x80, b'x')], broken_fixup=True)
    v.put(18, [xtvhd_si(*xtvhd_T2), xtvhd_fn(5, 'no usa.txt', 1), xtvhd_attr_resident(0x80, b'x')], usa=False)
    v.put(19, [xtvhd_si(*xtvhd_T2), xtvhd_fn(5, 'short use.txt', 1), xtvhd_attr_resident(0x80, b'x')], in_use_bytes=0x60)
    v.put(20, [xtvhd_si(*xtvhd_T2), xtvhd_fn(5, 'bad attr.txt', 1), b'\x80\0\0\0\x0c\0\0\0' + bytes(16)])
    v.put(21, [xtvhd_si(*xtvhd_T2), xtvhd_fn(5, 'bad resident.txt', 1),
               b'\x80\0\0\0\x20\0\0\0\0\0\0\0\0\0\0\0\xff\0\0\0\x18\0\0\0' + bytes(8)])
    v.put(22, [xtvhd_si(*xtvhd_T2), xtvhd_fn(5, 'bad runs.txt', 1),
               xtvhd_attr_nonresident(0x80, b'\x31\x01\x00\x80\x00\x00', 512, high=0)])
    v.put(23, [xtvhd_si(*xtvhd_T2), xtvhd_fn(5, 'run zero.txt', 1),
               xtvhd_attr_nonresident(0x80, b'\x10\x05\x00', 512, high=0)])
    v.put(24, [xtvhd_si(*xtvhd_T2), xtvhd_fn(5, 'run cut.txt', 1),
               xtvhd_attr_nonresident(0x80, b'\x48\x01', 512, high=0)])
    v.put(25, [xtvhd_si(*xtvhd_T2), xtvhd_fn(5, 'short nonres.txt', 1), b'\x80\0\0\0\x20\0\0\0\x01' + bytes(23)])
    v.put(26, [xtvhd_si(*xtvhd_T2), b'\x30\0\0\0\x20\0\0\0\0\0\0\0\0\0\0\0\x08\0\0\0\x18\0\0\0' + bytes(8)])
    v.put(27, [xtvhd_si(*xtvhd_T2), xtvhd_fn(5, 'nameless', 1)[:0x18 + 0x42 - 2] + bytes(6)])
    v.put(28, [xtvhd_si(*xtvhd_T2), xtvhd_fn(5, 'x' * 30, 1)[:0x18 + 0x42 + 10].ljust(0x18 + 0x42 + 16, b'\0')])
    fnbad = bytearray(xtvhd_fn(5, 'abc', 1))
    fnbad[0x18 + 0x42:0x18 + 0x44] = b'\x00\xd8'
    v.put(29, [xtvhd_si(*xtvhd_T2), bytes(fnbad), xtvhd_attr_resident(0x80, b'surrogate')])
    v.put(30, [xtvhd_si(0xFFFFFFFFFFFFFFFF, 0, 1, 2), xtvhd_fn(5, 'odd times.txt', 1, (0, 0x7FFFFFFFFFFFFFFF, 5, 6)),
               xtvhd_attr_resident(0x80, b'times')])
    c['ntfs-odd-records.vhd'] = xtvhd_fixed(v.image())
    v = xtvhd_ntfs_simple(clusters=160)
    v.put(17, [xtvhd_si(*xtvhd_T2), xtvhd_fn(5, 'beyond.bin', 1),
               xtvhd_attr_nonresident(0x80, xtvhd_runs([(1000, 2)]), 1024, high=1)])
    v.put(18, [xtvhd_si(*xtvhd_T2), xtvhd_fn(5, 'compressed raw.bin', 1),
               xtvhd_attr_nonresident(0x80, xtvhd_runs([(120, 16)]), 16 * 512, high=15, cu=4)])
    v.put(19, [xtvhd_si(*xtvhd_T2), xtvhd_fn(5, 'compressed sparse.bin', 1),
               xtvhd_attr_nonresident(0x80, xtvhd_runs([(None, 16)]), 3000, high=15, cu=4)])
    stored = xtvhd_lznt1(b'abcabcabcabc' * 100 + bytes(range(256)))
    v.disk.put(140 * 512, stored + struct.pack('<H', 0x3003) + b'tail' + b'\0\0')
    v.put(20, [xtvhd_si(*xtvhd_T2), xtvhd_fn(5, 'compressed bad.bin', 1),
               xtvhd_attr_nonresident(0x80, xtvhd_runs([(140, 4), (None, 12)]), 8 * 512, high=15, cu=4)])
    c['ntfs-runs.vhd'] = xtvhd_fixed(v.image())
    c['ntfs-mft-descriptor-pos.vhd'] = xtvhd_fixed(xtvhd_ntfs_simple(clusters=160, spc=2, record_size=1024,
                                                                      record_descriptor=1).image())
    # truncations
    for name in ('fat12-fixed.vhd', 'ntfs-dynamic.vhd', 'vhdx-compact.vhdx', 'gpt-two.vhd'):
        data = c[name]
        for k, cut in enumerate((511, 512, 513, 1500, len(data) // 3, len(data) // 2, len(data) - 513, len(data) - 1)):
            c['cut%d-%s' % (k, name)] = data[:cut]
    return c


def xtvhd_questions(corpus):
    questions = []

    def ask(_name, *argv, **meta):
        q = {'unit': 'xtvhd', 'argv': list(argv), 'input': 'h:' + corpus[_name].hex()}
        if meta:
            q['meta'] = meta
        questions.append(q)
    for name, data in corpus.items():
        ask(name)
        if len(data) > 1_000_000 or name.startswith('cut'):
            continue
        ask(name, '-u', '-mm')
        if len(data) < 60_000:
            ask(name, '-v', '-l')
    for name in ('fat12-dynamic.vhd', 'fat32-dynamic.vhd', 'ntfs-dynamic.vhd', 'gpt-two.vhd',
                 'fat16-dynamic.vhd'):
        for argv in (['-u'], ['-m'], ['-mm'], ['-u', '-l'], ['-u', '-m'], ['-j', '-mm'], ['-j', '-u', '-mm'],
                     ['-d'], ['-D'], ['*.txt'], ['-r', '.*deep.*'], ['SUBDIR/*'], ['-x', '*.txt'], ['-l', '*/*'],
                     ['-j'], ['-j', '-l'], ['-ll'] if False else ['-L'], ['-vv']):
            ask(name, *argv)
    return questions


def xtvhd_main():
    corpus = xtvhd_corpus()
    folder = xtvhd_OUT / 'corpus'
    folder.mkdir(parents=True, exist_ok=True)
    for name, data in corpus.items():
        (folder / name).write_bytes(data)
    questions = xtvhd_questions(corpus)
    with open(xtvhd_OUT / 'q.jsonl', 'w', encoding='utf8', newline='\n') as stream:
        for q in questions:
            stream.write(json.dumps(q) + '\n')
    size = sum(len(q['input']) for q in questions)
    print('xtvhd: %d files, %d questions, %.1f MB input' % (len(corpus), len(questions), size / 1e6))


# =============================================================================================
# xtdmg
# =============================================================================================

xtdmg_OUT = Path('temp/arc2/xtdmg')


xtdmg_EPOCH = 2082844800


xtdmg_T = 1600000000 + xtdmg_EPOCH


def xtdmg_fork(size, extents, blocks=None):
    extents = list(extents)[:8] + [(0, 0)] * (8 - min(8, len(extents)))
    if blocks is None:
        blocks = sum(c for _, c in extents)
    return struct.pack('>QII', size, 0, blocks) + b''.join(struct.pack('>II', s, c) for s, c in extents)


def xtdmg_node(kind, records, node_size, flink=0, height=1):
    out = bytearray(struct.pack('>IIBBH', flink, 0, kind, height, len(records)) + b'\0\0')
    offsets = []
    for rec in records:
        offsets.append(len(out))
        out += rec
        if len(out) % 2:
            out += b'\0'
    offsets.append(len(out))
    assert len(out) + 2 * len(offsets) <= node_size, (len(out), len(offsets), node_size)
    out += bytes(node_size - len(out))
    for k, off in enumerate(offsets):
        pos = node_size - 2 * (k + 1)
        out[pos:pos + 2] = struct.pack('>H', off)
    return bytes(out)


def xtdmg_tree(leaf_records, node_size=512, chain=None):
    """
    A B-tree with a header node and leaf nodes; the leaves are filled in order. `chain` can
    replace the forward links of the leaves.
    """
    leaves = []
    current = []
    size = 14
    for rec in leaf_records:
        need = len(rec) + (len(rec) & 1) + 2
        if current and size + need + 2 > node_size:
            leaves.append(current)
            current = []
            size = 14
        current.append(rec)
        size += need
    if current:
        leaves.append(current)
    total = 1 + len(leaves)
    first = 1 if leaves else 0
    header = struct.pack('>HIIIIHHII', 1, first, len(leaf_records), first, len(leaves), node_size, 516, total, 0)
    header = header + bytes(106 - len(header))
    nodes = [xtdmg_node(1, [header, bytes(128), bytes(node_size - 256 - 14 - 8)], node_size, height=0)]
    for k, recs in enumerate(leaves):
        flink = k + 2 if k + 1 < len(leaves) else 0
        if chain is not None:
            flink = chain.get(k + 1, flink)
        nodes.append(xtdmg_node(0xFF, recs, node_size, flink=flink))
    return b''.join(nodes)


def xtdmg_name(text):
    data = text.encode('utf-16-be', 'surrogatepass')
    return struct.pack('>H', len(data) // 2) + data


def xtdmg_catkey(parent, name):
    body = struct.pack('>I', parent) + xtdmg_name(name)
    return struct.pack('>H', len(body)) + body


def xtdmg_folder(parent, name, fid, mtime=xtdmg_T):
    rec = struct.pack('>HHIIIIIII', 1, 0, 0, fid, max(0, mtime - 100), mtime, mtime, mtime, 0) + bytes(88 - 32)
    return xtdmg_catkey(parent, name) + rec


def xtdmg_file(parent, name, fid, data_fork=None, rsrc_fork=None, mtime=xtdmg_T, short=None):
    rec = bytearray(struct.pack('>HHIIIIIII', 2, 0, 0, fid, max(0, mtime - 100), mtime, mtime, mtime, 0))
    rec += bytes(0x58 - len(rec))
    rec += data_fork or xtdmg_fork(0, [])
    rec += rsrc_fork or xtdmg_fork(0, [])
    if short is not None:
        rec = rec[:short]
    return xtdmg_catkey(parent, name) + bytes(rec)


def xtdmg_thread(fid, kind, parent, name):
    return xtdmg_catkey(fid, '') + struct.pack('>HHI', kind, 0, parent) + xtdmg_name(name)


class xtdmg_Volume:
    """
    An HFS+ volume with blocks of `bs` bytes; file data is placed from block 16 on.
    """
    def __init__(self, bs=512, blocks=96, signature=b'H+', version=4, name='Rustfinery Volume'):
        self.bs = bs
        self.blocks = blocks
        self.signature = signature
        self.version = version
        self.next = 16
        self.data = {}
        self.catalog = []
        self.attributes = []
        self.overflow = []
        self.fid = 16
        self.catalog.append(xtdmg_folder(1, name, 2))
        self.catalog.append(xtdmg_thread(2, 3, 1, name))

    def alloc(self, data, gap=0):
        count = max(1, -(-len(data) // self.bs))
        start = self.next
        self.data[start] = data
        self.next += count + gap
        return start, count

    def add_file(self, parent, name, data, mtime=xtdmg_T, fragments=None, rsrc=None, size=None, fid=None):
        if fid is None:
            fid = self.fid
            self.fid += 1
        extents = []
        if fragments:
            piece = -(-len(data) // fragments)
            for k in range(fragments):
                part = data[k * piece:(k + 1) * piece]
                if part:
                    extents.append(self.alloc(part, gap=1))
        elif data:
            extents.append(self.alloc(data))
        fork = xtdmg_fork(len(data) if size is None else size, extents)
        if len(extents) > 8:
            start = sum(c for _, c in extents[:8])
            for k in range(8, len(extents), 8):
                key = struct.pack('>HBBII', 10, 0, 0, fid, start)
                self.overflow.append(key + b''.join(struct.pack('>II', s, c) for s, c in extents[k:k + 8]).ljust(64, b'\0'))
                start += sum(c for _, c in extents[k:k + 8])
        rfork = None
        if rsrc is not None:
            rs, rc = self.alloc(rsrc)
            rfork = xtdmg_fork(len(rsrc), [(rs, rc)])
        self.catalog.append(xtdmg_file(parent, name, fid, fork, rfork, mtime))
        self.catalog.append(xtdmg_thread(fid, 4, parent, name))
        return fid

    def add_folder(self, parent, name, mtime=xtdmg_T):
        fid = self.fid
        self.fid += 1
        self.catalog.append(xtdmg_folder(parent, name, fid, mtime))
        self.catalog.append(xtdmg_thread(fid, 3, parent, name))
        return fid

    def add_attribute(self, fid, name, value):
        n = name.encode('utf-16-be')
        key = struct.pack('>HIIH', 0, fid, 0, len(n) // 2) + n
        key = struct.pack('>H', len(key)) + key
        if len(key) % 2:
            key += b'\0'
        self.attributes.append(key + struct.pack('>I', 0x10) + bytes(8) + struct.pack('>I', len(value)) + value)

    def image(self, node_size=512, catalog_chain=None, header_patch=None, catalog_raw=None, sort=True):
        out = bytearray(self.bs * self.blocks)
        catalog = sorted(self.catalog, key=lambda r: r[2:6] + r[6:]) if sort else self.catalog
        cat = catalog_raw if catalog_raw is not None else xtdmg_tree(catalog, node_size, catalog_chain)
        cs, cc = self.alloc(cat)
        forks = {'extents': xtdmg_fork(0, []), 'attributes': xtdmg_fork(0, [])}
        if self.overflow:
            ov = xtdmg_tree(self.overflow, node_size)
            os_, oc = self.alloc(ov)
            forks['extents'] = xtdmg_fork(len(ov), [(os_, oc)])
        if self.attributes:
            at = xtdmg_tree(self.attributes, node_size)
            as_, ac = self.alloc(at)
            forks['attributes'] = xtdmg_fork(len(at), [(as_, ac)])
        assert self.next <= self.blocks, (self.next, self.blocks)
        for start, data in self.data.items():
            out[start * self.bs:start * self.bs + len(data)] = data
        h = bytearray(512)
        h[0:2] = self.signature
        h[2:4] = struct.pack('>H', self.version)
        h[0x20:0x30] = struct.pack('>IIII', 10, 3, self.bs, self.blocks)
        h[0x70:0x70 + 80] = xtdmg_fork(0, [])
        h[0xC0:0xC0 + 80] = forks['extents']
        h[0x110:0x110 + 80] = xtdmg_fork(len(cat), [(cs, cc)])
        h[0x160:0x160 + 80] = forks['attributes']
        h[0x1B0:0x1B0 + 80] = xtdmg_fork(0, [])
        if header_patch:
            for o, v in header_patch.items():
                h[o:o + len(v)] = v
        out[0x400:0x600] = h
        return bytes(out)


xtdmg_TEXT = b'The quick brown fox jumps over the lazy dog.\n'


def xtdmg_volume(variant=0, bs=512, blocks=96):
    v = xtdmg_Volume(bs=bs, blocks=blocks)
    v.add_file(2, 'readme.txt', xtdmg_TEXT)
    docs = v.add_folder(2, 'Documents')
    v.add_file(docs, 'notes.md', b'# notes\n' * (3 + variant))
    deep = v.add_folder(docs, 'Deep Folder')
    v.add_file(deep, 'ümläut 中文.txt', 'unicode name\n'.encode())
    v.add_file(2, 'empty', b'')
    v.add_file(2, 'big.bin', bytes((k * 7) & 0xFF for k in range(3 * bs + 17)))
    v.add_file(2, 'zero-time.txt', b'no time\n', mtime=0)
    v.add_file(2, 'old.txt', b'1904\n', mtime=1)
    v.add_file(2, 'slash/name', b'slash\n')
    return v


def xtdmg_lzfse_raw(data):
    return b'bvx-' + struct.pack('<I', len(data)) + data + b'bvx$'


def xtdmg_adc(data):
    """
    ADC with literal runs and back references at distance 1 for runs of a byte.
    """
    out = bytearray()
    i = 0
    lit = bytearray()

    def flush():
        while lit:
            part = lit[:128]
            out.append(0x80 | (len(part) - 1))
            out.extend(part)
            del lit[:128]
    while i < len(data):
        n = 0
        while i > 0 and i + n < len(data) and data[i + n] == data[i - 1] and n < 67:
            n += 1
        if n >= 4:
            flush()
            out.append(0x40 | (n - 4))
            out += struct.pack('>H', 1)
            i += n
        elif n >= 3 and i > 0:
            flush()
            out.append(((n - 3) << 2) | 0)
            out.append(1)
            i += n
        else:
            lit.append(data[i])
            i += 1
    flush()
    return bytes(out)


def xtdmg_mish(chunks, sectors, data_offset=0):
    t = b'mish' + struct.pack('>IQQQII', 1, 0, sectors, data_offset, 0, 0) + bytes(24)
    t += struct.pack('>II', 0, 0) + bytes(128) + struct.pack('>I', len(chunks))
    for kind, sector, count, offset, length in chunks:
        t += struct.pack('>IIQQQQ', kind, 0, sector, count, offset, length)
    return t


def xtdmg_koly(data_offset, data_length, xml_offset, xml_length, rsrc_offset=0, rsrc_length=0, sectors=0,
               version=4, header_size=512):
    k = b'koly' + struct.pack('>IIIQQQQQ', version, header_size, 1, 0, data_offset, data_length, rsrc_offset, rsrc_length)
    k += struct.pack('>II', 1, 1) + bytes(16) + struct.pack('>II', 0, 0) + bytes(128)
    k += struct.pack('>QQ', xml_offset, xml_length) + bytes(120) + struct.pack('>II', 0, 0) + bytes(128)
    k += struct.pack('>IQ', 1, sectors)
    return k.ljust(512, b'\0')


def xtdmg_chunks(partition, method, chunk_sectors=16):
    """
    Splits a partition into chunks of the given method; returns (data, chunk list).
    """
    data = bytearray()
    chunks = []
    n = len(partition) // 512
    for s in range(0, n, chunk_sectors):
        piece = partition[s * 512:(s + chunk_sectors) * 512]
        count = len(piece) // 512
        m = method(s) if callable(method) else method
        if m == 'zero' and not any(piece):
            chunks.append((0x00000000, s, count, len(data), 0))
            continue
        if m == 'ignore' and not any(piece):
            chunks.append((0x00000002, s, count, len(data), 0))
            continue
        if m in ('zero', 'ignore', 'raw'):
            enc, kind = piece, 0x00000001
        elif m == 'zlib':
            enc, kind = zlib.compress(piece), 0x80000005
        elif m == 'bz2':
            enc, kind = bz2.compress(piece), 0x80000006
        elif m == 'adc':
            enc, kind = xtdmg_adc(piece), 0x80000004
        elif m == 'lzfse':
            enc, kind = xtdmg_lzfse_raw(piece), 0x80000007
        elif m == 'xz':
            enc, kind = lzma.compress(piece), 0x80000008
        else:
            raise ValueError(m)
        chunks.append((kind, s, count, len(data), len(enc)))
        data += enc
    chunks.append((0x7FFFFFFE, n, 0, len(data), 0))
    chunks.append((0xFFFFFFFF, n, 0, len(data), 0))
    return bytes(data), chunks


def xtdmg_udif(partitions, plist_fmt=plistlib.FMT_XML, front=False, wrap=True, extra_plist=None, rsrc=False,
               raw_plist=None, id_values=None):
    """
    partitions: list of (name, partition bytes, method) or (name, mish bytes, None, data bytes).
    """
    data = bytearray()
    entries = []
    for k, part in enumerate(partitions):
        if len(part) == 4:
            name, mish, _, blob = part
            offset = len(data)
            data += blob
            mish = mish[:24] + struct.pack('>Q', offset) + mish[32:]
        else:
            name, partition, method = part
            enc, chunks = xtdmg_chunks(partition, method)
            offset = len(data)
            data += enc
            mish = xtdmg_mish(chunks, len(partition) // 512, offset)
        entry = {'Attributes': '0x0050', 'CFName': name, 'Data': mish, 'ID': str(k - 1), 'Name': name}
        if id_values is not None:
            if id_values[k] is None:
                del entry['ID']
            else:
                entry['ID'] = id_values[k]
        entries.append(entry)
    if rsrc:
        return xtdmg_rsrc_image(bytes(data), entries)
    pl = {'resource-fork': {'blkx': entries}} if wrap else {'blkx': entries}
    if extra_plist:
        pl.update(extra_plist)
    xml = raw_plist if raw_plist is not None else plistlib.dumps(pl, fmt=plist_fmt)
    head = 512 if front else 0
    xml_offset = head + len(data)
    koly = xtdmg_koly(head if front else 0, len(data), xml_offset, len(xml))
    if front:
        return koly + bytes(data) + xml
    return bytes(data) + xml + koly


def xtdmg_rsrc_image(data, entries):
    """
    A UDIF image whose block tables are in a classic resource fork.
    """
    blobs = bytearray()
    refs = []
    names = bytearray()
    for k, e in enumerate(entries):
        offset = len(blobs)
        blobs += struct.pack('>I', len(e['Data'])) + e['Data']
        name_offset = len(names)
        nm = e['Name'].encode('ascii', 'replace')
        names += bytes([len(nm)]) + nm
        refs.append(struct.pack('>HhB', k, name_offset if k % 2 == 0 else -1, 0) + offset.to_bytes(3, 'big') + bytes(4))
    type_list = struct.pack('>H', 0) + b'blkx' + struct.pack('>HH', len(entries) - 1, 10)
    map_body = bytearray(28) + type_list + b''.join(refs)
    name_list_offset = len(map_body)
    map_body += names
    map_body[24:26] = struct.pack('>H', 28)
    map_body[26:28] = struct.pack('>H', name_list_offset)
    data_section = 256
    fork = bytearray(data_section) + blobs
    map_offset = len(fork)
    fork += map_body
    fork[0:16] = struct.pack('>IIII', data_section, map_offset, len(blobs), len(map_body))
    rsrc_offset = len(data)
    koly = xtdmg_koly(0, len(data), 0, 0, rsrc_offset, len(fork))
    return data + bytes(fork) + koly


def xtdmg_apm(partitions):
    """
    An Apple partition map with the given (type, data) partitions.
    """
    count = len(partitions) + 1
    entries = []
    start = 1 + count
    blobs = []
    for kind, data in [('Apple_partition_map', b'')] + list(partitions):
        sectors = -(-len(data) // 512) if data else count
        entries.append((kind, start if data else 1, sectors))
        if data:
            blobs.append((start, data))
            start += sectors
    out = bytearray(512 * start)
    out[0:2] = b'ER'
    for k, (kind, s, n) in enumerate(entries):
        e = bytearray(512)
        e[0:2] = b'PM'
        e[4:16] = struct.pack('>III', count, s, n)
        e[16:16 + len(kind)] = kind.encode()
        e[48:48 + len(kind)] = kind.encode()
        out[512 * (k + 1):512 * (k + 2)] = e
    for s, data in blobs:
        out[512 * s:512 * s + len(data)] = data
    return bytes(out)


def xtdmg_corpus():
    c = {}
    vol = xtdmg_volume().image()
    c['hfs-bare.img'] = vol
    c['hfsx-bare.img'] = xtdmg_volume().image(header_patch={0: b'HX', 2: struct.pack('>H', 5)})
    for method in ('raw', 'zero', 'ignore', 'zlib', 'bz2', 'adc', 'lzfse'):
        c['udif-%s.dmg' % method] = xtdmg_udif([('disk image (Apple_HFS : 1)', vol, method)])
    c['udif-mixed.dmg'] = xtdmg_udif([('mixed', vol, lambda s: ['zlib', 'raw', 'bz2', 'adc', 'lzfse', 'zero'][(s // 16) % 6])])
    c['udif-xz.dmg'] = xtdmg_udif([('xz', vol, 'xz')])
    c['udif-front.dmg'] = xtdmg_udif([('front', vol, 'zlib')], front=True)
    c['udif-binary-plist.dmg'] = xtdmg_udif([('binary', vol, 'zlib')], plist_fmt=plistlib.FMT_BINARY)
    c['udif-nowrap.dmg'] = xtdmg_udif([('nowrap', vol, 'zlib')], wrap=False)
    c['udif-rsrc.dmg'] = xtdmg_udif([('rsrc one', vol, 'zlib'), ('rsrc two', bytes(4096), 'zero')], rsrc=True)
    junk = bytes(range(256)) * 16
    c['udif-two.dmg'] = xtdmg_udif([('Driver Descriptor Map (DDM : 0)', junk, 'raw'),
                                    ('Apple_HFS (Apple_HFS : 1)', vol, 'zlib'),
                                    ('Apple_Free : 2', bytes(4096), 'ignore')])
    c['udif-ids.dmg'] = xtdmg_udif([('no id', junk, 'raw'), ('empty id', junk, 'raw'), ('zero int id', junk, 'raw'),
                                    ('hfs no id', vol, 'zlib')], id_values=[None, '', 0, None])
    c['udif-two-volumes.dmg'] = xtdmg_udif([('first', vol, 'zlib'), ('second', xtdmg_volume(1).image(), 'bz2')],
                                           id_values=[None, '1'])
    empty_vol = xtdmg_Volume().image()
    c['udif-empty-volume.dmg'] = xtdmg_udif([('empty volume', empty_vol, 'zlib')], id_values=[None])
    c['udif-empty-volume-id.dmg'] = xtdmg_udif([('empty volume', empty_vol, 'zlib')])
    # chunk defects
    good_mish = xtdmg_mish([(0x80000005, 0, 8, 0, 20), (0xFFFFFFFF, 8, 0, 20, 0)], 8)
    c['chunk-bad-zlib.dmg'] = xtdmg_udif([('bad zlib', good_mish, None, b'\x78\x9c' + b'garbage!' * 3)], id_values=[None])
    short = zlib.compress(b'A' * 1000)
    c['chunk-short.dmg'] = xtdmg_udif([('short', xtdmg_mish([(0x80000005, 0, 8, 0, len(short))], 8), None, short)],
                                      id_values=[None])
    long_ = zlib.compress(b'B' * 9000)
    c['chunk-long.dmg'] = xtdmg_udif([('long', xtdmg_mish([(0x80000005, 0, 8, 0, len(long_))], 8), None, long_)],
                                     id_values=[None])
    c['chunk-unknown.dmg'] = xtdmg_udif([('unknown', xtdmg_mish([(0x12345678, 0, 1, 0, 4)], 1), None, b'abcd')],
                                        id_values=[None])
    lz = xtdmg_lzfse_raw(b'C' * 512)
    c['chunk-lzfse-cut.dmg'] = xtdmg_udif([('lzfse cut', xtdmg_mish([(0x80000007, 0, 1, 0, len(lz) - 6)], 1), None, lz)],
                                          id_values=[None])
    adc = bytes([0x83]) + b'abcd' + bytes([0x40]) + struct.pack('>H', 9)
    c['chunk-adc-bad.dmg'] = xtdmg_udif([('adc bad', xtdmg_mish([(0x80000004, 0, 1, 0, len(adc))], 1), None, adc)],
                                        id_values=[None])
    adc = bytes([0x81]) + b'ab' + bytes([0x04, 0x00]) + bytes([0x40])
    c['chunk-adc-zero.dmg'] = xtdmg_udif([('adc zero', xtdmg_mish([(0x80000004, 0, 1, 0, len(adc))], 1), None, adc)],
                                         id_values=[None])
    c['chunk-beyond.dmg'] = xtdmg_udif([('beyond', xtdmg_mish([(0x00000001, 0, 2, 100000, 1024)], 2), None, b'')],
                                       id_values=[None])
    c['mish-bad.dmg'] = xtdmg_udif([('bad mish', b'mush' + bytes(200), None, b'')], id_values=[None])
    c['mish-short.dmg'] = xtdmg_udif([('short mish', good_mish[:100], None, b'')], id_values=[None])
    c['mish-zero-sectors.dmg'] = xtdmg_udif([('zero sectors', xtdmg_mish([(1, 0, 1, 0, 512)], 0), None, b'x' * 512)],
                                            id_values=[None])
    # property list variants
    m = xtdmg_mish([(1, 0, 1, 0, 512)], 1)
    for name, pl in {
        'plist-noname': {'resource-fork': {'blkx': [{'Data': m}]}},
        'plist-name-only': {'resource-fork': {'blkx': [{'Name': 'only name', 'Data': m}]}},
        'plist-empty-cfname': {'resource-fork': {'blkx': [{'CFName': '', 'Name': 'fallback', 'Data': m}]}},
        'plist-raw-entry': {'resource-fork': {'blkx': [m]}},
        'plist-no-data': {'resource-fork': {'blkx': [{'CFName': 'nodata'}]}},
        'plist-empty-data': {'resource-fork': {'blkx': [{'CFName': 'emptydata', 'Data': b''}]}},
        'plist-str-data': {'resource-fork': {'blkx': [{'CFName': 'strdata', 'Data': 'text'}]}},
        'plist-no-blkx': {'resource-fork': {'other': []}},
        'plist-empty-blkx': {'resource-fork': {'blkx': []}},
        'plist-blkx-dict': {'resource-fork': {'blkx': {'a': 1}}},
        'plist-blkx-str': {'resource-fork': {'blkx': 'xy'}},
        'plist-int-name': {'resource-fork': {'blkx': [{'CFName': 5, 'Data': m}]}},
    }.items():
        data = b'P' * 512
        xml = plistlib.dumps(pl)
        c[name + '.dmg'] = data + xml + xtdmg_koly(0, 512, 512, len(xml))
    c['plist-list.dmg'] = b'P' * 512 + plistlib.dumps([1, 2]) + xtdmg_koly(0, 512, 512, len(plistlib.dumps([1, 2])))
    bad_xml = b'<?xml version="1.0"?><plist><dict><key>a</key>'
    c['plist-bad.dmg'] = b'P' * 512 + bad_xml + xtdmg_koly(0, 512, 512, len(bad_xml))
    c['koly-no-tables.dmg'] = b'P' * 512 + xtdmg_koly(0, 512, 0, 0)
    c['koly-front-v3.dmg'] = xtdmg_koly(0, 0, 512, 10, version=3) + b'x' * 1024
    c['koly-only.dmg'] = xtdmg_koly(0, 0, 0, 0)
    # Apple partition map
    c['apm.img'] = xtdmg_apm([('Apple_HFS', vol), ('Apple_Free', bytes(1024))])
    c['apm-one.img'] = xtdmg_apm([('Apple_HFS', xtdmg_volume(2).image())])
    apm = bytearray(c['apm.img'])
    apm[512 + 4:512 + 8] = struct.pack('>I', 9)
    c['apm-count-more.img'] = bytes(apm)
    apm[1024:1026] = b'XX'
    c['apm-bad-entry.img'] = bytes(apm)
    # HFS variants
    v = xtdmg_volume()
    frag = v.add_file(2, 'fragmented.bin', bytes((k * 13) & 0xFF for k in range(512 * 12)), fragments=12)
    del frag
    c['hfs-overflow.img'] = v.image()
    v = xtdmg_volume()
    fid = v.add_file(2, 'compressed-inline.txt', b'')
    v.add_attribute(fid, 'com.apple.decmpfs', b'fpmc' + struct.pack('<IQ', 3, 11) + b'\x0fhello world')
    fid = v.add_file(2, 'compressed-zlib.txt', b'')
    raw = zlib.compress(b'zlib compressed decmpfs content\n' * 3)[2:-4]
    v.add_attribute(fid, 'com.apple.decmpfs', b'fpmc' + struct.pack('<IQ', 3, 96) + raw)
    fid = v.add_file(2, 'compressed-raw9.txt', b'')
    v.add_attribute(fid, 'com.apple.decmpfs', b'fpmc' + struct.pack('<IQ', 9, 5) + b'raw nine')
    fid = v.add_file(2, 'compressed-lzvn-raw.txt', b'')
    v.add_attribute(fid, 'com.apple.decmpfs', b'fpmc' + struct.pack('<IQ', 7, 8) + b'\x06lzvn raw data')
    fid = v.add_file(2, 'compressed-empty.txt', b'')
    v.add_attribute(fid, 'com.apple.decmpfs', b'fpmc' + struct.pack('<IQ', 3, 0))
    fid = v.add_file(2, 'compressed-badzlib.txt', b'')
    v.add_attribute(fid, 'com.apple.decmpfs', b'fpmc' + struct.pack('<IQ', 3, 50) + b'\x00\xffgarbage')
    fid = v.add_file(2, 'compressed-unknown.txt', b'')
    v.add_attribute(fid, 'com.apple.decmpfs', b'fpmc' + struct.pack('<IQ', 99, 5) + b'xxxxx')
    fid = v.add_file(2, 'not-compressed-magic.txt', b'')
    v.add_attribute(fid, 'com.apple.decmpfs', b'cmpf' + struct.pack('<IQ', 3, 5) + b'xxxxx')
    blocks = [zlib.compress(b'resource fork block %d\n' % k * 40)[2:-4] for k in range(3)]
    table = struct.pack('<II', 0, 3)
    pos = 8 + 3 * 8
    body = b''
    for b in blocks:
        table += struct.pack('<II', pos + len(body), len(b))
        body += b
    rsrc = struct.pack('>I', 256) + bytes(252) + table + body
    rsrc = rsrc[:256] + bytes(4) + rsrc[256:]
    fid = v.add_file(2, 'compressed-rsrc.txt', b'', rsrc=rsrc)
    v.add_attribute(fid, 'com.apple.decmpfs', b'fpmc' + struct.pack('<IQ', 4, 3 * 40 * 22))
    lzf = [xtdmg_lzfse_raw(b'L' * 1000), xtdmg_lzfse_raw(b'M' * 500)]
    offs = [12, 12 + len(lzf[0]), 12 + len(lzf[0]) + len(lzf[1])]
    rs = struct.pack('<III', *offs) + lzf[0] + lzf[1]
    fid = v.add_file(2, 'compressed-lzfse-rsrc.txt', b'', rsrc=rs)
    v.add_attribute(fid, 'com.apple.decmpfs', b'fpmc' + struct.pack('<IQ', 12, 1500))
    lzv = [b'\x06' + b'N' * 300]
    rs = struct.pack('<II', 8, 8 + len(lzv[0])) + lzv[0]
    fid = v.add_file(2, 'compressed-lzvn-rsrc.txt', b'', rsrc=rs)
    v.add_attribute(fid, 'com.apple.decmpfs', b'fpmc' + struct.pack('<IQ', 8, 300))
    v.add_attribute(fid, 'com.apple.quarantine', b'0081;00000000;Safari;')
    c['hfs-decmpfs.img'] = v.image()
    c['udif-decmpfs.dmg'] = xtdmg_udif([('decmpfs', c['hfs-decmpfs.img'], 'zlib')])
    v = xtdmg_volume()
    v.catalog.append(xtdmg_file(999, 'orphan.txt', 900, xtdmg_fork(4, [(5, 1)])))
    v.catalog.append(xtdmg_folder(950, 'loop-a', 951))
    v.catalog.append(xtdmg_folder(951, 'loop-b', 950))
    v.catalog.append(xtdmg_file(950, 'in-loop.txt', 952, xtdmg_fork(4, [(5, 1)])))
    v.catalog.append(xtdmg_file(2, 'short-record.txt', 953, short=16))
    v.catalog.append(xtdmg_file(2, 'no-forks.txt', 954, short=0x50))
    v.catalog.append(xtdmg_file(2, 'bad-name-\ud800.txt', 955, xtdmg_fork(4, [(5, 1)])))
    v.catalog.append(xtdmg_file(2, 'beyond.bin', 956, xtdmg_fork(5000, [(100000, 10)])))
    v.catalog.append(xtdmg_file(2, 'size-larger.bin', 957, xtdmg_fork(100000, [(16, 1)])))
    v.catalog.append(xtdmg_file(1, 'parent-one.txt', 958, xtdmg_fork(4, [(16, 1)])))
    v.catalog.append(xtdmg_file(0, 'parent-zero.txt', 959, xtdmg_fork(4, [(16, 1)])))
    v.catalog.append(struct.pack('>HIH', 4, 2, 0) + struct.pack('>H', 7) + bytes(10))
    c['hfs-odd-records.img'] = v.image()
    v = xtdmg_volume()
    c['hfs-leaf-loop.img'] = v.image(catalog_chain={1: 1})
    v = xtdmg_volume(bs=4096, blocks=40)
    c['hfs-4k.img'] = v.image(node_size=4096)
    c['hfs-bad-version.img'] = xtdmg_volume().image(header_patch={2: struct.pack('>H', 6)})
    c['hfs-bad-catalog-header.img'] = xtdmg_volume().image(catalog_raw=b'\0' * 8 + b'\x00' + bytes(503))
    c['hfs-catalog-node-size-zero.img'] = xtdmg_volume().image(catalog_raw=struct.pack('>IIBBH', 0, 0, 1, 0, 3) + bytes(500))
    c['hfs-catalog-tiny.img'] = xtdmg_volume().image(catalog_raw=b'\0\0\0')
    c['hfs-too-small.img'] = vol[:0x500]
    c['hfs-bs-zero.img'] = xtdmg_volume().image(header_patch={0x28: struct.pack('>I', 0)})
    c['udif-bad-hfs.dmg'] = xtdmg_udif([('broken hfs', c['hfs-bad-version.img'], 'zlib')], id_values=[None])
    # truncations and mutations
    base = c['udif-zlib.dmg']
    for k, cut in enumerate((511, 512, 600, len(base) // 2, len(base) - 513, len(base) - 1)):
        c['cut%02d.dmg' % k] = base[:cut]
    for k, cut in enumerate((0x400, 0x401, 0x600, 0x2000, len(vol) // 2)):
        c['hfs-cut%02d.img' % k] = vol[:cut]
    for k in range(20):
        mm = bytearray(vol)
        pos = 0x400 + (0x2400 - 0x400) * k // 20
        mm[pos] ^= 0x5A
        c['hfs-flip%02d.img' % k] = bytes(mm)
    return c


def xtdmg_questions(corpus):
    questions = []

    def ask(_name, *argv):
        questions.append({'unit': 'xtdmg', 'argv': list(argv), 'input': 'h:' + corpus[_name].hex()})
    for name in corpus:
        if name == 'hfs-leaf-loop.img':
            # the reference follows the looping chain of leaves forever, see bugs/archives2.md
            continue
        ask(name)
        ask(name, '-l')
    for name in ('udif-zlib.dmg', 'udif-two.dmg', 'hfs-decmpfs.img', 'apm.img'):
        for argv in (['*.txt'], ['Documents/*'], ['-j'], ['-j', '-l'], ['-D', 'when'], ['-d'], ['-x', '*.txt'],
                     ['-r', '.*Deep.*'], ['-L'], ['-v'], ['-F'], ['-l', '*/*/*']):
            ask(name, *argv)
    return questions


def xtdmg_main():
    corpus = xtdmg_corpus()
    folder = xtdmg_OUT / 'corpus'
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True, exist_ok=True)
    for name, data in corpus.items():
        (folder / name).write_bytes(data)
    questions = xtdmg_questions(corpus)
    with open(xtdmg_OUT / 'q.jsonl', 'w', encoding='utf8', newline='\n') as stream:
        for q in questions:
            stream.write(json.dumps(q) + '\n')
    size = sum(len(q['input']) for q in questions)
    print('xtdmg: %d files, %d questions, %.1f MB input' % (len(corpus), len(questions), size / 1e6))


# =============================================================================================
# xtwim
# =============================================================================================

xtwim_OUT = Path('temp/arc2/xtwim')


xtwim_SEVENZIP = Path('C:/Program Files/7-Zip/7z.exe')


xtwim_SYSTEM_WIM = Path('C:/Windows/System32/DrtmAuthTxt.wim')


def xtwim_lengths(freqs, limit):
    """
    Code lengths (complete prefix code) for the symbols with nonzero frequency, at most `limit`.
    """
    used = [s for s, f in enumerate(freqs) if f]
    lengths = [0] * len(freqs)
    if not used:
        used = [0, 1]
    if len(used) == 1:
        used.append(1 if used[0] == 0 else 0)
    scale = 1
    while True:
        heap = [(max(1, freqs[s] // scale), k, [s]) for k, s in enumerate(used)]
        heapq.heapify(heap)
        depth = {s: 0 for s in used}
        counter = len(heap)
        while len(heap) > 1:
            f1, _, a = heapq.heappop(heap)
            f2, _, b = heapq.heappop(heap)
            for s in a + b:
                depth[s] += 1
            heapq.heappush(heap, (f1 + f2, counter, a + b))
            counter += 1
        if max(depth.values()) <= limit:
            break
        scale *= 2
    for s in used:
        lengths[s] = depth[s]
    return lengths


def xtwim_canonical(lengths):
    """
    Canonical codes: by increasing length, and by symbol within a length.
    """
    codes = [0] * len(lengths)
    code = 0
    for length in range(1, max(lengths) + 1):
        for s, n in enumerate(lengths):
            if n == length:
                codes[s] = code
                code += 1
        code <<= 1
    return codes


class xtwim_Bits:
    """
    MSB-first bits in little endian 16-bit words.
    """
    def __init__(self):
        self.words = bytearray()
        self.value = 0
        self.count = 0

    def put(self, value, count):
        for k in range(count - 1, -1, -1):
            self.value = (self.value << 1) | ((value >> k) & 1)
            self.count += 1
            if self.count == 16:
                self.words += struct.pack('<H', self.value)
                self.value = 0
                self.count = 0

    def align(self):
        if self.count:
            self.put(0, 16 - self.count)

    def data(self):
        self.align()
        return bytes(self.words)


def xtwim_tokens(data, max_length):
    """
    Literals and runs: a run of a byte that repeats the previous one becomes a match at
    distance 1.
    """
    tokens = []
    pos = 0
    while pos < len(data):
        if pos > 0:
            n = 0
            while pos + n < len(data) and n < max_length and data[pos + n] == data[pos - 1]:
                n += 1
            if n >= 3:
                tokens.append(('m', n))
                pos += n
                continue
        tokens.append(('l', data[pos]))
        pos += 1
    return tokens


def xtwim_xpress(data):
    """
    XPRESS Huffman (one block for at most 64 KiB) with literals and matches at distance 1 of
    lengths 3 to 17.
    """
    assert len(data) <= 0x10000
    tokens = xtwim_tokens(data, 17)
    freqs = [0] * 512
    for kind, v in tokens:
        freqs[v if kind == 'l' else 256 + (0 << 4) + (v - 3)] += 1
    lengths = xtwim_lengths(freqs, 15)
    codes = xtwim_canonical(lengths)
    table = bytes(lengths[2 * k] | (lengths[2 * k + 1] << 4) for k in range(256))
    bits = xtwim_Bits()
    for kind, v in tokens:
        s = v if kind == 'l' else 256 + (v - 3)
        bits.put(codes[s], lengths[s])
    return table + bits.data() + bytes(4)


def xtwim_lzx(data, chunk_size=0x8000):
    """
    One verbatim LZX block (WIM variant, window of `chunk_size`) with literals and matches that
    repeat the offset R0 = 1.
    """
    dict_bits = chunk_size.bit_length() - 1
    pos_slots = dict_bits * 2 if dict_bits < 20 else 34 + (1 << (dict_bits - 17))
    main_size = 256 + pos_slots * 8
    tokens = xtwim_tokens(data, 257)
    main = [0] * main_size
    lens = [0] * 249
    for kind, v in tokens:
        if kind == 'l':
            main[v] += 1
        else:
            header = min(v - 2, 7)
            main[256 + header] += 1
            if header == 7:
                lens[v - 9] += 1
    main_lengths = xtwim_lengths(main, 16)
    len_lengths = xtwim_lengths(lens, 16)
    main_codes = xtwim_canonical(main_lengths)
    len_codes = xtwim_canonical(len_lengths)
    bits = xtwim_Bits()
    bits.put(1, 3)
    if len(data) == chunk_size and chunk_size == 0x8000:
        bits.put(1, 1)
    else:
        bits.put(0, 1)
        bits.put(len(data), 16)
        if dict_bits >= 16:
            bits.put(0, 8)
            raise NotImplementedError

    def table(levels):
        symbols = [(17 - n) % 17 for n in levels]
        freqs = [0] * 20
        for s in symbols:
            freqs[s] += 1
        pre = xtwim_lengths(freqs, 15)
        pre_codes = xtwim_canonical(pre)
        for n in pre:
            bits.put(n, 4)
        for s in symbols:
            bits.put(pre_codes[s], pre[s])
    table(main_lengths[:256])
    table(main_lengths[256:])
    table(len_lengths)
    for kind, v in tokens:
        if kind == 'l':
            bits.put(main_codes[v], main_lengths[v])
            continue
        header = min(v - 2, 7)
        s = 256 + header
        bits.put(main_codes[s], main_lengths[s])
        if header == 7:
            bits.put(len_codes[v - 9], len_lengths[v - 9])
    return bits.data()


xtwim_FLAG_COMPRESSION = 0x2


xtwim_METHODS = {'none': 0, 'xpress': 0x20000, 'lzx': 0x40000, 'lzms': 0x80000}


def xtwim_reshdr(stored, flags, offset, size):
    return struct.pack('<Q', stored | (flags << 56)) + struct.pack('<QQ', offset, size)


def xtwim_utf16(text):
    return text.encode('utf-16le', 'surrogatepass')


def xtwim_ft(days, seconds=0):
    """
    A FILETIME at the given number of days after 2000-01-01.
    """
    return (((145731 + days) * 86400) + seconds) * 10000000


class xtwim_Entry:
    def __init__(self, name, data=None, children=None, attributes=None, streams=(), short='', times=None,
                 reparse=None, main_hash=None, hard_link=0, raw_name=None, extra_length=0, name_size=None,
                 stream_count=None, length=None, child_offset=None):
        self.name = name
        self.data = data
        self.children = children
        if attributes is None:
            attributes = 0x10 if children is not None else 0x20
        self.attributes = attributes
        self.streams = list(streams)
        self.short = short
        self.times = times or (xtwim_ft(7000, 1), xtwim_ft(7100, 2), xtwim_ft(7200, 3))
        self.reparse = reparse
        self.main_hash = main_hash
        self.hard_link = hard_link
        self.raw_name = raw_name
        self.extra_length = extra_length
        self.name_size = name_size
        self.stream_count = stream_count
        self.length = length
        self.child_offset = child_offset


def xtwim_digest(data):
    return hashlib.sha1(data).digest() if data else bytes(20)


class xtwim_Writer:
    def __init__(self, method='none', chunk_size=0x8000, part=1, total=1, guid=bytes(range(16)), version=0x10D00,
                 flags_extra=0, header_chunk=None):
        self.method = method
        self.chunk_size = chunk_size
        self.part = part
        self.total = total
        self.guid = guid
        self.version = version
        self.flags_extra = flags_extra
        self.header_chunk = chunk_size if header_chunk is None else header_chunk
        self.body = bytearray(208)
        self.table = []
        self.images = 0

    def compress(self, chunk):
        if self.method == 'xpress':
            return xtwim_xpress(chunk)
        if self.method == 'lzx':
            return xtwim_lzx(chunk, self.chunk_size)
        raise ValueError(self.method)

    def resource(self, data, compress=True, chunks_override=None):
        """
        Appends a resource and returns its header fields (stored, flags, offset, size).
        """
        offset = len(self.body)
        if self.method == 'none' or not compress or not data:
            self.body += data
            return (len(data), 0, offset, len(data))
        pieces = []
        for k in range(0, len(data), self.chunk_size):
            chunk = data[k:k + self.chunk_size]
            packed = self.compress(chunk)
            pieces.append(packed if len(packed) < len(chunk) else chunk)
        if chunks_override:
            for k, v in chunks_override.items():
                pieces[k] = v
        width = 8 if len(data) > 0xFFFFFFFF else 4
        table = bytearray()
        position = 0
        for piece in pieces[:-1]:
            position += len(piece)
            table += position.to_bytes(width, 'little')
        blob = bytes(table) + b''.join(pieces)
        self.body += blob
        return (len(blob), 0x04, offset, len(data))

    def blob(self, data, metadata=False, refs=1, part=None, compress=True, hash_override=None, size_override=None,
             flags_extra=0, chunks_override=None):
        stored, flags, offset, size = self.resource(data, compress, chunks_override)
        if metadata:
            flags |= 0x02
        flags |= flags_extra
        digest = hash_override if hash_override is not None else xtwim_digest(data)
        self.table.append((stored, flags, offset, size if size_override is None else size_override,
                           self.part if part is None else part, refs, digest))
        return digest

    def finish(self, image_count=None, xml=None, table_tail=b'', table_compress=False):
        table = bytearray()
        for stored, flags, offset, size, part, refs, digest in self.table:
            table += xtwim_reshdr(stored, flags, offset, size) + struct.pack('<HI', part, refs) + digest
        table += table_tail
        t_stored, t_flags, t_offset, t_size = self.resource(bytes(table), compress=table_compress)
        if xml is None:
            xml = '\ufeff<WIM><TOTALBYTES>0</TOTALBYTES></WIM>'
        x_offset = len(self.body)
        xb = xtwim_utf16(xml)
        self.body += xb
        h = bytearray(208)
        h[0:8] = b'MSWIM\0\0\0'
        h[8:12] = struct.pack('<I', 208)
        h[12:16] = struct.pack('<I', self.version)
        flags = self.flags_extra
        if self.method != 'none':
            flags |= xtwim_FLAG_COMPRESSION | xtwim_METHODS[self.method]
        h[16:20] = struct.pack('<I', flags)
        h[20:24] = struct.pack('<I', self.header_chunk)
        h[24:40] = self.guid
        h[40:42] = struct.pack('<H', self.part)
        h[42:44] = struct.pack('<H', self.total)
        h[44:48] = struct.pack('<I', self.images if image_count is None else image_count)
        h[48:72] = xtwim_reshdr(t_stored, t_flags, t_offset, t_size)
        h[72:96] = xtwim_reshdr(len(xb), 0, x_offset, len(xb))
        self.body[0:208] = h
        return bytes(self.body)


def xtwim_dentry(entry, child_offset, hashes):
    name = entry.raw_name if entry.raw_name is not None else xtwim_utf16(entry.name)
    short = xtwim_utf16(entry.short)
    name_size = len(name) if entry.name_size is None else entry.name_size
    streams = entry.streams
    e = bytearray()
    e += struct.pack('<Q', 0)
    e += struct.pack('<Ii', entry.attributes, -1)
    e += struct.pack('<Q', child_offset)
    e += bytes(16)
    e += struct.pack('<QQQ', *entry.times)
    main = entry.main_hash if entry.main_hash is not None else hashes.get(id(entry), bytes(20))
    e += main
    e += struct.pack('<I', 0)
    if entry.attributes & 0x400:
        e += struct.pack('<II', entry.reparse or 0xA000000C, 0)
    else:
        e += struct.pack('<Q', entry.hard_link)
    count = len(streams) if entry.stream_count is None else entry.stream_count
    e += struct.pack('<HHH', count, len(short), name_size)
    assert len(e) == 0x66
    e += name
    if name:
        e += b'\0\0'
    e += short
    if short:
        e += b'\0\0'
    e += bytes(entry.extra_length)
    while len(e) % 8:
        e += b'\0'
    length = len(e) if entry.length is None else entry.length
    e[0:8] = struct.pack('<Q', length)
    for sname, sdata, shash in streams:
        n = xtwim_utf16(sname)
        s = bytearray(struct.pack('<QQ', 0, 0))
        s += shash if shash is not None else xtwim_digest(sdata or b'')
        s += struct.pack('<H', len(n)) + n
        if n:
            s += b'\0\0'
        while len(s) % 8:
            s += b'\0'
        s[0:8] = struct.pack('<Q', len(s))
        e += s
    return bytes(e)


def xtwim_metadata(root, hashes, security=b''):
    """
    The metadata resource of an image: security data, then the root and the child lists.
    """
    sec = struct.pack('<II', 8 + len(security), 0) + security
    while len(sec) % 8:
        sec += b'\0'
    out = bytearray(sec)
    # sizes of dentries
    order = []

    def size(entry):
        return len(xtwim_dentry(entry, 0, hashes))
    root_at = len(out)
    position = root_at + size(root) + 8
    offsets = {}
    queue = [root]
    lists = []
    while queue:
        entry = queue.pop(0)
        if entry.children:
            offsets[id(entry)] = position
            lists.append(entry)
            for child in entry.children:
                position += size(child)
            position += 8
            queue.extend(entry.children)
    out += xtwim_dentry(root, root.child_offset if root.child_offset is not None else offsets.get(id(root), 0), hashes)
    out += bytes(8)
    for parent in lists:
        assert len(out) == offsets[id(parent)], (len(out), offsets[id(parent)])
        for child in parent.children:
            co = child.child_offset if child.child_offset is not None else offsets.get(id(child), 0)
            out += xtwim_dentry(child, co, hashes)
        out += bytes(8)
    del order
    return bytes(out)


def xtwim_build(images, method='none', chunk_size=0x8000, store=True, **kw):
    """
    A WIM file with the given images (root entries). Every data stream is stored as a blob.
    """
    finish_kw = {k: kw.pop(k) for k in list(kw) if k in ('image_count', 'xml', 'table_tail', 'table_compress')}
    meta_kw = {k: kw.pop(k) for k in list(kw) if k in ('meta_hash', 'meta_refs', 'meta_mutate', 'meta_compress')}
    w = xtwim_Writer(method, chunk_size, **kw)
    hashes = {}
    seen = set()

    def collect(entry):
        if entry.data is not None:
            hashes[id(entry)] = xtwim_digest(entry.data)
            if entry.data and hashes[id(entry)] not in seen and store:
                seen.add(hashes[id(entry)])
                w.blob(entry.data)
        for _, sdata, shash in entry.streams:
            if sdata and shash is None and xtwim_digest(sdata) not in seen and store:
                seen.add(xtwim_digest(sdata))
                w.blob(sdata)
        for child in entry.children or ():
            collect(child)
    for root in images:
        collect(root)
    for k, root in enumerate(images):
        meta = xtwim_metadata(root, hashes)
        digest = None
        if 'meta_mutate' in meta_kw and k in meta_kw['meta_mutate']:
            mutated = meta_kw['meta_mutate'][k](meta)
            digest = xtwim_digest(meta) if meta_kw.get('meta_hash') == 'original' else None
            meta = mutated
        w.blob(meta, metadata=True, refs=meta_kw.get('meta_refs', 1), hash_override=digest,
               compress=meta_kw.get('meta_compress', True))
        w.images += 1
    return w.finish(**finish_kw)


xtwim_TEXT = b'The quick brown fox jumps over the lazy dog.\n'


xtwim_RUNS = b''.join(bytes([65 + k % 26]) * (k % 40 + 1) + b'xyz' for k in range(2000))


def xtwim_tree(variant=0):
    E = xtwim_Entry
    runs = xtwim_RUNS[:5000 + 100 * variant]
    big = xtwim_RUNS[:3 * 0x8000 + 1234]
    return E('', children=[
        E('hello.txt', xtwim_TEXT),
        E('runs.bin', runs, short='RUNS~1.BIN'),
        E('big.bin', big),
        E('empty.txt', b''),
        E('duplicate.txt', xtwim_TEXT),
        E('ümläut 中文.txt', b'unicode name\n'),
        E('with ads.txt', b'main stream\n', streams=[('', b'main stream\n', None), ('secret', b'alternate data\n', None),
                                                   ('Zone.Identifier', b'[ZoneTransfer]\r\nZoneId=3\r\n', None)]),
        E('a/b', b'slash in name\n'),
        E('back\\slash', b'backslash\n', streams=[('s/t', b'slash stream\n', None)]),
        E('Folder', children=[
            E('inner.txt', b'inside\n'),
            E('Deeper', children=[E('deep.txt', b'deep\n' * variant + b'deep\n')]),
            E('EmptyDir', children=[]),
        ], streams=[('dirstream', b'stream of a directory\n', None)]),
        E('link', None, attributes=0x420, reparse=0xA000000C, streams=[]),
        E('link-with-data', b'reparse buffer', attributes=0x420, reparse=0xA0000003),
        E('link-ads', b'reparse two', attributes=0x420, streams=[('', b'reparse two', None), ('', b'unnamed data\n', None)]),
        E('encrypted.txt', b'EFS raw data\n', attributes=0x4020),
        E('encrypted-empty', None, attributes=0x4020),
        E('Encrypted Folder', b'efs of dir', attributes=0x4010, children=[E('plain.txt', b'plain\n')]),
        E('.', b'dot'),
        E('..', b'dotdot'),
        E('nul\0name', b'nul'),
        E('', b'no name'),
        E('missing.bin', None, main_hash=bytes(range(20))),
        E('notime.txt', b'no times\n', times=(0, 0, 0)),
        E('hardlink1', b'linked\n', hard_link=7),
    ])


def xtwim_small():
    E = xtwim_Entry
    return E('', children=[E('a.txt', b'first file\n'), E('sub', children=[E('b.txt', b'second\n')])])


def xtwim_mutate_dentry(field, value):
    """
    A function that changes a field of the first child entry in the metadata.
    """
    def mutate(meta):
        meta = bytearray(meta)
        root_len = struct.unpack_from('<Q', meta, 8)[0]
        first = 8 + root_len + 8
        meta[first + field:first + field + len(value)] = value
        return bytes(meta)
    return mutate


def xtwim_sevenzip():
    """
    An uncompressed WIM created by 7-Zip from fixed files with fixed times; the GUID and the
    times in the XML data are replaced by constants.
    """
    if not xtwim_SEVENZIP.exists():
        return None
    work = xtwim_OUT / 'work'
    shutil.rmtree(work, ignore_errors=True)
    src = work / 'src'
    (src / 'sub').mkdir(parents=True)
    files = {'a.txt': b'hello from 7-zip\n', 'sub/b.bin': bytes(range(256)) * 4, 'sub/empty': b''}
    for name, data in files.items():
        (src / name).write_bytes(data)
    stamp = 1262304000
    paths = [*src.rglob('*'), src]
    # 7-Zip stores the creation time, which only the Windows API can set
    script = '; '.join(
        "(Get-Item -LiteralPath '%s').CreationTimeUtc = [datetime]::new(2010, 1, 1, 0, 0, 0, [System.DateTimeKind]::Utc)" % p.resolve()
        for p in paths)
    subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', script], check=True,
                   stdout=subprocess.DEVNULL)
    for path in paths:
        os.utime(path, (stamp, stamp))
    target = work / 'out.wim'
    subprocess.run([str(xtwim_SEVENZIP), 'a', '-twim', str(target.resolve()), 'src'], cwd=work, check=True,
                   stdout=subprocess.DEVNULL)
    data = bytearray(target.read_bytes())
    data[24:40] = bytes(range(16))
    # 7-Zip gives the root of the image the current time; every time stamp near now is replaced
    # by a constant, and the hashes of the metadata blobs are computed again.
    now = (int(time.time()) + 11644473600) * 10000000
    fixed = struct.pack('<Q', (1262304000 + 11644473600) * 10000000)
    for k in range(len(data) - 7):
        value = struct.unpack_from('<Q', data, k)[0]
        if abs(value - now) < 3600 * 10000000:
            data[k:k + 8] = fixed
    table_size, table_offset = struct.unpack_from('<Q', data, 48)[0] & ((1 << 56) - 1), struct.unpack_from('<Q', data, 56)[0]
    for e in range(table_offset, table_offset + table_size, 50):
        stored = struct.unpack_from('<Q', data, e)[0]
        flags, size = stored >> 56, stored & ((1 << 56) - 1)
        offset = struct.unpack_from('<Q', data, e + 8)[0]
        if flags & 2 and not flags & 4:
            data[e + 30:e + 50] = hashlib.sha1(data[offset:offset + size]).digest()
    text = data.decode('latin1')
    for pattern in ('<HIGHPART>', '<LOWPART>'):
        text = re.sub(re.escape(pattern.encode('utf-16le').decode('latin1')) + '((?:.\x00){10})',
                      lambda m: m.group(0)[:len(pattern) * 2] + '0\x00x\x000\x000\x000\x000\x000\x000\x000\x000\x00', text)
    shutil.rmtree(work, ignore_errors=True)
    return text.encode('latin1')


def xtwim_corpus():
    c = {}
    tree = xtwim_tree()
    for method in ('none', 'xpress', 'lzx'):
        c['tree-%s.wim' % method] = xtwim_build([tree], method)
        c['small-%s.wim' % method] = xtwim_build([xtwim_small()], method)
        c['two-images-%s.wim' % method] = xtwim_build([xtwim_small(), xtwim_tree(1)], method)
    c['xpress-chunk-64k.wim'] = xtwim_build([tree], 'xpress', 0x10000)
    c['xpress-chunk-4k.wim'] = xtwim_build([tree], 'xpress', 0x1000)
    c['lzx-chunk-4k.wim'] = xtwim_build([xtwim_small()], 'lzx', 0x1000, header_chunk=0x1000)
    c['chunk-zero-header.wim'] = xtwim_build([xtwim_small()], 'xpress', 0x8000, header_chunk=0)
    c['chunk-not-pow2.wim'] = xtwim_build([xtwim_small()], 'xpress', 0x8000, header_chunk=0x9000)
    c['xpress-chunk-too-big.wim'] = xtwim_build([xtwim_small()], 'xpress', 0x8000, header_chunk=0x20000)
    c['lzx-chunk-too-big.wim'] = xtwim_build([xtwim_small()], 'lzx', 0x8000, header_chunk=0x400000)
    c['none-chunk-odd.wim'] = xtwim_build([xtwim_small()], 'none', header_chunk=0x1234)
    c['lzms-flag.wim'] = xtwim_build([xtwim_small()], 'none', flags_extra=0x80002)
    c['compression-no-method.wim'] = xtwim_build([xtwim_small()], 'none', flags_extra=0x2)
    c['xpress2-flag.wim'] = xtwim_build([xtwim_small()], 'xpress', flags_extra=0x200000)
    c['part2of2.wim'] = xtwim_build([xtwim_small()], part=2, total=2)
    c['part1of2.wim'] = xtwim_build([xtwim_small()], part=1, total=2)
    c['part3of2.wim'] = xtwim_build([xtwim_small()], part=3, total=2)
    c['part0.wim'] = xtwim_build([xtwim_small()], part=0, total=1)
    c['version-solid.wim'] = xtwim_build([xtwim_small()], version=0xE00)
    c['version-bad.wim'] = xtwim_build([xtwim_small()], version=0x10C00)
    c['image-count-0.wim'] = xtwim_build([xtwim_small()], image_count=0)
    c['image-count-5.wim'] = xtwim_build([xtwim_small()], image_count=5)
    c['meta-unreferenced.wim'] = xtwim_build([xtwim_small(), xtwim_small()], meta_refs=0)
    c['meta-hash-mismatch.wim'] = xtwim_build([xtwim_small()], meta_mutate={0: xtwim_mutate_dentry(0x66, b'A\0')},
                                              meta_hash='original')
    c['meta-root-file.wim'] = xtwim_build([xtwim_Entry('', b'x', attributes=0x20)])
    c['meta-root-empty.wim'] = xtwim_build([xtwim_Entry('', children=[])])
    for name, (field, value) in {
        'len-small': (0, struct.pack('<Q', 0x10)),
        'len-huge': (0, struct.pack('<Q', 0x100000)),
        'len-zero': (0, struct.pack('<Q', 0)),
        'name-odd': (0x64, struct.pack('<H', 3)),
        'name-long': (0x64, struct.pack('<H', 0x200)),
        'short-odd': (0x62, struct.pack('<H', 1)),
        'streams-many': (0x60, struct.pack('<H', 50)),
        'child-loop': (0x10, struct.pack('<Q', 8)),
        'child-beyond': (0x10, struct.pack('<Q', 0x100000)),
        'attr-dir': (0x08, struct.pack('<I', 0x10)),
        'attr-reparse': (0x08, struct.pack('<I', 0x420)),
        'attr-encrypted': (0x08, struct.pack('<I', 0x4000)),
        'hash-zero': (0x40, bytes(20)),
        'hash-other': (0x40, bytes(range(20))),
        'time-huge': (0x38, b'\xff' * 8),
    }.items():
        c['dentry-%s.wim' % name] = xtwim_build([xtwim_small()], meta_mutate={0: xtwim_mutate_dentry(field, value)})
    tree_meta_bad = xtwim_build([tree, xtwim_small()], 'lzx', meta_mutate={0: xtwim_mutate_dentry(0, struct.pack('<Q', 4))})
    c['two-images-first-bad.wim'] = tree_meta_bad
    E = xtwim_Entry
    c['stream-bad-length.wim'] = xtwim_build([E('', children=[E('f', b'data', streams=[('', b'data', None), ('x', b'y', None)])])],
                                             meta_mutate={0: lambda m: m[:-40] + struct.pack('<Q', 3) + m[-32:]})
    w = xtwim_Writer('none')
    w.blob(b'data blob\n')
    w.blob(b'second', hash_override=hashlib.sha1(b'different').digest())
    meta = xtwim_metadata(E('', children=[E('ok.txt', b'data blob\n'), E('bad.txt', b'different'),
                                         E('gone.txt', b'not stored')]), {})
    hashes_entries = E('', children=[E('ok.txt', b'data blob\n'), E('bad.txt', b'different'), E('gone.txt', b'not stored')])
    hashes = {id(ch): xtwim_digest(ch.data) for ch in hashes_entries.children}
    meta = xtwim_metadata(hashes_entries, hashes)
    w.blob(meta, metadata=True)
    w.images = 1
    c['blob-hash-mismatch.wim'] = w.finish()
    w = xtwim_Writer('none', part=1, total=3)
    w.blob(b'here\n')
    hashes_entries = E('', children=[E('here.txt', b'here\n'), E('elsewhere.txt', b'in part 2\n')])
    hashes = {id(ch): xtwim_digest(ch.data) for ch in hashes_entries.children}
    w.table.append((10, 0, 0, 10, 2, 1, xtwim_digest(b'in part 2\n')))
    w.blob(xtwim_metadata(hashes_entries, hashes), metadata=True)
    w.images = 1
    c['split-part1of3.wim'] = w.finish()
    w = xtwim_Writer('none')
    w.blob(b'raw size mismatch', size_override=5)
    hashes_entries = E('', children=[E('raw.txt', b'raw size mismatch')])
    hashes = {id(ch): xtwim_digest(ch.data) for ch in hashes_entries.children}
    w.blob(xtwim_metadata(hashes_entries, hashes), metadata=True)
    w.images = 1
    c['raw-size-mismatch.wim'] = w.finish()
    for method in ('xpress', 'lzx'):
        w = xtwim_Writer(method)
        data = xtwim_RUNS[:0x8000 * 2 + 500]
        w.blob(data, chunks_override={1: b'\x01\x02\x03'})
        hashes_entries = E('', children=[E('broken.bin', data), E('fine.txt', xtwim_TEXT)])
        w.blob(xtwim_TEXT)
        hashes = {id(ch): xtwim_digest(ch.data) for ch in hashes_entries.children}
        w.blob(xtwim_metadata(hashes_entries, hashes), metadata=True)
        w.images = 1
        c['broken-chunk-%s.wim' % method] = w.finish()
    w = xtwim_Writer('lzx')
    e8 = b'\xe8\x01\x02\x03\x04' + b'\0' * 40 + b'\xe8' * 3 + bytes(30)
    w.blob(e8 + b'\x00' * 100)
    hashes_entries = E('', children=[E('e8.bin', e8 + b'\x00' * 100)])
    hashes = {id(ch): xtwim_digest(ch.data) for ch in hashes_entries.children}
    w.blob(xtwim_metadata(hashes_entries, hashes), metadata=True)
    w.images = 1
    c['lzx-e8.wim'] = w.finish()
    c['table-compressed.wim'] = xtwim_build([xtwim_small()], 'xpress', table_compress=True)
    c['table-tail.wim'] = xtwim_build([xtwim_small()], table_tail=b'\x01' * 20)
    seven = xtwim_sevenzip()
    if seven is not None:
        c['sevenzip.wim'] = seven
    if xtwim_SYSTEM_WIM.exists() and xtwim_SYSTEM_WIM.stat().st_size < 100000:
        c['system-xpress.wim'] = xtwim_SYSTEM_WIM.read_bytes()
    for name in ('tree-xpress.wim', 'tree-lzx.wim', 'small-none.wim'):
        data = c[name]
        for k, cut in enumerate((7, 100, 208, 300, len(data) // 2, len(data) - 50, len(data) - 1)):
            c['cut%d-%s' % (k, name)] = data[:cut]
    for name in ('tree-xpress.wim', 'tree-lzx.wim'):
        data = c[name]
        for k in range(16):
            pos = 208 + (len(data) - 208) * k // 16
            m = bytearray(data)
            m[pos] ^= 0x55
            c['flip%02d-%s' % (k, name)] = bytes(m)
    return c


def xtwim_questions(corpus):
    questions = []

    def ask(_name, *argv, **meta):
        q = {'unit': 'xtwim', 'argv': list(argv), 'input': 'h:' + corpus[_name].hex()}
        if meta:
            q['meta'] = meta
        questions.append(q)
    for name in corpus:
        ask(name)
        ask(name, '-l')
        if not name.startswith(('cut', 'flip')):
            ask(name, '-v', '-L')
    for name in ('tree-none.wim', 'tree-lzx.wim', 'two-images-xpress.wim'):
        for argv in (['-j'], ['-d'], ['-D'], ['*.txt'], ['-r', '.*:.*'], ['Folder/*'], ['-x', '*.txt'], ['-l', '*/*'],
                     ['-L'], ['-vv'], ['-j', '-l'], ['with ads.txt:secret'], ['2/*'], ['-F']):
            ask(name, *argv)
    return questions


def xtwim_main():
    corpus = xtwim_corpus()
    folder = xtwim_OUT / 'corpus'
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True, exist_ok=True)
    for name, data in corpus.items():
        (folder / name).write_bytes(data)
    questions = xtwim_questions(corpus)
    with open(xtwim_OUT / 'q.jsonl', 'w', encoding='utf8', newline='\n') as stream:
        for q in questions:
            stream.write(json.dumps(q) + '\n')
    size = sum(len(q['input']) for q in questions)
    print('xtwim: %d files, %d questions, %.1f MB input' % (len(corpus), len(questions), size / 1e6))


# =============================================================================================
# xtchm
# =============================================================================================

xtchm_OUT = Path('temp/arc2/xtchm')


xtchm_SOURCES = [
    'C:/Windows/Help/mui/0409/mmc.CHM',
    'C:/Windows/Help/mui/0409/sqlsoldb.chm',
    'C:/Windows/Help/mui/0409/cliconf.chm',
    'C:/Program Files/Cakewalk/Shared Utilities/ExtEncoderCfg.chm',
    'C:/Program Files/Cakewalk/Shared MIDI Plugins/Arpeggiator.chm',
    'C:/Program Files/7-Zip/7-zip.chm',
]


def xtchm_private(data):
    names = [n for n in {os.environ.get('USERNAME', ''), socket.gethostname()} if n]
    lower = data.lower()
    return any(n.lower().encode(e) in lower for n in names for e in ('latin1', 'utf-16le', 'utf-16be'))


def xtchm_corpus():
    c = {}
    for source in xtchm_SOURCES:
        path = Path(source)
        if not path.exists():
            continue
        data = path.read_bytes()
        if xtchm_private(data):
            continue
        c[path.name.lower()] = data
    small = c.get('extencodercfg.chm') or c.get('mmc.chm')
    if small is None:
        return c
    header_len = struct.unpack_from('<I', small, 4)[0]
    dir_offset = struct.unpack_from('<Q', small, 0x48)[0]
    # truncations
    for k, cut in enumerate((0, 3, 4, 0x38, 0x60, header_len, dir_offset + 0x20, dir_offset + 0x60,
                             dir_offset + 0x1000, len(small) // 2, len(small) - 100, len(small) - 1)):
        c['cut%02d.chm' % k] = small[:cut]
    # flips in the headers and the directory
    for k, pos in enumerate(list(range(4, 0x60, 4)) + list(range(dir_offset, dir_offset + 0x54, 4))):
        m = bytearray(small)
        m[pos] ^= 0x41
        c['flip-head%02d.chm' % k] = bytes(m)
    # flips spread over the content
    for k in range(24):
        pos = dir_offset + 0x54 + (len(small) - dir_offset - 0x54) * k // 24
        m = bytearray(small)
        m[pos] ^= 0xA5
        c['flip-body%02d.chm' % k] = bytes(m)
    # chunk magic, language and the version
    for name, (pos, value) in {
        'version2': (8, struct.pack('<I', 2)),
        'version4': (8, struct.pack('<I', 4)),
        'lang-unknown': (0x14, struct.pack('<I', 0x7777)),
        'lang-de': (0x14, struct.pack('<I', 0x0407)),
        'lang-ja': (0x14, struct.pack('<I', 0x0411)),
        'lang-zero': (0x14, struct.pack('<I', 0)),
        'chunk-magic': (dir_offset + 0x54, b'XXXX'),
        'chunk-pmgi': (dir_offset + 0x54, b'PMGI'),
    }.items():
        m = bytearray(small)
        m[pos:pos + len(value)] = value
        c['%s.chm' % name] = bytes(m)
    return c


def xtchm_questions(corpus):
    questions = []

    def ask(_name, *argv):
        questions.append({'unit': 'xtchm', 'argv': list(argv), 'input': 'h:' + corpus[_name].hex()})
    for name in corpus:
        ask(name)
        ask(name, '-l')
        if not name.startswith(('cut', 'flip')):
            ask(name, '-v', '-l')
    for name in ('extencodercfg.chm', 'mmc.chm'):
        if name not in corpus:
            continue
        for argv in (['*.htm'], ['-r', '.*\\$CHM.*'], ['-j'], ['-j', '-l'], ['/$CHM/*'], ['-x', '*.htm*'], ['-L'],
                     ['-vv'], ['-d'], ['*.gif'], ['-F']):
            ask(name, *argv)
    return questions


def xtchm_main():
    corpus = xtchm_corpus()
    folder = xtchm_OUT / 'corpus'
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True, exist_ok=True)
    for name, data in corpus.items():
        (folder / name).write_bytes(data)
    questions = xtchm_questions(corpus)
    with open(xtchm_OUT / 'q.jsonl', 'w', encoding='utf8', newline='\n') as stream:
        for q in questions:
            stream.write(json.dumps(q) + '\n')
    size = sum(len(q['input']) for q in questions)
    print('xtchm: %d files, %d questions, %.1f MB input' % (len(corpus), len(questions), size / 1e6))


# =============================================================================================
# xtsim
# =============================================================================================

xtsim_OUT = Path('temp/arc2/xtsim')


xtsim_NAME = b'Smart Install Maker v.5.04'


def xtsim_noise(n, seed):
    out = bytearray()
    x = seed
    for _ in range(n):
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        out.append((x >> 16) & 0xFF)
    return bytes(out)


def xtsim_makecab(files, method='MSZIP', disk_size=None, name='c'):
    """
    Cabinets made by makecab; returns the list of disks of the set.
    """
    work = (xtsim_OUT / 'work' / name).resolve()
    shutil.rmtree(work, ignore_errors=True)
    (work / 'in').mkdir(parents=True)
    lines = [
        '.Set CabinetNameTemplate=d*.cab',
        '.Set DiskDirectoryTemplate=out',
        '.Set Cabinet=on',
        '.Set RptFileName=nul',
        '.Set InfFileName=nul',
        '.Set MaxDiskSize=%d' % (disk_size or 0),
    ]
    if method == 'NONE':
        lines.append('.Set Compress=off')
    else:
        lines.append('.Set Compress=on')
        lines.append('.Set CompressionType=%s' % method)
        if method == 'LZX':
            lines.append('.Set CompressionMemory=16')
    stamp = 1262304000 + 3600 * 13 + 61
    for k, (fname, data) in enumerate(files):
        path = work / 'in' / ('f%02d' % k)
        path.write_bytes(data)
        os.utime(path, (stamp + k * 7, stamp + k * 7))
        lines.append('"in\\f%02d" "%s"' % (k, fname))
    (work / 'd.ddf').write_text('\n'.join(lines) + '\n', encoding='latin1')
    subprocess.run(['makecab', '/F', 'd.ddf'], cwd=work, check=True, stdout=subprocess.DEVNULL)
    disks = []
    k = 1
    while (work / 'out' / ('d%d.cab' % k)).exists():
        disks.append((work / 'out' / ('d%d.cab' % k)).read_bytes())
        k += 1
    shutil.rmtree(work, ignore_errors=True)
    return disks


def xtsim_stub():
    stub = bytearray(0x1000)
    stub[0:2] = b'MZ'
    stub[2:80] = b'\x90' * 78
    stub[80:80 + 36] = b'This program must be run under Win32'
    return stub


def xtsim_header(counts, extra=None, n=130):
    """
    The header strings: index 0 is the name with the version, the counts go to their indices.
    """
    header = [b'%d' % (k * 3) if k % 5 == 0 else b'h%d' % k for k in range(n)]
    header[0] = xtsim_NAME
    for k in (98, 50, 96, 31, 54, 67, 93, 40, 25, 24, 45, 20, 26, 57, 117, 95, 118):
        header[k] = b'0'
    for k, v in counts.items():
        header[k] = v if isinstance(v, bytes) else b'%d' % v
    for k, v in (extra or {}).items():
        header[k] = v
    return header


def xtsim_build(languages=((b'1', b'English', b'1033', b'x'),), filenames=(), runtime=(), runtime_cab=None,
                content=None, content_disks=None, chunk=None, tables=None, messages=None, marker=b'',
                header_extra=None, trailer=True, prefix=b'', strings_shift=0, nr_strings=None, tail=b'',
                content_files=None):
    """
    An installer. `filenames` rows are (a, path, b); `runtime` are (name, data) pairs stored inline,
    or a cabinet in `runtime_cab`; content is stored inline from `content_files` (data per file) or
    as the disks of a cabinet set in `content_disks`.
    """
    tables = dict(tables or {})
    tables[26] = (4, [list(r) for r in languages])
    if filenames:
        tables[67] = (3, [list(r) for r in filenames])
    counts = {k: len(rows) for k, (size, rows) in tables.items()}
    nmsg = len(messages[0]) if messages else 2
    counts[57] = nmsg
    len_chunks, chunk_size, chunk_rest = 0, 0, 0
    if content_disks is not None:
        stripped = [d[4:] for d in content_disks]
        if chunk is None:
            chunk = max(len(d) for d in stripped)
        if len(stripped) == 1:
            len_chunks, chunk_size, chunk_rest = 0, 0, len(stripped[0])
        else:
            len_chunks, chunk_size, chunk_rest = len(stripped) - 1, chunk, len(stripped[-1])
    counts[117] = len_chunks
    counts[95] = chunk_size
    counts[118] = chunk_rest
    header = xtsim_header(counts, header_extra)
    if nr_strings is None:
        nr_strings = len(header)
    strings = b''.join(s + b'\0' for s in header[:nr_strings])
    for index in (98, 50, 96, 31, 54, 67, 93, 40, 25, 24, 45, 20, 26):
        if index in tables:
            size, rows = tables[index]
            for row in rows:
                assert len(row) == size
                strings += b''.join(c + b'\0' for c in row)
    strings += marker + b'\0'
    if messages is None:
        messages = [[b'Message %d for %s' % (k, lang[1]) for k in range(nmsg)] for lang in languages]
    for row in messages:
        strings += b''.join(c + b'\0' for c in row)
    if runtime_cab is not None:
        runtime_bytes = runtime_cab[4:]
    else:
        runtime_bytes = b''.join(name + b'\0' + b'%d' % len(data) + b'\0' + data for name, data in runtime)
    if content_disks is not None:
        stripped = [d[4:] for d in content_disks]
        content_bytes = b''.join(d.ljust(chunk_size, b'\0') for d in stripped[:-1]) + stripped[-1]
    elif content_files is not None:
        content_bytes = b''
        for data in content_files:
            content_bytes += struct.pack('<6I', 7, len(data), 1, 2, 3, 4) + data
    else:
        content_bytes = content or b''
    out = bytearray(prefix) + xtsim_stub()
    strings_offset = len(out) + strings_shift
    out += bytes(strings_shift) + strings
    runtime_offset = len(out)
    out += runtime_bytes
    content_offset = len(out)
    out += content_bytes
    out += tail
    if trailer:
        out += struct.pack('<QQQQ?BBB', strings_offset, len(runtime_bytes), runtime_offset, content_offset,
                           runtime_cab is not None, len(runtime), nr_strings, 0xF1)
    return bytes(out)


def xtsim_corpus():
    c = {}
    files = [('readme.txt', b'Read me first.\r\n' * 20), ('bin\\tool.dat', xtsim_noise(3000, 1)),
             ('empty.txt', b''), ('data\\big.bin', xtsim_noise(20000, 2))]
    filenames = [(b'0', b'@$&%04\\readme.txt', b'x'), (b'1', b'@$&%04\\bin\\tool.dat', b'x'),
                 (b'2', b'C:\\abs\\empty.txt', b'x'), (b'3', b'@$&%01\\App\\big.bin', b'x')]
    runtime = [(b'$inst\\4.tmp', b'PNG header image'), (b'$inst\\15.tmp', b'{\\rtf1 license}'),
               (b'$inst\\99.tmp', b'unmapped'), (b'other\\5.tmp', b'not in inst'), (b'plain.dll', b'MZ fake dll')]
    rt_cab = xtsim_makecab([('$inst\\4.tmp', b'png from cab'), ('$inst\\16.tmp', b'info rtf'), ('x.bin', b'xyz')],
                           name='rt')[0]
    mszip = xtsim_makecab([(str(k), d) for k, (_, d) in enumerate(files)], name='mszip')
    lzx = xtsim_makecab([(str(k), d) for k, (_, d) in enumerate(files)], 'LZX', name='lzx')
    none = xtsim_makecab([(str(k), d) for k, (_, d) in enumerate(files)], 'NONE', name='none')
    span = xtsim_makecab([(str(k), d) for k, (_, d) in enumerate(files)], 'MSZIP', disk_size=8192, name='span')
    span_none = xtsim_makecab([(str(k), d) for k, (_, d) in enumerate(files)], 'NONE', disk_size=10240, name='spannone')
    odd = xtsim_makecab([('7', b'index out of range'), ('-1', b'negative index'), ('name.txt', b'not a number')],
                        name='odd')
    c['inline.exe'] = xtsim_build(filenames=filenames, runtime=runtime, content_files=[d for _, d in files])
    c['mszip.exe'] = xtsim_build(filenames=filenames, content_disks=mszip)
    c['lzx.exe'] = xtsim_build(filenames=filenames, runtime_cab=rt_cab, content_disks=lzx)
    c['none.exe'] = xtsim_build(filenames=filenames, content_disks=none)
    c['span.exe'] = xtsim_build(filenames=filenames, runtime_cab=rt_cab, content_disks=span)
    c['span-none.exe'] = xtsim_build(filenames=filenames, content_disks=span_none)
    c['span-bigchunk.exe'] = xtsim_build(filenames=filenames, content_disks=span, chunk=12000)
    c['odd-names.exe'] = xtsim_build(filenames=filenames, content_disks=odd)
    c['odd-names-nofiles.exe'] = xtsim_build(content_disks=odd)
    langs = [(b'1', b'Russian', b'1049', b'x'), (b'2', b'English', b'1033', b'y'), (b'3', b'Deutsch', b'1031', b'z')]
    msgs = [[b'\xcf\xf0\xe8\xe2\xe5\xf2', b'\xc4\xe0'], [b'Hello', b'Yes'], [b'Gr\xfc\xdfe', b'Ja']]
    c['languages.exe'] = xtsim_build(languages=langs, messages=msgs, filenames=[(b'0', b'\xcf\xf0\xe8\xe2\xe5\xf2.txt', b'')],
                                     content_files=[b'cyrillic name'])
    c['lang-name.exe'] = xtsim_build(languages=[(b'1', b'Polish language', b'pl', b'x')], filenames=filenames[:1],
                                     content_files=[b'polish'])
    c['lang-name-cz.exe'] = xtsim_build(languages=[(b'1', b'Czech', b'', b'x')], filenames=filenames[:1],
                                        content_files=[b'czech'])
    c['lang-unknown.exe'] = xtsim_build(languages=[(b'1', b'Klingon', b'9999', b'x')], filenames=filenames[:1],
                                        content_files=[b'kling'])
    c['lang-dup.exe'] = xtsim_build(languages=[(b'1', b'Same', b'1033', b'x'), (b'2', b'Same', b'1049', b'y'),
                                               (b'3', b'7', b'1033', b'z'), (b'4', b'', b'1033', b'w')],
                                    messages=[[b'a', b'b'], [b'c', b'd'], [b'e', b'f'], [b'g', b'h']],
                                    filenames=filenames[:1], content_files=[b'dup'])
    c['lang-undefined-byte.exe'] = xtsim_build(languages=[(b'1', b'Greek', b'1032', b'x')],
                                               messages=[[b'\xaa\xd2', b'ok']], filenames=filenames[:1],
                                               content_files=[b'greek'], marker=b'\xaa marker')
    tables = {
        50: (7, [[b'2', b'Software\\App', b'Key', b'Value', b'1', b'', b'@$&%04']]),
        31: (2, [[b'font.ttf', b'Font']]),
        54: (8, [[b'1', b'0', b'App.lnk', b'@$&%04\\app.exe', b'comment', b'', b'', b'']]),
        40: (6, [[b'a', b'b', b'c', b'd', b'e', b'f']]),
        25: (6, [[b'1', b'2', b'3', b'4', b'5', b'6']]),
        24: (6, [[b'ini', b'sec', b'key', b'val', b'', b'0']]),
        98: (4, [[b'u1', b'u2', b'u3', b'u4']]),
        96: (3, [[b'v', b'w', b'x'], [b'7', b'', b'@$&%22']]),
        93: (2, [[b'p', b'q']]),
        45: (2, [[b'r', b's']]),
        20: (2, [[b't', b'u']]),
    }
    c['tables.exe'] = xtsim_build(filenames=filenames, content_files=[d for _, d in files], tables=tables,
                                  marker=b'@$&%05\\marker')
    c['negative-count.exe'] = xtsim_build(filenames=filenames[:1], content_files=[b'n'], header_extra={93: b'-3'})
    c['bad-count.exe'] = xtsim_build(filenames=filenames[:1], content_files=[b'n'], header_extra={93: b'x'})
    c['count-spaces.exe'] = xtsim_build(filenames=filenames[:1], content_files=[b'n'], header_extra={20: b' 0 '})
    c['few-strings.exe'] = xtsim_build(filenames=filenames[:1], content_files=[b'n'], nr_strings=100)
    c['no-languages.exe'] = xtsim_build(languages=(), filenames=filenames[:1], content_files=[b'n'])
    c['runtime-digit-name.exe'] = xtsim_build(filenames=filenames[:1], content_files=[b'n'], runtime=[(b'123', b'x')])
    c['runtime-empty-name.exe'] = xtsim_build(filenames=filenames[:1], content_files=[b'n'], runtime=[(b'', b'x')])
    c['content-int-path.exe'] = xtsim_build(filenames=[(b'0', b'55', b'')], content_files=[b'n'])
    c['content-short.exe'] = xtsim_build(filenames=filenames, content_files=[b'a', b'b'])
    c['content-long.exe'] = xtsim_build(filenames=filenames[:1], content_files=[b'a', b'extra'])
    c['no-filenames-inline.exe'] = xtsim_build(content_files=[])
    c['rebased.exe'] = xtsim_build(filenames=filenames[:1], content_files=[b'n'], strings_shift=0)
    # the strings offset in the trailer is wrong: the name is found elsewhere
    good = xtsim_build(filenames=filenames[:1], content_files=[b'rebase me'])
    m = bytearray(good)
    end = len(m) - 0x24
    s, rl, r, co = struct.unpack('<QQQQ', m[end:end + 32])
    m[end:end + 8] = struct.pack('<Q', s - 0x10)
    c['trailer-shifted.exe'] = bytes(m)
    m[end + 35] = 0xF0
    c['trailer-badsig.exe'] = bytes(m)
    # no trailer at the end: found through the stub
    c['stub-scan.exe'] = good + b'appended overlay data' * 3
    c['stub-prefix.exe'] = b'junk before the stub\n' * 10 + good
    c['no-trailer.exe'] = xtsim_build(filenames=filenames[:1], content_files=[b'n'], trailer=False)
    c['small.exe'] = good[:0xFFF]
    c['zeros.exe'] = bytes(0x2000)
    for k, cut in enumerate((0x1000, 0x1010, 0x1100, len(good) // 2, len(good) - 0x24, len(good) - 0x30)):
        c['cut%02d.exe' % k] = good[:cut] + good[-0x24:]
    base = c['mszip.exe']
    for k in range(16):
        pos = 0x1000 + (len(base) - 0x1000 - 0x24) * k // 16
        m = bytearray(base)
        m[pos] ^= 0x41
        c['flip%02d.exe' % k] = bytes(m)
    return c


def xtsim_questions(corpus):
    questions = []

    def ask(_name, *argv):
        questions.append({'unit': 'xtsim', 'argv': list(argv), 'input': 'h:' + corpus[_name].hex()})
    for name in corpus:
        ask(name)
        ask(name, '-l')
    for name in ('languages.exe', 'span.exe', 'lzx.exe', 'tables.exe'):
        for argv in (['setup.json'], ['content/*'], ['runtime/*'], ['-j'], ['-j', '-l'], ['-D', 'when'], ['-d'],
                     ['-x', 'setup.json'], ['-r', '.*\\.rtf'], ['-L'], ['-v'], ['-F']):
            ask(name, *argv)
    return questions


def xtsim_main():
    xtsim_OUT.mkdir(parents=True, exist_ok=True)
    corpus = xtsim_corpus()
    folder = xtsim_OUT / 'corpus'
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True, exist_ok=True)
    for name, data in corpus.items():
        (folder / name).write_bytes(data)
    shutil.rmtree(xtsim_OUT / 'work', ignore_errors=True)
    questions = xtsim_questions(corpus)
    with open(xtsim_OUT / 'q.jsonl', 'w', encoding='utf8', newline='\n') as stream:
        for q in questions:
            stream.write(json.dumps(q) + '\n')
    size = sum(len(q['input']) for q in questions)
    print('xtsim: %d files, %d questions, %.1f MB input' % (len(corpus), len(questions), size / 1e6))


# =============================================================================================
# xtdmp
# =============================================================================================

xtdmp_OUT = Path('temp/arc2/xtdmp')


def xtdmp_pe(bits=32, sections=None, file_alignment=0x200, section_alignment=0x1000, lfanew=0x80, rva_count=16,
             optional_size=None, size_of_image=None, magic=None, dos=b'MZ', signature=b'PE\0\0', mapped=True,
             truncate=None, entry=0x1000):
    """
    A PE image in its mapped layout (sections at their virtual addresses) or in its file layout.
    sections: list of (name, virtual_address, virtual_size, raw_pointer, raw_size, characteristics)
    """
    if sections is None:
        sections = [(b'.text', 0x1000, 0x180, 0x400, 0x200, 0x60000020),
                    (b'.data', 0x2000, 0x90, 0x600, 0x200, 0xC0000040)]
    opt_len = 96 if bits == 32 else 112
    if optional_size is None:
        optional_size = opt_len + 8 * rva_count
    if magic is None:
        magic = 0x10B if bits == 32 else 0x20B
    if size_of_image is None:
        size_of_image = max([0x1000] + [va + vs for _, va, vs, _, _, _ in sections])
        size_of_image = (size_of_image + 0xFFF) & ~0xFFF
    header = bytearray(0x400)
    header[0:2] = dos
    header[0x3C:0x40] = struct.pack('<I', lfanew)
    header[0x40:0x40 + 14] = b'rustfinery dos'
    nt = lfanew
    header[nt:nt + 4] = signature
    machine = 0x14C if bits == 32 else 0x8664
    header[nt + 4:nt + 24] = struct.pack('<HHIIIHH', machine, len(sections), 0x5F000000, 0, 0, optional_size,
                                         0x0102 if bits == 32 else 0x0022)
    o = nt + 24
    if bits == 32:
        opt = struct.pack('<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII', magic, 14, 0, 0x200, 0x200, 0, entry, 0x1000, 0x2000,
                          0x400000, section_alignment, file_alignment, 6, 0, 0, 0, 6, 0, 0, size_of_image, 0x400, 0,
                          2, 0x8140, 0x100000, 0x1000, 0x100000, 0x1000, 0, rva_count)
    else:
        opt = struct.pack('<HBBIIIIIQIIHHHHHHIIIIHHQQQQII', magic, 14, 0, 0x200, 0x200, 0, entry, 0x1000,
                          0x140000000, section_alignment, file_alignment, 6, 0, 0, 0, 6, 0, 0, size_of_image, 0x400,
                          0, 3, 0x8160, 0x100000, 0x1000, 0x100000, 0x1000, 0, rva_count)
    assert len(opt) == opt_len
    header[o:o + opt_len] = opt
    for k in range(min(rva_count, 16)):
        header[o + opt_len + 8 * k:o + opt_len + 8 * k + 8] = struct.pack('<II', 0x3000 + 0x10 * k if k in (1, 2) else 0,
                                                                          0x40 if k in (1, 2) else 0)
    s = o + optional_size
    for k, (name, va, vs, rp, rs, ch) in enumerate(sections):
        end = s + 40 * k + 40
        if end > len(header):
            header += bytes(end - len(header))
        header[s + 40 * k:end] = struct.pack('<8sIIIIIIHHI', name, vs, va, rs, rp, 0, 0, 0, 0, ch)
    if mapped:
        # sections far away are not mapped; the image ends after the last one that is near
        image = bytearray(max(min(size_of_image, 0x40000), len(header)))
        image[:len(header)] = header
        for k, (name, va, vs, rp, rs, ch) in enumerate(sections):
            body = bytes((k * 31 + i) & 0xFF for i in range(min(vs, 0x400)))
            if va + len(body) <= len(image):
                image[va:va + len(body)] = body
    else:
        image = header
    if truncate is not None:
        image = image[:truncate]
    return bytes(image)


def xtdmp_string(text, raw=None):
    data = raw if raw is not None else text.encode('utf-16le')
    return struct.pack('<I', len(data)) + data + b'\0\0'


class xtdmp_Dump:
    def __init__(self):
        self.body = bytearray(32)
        self.streams = []

    def add(self, data, align=4):
        while len(self.body) % align:
            self.body += b'\0'
        offset = len(self.body)
        self.body += data
        return offset

    def stream(self, kind, data, size=None):
        rva = self.add(data)
        self.streams.append((kind, len(data) if size is None else size, rva))
        return rva

    def raw_dir(self, kind, size, rva):
        self.streams.append((kind, size, rva))

    def finish(self, reserved=1600000000, version=0xA793, count=None, dir_rva=None, signature=b'MDMP', stamp=0):
        directory = b''.join(struct.pack('<III', k, s, r) for k, s, r in self.streams)
        rva = self.add(directory)
        h = bytearray(32)
        h[0:4] = signature
        h[4:8] = struct.pack('<HH', version, 0)
        h[8:12] = struct.pack('<I', len(self.streams) if count is None else count)
        h[12:16] = struct.pack('<I', rva if dir_rva is None else dir_rva)
        h[16:20] = struct.pack('<I', 0)
        h[20:24] = struct.pack('<I', reserved)
        h[24:28] = struct.pack('<I', stamp)
        h[28:32] = struct.pack('<I', 0)
        self.body[0:32] = h
        return bytes(self.body)


def xtdmp_sysinfo(arch=9, product=1, platform=2):
    head = struct.pack('<HHHBBIIIIIHH', arch, 6, 0x9E0A, 8, product, 10, 0, 19045, platform, 0, 0x100, 0)
    if arch == 0:
        return head + struct.pack('<IIIIII', 0x756E6547, 0x49656E69, 0x6C65746E, 0x906EA, 0xBFEBFBFF, 0)
    return head + struct.pack('<QQ', 0x7FF, 0)


def xtdmp_module(base, size, name_rva):
    return struct.pack('<QIIII', base, size, 0, 0x5F000000, name_rva) + bytes(13 * 4) + bytes(16) + bytes(16)


def xtdmp_build(arch=9, modules=(), memory=(), memory64=(), extra_streams=(), sysinfo=True, module_list=True,
                order=('sys', 'mod', 'mem', 'mem64'), **finish):
    """
    modules: list of (name or raw bytes, base, size)
    memory: list of (address, data) for the MemoryList; memory64: the same for the Memory64List.
    """
    d = xtdmp_Dump()
    names = []
    for name, base, size in modules:
        if isinstance(name, bytes):
            names.append(d.add(struct.pack('<I', len(name)) + name))
        elif name is None:
            names.append(0xFFFFFF)
        else:
            names.append(d.add(xtdmp_string(name)))
    blobs = []
    for address, data in memory:
        blobs.append((address, len(data), d.add(data)))
    base64 = None
    if memory64:
        while len(d.body) % 16:
            d.body += b'\0'
        base64 = len(d.body)
        for address, data in memory64:
            d.body += data
    for part in order:
        if part == 'sys' and sysinfo:
            d.stream(7, xtdmp_sysinfo(arch) if not isinstance(sysinfo, bytes) else sysinfo)
        elif part == 'mod' and module_list:
            entries = b''.join(xtdmp_module(base, size, nr) for (_, base, size), nr in zip(modules, names))
            d.stream(4, struct.pack('<I', len(modules)) + entries)
        elif part == 'mem' and memory:
            d.stream(5, struct.pack('<I', len(blobs)) + b''.join(struct.pack('<QII', a, n, r) for a, n, r in blobs))
        elif part == 'mem64' and memory64:
            d.stream(9, struct.pack('<QQ', len(memory64), base64) + b''.join(
                struct.pack('<QQ', a, len(data)) for a, data in memory64))
    for kind, data in extra_streams:
        d.stream(kind, data)
    return d.finish(**finish)


def xtdmp_corpus():
    c = {}
    pe32 = xtdmp_pe(32)
    pe64 = xtdmp_pe(64)
    base32, base64 = 0x400000, 0x7FF600000000
    c['x86-one.dmp'] = xtdmp_build(0, [('C:\\Windows\\System32\\demo.dll', base32, len(pe32))], [(base32, pe32)])
    c['amd64-mem64.dmp'] = xtdmp_build(9, [('C:\\Program Files\\App\\app.exe', base64, len(pe64))],
                                       memory64=[(base64, pe64), (0x10000, b'heap data' * 50)])
    c['arm64.dmp'] = xtdmp_build(0x8003, [('D:/tools/arm.exe', base64, len(pe64))], memory64=[(base64, pe64)])
    c['ia64.dmp'] = xtdmp_build(6, [('E:\\x.dll', base64, len(pe64))], memory64=[(base64, pe64)])
    c['arm32.dmp'] = xtdmp_build(5, [('C:\\a.dll', base32, len(pe32))], [(base32, pe32)])
    c['unknown-arch.dmp'] = xtdmp_build(0xFFFF, [('C:\\a.dll', base32, len(pe32))], [(base32, pe32)])
    c['bad-arch.dmp'] = xtdmp_build(7, [('C:\\a.dll', base32, len(pe32))], [(base32, pe32)])
    # memory split over several segments and lists
    half = len(pe32) // 2
    c['split-segments.dmp'] = xtdmp_build(0, [('C:\\split.dll', base32, len(pe32))],
                                          [(base32 + half, pe32[half:])], memory64=[(base32, pe32[:half])])
    c['split-three.dmp'] = xtdmp_build(0, [('C:\\three.dll', base32, len(pe32))],
                                       [(base32, pe32[:0x800]), (base32 + 0x1800, pe32[0x1800:]), (base32 + 0x800, pe32[0x800:0x1800])])
    c['overlap.dmp'] = xtdmp_build(0, [('C:\\overlap.dll', base32, len(pe32))],
                                   [(base32, pe32[:0x1800]), (base32 + 0x1000, pe32[0x1000:])])
    c['missing-range.dmp'] = xtdmp_build(0, [('C:\\gap.dll', base32, len(pe32))],
                                         [(base32, pe32[:0x1000]), (base32 + 0x2000, pe32[0x2000:])])
    c['no-memory.dmp'] = xtdmp_build(0, [('C:\\nomem.dll', base32, len(pe32))])
    c['several-modules.dmp'] = xtdmp_build(9, [
        ('C:\\Windows\\zz.dll', 0x10000000, len(pe64)), ('C:\\Windows\\aa.dll', 0x20000000, len(pe32)),
        ('\\\\server\\share\\dir\\unc.dll', 0x30000000, len(pe32)), ('relative\\path.dll', 0x40000000, len(pe32)),
        ('/forward/slashes.dll', 0x50000000, len(pe32)), ('\\\\?\\UNC\\srv\\shr\\long.dll', 0x60000000, len(pe32)),
        ('\\\\.\\device\\x.sys', 0x70000000, len(pe32)), ('X:nodir.dll', 0x80000000, len(pe32)),
        ('\\\\server', 0x90000000, len(pe32)), ('', 0xA0000000, len(pe32)), ('C:\\Windows\\aa.dll', 0xB0000000, len(pe32)),
        ('ümläut\\中文.dll', 0xC0000000, len(pe32)), (b'\x41\x00\x42', 0xD0000000, len(pe32)),
        (b'\x00\xd8\x41\x00', 0xE0000000, len(pe32)), ('c:\\lower.dll', 0xF0000000, len(pe32)),
    ], memory64=[(0x10000000, pe64), (0x20000000, pe32), (0x30000000, pe32), (0x40000000, pe32), (0x50000000, pe32),
                 (0x60000000, pe32), (0x70000000, pe32), (0x80000000, pe32), (0x90000000, pe32), (0xA0000000, pe32),
                 (0xB0000000, pe32), (0xC0000000, pe32), (0xD0000000, pe32), (0xE0000000, pe32), (0xF0000000, pe32)])
    c['no-sysinfo.dmp'] = xtdmp_build(0, [('C:\\a.dll', base32, len(pe32))], [(base32, pe32)], sysinfo=False)
    c['no-modules.dmp'] = xtdmp_build(0, [], [(base32, pe32)], module_list=False)
    c['empty-modules.dmp'] = xtdmp_build(0, [], [(base32, pe32), (0x1000, b'abc')])
    c['bad-product.dmp'] = xtdmp_build(0, [], [(1, b'x')], sysinfo=xtdmp_sysinfo(0, product=9))
    c['bad-platform.dmp'] = xtdmp_build(0, [], [(1, b'x')], sysinfo=xtdmp_sysinfo(0, platform=7))
    c['crashpad-platform.dmp'] = xtdmp_build(9, [], [(1, b'x')], sysinfo=xtdmp_sysinfo(9, platform=0x8201))
    c['short-sysinfo.dmp'] = xtdmp_build(9, [], [(1, b'x')], sysinfo=xtdmp_sysinfo(9)[:5])
    c['tiny-sysinfo.dmp'] = xtdmp_build(9, [], [(1, b'x')], sysinfo=b'\x09')
    c['empty-sysinfo.dmp'] = xtdmp_build(9, [], [(1, b'x')], sysinfo=b'')
    c['unknown-stream.dmp'] = xtdmp_build(0, [], [(1, b'x')], extra_streams=[(23, b'abc')])
    c['user-stream.dmp'] = xtdmp_build(0, [], [(1, b'x')], extra_streams=[(0x10000, b'abc'), (0xFFFF, b''), (30, b'ce')])
    c['comments.dmp'] = xtdmp_build(0, [], [(1, b'x')], extra_streams=[(10, b'comment'), (11, 'wide'.encode('utf-16le'))])
    c['comment-bad-a.dmp'] = xtdmp_build(0, [], [(1, b'x')], extra_streams=[(10, b'\xff\xfe')])
    c['comment-bad-w.dmp'] = xtdmp_build(0, [], [(1, b'x')], extra_streams=[(11, b'abc')])
    c['comment-surrogate.dmp'] = xtdmp_build(0, [], [(1, b'x')], extra_streams=[(11, b'\x00\xd8')])
    c['other-streams.dmp'] = xtdmp_build(0, [('C:\\a.dll', base32, len(pe32))], [(base32, pe32)],
                                         extra_streams=[(13, b'ft'), (21, b'smi'), (20, b'js'), (22, b'vm'), (19, b'tok')])
    c['duplicate-sysinfo.dmp'] = xtdmp_build(0, [('C:\\a.dll', base32, len(pe32))], [(base32, pe32)],
                                             extra_streams=[(7, xtdmp_sysinfo(9))])
    c['segment-order.dmp'] = xtdmp_build(9, [], [(0x30000, b'three'), (0x10000, b'one')],
                                         memory64=[(0x20000, b'two'), (0x0, b'zero'), (0xFFFFFFFFFFFFFFF0, b'top')])
    c['empty-segment.dmp'] = xtdmp_build(0, [], [(0x5000, b''), (0x6000, b'six')])
    c['date-zero.dmp'] = xtdmp_build(0, [], [(1, b'x')], reserved=0)
    c['date-max.dmp'] = xtdmp_build(0, [], [(1, b'x')], reserved=0xFFFFFFFF)
    c['version-other.dmp'] = xtdmp_build(0, [], [(1, b'x')], version=1)
    # module names behind the end or with odd lengths
    c['name-beyond.dmp'] = xtdmp_build(0, [(None, base32, len(pe32))], [(base32, pe32)])
    c['name-odd.dmp'] = xtdmp_build(0, [(b'\x41\x00\x42', base32, len(pe32))], [(base32, pe32)])
    # PE variants inside modules
    variants = {
        'pe-noalign': xtdmp_pe(32, file_alignment=0),
        'pe-salign-small': xtdmp_pe(32, section_alignment=0x200, file_alignment=0x200),
        'pe-many-errors': xtdmp_pe(32, sections=[(b'.bad', 0x20000000, 0x20000000, 0x1234567, 0x7FFFFFFF, 0),
                                                 (b'.ok', 0x1000, 0x100, 0x400, 0x100, 0)]),
        'pe-two-errors': xtdmp_pe(32, sections=[(b'.big', 0x1000, 0x20000000, 0x401, 0x100, 0)]),
        'pe-overflow': xtdmp_pe(32, sections=[(b'.wrap', 0xF0000000, 0x20000000, 0x400, 0x100, 0)], size_of_image=0x1000),
        'pe-no-sections': xtdmp_pe(32, sections=[]),
        'pe-unsorted': xtdmp_pe(32, sections=[(b'.b', 0x3000, 0x100, 0x800, 0x200, 0), (b'.a', 0x1000, 0x80, 0x400, 0x200, 0),
                                              (b'.c', 0x2000, 0x40, 0x600, 0x200, 0)]),
        'pe-same-va': xtdmp_pe(32, sections=[(b'.x', 0x1000, 0x100, 0x400, 0x200, 0), (b'.y', 0x1000, 0x50, 0x600, 0x200, 0)]),
        'pe-zero-section': xtdmp_pe(32, sections=[(b'.ok', 0x1000, 0x100, 0x400, 0x200, 0), (b'\0' * 8, 0, 0, 0, 0, 0),
                                                  (b'.after', 0x2000, 0x100, 0x600, 0x200, 0)]),
        'pe-rva-count-0': xtdmp_pe(32, rva_count=0),
        'pe-rva-count-huge': xtdmp_pe(32, rva_count=0x7FFFFFFF, optional_size=96 + 128),
        'pe-rva-count-20': xtdmp_pe(32, rva_count=20, optional_size=96 + 160),
        'pe-optsize-small': xtdmp_pe(32, optional_size=0x10),
        'pe-magic-other': xtdmp_pe(32, magic=0x107),
        'pe-zm': xtdmp_pe(32, dos=b'ZM'),
        'pe-no-mz': xtdmp_pe(32, dos=b'XX'),
        'pe-ne': xtdmp_pe(32, signature=b'NE\0\0'),
        'pe-sig-other': xtdmp_pe(32, signature=b'PX\0\0'),
        'pe-sig-zero': xtdmp_pe(32, signature=b'\0\0\0\0'),
        'pe-lfanew-beyond': xtdmp_pe(32, lfanew=0x10000, mapped=False),
        'pe-short-dos': xtdmp_pe(32, mapped=False, truncate=40),
        'pe-cut-nt': xtdmp_pe(32, mapped=False, truncate=0x82),
        'pe-cut-file': xtdmp_pe(32, mapped=False, truncate=0x90),
        'pe-cut-opt-70': xtdmp_pe(32, mapped=False, truncate=0x98 + 70),
        'pe-cut-opt-60': xtdmp_pe(32, mapped=False, truncate=0x98 + 60),
        'pe64-cut-opt-80': xtdmp_pe(64, mapped=False, truncate=0x98 + 80),
        'pe64-cut-opt-100': xtdmp_pe(64, mapped=False, truncate=0x98 + 100),
        'pe64-cut-opt-72': xtdmp_pe(64, mapped=False, truncate=0x98 + 72),
        'pe-cut-dirs': xtdmp_pe(32, mapped=False, truncate=0x98 + 96 + 13),
        'pe-cut-section': xtdmp_pe(32, mapped=False, truncate=0x98 + 96 + 128 + 20),
        'pe-cut-after-sections': xtdmp_pe(32, mapped=False, truncate=0x98 + 96 + 128 + 80),
        'pe-many-sections': xtdmp_pe(32, sections=[(b'.s%d' % k, 0x1000 * (k + 1), 0x10, 0x400, 0x10, 0) for k in range(30)]),
        'pe-file-layout': xtdmp_pe(32, mapped=False),
        'pe64-file-layout': xtdmp_pe(64, mapped=False),
    }
    for name, image in variants.items():
        c[name + '.dmp'] = xtdmp_build(0, [('C:\\' + name + '.dll', base32, len(image))], [(base32, image)])
    c['pe-module-larger.dmp'] = xtdmp_build(0, [('C:\\larger.dll', base32, len(pe32) + 0x100)], [(base32, pe32)])
    c['pe-module-zero-size.dmp'] = xtdmp_build(0, [('C:\\zero.dll', base32, 0)], [(base32, pe32)])
    # memory segments whose file data is cut
    d = xtdmp_Dump()
    name = d.add(xtdmp_string('C:\\cut.dll'))
    d.stream(7, xtdmp_sysinfo(0))
    d.stream(4, struct.pack('<I', 1) + xtdmp_module(base32, len(pe32), name))
    d.stream(5, struct.pack('<I', 1) + struct.pack('<QII', base32, len(pe32), 0x100000))
    c['segment-beyond-file.dmp'] = d.finish()
    # directory and header variants
    small = xtdmp_build(0, [('C:\\a.dll', base32, len(pe32))], [(base32, pe32), (0x1000, b'more')])
    c['header-count-more.dmp'] = xtdmp_build(0, [], [(1, b'x')], count=40)
    # A count of 0xFFFFFFFF streams makes the reference loop for hours, see bugs/archives2.md; not asked.
    c['header-dir-beyond.dmp'] = xtdmp_build(0, [], [(1, b'x')], dir_rva=0x100000)
    c['header-signature.dmp'] = xtdmp_build(0, [], [(1, b'x')], signature=b'MDMQ')
    c['header-signature-bin.dmp'] = xtdmp_build(0, [], [(1, b'x')], signature=b'\xff\xfeMD')
    d = xtdmp_Dump()
    d.stream(7, xtdmp_sysinfo(0))
    d.stream(4, struct.pack('<I', 3) + xtdmp_module(0x1000, 4, 0))
    c['modules-count-more.dmp'] = d.finish()
    d = xtdmp_Dump()
    d.stream(7, xtdmp_sysinfo(0))
    d.stream(4, struct.pack('<I', 0))
    d.stream(5, struct.pack('<I', 3) + struct.pack('<QII', 0x1000, 4, 0))
    c['memory-count-more.dmp'] = d.finish()
    d = xtdmp_Dump()
    d.stream(7, xtdmp_sysinfo(9))
    d.stream(4, struct.pack('<I', 0))
    d.stream(9, struct.pack('<QQ', 5, 0) + struct.pack('<QQ', 0x1000, 4) + b'\x01\x02\x03')
    c['memory64-count-more.dmp'] = d.finish()
    d = xtdmp_Dump()
    d.stream(7, xtdmp_sysinfo(9))
    d.stream(4, struct.pack('<I', 0))
    d.stream(9, struct.pack('<QQ', 0xFFFFFFFFFFFFFFFF, 0) + struct.pack('<QQ', 0x1000, 4))
    c['memory64-count-huge.dmp'] = d.finish()
    d = xtdmp_Dump()
    d.stream(7, xtdmp_sysinfo(9))
    d.stream(4, struct.pack('<I', 0))
    d.stream(9, struct.pack('<QQ', 2, 0))
    c['memory64-header-only.dmp'] = d.finish()
    d = xtdmp_Dump()
    d.stream(7, xtdmp_sysinfo(9))
    d.stream(4, struct.pack('<I', 0))
    d.stream(9, struct.pack('<QQ', 2, 0)[:12])
    c['memory64-short.dmp'] = d.finish()
    for k, cut in enumerate((0, 3, 4, 10, 31, 32, 40, len(small) // 3, len(small) // 2, len(small) - 30, len(small) - 1)):
        c['cut%02d.dmp' % k] = small[:cut]
    for k in range(20):
        m = bytearray(small)
        pos = 4 + (len(small) - 4) * k // 20
        m[pos] ^= 0x5A
        c['flip%02d.dmp' % k] = bytes(m)
    return c


def xtdmp_questions(corpus):
    questions = []

    def ask(_name, *argv, **meta):
        q = {'unit': 'xtdmp', 'argv': list(argv), 'input': 'h:' + corpus[_name].hex()}
        if meta:
            q['meta'] = meta
        questions.append(q)
    for name in corpus:
        ask(name)
        ask(name, '-l')
    for name in ('x86-one.dmp', 'several-modules.dmp', 'amd64-mem64.dmp', 'segment-order.dmp'):
        for argv in (['module/*'], ['memory/*'], ['-j'], ['-j', '-l'], ['-D', 'when'], ['-d'], ['-x', 'memory/*'],
                     ['-r', 'module/[A-Z]/.*'], ['*.dll'], ['-L'], ['-v'], ['-F'], ['module/C/Windows/aa.dll']):
            ask(name, *argv)
    return questions


def xtdmp_main():
    corpus = xtdmp_corpus()
    folder = xtdmp_OUT / 'corpus'
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True, exist_ok=True)
    for name, data in corpus.items():
        (folder / name).write_bytes(data)
    questions = xtdmp_questions(corpus)
    with open(xtdmp_OUT / 'q.jsonl', 'w', encoding='utf8', newline='\n') as stream:
        for q in questions:
            stream.write(json.dumps(q) + '\n')
    size = sum(len(q['input']) for q in questions)
    print('xtdmp: %d files, %d questions, %.1f MB input' % (len(corpus), len(questions), size / 1e6))


# =============================================================================================
# xtsql
# =============================================================================================

xtsql_OUT = Path('temp/arc2/xtsql')


def xtsql_make(statements, page_size=4096, encoding=None, vacuum=True, pragmas=()):
    path = xtsql_OUT / 'work.db'
    if path.exists():
        path.unlink()
    db = sqlite3.connect(str(path))
    db.execute(F'PRAGMA page_size = {page_size}')
    if encoding:
        db.execute(F'PRAGMA encoding = "{encoding}"')
    for pragma in pragmas:
        db.execute(pragma)
    for statement in statements:
        if isinstance(statement, tuple):
            sql, rows = statement
            db.executemany(sql, rows)
        else:
            db.execute(statement)
    db.commit()
    if vacuum:
        db.execute('VACUUM')
    db.close()
    data = path.read_bytes()
    path.unlink()
    return data


xtsql_TYPES = [
    'CREATE TABLE types (i INTEGER, r REAL, t TEXT, b BLOB, n NUMERIC, x, d DOUBLE, f FLOAT, c VARCHAR(10))',
    ('INSERT INTO types VALUES (?,?,?,?,?,?,?,?,?)', [
        (0, 0.0, '', b'', 0, None, 1.5, 2, 'abc'),
        (1, 1.0, 'one', b'\x01', 1, 1, 3, 4.25, 5),
        (-1, -2.5, 'caf\xe9', b'\xff\x00', -1.5, 'x', -0.0, 1e300, None),
        (127, 1e-300, '中文', b'\x00' * 3, '12', b'blob', float('inf'), float('-inf'), 'z'),
        (128, 3.0, 'tab\tnew\nline', bytes(range(256)), '1e3', 2.0, 0.1, 12345678901234567890.0, 'q"uote'),
        (32767, 123456789.125, '\x00nul', b'"\\', '  7 ', -3, 1e16, 1e-5, 'back\\slash'),
        (32768, 5e-324, 'emoji \U0001F600', None, 'abc', 0.5, 2 ** 53, 7, ''),
        (8388607, 1.7976931348623157e308, None, b'z', 9007199254740993, -0.0, 100, 1e22, '1'),
        (8388608, None, 'x' * 300, b'y' * 300, None, None, None, None, None),
        (2147483647, 2.5, 'end', b'end', 3.0, 3.0, 3.0, 3.0, 3.0),
        (2147483648, 0.0, 'a', b'b', 'c', 'd', 'e', 'f', 'g'),
        (140737488355327, 1.0, 'a', b'b', 1, 2, 3, 4, 5),
        (140737488355328, 1.0, 'a', b'b', 1, 2, 3, 4, 5),
        (9223372036854775807, 1.0, 'a', b'b', 1, 2, 3, 4, 5),
        (-9223372036854775808, 1.0, 'a', b'b', 1, 2, 3, 4, 5),
    ]),
]


def xtsql_many(n=400):
    return [
        'CREATE TABLE many (id INTEGER PRIMARY KEY, name TEXT, value REAL, payload BLOB)',
        ('INSERT INTO many VALUES (?,?,?,?)', [(k * 3, 'row %d' % k, k / 8, bytes([k & 0xFF]) * (k % 50)) for k in range(n)]),
    ]


def xtsql_corpus():
    c = {}
    c['types.db'] = xtsql_make(xtsql_TYPES)
    c['empty.db'] = xtsql_make([])
    c['empty-table.db'] = xtsql_make(['CREATE TABLE void (a, b)'])
    c['many.db'] = xtsql_make(xtsql_many())
    c['many-512.db'] = xtsql_make(xtsql_many(300), page_size=512)
    c['many-65536.db'] = xtsql_make(xtsql_many(50), page_size=65536)
    c['many-1024.db'] = xtsql_make(xtsql_many(200), page_size=1024)
    c['overflow.db'] = xtsql_make([
        'CREATE TABLE big (k TEXT, v BLOB)',
        ('INSERT INTO big VALUES (?,?)', [('a', bytes(k & 0xFF for k in range(5000))), ('b', b'q' * 20000),
                                         ('c' * 3000, b'x'), ('d', b'')]),
    ], page_size=1024)
    c['overflow-index.db'] = xtsql_make([
        'CREATE TABLE wr (k TEXT PRIMARY KEY, v) WITHOUT ROWID',
        ('INSERT INTO wr VALUES (?,?)', [('key%04d' % k + 'p' * (k * 7 % 900), k) for k in range(60)]),
    ], page_size=1024)
    c['without-rowid.db'] = xtsql_make([
        'CREATE TABLE kv (value TEXT, key INTEGER, extra REAL, PRIMARY KEY (key)) WITHOUT ROWID',
        ('INSERT INTO kv VALUES (?,?,?)', [('v%d' % k, (k * 37) % 101, k) for k in range(101)]),
        'CREATE TABLE pair (a TEXT, b TEXT, c, PRIMARY KEY (b, a)) WITHOUT ROWID',
        ('INSERT INTO pair VALUES (?,?,?)', [('a%d' % (k % 7), 'b%d' % (k % 5), k) for k in range(35)]),
        'CREATE TABLE inline (id TEXT PRIMARY KEY, n) WITHOUT ROWID',
        ('INSERT INTO inline VALUES (?,?)', [('z', 1), ('a', 2), ('m', 3)]),
    ])
    c['rowid-alias.db'] = xtsql_make([
        'CREATE TABLE a1 (id INTEGER PRIMARY KEY, v)',
        'CREATE TABLE a2 (v, id integer primary key autoincrement)',
        'CREATE TABLE a3 (id INTEGER, v, PRIMARY KEY (id))',
        'CREATE TABLE a4 (id INTEGER PRIMARY KEY DESC, v)',
        'CREATE TABLE a5 (id INT PRIMARY KEY, v)',
        'CREATE TABLE a6 (id INTEGER, w INTEGER, v, PRIMARY KEY (id, w))',
        'CREATE TABLE a7 (id INTEGER, v, PRIMARY KEY (id DESC))',
        *[(F'INSERT INTO a{k} (id, v) VALUES (?, ?)' if k != 6 else 'INSERT INTO a6 VALUES (?, ?, ?)',
           [(5, 'five'), (-3, 'minus three'), (1000000, 'million')] if k != 6 else [(5, 1, 'x'), (2, 2, 'y')])
          for k in range(1, 8)],
    ])
    c['alter.db'] = xtsql_make([
        'CREATE TABLE t (a INTEGER, b TEXT)',
        ('INSERT INTO t VALUES (?,?)', [(1, 'one'), (2, 'two')]),
        "ALTER TABLE t ADD COLUMN c TEXT DEFAULT 'dflt'",
        'ALTER TABLE t ADD COLUMN d INTEGER DEFAULT -7',
        'ALTER TABLE t ADD COLUMN e REAL DEFAULT 2',
        'ALTER TABLE t ADD COLUMN f DEFAULT NULL',
        "ALTER TABLE t ADD COLUMN g BLOB DEFAULT x'00ff'",
        "ALTER TABLE t ADD COLUMN h INTEGER DEFAULT '42'",
        'ALTER TABLE t ADD COLUMN i TEXT DEFAULT 3.5',
        'ALTER TABLE t ADD COLUMN j DEFAULT TRUE',
        'ALTER TABLE t ADD COLUMN k NUMERIC DEFAULT (+5)',
        'ALTER TABLE t ADD COLUMN l',
        "ALTER TABLE t ADD COLUMN m REAL DEFAULT '1.25'",
        'ALTER TABLE t ADD COLUMN n DEFAULT -0.5',
        ('INSERT INTO t (a, b, c) VALUES (?,?,?)', [(3, 'three', 'given')]),
    ], vacuum=False)
    c['names.db'] = xtsql_make([
        'CREATE TABLE "odd ""name""" ("col one" TEXT, [col two], `col three`, "a/b" TEXT, "" TEXT)',
        ('INSERT INTO "odd ""name""" VALUES (?,?,?,?,?)', [('1', 2, 3.5, 'slash', 'empty name')]),
        'CREATE TABLE "üñí©ødé" ("ключ" TEXT, "値" INTEGER)',
        ('INSERT INTO "üñí©ødé" VALUES (?,?)', [('значение', 1)]),
        'CREATE TABLE "with/slash" (x)',
        "INSERT INTO \"with/slash\" VALUES ('s')",
        'CREATE TABLE IF NOT EXISTS main.qualified (x /* comment */ TEXT -- line comment\n, y)',
        "INSERT INTO qualified VALUES ('q', 'y')",
        'CREATE TABLE constraints (a TEXT NOT NULL UNIQUE CHECK (length(a) > 0) COLLATE NOCASE, '
        'b INTEGER REFERENCES constraints(a) ON DELETE CASCADE, c DEFAULT (1), CONSTRAINT pk PRIMARY KEY (a), '
        'UNIQUE (b), CHECK (b > 0), FOREIGN KEY (b) REFERENCES constraints(a))',
        "INSERT INTO constraints VALUES ('k', 1, 2)",
        'CREATE TABLE "0" (x)',
        "INSERT INTO \"0\" VALUES ('zero')",
    ])
    c['views-indexes.db'] = xtsql_make([
        'CREATE TABLE base (a, b)',
        ('INSERT INTO base VALUES (?,?)', [(k, 'b%d' % k) for k in range(20)]),
        'CREATE INDEX base_b ON base (b)',
        'CREATE VIEW v AS SELECT a FROM base',
        'CREATE TRIGGER trg AFTER INSERT ON base BEGIN SELECT 1; END',
        'CREATE TABLE seq (id INTEGER PRIMARY KEY AUTOINCREMENT, x)',
        ('INSERT INTO seq (x) VALUES (?)', [(k,) for k in range(3)]),
        'ANALYZE',
    ])
    c['fts.db'] = xtsql_make([
        'CREATE VIRTUAL TABLE docs USING fts5(body)',
        ('INSERT INTO docs VALUES (?)', [('hello world',), ('second document',)]),
        'CREATE TABLE plain (x)',
        "INSERT INTO plain VALUES ('p')",
    ])
    c['fts4.db'] = xtsql_make([
        'CREATE VIRTUAL TABLE f4 USING fts4(a, b)',
        ('INSERT INTO f4 VALUES (?, ?)', [('x y', 'z'), ('w', 'v')]),
    ])
    c['rtree.db'] = xtsql_make([
        'CREATE VIRTUAL TABLE r USING rtree(id, minx, maxx)',
        ('INSERT INTO r VALUES (?, ?, ?)', [(1, 0.5, 1.5), (2, -1, 1)]),
    ])
    for encoding in ('UTF-16le', 'UTF-16be'):
        c['%s.db' % encoding.lower()] = xtsql_make([
            'CREATE TABLE u (t TEXT, b BLOB, n)',
            ('INSERT INTO u VALUES (?,?,?)', [('caf\xe9', b'\xff\xfe', 1), ('\U0001F600 smile', b'', 2.5),
                                              ('中文', None, 'text')]),
            'CREATE TABLE "naméd" (x)',
        ], encoding=encoding)
    c['auto-vacuum.db'] = xtsql_make(xtsql_many(150), pragmas=['PRAGMA auto_vacuum = FULL'])
    c['incremental-vacuum.db'] = xtsql_make(xtsql_many(150), pragmas=['PRAGMA auto_vacuum = INCREMENTAL'])
    c['freelist.db'] = xtsql_make(xtsql_many(300) + ['DELETE FROM many WHERE id % 2 = 0'], vacuum=False)
    c['strict.db'] = xtsql_make([
        'CREATE TABLE s (a INTEGER, b REAL, c TEXT, d BLOB, e ANY) STRICT',
        ('INSERT INTO s VALUES (?,?,?,?,?)', [(1, 2.0, 'three', b'four', 5), (6, 7, '8', b'9', 'ten')]),
        'CREATE TABLE s2 (k INTEGER PRIMARY KEY, v TEXT) STRICT, WITHOUT ROWID',
        ('INSERT INTO s2 VALUES (?,?)', [(2, 'b'), (1, 'a')]),
    ])
    c['stored-generated.db'] = xtsql_make([
        'CREATE TABLE g (a INTEGER, b INTEGER GENERATED ALWAYS AS (a * 2) STORED, c TEXT)',
        ('INSERT INTO g (a, c) VALUES (?,?)', [(1, 'x'), (21, 'y')]),
    ])
    c['virtual-generated-empty.db'] = xtsql_make([
        'CREATE TABLE g (a INTEGER, b INTEGER AS (a + 1), c TEXT)',
        'CREATE TABLE h (z)',
        "INSERT INTO h VALUES ('h')",
    ])
    c['wide-keys.db'] = xtsql_make([
        'CREATE TABLE w (k INTEGER PRIMARY KEY, v)',
        ('INSERT INTO w VALUES (?,?)', [(-(2 ** 63) + k, k) for k in range(3)] + [(2 ** 63 - 1 - k, k) for k in range(3)]),
    ])
    nan = xtsql_make(['CREATE TABLE n (x, y)', "INSERT INTO n VALUES (1.5, 'a')"])
    c['nan.db'] = nan.replace(struct.pack('>d', 1.5), struct.pack('>Q', 0x7FF8000000000001))
    # schema mutations: change the sql text in sqlite_master
    base = c['types.db']
    # header mutations
    for name, (offset, value) in {
        'magic': (0, b'SQLite format 4\0'),
        'page-size-zero': (16, b'\x00\x00'),
        'page-size-odd': (16, b'\x03\x00'),
        'page-size-one': (16, b'\x00\x01'),
        'read-version': (19, b'\x03'),
        'write-version': (18, b'\x03'),
        'wal': (18, b'\x02\x02'),
        'reserved': (20, b'\x40'),
        'encoding-4': (56, b'\x00\x00\x00\x04'),
        'encoding-16le': (56, b'\x00\x00\x00\x02'),
        'pages-huge': (28, b'\x00\x01\x00\x00'),
        'pages-small': (28, b'\x00\x00\x00\x01'),
        'counter': (24, b'\x00\x00\x99\x99'),
        'schema-format': (44, b'\x00\x00\x00\x09'),
        'payload-fractions': (21, b'\x41\x21\x21'),
    }.items():
        m = bytearray(base)
        m[offset:offset + len(value)] = value
        c['hdr-%s.db' % name] = bytes(m)
    for k, cut in enumerate((0, 10, 15, 16, 99, 100, 101, 512, 4095, 4096, 4097, len(base) // 2, len(base) - 1)):
        c['cut%02d.db' % k] = base[:cut]
    many = c['many.db']
    for k, cut in enumerate((4096 * 2, 4096 * 3 + 100, len(many) - 4096, len(many) - 1)):
        c['cut-many%02d.db' % k] = many[:cut]
    for k in range(24):
        m = bytearray(many)
        page = 1 + k % (len(many) // 4096 - 1)
        offset = page * 4096 + (k * 37) % 16
        m[offset] ^= 0xFF
        c['flip-many%02d.db' % k] = bytes(m)
    for k in range(16):
        m = bytearray(base)
        offset = 100 + k
        m[offset] ^= 0x55
        c['flip-page1-%02d.db' % k] = bytes(m)
    return c


def xtsql_questions(corpus):
    questions = []

    def ask(_name, *argv):
        questions.append({'unit': 'xtsql', 'argv': list(argv), 'input': 'h:' + corpus[_name].hex()})
    for name in corpus:
        ask(name)
        if not name.startswith(('cut', 'flip')):
            ask(name, '-l')
            ask(name, '-v', 'db')
    for name in ('types.db', 'names.db', 'without-rowid.db'):
        for argv in (['db/*/0'], ['db/*/*/*'], ['-j', 'db/*/1/*'], ['-r', 'db/[a-z]+$'], ['-x', 'db/*/*/*'], ['-l', '*'],
                     ['db/types/3/t'], ['-L'], ['-F']):
            ask(name, *argv)
    return questions


def xtsql_main():
    xtsql_OUT.mkdir(parents=True, exist_ok=True)
    corpus = xtsql_corpus()
    folder = xtsql_OUT / 'corpus'
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True, exist_ok=True)
    for name, data in corpus.items():
        (folder / name).write_bytes(data)
    questions = xtsql_questions(corpus)
    with open(xtsql_OUT / 'q.jsonl', 'w', encoding='utf8', newline='\n') as stream:
        for q in questions:
            stream.write(json.dumps(q) + '\n')
    size = sum(len(q['input']) for q in questions)
    print('xtsql: %d files, %d questions, %.1f MB input' % (len(corpus), len(questions), size / 1e6))


# =============================================================================================
# xtrpa
# =============================================================================================

xtrpa_OUT = Path('temp/arc2/xtrpa')


xtrpa_BODY = b'The quick brown fox jumps over the lazy dog. ' + bytes(range(256))


xtrpa_BASE = 34


def xtrpa_archive(index, version='3.0', key=0, body=xtrpa_BODY, header=None, level=9):
    """
    Writes an archive. The index is a pickle, or a function that returns the pickle for the
    offset of the body.
    """
    def head(position):
        if header is not None:
            return header(position)
        if version == '2.0':
            return ('RPA-2.0 %016x\n' % position).encode()
        if version in ('3.2', '4.0'):
            return ('RPA-%s %016x 00000000 %08x\n' % (version, position, key)).encode()
        return ('RPA-%s %016x %08x\n' % (version, position, key)).encode()
    if version == '1.0':
        return zlib.compress(index(0) if callable(index) else index, level)
    base = len(head(0))
    if callable(index):
        index = index(base)
    return head(base + len(body)) + body + zlib.compress(index, level)


def xtrpa_plain(proto, version='3.0', key=0, multi=False):
    """
    An archive as a writer for this version of the format produces it.
    """
    def index(base):
        files = {
            'script.rpy': [(base ^ key, 9 ^ key, '')],
            'images/fox.png': [((base + 10) ^ key, 9 ^ key)],
            'audio/caf\xe9.ogg': [((base + 45) ^ key, 16 ^ key, '')],
            'data\\win\\\u00fc\u4e2d.bin': [((base + 45) ^ key, 256 ^ key, 'RPA\xff')],
            'empty': [(base ^ key, 0 ^ key, '')],
        }
        if multi:
            files['multi.bin'] = (
                (base ^ key, 3 ^ key, ''), ((base + 4) ^ key, 5 ^ key, 'xy'), ((base + 10) ^ key, 5 ^ key))
            files['list.bin'] = [(base ^ key, 3 ^ key, ''), ((base + 4) ^ key, 5 ^ key, 'xy')]
        return pickle.dumps(files, proto)
    return xtrpa_archive(index, version, key)


def xtrpa_raw(code, **kw):
    return xtrpa_archive(code, **kw)


def xtrpa_int(n):
    if 0 <= n < 256:
        return b'K' + bytes([n])
    if 0 <= n < 65536:
        return b'M' + struct.pack('<H', n)
    return b'J' + struct.pack('<i', n)


def xtrpa_entry(offset=0, length=5, *more):
    return b'(' + xtrpa_int(xtrpa_BASE + offset) + xtrpa_int(length) + b''.join(more) + b't'


def xtrpa_one(*a):
    return b']' + xtrpa_entry(*a) + b'a'


def xtrpa_str(text):
    data = text.encode('utf8')
    return b'X' + struct.pack('<I', len(data)) + data


def xtrpa_dict(*pairs):
    """
    A pickle of a dictionary from pairs of pickled keys and values.
    """
    return b'\x80\x02}' + b''.join(k + v + b's' for k, v in pairs) + b'.'


def xtrpa_keys(*keys):
    return xtrpa_dict(*((k, xtrpa_one(i, 4)) for i, k in enumerate(keys)))


def xtrpa_values(*values):
    return xtrpa_dict(*((xtrpa_str('f%d' % i), v) for i, v in enumerate(values)))


def xtrpa_pickles():
    """
    Hand-written pickles: every opcode that the unit permits with its edge cases, and those
    that it does not permit.
    """
    E = xtrpa_entry
    O = xtrpa_one
    S = xtrpa_str
    K = xtrpa_keys
    V = xtrpa_values
    D = xtrpa_dict
    P = xtrpa_int
    u8 = lambda n: struct.pack('<Q', n)  # noqa
    cases = {}
    # numbers as keys: the path is the representation of the key
    for k, line in enumerate([
        b'00', b'01', b'010', b'1_0', b' 1', b'1 ', b'0x10', b'08', b'-1', b'+1', b'2147483647',
        b'2147483648', b'-2147483648', b'-2147483649', b'99999999999999999999', b'-0', b'', b'0',
        b'007', b'0_1', b'1__0', b'_1', b'1_', b'\t7', b'7\r', b'1.0', b'abc', b'017777777777',
        b'020000000000', b'0o17', b'0b11', b'00 ', b' 01', b'+0', b'000', b'1\x00', b'9' * 30,
    ]):
        cases['int%02d' % k] = K(b'I' + line + b'\n')
    for k, line in enumerate([
        b'5L', b'5', b'010L', b'0x10L', b'-7L', b'1_0L', b'L', b'', b'5LL', b' 5L', b'5 L', b'00L',
        b'123456789012345678901234567890L', b'0L', b'-0L', b'5l',
    ]):
        cases['long%02d' % k] = K(b'L' + line + b'\n')
    for k, line in enumerate([
        b'1.5', b'inf', b'-inf', b'nan', b'1_0.0', b' 1.0', b'1.0 ', b'1e3', b'1e400', b'.5', b'5.',
        b'', b'1', b'Infinity', b'NAN', b'0x1p3', b'-0.0', b'1e-400', b'1,5', b'1e', b'+2.50',
        b'1.0000000000000002', b'1e16', b'1e22', b'123456789.125', b'1e-5', b'0.0001',
    ]):
        cases['float%02d' % k] = K(b'F' + line + b'\n')
    for k, line in enumerate([
        b"'abc'", b'"abc"', b"'a\\x41\\n\\t\\\\b'", b"'", b"''", b'""', b"'abc\"", b'abc', b"'ab",
        b"'caf\\xe9'", b"'caf\xe9'", b"'\\101\\7\\08'", b"'\\q'", b"'a\\'b'", b"'\\x4'", b"'a\\'",
        b"'tab\\there'", b"'\\400'", b'"it\'s"', b"'a/b/c.txt'", b"'..\\\\x'", b"'\\\\'",
    ]):
        cases['string%02d' % k] = K(b'S' + line + b'\n')
    for k, line in enumerate([
        b'abc', b'caf\xe9', b'\\u00e9\\u4e2d', b'\\\\u0041', b'\\\\\\u0041', b'\\u12', b'\\U0001F600',
        b'\\U00110000', b'\\ud800', b'a\\b', b'\\', b'', b'\\u00zz', b'x\\U0000004', b'a\\nb',
    ]):
        cases['unicode%02d' % k] = K(b'V' + line + b'\n')
    cases['binstring'] = K(b'T\x03\x00\x00\x00a\xe9c', b'U\x02\xff\x80', b'U\x00', b'T\x00\x00\x00\x00')
    cases['binstring_neg'] = K(b'T\xff\xff\xff\xffabc')
    cases['binstring_short'] = K(b'T\x09\x00\x00\x00abc')
    cases['binunicode'] = K(b'X\x03\x00\x00\x00a\xc3\xa9', b'\x8c\x02\xc3\xbc', b'\x8d' + u8(3) + b'\xe4\xb8\xad')
    cases['binunicode_bad'] = K(b'X\x02\x00\x00\x00a\xff')
    cases['binunicode_surrogate'] = K(b'X\x03\x00\x00\x00\xed\xa0\x80')
    cases['binunicode8_huge'] = K(b'\x8d' + u8(1 << 63) + b'abc')
    cases['binunicode8_long'] = K(b'\x8d' + u8(1 << 40) + b'abc')
    cases['binbytes'] = K(b'B\x03\x00\x00\x00a\xe9\x00', b'C\x02\'"', b'\x8e' + u8(1) + b'\\', b'C\x00')
    cases['binbytes8_huge'] = K(b'\x8e' + u8((1 << 64) - 1))
    cases['bytearray_key'] = K(b'\x96' + u8(2) + b'ab')
    cases['binint'] = K(b'J\xff\xff\xff\xff', b'J\x00\x00\x00\x80', b'K\xff', b'M\xff\xff', b'J\x00\x00\x01\x00')
    cases['long1'] = K(b'\x8a\x00', b'\x8a\x01\xff', b'\x8a\x02\xff\x00', b'\x8a\x09' + b'\xff' * 8 + b'\x00',
        b'\x8b\x02\x00\x00\x00\x00\x80', b'\x8b\x00\x00\x00\x00')
    cases['long4_neg'] = K(b'\x8b\xff\xff\xff\xff')
    cases['long1_short'] = K(b'\x8a\x05\x01')
    cases['binfloat'] = K(b'G' + struct.pack('>d', 2.5), b'G' + struct.pack('>d', float('inf')),
        b'G' + struct.pack('>d', -0.0), b'G' + struct.pack('>d', 1e100), b'G' + struct.pack('>d', 5e-324),
        b'G' + struct.pack('>d', 0.1))
    cases['binfloat_nan'] = K(b'G' + struct.pack('>d', float('nan')), b'G' + struct.pack('>d', float('nan')))
    cases['nan_same'] = D((b'G' + struct.pack('>d', float('nan')) + b'q\x00', O(0, 2)), (b'h\x00', O(1, 2)))
    cases['none_bool'] = K(b'N', b'\x88', b'\x89')
    cases['equal_keys'] = K(b'K\x01', b'G' + struct.pack('>d', 1.0), b'\x88', b'K\x00', b'\x89', b'I00\n',
        b'G' + struct.pack('>d', 0.0), b'\x8a\x01\x01', S('1'), b'C\x011')
    cases['equal_big'] = K(b'\x8a\x09' + b'\x00' * 7 + b'\x01\x00', b'G' + struct.pack('>d', 2.0 ** 56))
    cases['same_str'] = K(S('a'), S('b'), S('a'), b"S'a'\n", b'Va\n', b'U\x01a', b'C\x01a')
    cases['tuples'] = K(b')', b'K\x01\x85', b'K\x01K\x02\x86', b'K\x01' + S('a') + b'N\x87',
        b'(K\x01K\x02K\x03K\x04t', b'K\x01K\x02\x86\x85', b'(' + S("it's") + b'C\x02\x00"' + b'G' + struct.pack('>d', 1.5) + b't')
    cases['tuple_equal'] = K(b'K\x01K\x02\x86', b'\x88G' + struct.pack('>d', 2.0) + b'\x86', b'(K\x01K\x02t')
    cases['tuple_list_key'] = K(b']\x85')
    cases['list_key'] = K(b']')
    cases['dict_key'] = K(b'}')
    cases['set_key'] = K(b'\x8f')
    cases['frozenset_keys'] = K(b'(\x91', b'(K\x07\x91', b'(K\x07K\x07\x91')
    cases['frozenset_equal'] = K(b'(K\x07\x91', b'(G' + struct.pack('>d', 7.0) + b'\x91')
    cases['frozenset_two'] = K(b'(K\x07K\x08\x91')
    cases['frozenset_list'] = K(b'(]\x91')
    cases['tuple1_under'] = D((b'\x85', O()))
    cases['tuple2_under'] = b'\x80\x02K\x01\x86.'
    cases['tuple3_mark'] = b'\x80\x02}K\x01(K\x02K\x03\x87.'
    # the shape of the index
    for name, code in {
        'root_list': b']', 'root_none': b'N', 'root_tuple': b')', 'root_int': b'K\x05', 'root_str': S('x'),
        'root_set': b'\x8f', 'root_empty': b'}',
    }.items():
        cases[name] = b'\x80\x02' + code + b'.'
    cases['entries'] = V(
        b']', b')', b'}', S(''), b'C\x00', b'\x8f', b'(\x91', b'\x96' + u8(0),
        O(0, 3), E(0, 3) + b'\x85', b'}K\x00' + E(1, 3) + b's',
        b'(' + E(0, 3) + E(4, 5) + b't', b'(' + E(0, 3) + E(4, 5) + E(10, 5) + b'l',
        b']' + E(0, 3) + b'a' + E(4, 5) + b'a', b'}' + E(0, 3) + b'Ns' + E(4, 5) + b'Ns',
    )
    for name, code in {
        'none': b'N', 'int': b'K\x05', 'str1': S('x'), 'str2': S('xy'), 'bytes1': b'C\x01x', 'bytes2': b'C\x02xy',
        'set1': b'\x8f(' + E() + b'\x90', 'set2': b'\x8f(' + E(0, 3) + E(4, 5) + b'\x90',
        'set2same': b'\x8f(' + E(0, 3) + E(0, 3) + b'\x90', 'fset1': b'(' + E() + b'\x91',
        'fset2': b'(' + E(0, 3) + E(4, 5) + b'\x91', 'dict1_nokey': b'}K\x01' + E() + b's',
        'dict1_false': b'}\x89' + E() + b's', 'dict1_float': b'}G' + struct.pack('>d', 0.0) + E() + b's',
        'dict1_prefix': b'}K\x00' + E(0, 5, S('p')) + b's', 'dict2_int': b'}K\x00' + E() + b'sK\x01' + E() + b's',
        'float': b'G' + struct.pack('>d', 1.0), 'true': b'\x88', 'bytearray1': b'\x96' + u8(1) + b'x',
        'list_int': b']K\x01a', 'list_none2': b'(NNl', 'tuple_strs': b'(' + S('ab') + S('cd') + b't',
    }.items():
        cases['entries_' + name] = V(code)
    cases['entry_shapes'] = V(
        b']' + b'(' + P(xtrpa_BASE) + P(3) + b'l' + b'a',
        b']' + b'C\x02\x22\x03' + b'a',
        b']' + b'C\x03\x22\x03\x00' + b'a',
        b']' + b'\x96' + u8(2) + b'\x22\x03' + b'a',
        b']' + b'}' + P(xtrpa_BASE) + b'Ns' + P(3) + b'Ns' + b'a',
        b']' + E(0, 3, b'N') + b'a',
        b']' + E(0, 3, S(''), P(99), b'N') + b'a',
        b']' + b'(\x88\x88t' + b'a',
        b']' + b'(\x89\x89t' + b'a',
        b']' + b'(' + P(xtrpa_BASE) + b'J\xff\xff\xff\xfft' + b'a',
        b']' + b'(' + P(xtrpa_BASE) + b'J\xfd\xff\xff\xff' + S('pre') + b't' + b'a',
        b']' + b'(' + b'\x8a\x09' + b'\x00' * 8 + b'\x01' + b'K\x00t' + b'a',
        b']' + b'(J\x00\x00\x00\x7fK\x00t' + b'a',
        b']' + E(0, 0) + b'a',
        b']' + E(301, 0) + b'a',
        b']' + E(300, 1) + b'a',
    )
    for name, code in {
        'short': b'(' + P(xtrpa_BASE) + b't', 'empty': b')', 'str': S('ab'), 'str1': S('a'), 'none': b'N',
        'int': b'K\x05', 'float_offset': b'(G' + struct.pack('>d', 34.0) + b'K\x03t',
        'float_length': b'(K\x22G' + struct.pack('>d', 3.0) + b't', 'none_offset': b'(NK\x03t',
        'str_length': b'(K\x22' + S('3') + b't', 'negative': b'(J\xff\xff\xff\xffK\x03t',
        'long': E(0, 400), 'past': E(300, 2), 'huge': b'(K\x22\x8a\x09' + b'\x00' * 8 + b'\x01t',
        'bytes1': b'C\x01\x22', 'set': b'\x8f(K\x22K\x03\x90', 'fset1': b'(K\x22\x91',
        'bytes_length': b'(K\x22C\x01\x03t', 'frozenset2': b'(K\x22K\x03\x91',
    }.items():
        cases['entry_' + name] = V(b']' + code + b'a')
    for name, code in {
        'str': S('pre\xff'), 'str_wide': S('pre\u0100'), 'bytes': b'C\x03\x00\xff\n', 'bytearray': b'\x96' + u8(2) + b'ba',
        'tuple': b'K\x41K\x42\x86', 'list': b']K\x41aK\x42a', 'dict': b'}K\x41NsK\x42Ns', 'int': b'K\x07',
        'true': b'\x88', 'false': b'\x89', 'zero': b'K\x00', 'float': b'G' + struct.pack('>d', 1.5),
        'float_zero': b'G' + struct.pack('>d', 0.0), 'empty_tuple': b')', 'empty_list': b']', 'empty_bytes': b'C\x00',
        'tuple_big': b'M\x00\x01\x85', 'tuple_neg': b'J\xff\xff\xff\xff\x85', 'tuple_str': S('A') + b'\x85',
        'tuple_bool': b'\x88\x89\x86', 'set1': b'\x8f(K\x41\x90', 'set2': b'\x8f(K\x41K\x42\x90',
        'fset1': b'(K\x41\x91', 'tuple_float': b'G' + struct.pack('>d', 65.0) + b'\x85', 'none': b'N',
        'string': b"S'old'\n", 'binstring': b'U\x02\xe9\xff', 'nan': b'G' + struct.pack('>d', float('nan')),
        'empty_set': b'\x8f', 'empty_dict': b'}', 'tuple_none': b'N\x85',
    }.items():
        cases['prefix_' + name] = V(b']' + E(0, 3, code) + b'a', b'(' + E(0, 3, code) + E(4, 2, code) + b't')
    cases['prefix_negative_offset'] = V(b'(' + E(0, 3) + b'(J\xff\xff\xff\xffK\x03' + S('\u0100') + b'tt')
    # the stack and the memo
    cases['memo'] = D(
        (S('a') + b'q\x00', O(0, 3) + b'q\x01'), (S('b'), b'h\x01'), (b'h\x00', O(4, 2)),
        (S('c') + b'p7\n', b'g1\n'), (b'g7\n' + b'0' + S('d') + b'r\x00\x01\x00\x00', b'j\x01\x00\x00\x00'),
        (b'j\x00\x01\x00\x00' + b'\x94' + b'0' + S('e'), b'h\x04'))
    cases['memo_shared'] = D((S('a'), b']q\x05'), (S('b'), b'h\x05' + E(0, 3) + b'a'), (S('c'), b'h\x05' + E(4, 2) + b'a'))
    cases['memoize'] = b'\x80\x04}\x94\x8c\x01a\x94]\x94' + E(0, 3) + b'\x94as\x8c\x01b\x94h\x02s\x8c\x01c\x94h\x03\x85s.'
    cases['memoize_sparse'] = b'\x80\x04}q\x05' + S('a') + b'\x94' + O() + b'q\x01s' + S('b') + b'h\x01s.'
    for name, code in {
        'get_missing': b'h\x09', 'get_missing_long': b'j\xff\xff\xff\xff', 'get_text_missing': b'g5\n',
        'get_text_negative': b'g-1\n', 'get_text_bad': b'gx\n', 'get_text_empty': b'g\n',
        'put_negative': S('a') + b'p-1\n', 'put_empty': S('a') + b'p\n', 'put_bad': S('a') + b'pz\n',
        'put_space': S('a') + b'p 3 \ng03\n', 'put_under': b'p0\n', 'put_bool': S('a') + b'p01\ng1\n',
        'put_big': S('a') + b'p99999999999999999999999\n', 'get_big': b'g99999999999999999999999\n',
        'binput_under': b'(q\x00', 'memoize_under': b'(\x94', 'put_under_text': b'(p0\n',
        'put_large': S('a') + b'r\x00\x00\x10\x00' + b'j\x00\x00\x10\x00',
        'put_huge': S('a') + b'r\xff\xff\xff\xff',
    }.items():
        cases['memo_' + name] = b'\x80\x02}' + code + O() + b's.'
    for name, code in {
        'pop': S('a') + S('b') + b'0' + O() + b's', 'pop_under': b'000', 'pop_mark': b'(0' + S('a') + O() + b's',
        'pop_mark_items': b'(' + S('a') + S('b') + b'1' + S('c') + O() + b's',
        'pop_mark_none': b'1', 'pop_fence': S('a') + b'(00' + O() + b's', 'pop_fence_under': b'(' + S('a') + b'00',
        'dup': S('a') + O() + b'2' + b'0s', 'dup_under': b'(2', 'dup_list': S('a') + b']2' + E() + b'a0s',
        'mark_stop': S('a') + O() + b's(', 'mark_top': b'(' + S('a') + O(),
        'tuple_nomark': b't', 'list_nomark': b'l', 'dict_nomark': b'd', 'frozenset_nomark': b'\x91',
        'setitems_nomark': b'u', 'additems_nomark': b'\x90',
        'dict_op': b'(' + S('a') + O() + S('b') + O(4, 2) + b'd' + b'q\x00' + b'0' + S('n') + O() + b's',
        'setitems': b'(' + S('a') + O() + S('b') + O(4, 2) + b'u', 'setitems_empty': b'(u',
        'setitems_odd': b'(' + S('a') + O() + S('b') + b'u', 'setitems_tuple': b'0)(' + S('a') + O() + b'u',
        'setitems_bottom': b'0(' + S('a') + O() + b'u',
        'setitem_under': b's', 'setitem_under2': b'0' + S('a') + O() + b's',
        'setitem_fence': b'(' + S('a') + O() + b's', 'setitem_unhashable': b']' + O() + b's',
        'setitem_list': S('a') + b']Na' + b'K\x00' + E() + b's' + b's',
        'setitem_list_neg': S('a') + b']Na' + b'J\xff\xff\xff\xff' + E() + b's' + b's',
        'setitem_list_range': S('a') + b']Na' + b'K\x01' + E() + b's' + b's',
        'setitem_list_str': S('a') + b']Na' + S('0') + E() + b's' + b's',
        'setitem_tuple': S('a') + b'N\x85' + b'K\x00' + E() + b's' + b's',
        'setitem_bytearray': S('a') + b']' + E(0, 3, b'\x96' + u8(2) + b'ab' + b'K\x01K\x5as') + b'as',
        'setitem_bytearray_big': S('a') + b']' + E(0, 3, b'\x96' + u8(2) + b'ab' + b'K\x01M\x00\x01s') + b'as',
        'setitem_str': S('a') + S('b') + b'K\x00' + S('c') + b's',
        'append_under': b'a', 'append_fence': b'](Na', 'append_dict': S('a') + O() + b'a',
        'append_tuple': S('a') + b')' + E() + b'as', 'append_self': S('a') + b']2a' + b's',
        'append_bytearray': S('a') + b']' + E(0, 3, b'\x96' + u8(1) + b'a' + b'K\x62a') + b'as',
        'append_bytearray_str': S('a') + b']' + E(0, 3, b'\x96' + u8(1) + b'a' + S('b') + b'a') + b'as',
        'append_bytearray_big': S('a') + b']' + E(0, 3, b'\x96' + u8(1) + b'a' + b'M\x00\x01a') + b'as',
        'append_set': S('a') + b'\x8f' + E() + b'as',
        'additems_empty': S('a') + b'\x8f(\x90s', 'additems_list': S('a') + b'](' + E() + b'\x90s',
        'additems_frozenset': S('a') + b'(\x91(' + E() + b'\x90s', 'additems_unhashable': S('a') + b'\x8f(]\x90s',
        'additems_bottom': b'0(' + E() + b'\x90', 'frame': b'\x95' + u8(3) + S('a') + O() + b's',
        'frame_long': b'\x95' + u8(4000) + S('a') + O() + b's', 'frame_huge': b'\x95' + u8((1 << 64) - 1) + S('a') + O() + b's',
        'frame_short': b'\x95\x01\x00', 'frame_zero': b'\x95' + u8(0) + S('a') + O() + b's',
        'proto5': b'\x80\x05' + S('a') + O() + b's', 'proto6': b'\x80\x06' + S('a') + O() + b's',
        'proto255': b'\x80\xff', 'proto_cut': b'\x80',
    }.items():
        cases['stack_' + name] = b'\x80\x02}' + code + b'.'
    cases['no_stop'] = b'\x80\x02}' + S('a') + O() + b's'
    cases['empty'] = b''
    cases['stop_only'] = b'.'
    cases['trailing'] = xtrpa_keys(S('a')) + b'\xff\xffgarbage'
    cases['two_pickles'] = xtrpa_keys(S('a')) + xtrpa_keys(S('b'))
    cases['proto_late'] = b'}\x80\x02' + S('a') + O() + b's.'
    cases['duplicates'] = D((S('a'), O(0, 1)), (S('b'), O(1, 1)), (S('a'), O(2, 1)), (S('A'), O(3, 1)), (S('a/'), O(4, 1)))
    cases['paths'] = K(S(''), S('/'), S('..'), S('a/../b'), S('a\\b'), S('./c'), S('d//e'), S(' '), S('x\x00y'),
        S('C:\\dir\\f'), S('...'), S('a/.../b'), S('\u202e'), S('a\nb'), S('{root}{path}'), S('caf\xe9'))
    cases['paths_empty'] = K(S(''), S('.'), S('./'))
    # what the unit does not permit
    for name, code in {
        'global': b'cos\nsystem\n' + S('echo hostile') + b'\x85R', 'inst': b'(' + S('echo') + b'ios\nsystem\n',
        'obj': b'(cos\nsystem\n' + S('echo') + b'o', 'newobj': b'cbuiltins\nobject\n)\x81',
        'newobj_ex': b'cbuiltins\nobject\n)}\x92', 'stack_global': S('os') + S('system') + b'\x93',
        'build': b'}}b', 'persid': b'P1\n', 'binpersid': b'K\x01Q', 'ext1': b'\x82\x01', 'ext2': b'\x83\x01\x00',
        'ext4': b'\x84\x01\x00\x00\x00', 'appends': b'](' + E() + E() + b'e', 'next_buffer': b'\x97',
        'readonly_buffer': b'\x97\x98', 'reduce': b'K\x01K\x02R', 'unknown_ff': b'\xff', 'unknown_00': b'\x00',
        'unknown_space': b' ', 'unknown_newline': b'\n', 'unknown_99': b'\x99', 'unknown_A': b'A',
        'global_cut': b'cos\nsys', 'builtins_eval': b'cbuiltins\neval\n' + S('1+1') + b'\x85R',
    }.items():
        cases['hostile_' + name] = b'\x80\x02}' + S('a') + code + b's.'
    cases['hostile_after_stop'] = xtrpa_keys(S('a')) + b'cos\nsystem\n' + S('echo') + b'\x85R.'
    cases['hostile_first'] = b'cos\nsystem\n(S\'echo hostile\'\ntR.'
    return cases


def xtrpa_headers():
    index = xtrpa_keys(xtrpa_str('a'))
    z = zlib.compress(index, 9)
    body = xtrpa_BODY

    def with_header(text, pad=0):
        head = text.encode('latin1') if isinstance(text, str) else text
        return head + body[:max(0, xtrpa_BASE - len(head))] + body + z

    position = xtrpa_BASE + len(body)
    # The entry of the index refers to the offset 34; shorter headers are padded up to it.
    cases = {}
    for k, text in enumerate([
        'RPA-3.0 %016x 00000000\n', 'RPA-3.0 %x\n', 'RPA-3.0 %x', 'RPA-3.0 0x%x 0\n', 'RPA-3.0 +%x\n',
        'RPA-3.0\t%x\r\n', 'RPA-3.0\x1c%x\x1f0\n', 'RPA-3.0 %x 0 0 0 0\n', 'RPA-2.0 %x\n', 'RPA-2.0 %x zz\n',
        'RPA-3.2 %x 9999 0\n', 'RPA-3.2 %x\n', 'RPA-3.2 %x notanumber\n', 'RPA-4.0 %x zz 0\n',
        'RPA-10.5 %x 12 0\n', 'RPA-3.1 %x 0\n', 'RPA-3.1 %x zz 0\n', 'RPA-3 %x\n', 'RPA-3.0.1 %x\n',
        'RPA-x.y %x\n', 'RPA-03.00 %x\n', 'RPA-3_0.0 %x\n', 'RPA- %x\n', 'RPA-3. %x\n', 'RPA-.0 %x\n',
        'RPA--3.0 %x\n', 'RPA-+3.-0 %x\n', 'RPA-3.0', 'RPA-3.0\n', 'RPA-', 'RPA', 'RPA-3.0 \n%x\n',
        'RPA-3.0 %x\xe9\n', 'RPA-\xe9.0 %x\n', 'RPA-3.0 %xg\n', 'RPA-3.0 -1\n', 'RPA-3.0 0\n',
        'RPA-3.0 ffffffffffffffffffffffff\n', 'RPA-3.0 %x 1_0 1_0\n', 'RPA-3.0 0X%x\n', 'RPA-3.0 %x -0\n',
        'rpa-3.0 %x\n', 'RPA-3.0  %x  \n', ' RPA-3.0 %x\n', 'RPA-3.0 _%x\n', 'RPA-3.0 %x_\n',
        'RPA-3.0 0x_%x\n', 'RPA-3.0 0b1\n', 'RPA-3.0 0o7\n', 'RPA-3.0\x0b%x\x0c\n', 'RPA-3.0\x00%x\n',
        'RPA-3.0\x85%x\n', 'RPA-1.0 %x\n', 'RPA-0.0 %x\n', 'RPA-3.2 %x 0\n', 'RPA-3.2 %x 0 0 \n',
        'RPA-' + '1' * 252 + '.0 %x\n', 'RPA-' + '1' * 253 + '.0 %x\n', 'RPA-' + '1' * 5000 + '.0 %x\n',
    ]):
        if '%' in text:
            text = text % position
        cases['header%02d' % k] = with_header(text)
    cases['header_xy'] = b'XYZ' + body + z
    cases['header_none'] = b''
    cases['header_zlib'] = b'\x78\x9c'
    cases['header_zlib_other'] = zlib.compress(index, 1)
    cases['header_x'] = b'\x78'
    cases['header_past'] = with_header('RPA-3.0 %x\n' % (position + 1000))
    cases['header_before'] = with_header('RPA-3.0 %x\n' % (position - 1))
    cases['index_trailing'] = with_header('RPA-3.0 %x\n' % position) + b'trailing data'
    cases['index_plain'] = ('RPA-3.0 %016x 00000000\n' % position).encode() + body + index
    cases['index_raw'] = ('RPA-3.0 %016x 00000000\n' % position).encode() + body + z[2:-4]
    cases['index_empty'] = ('RPA-3.0 %016x 00000000\n' % position).encode() + body
    return cases


def xtrpa_keyed():
    cases = {}
    for name, key in {'key_deadbeef': 0xDEADBEEF, 'key_1': 1, 'key_big': 0x123456789ABCDEF0}.items():
        cases[name] = xtrpa_plain(2, '3.0', key)
    index = xtrpa_keys(xtrpa_str('a'))

    def keyed(keys):
        def header(position):
            return ('RPA-3.0 %016x %s\n' % (position, keys)).encode()
        return header
    # The header has to end at the offset 34 for the entry of the index.
    for k, keys in enumerate(['00000001', '-0000001', '11 11 01', '0x000001', '+0000007', '000000ff', '7fffffff', '-fffffff']):
        cases['keys%d' % k] = xtrpa_archive(index, header=keyed(keys))
    def entry(offset, length, key):
        return xtrpa_dict((xtrpa_str('a'), b'](' + xtrpa_long(offset ^ key) + xtrpa_long(length ^ key) + b'ta'))
    for k, key in enumerate([-1, -2, 0x11, 0x7fffffff]):
        text = '%08x' % key if key >= 0 else '-%07x' % -key
        cases['keyx%d' % k] = xtrpa_archive(entry(xtrpa_BASE + 4, 5, key), header=keyed(text))
    return cases


def xtrpa_long(n):
    data = n.to_bytes(n.bit_length() // 8 + 1, 'little', signed=True)
    return b'\x8a' + bytes([len(data)]) + data


def xtrpa_mutations():
    cases = {}
    for proto in (0, 2, 4):
        good = xtrpa_plain(proto, '3.0', 0x1F)
        step = max(1, len(good) // 24)
        for cut in range(0, len(good), step):
            cases['cut_p%d_%04d' % (proto, cut)] = good[:cut]
        for k in range(0, 40):
            data = bytearray(good)
            data[k] ^= 0x21
            cases['flip_head_p%d_%02d' % (proto, k)] = bytes(data)
        for k in range(len(good) - 60, len(good), 3):
            data = bytearray(good)
            data[k] ^= 0x80
            cases['flip_tail_p%d_%04d' % (proto, k)] = bytes(data)
    # mutations of the pickle before it is compressed

    def index(base, proto):
        files = {'a.txt': [(base, 9, '')], 'b/c': ((base + 4, 2, 'p'), (base + 8, 3)), 'n': [(base, 1 << 40)]}
        return pickle.dumps(files, proto)
    for proto in range(6):
        good = index(xtrpa_BASE, proto)
        for k in range(len(good)):
            for mask in (0x01, 0x20, 0x80, 0xFF):
                data = bytearray(good)
                data[k] ^= mask
                cases['pickle_p%d_%03d_%02x' % (proto, k, mask)] = xtrpa_archive(bytes(data))
        for k in range(1, len(good)):
            cases['pickle_p%d_cut%03d' % (proto, k)] = xtrpa_archive(good[:k])
    return cases


def xtrpa_corpus():
    corpus = {}
    for version in ('1.0', '2.0', '3.0', '3.2', '4.0'):
        for proto in range(6):
            corpus['plain_v%s_p%d' % (version, proto)] = xtrpa_plain(proto, version, 0 if version < '3' else 0x42)
    for proto in range(6):
        corpus['multi_p%d' % proto] = xtrpa_plain(proto, '3.0', 0xDEADBEEF, multi=True)
    for name, code in xtrpa_pickles().items():
        corpus['pk_' + name] = xtrpa_raw(code)
    corpus.update(xtrpa_headers())
    corpus.update(xtrpa_keyed())
    corpus['v1_entries'] = xtrpa_archive(xtrpa_dict(
        (xtrpa_str('head'), b'](K\x00K\x02ta'), (xtrpa_str('all'), b'](K\x00J\xff\xff\xff\xffta')), '1.0')
    corpus.update(xtrpa_mutations())
    return corpus


def xtrpa_questions(corpus):
    questions = []

    def ask(_name, *argv, **meta):
        question = {"unit": "xtrpa", "argv": list(argv), "input": "h:" + corpus[_name].hex()}
        if meta:
            question['meta'] = meta
        questions.append(question)
    for name in corpus:
        ask(name)
        if not name.startswith(('pickle_', 'cut_', 'flip_')):
            ask(name, '-l')
    for name in ('plain_v3.0_p2', 'multi_p0', 'pk_paths', 'pk_duplicates', 'pk_tuples'):
        for argv in (
            ['script.rpy'], ['*.png'], ['-r', '.*\\.(png|ogg)$'], ['-l', 'images/*'], ['-x', '*.png'], ['-d'],
            ['-j'], ['-P', 'name'], ['-P', 'name', '-l'], ['-z', 'fox'], ['-zz', 'ox.p'], ['-e', 'FOX.PNG'],
            ['FOX.PNG'], ['-l', '-r', '[ab]'], ['a', 'a'], ['-l', '*', '-x', 'a*'], ['nothing'], ['-F'],
            ['-l', 'a/1'], ['-l', 'A'], ['-le', 'A'], ['data/win/*'], ['-l', '(*'],
        ):
            ask(name, *argv)
        ask(name, '-j', path={'s': 'root/dir'})
        ask(name, '-j', '-P', 'name', name={'b': 'h:' + b'base'.hex()})
        ask(name, '-j', '-l', path={'s': '../up'})
    return questions


def xtrpa_main():
    corpus = xtrpa_corpus()
    folder = xtrpa_OUT / 'corpus'
    folder.mkdir(parents=True, exist_ok=True)
    for name, data in corpus.items():
        (folder / (name + '.rpa')).write_bytes(data)
    with open(xtrpa_OUT / 'q.jsonl', 'w', encoding='utf8', newline='\n') as stream:
        for question in xtrpa_questions(corpus):
            stream.write(json.dumps(question) + '\n')
    print('xtrpa: %d files, see %s' % (len(corpus), xtrpa_OUT / 'q.jsonl'))


def arc2_main():
    units = sys.argv[1:] or ['xtiso', 'xtvhd', 'xtdmg', 'xtwim', 'xtchm', 'xtsim', 'xtdmp', 'xtsql', 'xtrpa']
    del sys.argv[1:]
    for unit in units:
        globals()[F'{unit}_main']()


if __name__ == '__main__':
    arc2_main()
