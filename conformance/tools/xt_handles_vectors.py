"""
Generates differential test vectors for the format checks of the archive handler units that `xt`
consults: for a corpus of buffers, what the class method `handles` of each unit returns.

The corpus is built here: file headers made with real tools where the standard library has one
(sqlite3, zipfile, tarfile, gzip, email), `makecab.exe` for a cabinet, the header of a help file
and one small executable of the operating system, a minimal PE file assembled by hand, and for
every magic byte sequence its exact prefix, near misses, truncations and shifted copies. No file
is executed. Only the buffers are chosen here; every verdict is computed by the reference.

The checks are called the way `xt` calls them, with a `bytearray`.

The output is a JSON lines file with one object per line:

    {"unit": name, "label": text, "input": hex, "verdict": "yes" | "no" | "maybe" | "raises:<type>"}

Small buffers are given to every unit, large ones only to the units they were made for.

usage: xt_handles_vectors.py <output.jsonl>
"""
from __future__ import annotations

import email.message
import glob
import gzip
import io
import json
import os
import random
import sqlite3
import struct
import subprocess
import sys
import tarfile
import warnings
import zipfile
import zlib

warnings.simplefilter('ignore')

# The units that are covered: every handler of xt that is not ported.
PORTED = {'xttar', 'xtasar', 'xtgz', 'xtcpio', 'xtzip', 'xtjson', 'xtxml', 'xthtml'}

# A buffer of at most this many bytes is given to every unit.
SMALL = 300

RNG = random.Random(0x5854)


def junk(n: int) -> bytes:
    """
    Reproducible random bytes that contain no line feed, so that they never end a `.` run.
    """
    return bytes(RNG.choice(range(0x20, 0x7F)) for _ in range(n))


class Corpus:
    def __init__(self):
        self.entries: list[tuple[str, bytes, tuple[str, ...] | None]] = []
        self.seen: set[tuple[bytes, tuple[str, ...] | None]] = set()

    def add(self, label: str, data: bytes, *units: str):
        """
        Add a buffer; it is given to the named units, and to all units if it is small.
        """
        data = bytes(data)
        scope = None if len(data) <= SMALL else tuple(units)
        if scope is not None and not scope:
            raise ValueError(F'large buffer without units: {label}')
        if (data, scope) in self.seen:
            return
        self.seen.add((data, scope))
        self.entries.append((label, data, scope))

    def magic(self, label: str, magic: bytes, *units: str, offset: int = 0):
        """
        The variants of a magic sequence at a fixed offset.
        """
        pad = bytes(offset)
        flip = bytearray(magic)
        flip[-1] ^= 1
        head = bytearray(magic)
        head[0] ^= 0x20
        self.add(F'{label}: exact', pad + magic, *units)
        self.add(F'{label}: with tail', pad + magic + junk(40), *units)
        self.add(F'{label}: one byte short', pad + magic[:-1], *units)
        self.add(F'{label}: first byte only', pad + magic[:1], *units)
        self.add(F'{label}: last byte flipped', pad + bytes(flip) + junk(8), *units)
        self.add(F'{label}: first byte flipped', pad + bytes(head) + junk(8), *units)
        self.add(F'{label}: shifted by one', pad + B'\0' + magic + junk(8), *units)
        if offset:
            self.add(F'{label}: at offset zero', magic + junk(8), *units)
            self.add(F'{label}: one byte early', pad[1:] + magic + junk(8), *units)
            self.add(F'{label}: padding only', pad, *units)

    def marker(self, label: str, magic: bytes, *units: str):
        """
        The variants of a marker that is searched for anywhere in the buffer.
        """
        flip = bytearray(magic)
        flip[len(magic) // 2] ^= 1
        self.add(F'{label}: exact', magic, *units)
        self.add(F'{label}: in the middle', junk(50) + magic + junk(50), *units)
        self.add(F'{label}: at the end', junk(70) + magic, *units)
        self.add(F'{label}: one byte short', junk(20) + magic[:-1], *units)
        self.add(F'{label}: without first byte', magic[1:] + junk(20), *units)
        self.add(F'{label}: one byte flipped', junk(20) + bytes(flip) + junk(20), *units)
        self.add(F'{label}: after MZ', B'MZ' + junk(30) + magic + junk(30), *units)
        self.add(F'{label}: split by a byte', magic[:len(magic) // 2] + B'\0' + magic[len(magic) // 2:], *units)


def build_pe(
    machine: int = 0x14C,
    sections: int = 1,
    subsystem: int = 3,
    characteristics: int = 0x0102,
    lfanew: int = 0x80,
    size: int = 0x400,
) -> bytearray:
    """
    A minimal PE file: DOS header, NT headers, one section table, and one section of raw data.
    """
    pe64 = machine == 0x8664
    optional_size = 0xF0 if pe64 else 0xE0
    out = bytearray(size)
    out[0:2] = B'MZ'
    out[0x4E:0x4E + 43] = B'This program cannot be run in DOS mode.\r\r\n$'[:43]
    struct.pack_into('<I', out, 0x3C, lfanew)
    nt = lfanew
    out[nt:nt + 4] = B'PE\0\0'
    struct.pack_into('<HHIIIHH', out, nt + 4, machine, sections, 0x5F000000, 0, 0, optional_size, characteristics)
    opt = nt + 0x18
    struct.pack_into('<H', out, opt, 0x20B if pe64 else 0x10B)
    struct.pack_into('<I', out, opt + 0x10, 0x1000)                  # AddressOfEntryPoint
    if pe64:
        struct.pack_into('<Q', out, opt + 0x18, 0x140000000)         # ImageBase
    else:
        struct.pack_into('<I', out, opt + 0x1C, 0x400000)            # ImageBase
    struct.pack_into('<II', out, opt + 0x20, 0x1000, 0x200)          # SectionAlignment, FileAlignment
    struct.pack_into('<HH', out, opt + 0x28, 6, 0)                   # OS version
    struct.pack_into('<HH', out, opt + 0x30, 6, 0)                   # subsystem version
    struct.pack_into('<II', out, opt + 0x38, 0x3000, 0x200)          # SizeOfImage, SizeOfHeaders
    struct.pack_into('<H', out, opt + 0x44, subsystem)
    struct.pack_into('<I', out, opt + (0x6C if pe64 else 0x5C), 16)  # NumberOfRvaAndSizes
    table = opt + optional_size
    for k in range(sections):
        entry = table + 40 * k
        out[entry:entry + 8] = B'.text\0\0\0'
        struct.pack_into('<IIII', out, entry + 8, 0x200, 0x1000 * (k + 1), 0x200, 0x200)
        struct.pack_into('<I', out, entry + 36, 0x60000020)
    out[0x200:0x210] = B'\xC3' + B'\xCC' * 15
    return out


def build_corpus() -> Corpus:
    c = Corpus()
    work = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'temp', 'extract-xth')
    os.makedirs(work, exist_ok=True)

    # -- generic -------------------------------------------------------------------------------
    c.add('empty', B'')
    for byte in B'\0M7R{%KxP\xD0 \n\xFF':
        c.add(F'one byte {byte:02X}', bytes([byte]))
    c.add('zeros', bytes(64))
    c.add('ones', B'\xFF' * 64)
    c.add('text', B'The quick brown fox jumps over the lazy dog.\n')
    c.add('MZ only', B'MZ')
    c.add('MZ and junk', B'MZ' + junk(100))

    # -- real containers of the standard library ---------------------------------------------------
    with io.BytesIO() as stream:
        with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('hello.txt', 'hello world\n' * 4)
        zipped = stream.getvalue()
    c.add('zip archive', zipped)
    with io.BytesIO() as stream:
        with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
            info = tarfile.TarInfo('hello.txt')
            info.size = 12
            archive.addfile(info, io.BytesIO(B'hello world\n'))
        tarred = stream.getvalue()
    c.add('tar archive header', tarred[:SMALL])
    c.add('gzip stream', gzip.compress(B'hello world\n' * 4, mtime=0))
    c.add('zlib stream', zlib.compress(B'hello world\n' * 4))
    c.add('json', B'{"files": {"a": 1}}')
    c.add('xml', B'<?xml version="1.0"?>\n<root><a>1</a></root>\n')
    c.add('html', B'<!DOCTYPE html>\n<html><head><title>t</title></head><body>b</body></html>\n')

    # -- xtsql ---------------------------------------------------------------------------------------
    database = sqlite3.connect(':memory:')
    database.execute('CREATE TABLE t (a INTEGER PRIMARY KEY, b TEXT)')
    database.execute("INSERT INTO t VALUES (1, 'one'), (2, 'two')")
    database.commit()
    sqlite = bytes(database.serialize())
    database.close()
    c.add('sqlite database', sqlite, 'xtsql', 'xtsim', 'xtdmg')
    c.add('sqlite database header', sqlite[:100])
    c.magic('sqlite magic', B'SQLite format 3', 'xtsql')
    c.add('sqlite magic with NUL', B'SQLite format 3\0')
    c.add('sqlite magic in lower case', B'sqlite format 3\0')

    # -- magic at a fixed offset ---------------------------------------------------------------------
    c.magic('minidump magic', B'MDMP', 'xtdmp')
    c.add('minidump header', B'MDMP\x93\xA7' + struct.pack('<HIIIIQ', 0xA793, 13, 0x20, 0, 0x5F000000, 2))
    c.magic('chm magic', B'ITSF', 'xtchm')
    c.magic('cab magic', B'MSCF', 'xtcab')
    c.magic('wim magic', B'MSWIM\0\0\0', 'xtwim')
    c.add('wim magic without NULs', B'MSWIM')
    c.add('wim header', B'MSWIM\0\0\0' + struct.pack('<IIII', 208, 0x10D00, 0x20002, 0x8000) + bytes(184))
    c.magic('ace magic', B'**ACE**', 'xtace', offset=7)
    c.add('ace header', B'\x41\x9E\x31\x00\x00\x00\x90**ACE**\x14\x14\x02\x00' + junk(30))
    c.magic('macho fat magic, big endian', B'\xCA\xFE\xBA\xBE', 'xtmacho')
    c.magic('macho fat magic, little endian', B'\xBE\xBA\xFE\xCA', 'xtmacho')
    c.add('macho thin 64', B'\xCF\xFA\xED\xFE\x07\x00\x00\x01\x03\x00\x00\x00\x02\x00\x00\x00' + bytes(16))
    c.add('macho thin 32', B'\xCE\xFA\xED\xFE\x07\x00\x00\x00\x03\x00\x00\x00\x02\x00\x00\x00' + bytes(12))
    c.add('macho fat header', B'\xCA\xFE\xBA\xBE' + struct.pack('>IIIIII', 1, 0x01000007, 3, 0x1000, 0x100, 12))
    c.magic('pdf magic', B'%PDF-', 'xtpdf')
    c.add('pdf header', B'%PDF-1.7\n%\xE2\xE3\xCF\xD3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n')
    c.add('pdf header after a line feed', B'\n%PDF-1.4\n')
    c.add('pdf magic in lower case', B'%pdf-1.4\n')
    c.magic('zpaq magic', B'7kSt\xA01\x83\xD3\x8C\xB2\x28\xB0\xD3zPQ', 'xtzpaq')
    c.add('zpaq block', B'zPQ\x01\x01' + junk(20))
    c.magic('access ACE magic', B'\0\x01\0\0Standard ACE DB', 'xtmdb')
    c.magic('access Jet magic', B'\0\x01\0\0Standard Jet DB', 'xtmdb')
    c.add('access Jet header', B'\0\x01\0\0Standard Jet DB\0\x01\0\0\0' + junk(40))
    c.add('access ACE header', B'\0\x01\0\0Standard ACE DB\0\x02\0\0\0' + junk(40))
    c.add('access magic of neither kind', B'\0\x01\0\0Standard XYZ DB\0')
    c.magic('rpa magic', B'RPA-', 'xtrpa')
    c.add('rpa 3 header', B'RPA-3.0 0000000000000123 42424242\n' + zlib.compress(B'x' * 20))
    c.add('rpa 2 header', B'RPA-2.0 0000000000000123\n')
    c.magic('zlib default header', B'\x78\x9C', 'xtrpa')
    c.add('zlib best header', B'\x78\xDA' + junk(10))
    c.add('zlib fast header', B'\x78\x01' + junk(10))
    c.magic('nuitka magic', B'KA', 'xtnuitka')
    c.add('nuitka payload', B'KAY' + B'a.dll\0' + struct.pack('<Q', 4) + B'abcd' + B'\0')

    # -- swf, winreg -----------------------------------------------------------------------------
    for signature in (B'CWS', B'FWS', B'ZWS'):
        c.magic(F'swf magic {signature.decode()}', signature, 'swf')
        c.add(F'swf header {signature.decode()}', signature + B'\x0A' + struct.pack('<I', 100) + junk(20))
    c.add('swf magic in lower case', B'cws\x0A' + bytes(8))
    c.add('swf magic XWS', B'XWS\x0A' + bytes(8))
    c.add('riff wave', B'RIFF\x24\0\0\0WAVEfmt ' + bytes(20))
    c.add('ogg', B'OggS\0\x02' + bytes(20))
    c.add('mp3 with id3', B'ID3\x04\0\0\0\0\0\x0A' + bytes(10))
    c.magic('registry hive magic', B'regf', 'winreg')
    c.add('registry hive header', B'regf' + struct.pack('<IIQII', 1, 1, 0, 1, 5) + bytes(40))
    c.magic('registry export magic', B'Windows Registry Editor Version', 'winreg')
    c.add('registry export', B'Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\X]\r\n"a"="b"\r\n')
    c.add('registry export with BOM', '\uFEFFWindows Registry Editor Version 5.00\r\n\r\n'.encode('utf-16le'))
    c.add('registry export in UTF-16', 'Windows Registry Editor Version 5.00\r\n\r\n'.encode('utf-16le'))
    c.add('registry export, version 4', B'REGEDIT4\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\X]\r\n"a"="b"\r\n')
    c.add('registry export after a line feed', B'\r\nWindows Registry Editor Version 5.00\r\n')

    # -- xtrtf -----------------------------------------------------------------------------------
    rtf = B'{\\rtf1\\ansi\\deff0 {\\fonttbl {\\f0 Times New Roman;}}\\f0\\fs24 Hello.\\par}'
    c.add('rtf document', rtf)
    c.magic('rtf magic', B'{\\rtf', 'xtrtf')
    for count in (1, 2, 16, 250, 499, 500, 501, 502, 505, 600):
        c.add(F'rtf after {count} spaces', B' ' * count + rtf, 'xtrtf')
        c.add(F'rtf magic after {count} line feeds', B'\n' * count + B'{\\rtf', 'xtrtf')
    for count in (496, 497, 498, 499, 500):
        c.add(F'rtf magic and 1 after {count} tabs', B'\t' * count + B'{\\rtf1', 'xtrtf')
    for byte in (0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x1C, 0x1D, 0x1E, 0x1F, 0x85, 0xA0, 0x00, 0x08, 0x0E):
        c.add(F'rtf after the byte {byte:02X}', bytes([byte]) + rtf)
    c.add('rtf after mixed white space', B' \t\r\n\x0B\x0C \r\n' + rtf)
    c.add('rtf after a BOM', B'\xEF\xBB\xBF' + rtf)
    c.add('rtf after text', B'text\n' + rtf)
    c.add('rtf on the second line after text', B'a\n{\\rtf1}')
    c.add('rtf in upper case', B'{\\RTF1}')
    c.add('rtf without brace', B'\\rtf1\\ansi')
    c.add('rtf with two braces', B'{{\\rtf1}}')
    c.add('rtf with a space after the brace', B'{ \\rtf1}')
    c.add('rtf, malformed magic', B'{\\rt' + B'{\\rtf1}')

    # -- xtmail ------------------------------------------------------------------------------------
    message = email.message.EmailMessage()
    message['From'] = 'alice@example.com'
    message['To'] = 'bob@example.com'
    message['Subject'] = 'Test'
    message['Message-ID'] = '<1@example.com>'
    message.set_content('Hello Bob.\n')
    mail = message.as_bytes()
    c.add('email message', mail, 'xtmail')
    c.add('email message with CRLF', mail.replace(B'\n', B'\r\n'), 'xtmail')
    c.add('email with received header', (
        B'Return-Path: <a@example.com>\nReceived: from mx.example.com (mx.example.com [192.0.2.1])\n'
        B'\tby mail.example.com; Mon, 1 Jan 2024 00:00:00 +0000\nSubject: Hi\n\nbody\n'))
    c.add('email with one header', B'X-Mailer: none\nSubject: Hi\n\nbody\n')
    c.add('email with two headers', B'X-Mailer: none\nSubject: Hi\nTo: b@example.com\n\nbody\n')
    c.add('email with the first header counted', B'Subject: Hi\nTo: b@example.com\n\nbody\n')
    c.add('email with two headers after a blank line', B'\nSubject: Hi\nTo: b@example.com\n\nbody\n')
    c.add('email with headers in lower case', B'\nsubject: Hi\nto: b@example.com\nfrom: a@example.com\n')
    c.add('email with headers without space', B'\nSubject:Hi\nTo:b@example.com\nFrom:a@example.com\n')
    c.add('email with binary content', B'\0\x01\x02\xFF\xFE\nSubject: Hi\nTo: b@example.com\nFrom: a\n' + bytes(range(256))[:120])
    c.add('email in UTF-16', '\nSubject: Hi\nTo: b@example.com\nFrom: a@example.com\n'.encode('utf-16le'))
    c.add('email with content headers', B'MIME-Version: 1.0\nContent-Type: text/plain\nContent-Transfer-Encoding: 7bit\n\nx\n')
    c.add('email with Bcc and From', B'X: y\nBcc: c@example.com\nFrom: a@example.com\n\nx\n')
    c.add('email with one header twice', B'X: y\nTo: c@example.com\nTo: a@example.com\n\nx\n')

    # -- compound files: xtmsi, xtdoc, xtone, xtmail -----------------------------------------------
    ole = B'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1'
    cfb = ole + bytes(16) + struct.pack('<HHHHH', 0x3E, 3, 0xFFFE, 9, 6) + bytes(0x200 - 34)
    wide = lambda text: text.encode('utf-16le')
    office = ('xtmsi', 'xtdoc', 'xtone', 'xtmail', 'xtrar', 'xtsf')
    c.magic('compound file magic', ole, *office)
    c.add('compound file header', cfb, *office)
    c.add('compound file with short magic and zeros', ole[:4] + bytes(60))
    c.add('compound file with short magic and junk', ole[:4] + B'\x01\x02\x03\x04' + bytes(60))
    c.add('compound file with short magic, junk later', ole[:4] + bytes(4) + B'\x01\0\0\0' + bytes(60))
    c.add('compound file with short magic, zeros, MSI', ole[:4] + bytes(40) + B'ProductCode')
    c.add('compound file: MSI by property', cfb + B'ProductCode' + bytes(64), *office)
    c.add('compound file: MSI by table name', ole + bytes(40) + B'InstallExecuteSequence')
    c.add('compound file: MSI by action', ole + bytes(40) + B'MsiPublishAssemblies')
    c.add('compound file: MSI by short action', ole + bytes(40) + B'MsiAb')
    c.add('compound file: the word File', ole + bytes(40) + B'File')
    c.add('compound file: the word Media', ole + bytes(40) + B'xMediax')
    c.add('compound file: Word', cfb + wide('WordDocument') + bytes(64), *office)
    c.add('compound file: Word, small', ole + bytes(24) + wide('WordDocument'))
    c.add('compound file: Word by mark', cfb + struct.pack('<I', 0x00C1A5EC) + bytes(60), *office)
    c.add('compound file: Excel', ole + bytes(24) + wide('Workbook'))
    c.add('compound file: Excel, old', ole + bytes(24) + wide('Book'))
    c.add('compound file: PowerPoint', ole + bytes(24) + wide('PowerPoint Document'))
    c.add('compound file: Outlook', ole + bytes(24) + wide('__substg1.0_0037001F'))
    c.add('compound file: Outlook, name id', ole + bytes(24) + wide('__nameid_version1.0'))
    c.add('compound file: Outlook, recipient', ole + bytes(24) + wide('__recip_version1.0_#00000000'))
    c.add('compound file: Outlook, properties', ole + bytes(24) + wide('__properties_version1.0'))
    c.add('compound file: Outlook and Word', ole + bytes(24) + wide('WordDocument') + wide('__substg1.0_'))
    c.add('compound file: encrypted package', ole + bytes(24) + wide('EncryptedPackage'))
    onenote = B'\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D\xAE\xB1\x53\x78\xD0\x29\x96\xD3'
    c.marker('onenote guid', onenote, 'xtone')
    c.add('onenote file header', onenote + B'\x3F\xDD\x9A\x10\x1B\x91\xF5\x49\xA5\xD0\x17\x91\xED\xC8\xAE\xD8' + bytes(32))
    c.add('compound file: OneNote', ole + bytes(24) + onenote)
    with io.BytesIO() as stream:
        with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('[Content_Types].xml', '<Types/>')
            archive.writestr('_rels/.rels', '<Relationships/>')
            archive.writestr('word/document.xml', '<w:document/>')
        docx = stream.getvalue()
    with io.BytesIO() as stream:
        with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('[Content_Types].xml', '<Types/>')
            archive.writestr('_rels/.rels', '<Relationships/>')
            archive.writestr('xl/workbook.xml', '<workbook/>')
        xlsx = stream.getvalue()
    with io.BytesIO() as stream:
        with zipfile.ZipFile(stream, 'w', zipfile.ZIP_STORED) as archive:
            archive.writestr('mimetype', 'application/vnd.oasis.opendocument.text')
            archive.writestr('META-INF/manifest.xml', '<manifest/>')
        odt = stream.getvalue()
    c.add('docx archive', docx, 'xtdoc', 'xtmsi', 'xtmail', 'xtone')
    c.add('xlsx archive', xlsx, 'xtdoc', 'xtmsi', 'xtmail', 'xtone')
    c.add('odt archive', odt, 'xtdoc', 'xtmsi', 'xtmail', 'xtone')
    c.add('docx archive without PK', docx[2:], 'xtdoc')
    c.add('docx markers without PK', B'_rels/.rels [Content_Types].xml word/document.xml')
    c.add('docx markers after PK', B'PK _rels/.rels [Content_Types].xml word/document.xml')
    c.add('docx markers after PK, no rels', B'PK [Content_Types].xml word/document.xml')
    c.add('docx markers after PK, no types', B'PK _rels/.rels word/document.xml')
    c.add('xlsx markers after PK', B'PK _rels/.rels [Content_Types].xml xl/worksheets/sheet1.xml')
    c.add('pptx markers after PK', B'PK _rels/.rels [Content_Types].xml ppt/presentation.xml')
    c.add('odt markers after PK', B'PK application/vnd.oasis.opendocument.text settings.xml')
    c.add('odt markers after PK, manifest', B'PK application/vnd.oasis.opendocument.text META-INF/manifest.xml')
    c.add('odt marker alone after PK', B'PK application/vnd.oasis.opendocument.text')

    # -- markers that are searched anywhere ------------------------------------------------------------
    sevenzip = B"7z\xBC\xAF\x27\x1C"
    c.magic('7z magic', sevenzip, 'xt7z')
    c.add('7z header', sevenzip + B'\0\x04' + struct.pack('<IQQI', 0, 0x20, 0x30, 0) + junk(20))
    c.add('7z sfx configuration without PE', B';!@Install@!UTF-8!\nTitle="x"\n;!@InstallEnd@!' + sevenzip + junk(20))
    c.add('7z magic in the middle', junk(40) + sevenzip + junk(40))
    rar5 = B'Rar!\x1A\x07\x01\x00'
    rar4 = B'Rar!\x1A\x07\x00'
    rar1 = B'RE~^'
    c.magic('rar 5 magic', rar5, 'xtrar')
    c.magic('rar 4 magic', rar4, 'xtrar')
    c.magic('rar 1.4 magic', rar1, 'xtrar')
    c.marker('rar 5 magic anywhere', rar5, 'xtrar')
    c.marker('rar 4 magic anywhere', rar4, 'xtrar')
    c.marker('rar 1.4 magic anywhere', rar1, 'xtrar')
    c.add('rar magic with wrong version', B'Rar!\x1A\x07\x02\x00' + junk(10))
    c.add('rar 4 archive header', rar4 + B'\xCF\x90\x73\x00\x00\x0D\x00\x00\x00\x00\x00\x00\x00' + junk(20))
    c.marker('cabinet marker', B'CABINET', 'xtiex')
    c.add('cabinet marker in lower case', B'MZ' + junk(20) + B'cabinet')
    dnsfx = bytes.fromhex('8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae')
    c.marker('dotnet bundle signature', dnsfx, 'dnsfx')
    c.add('dotnet bundle signature after the header offset', struct.pack('<Q', 0x1234) + dnsfx)
    c.marker('installshield marker', B'InstallShield\0', 'xtiss')
    c.marker('installshield stream marker', B'ISSetupStream\0', 'xtiss')
    c.add('installshield marker without NUL after MZ', B'MZ' + junk(20) + B'InstallShield')
    c.add('installshield marker without NUL after MZ, and junk', B'MZ' + junk(20) + B'InstallShield' + junk(10))
    c.add('installshield stream marker directly after MZ', B'MZISSetupStream\0')
    c.add('installshield marker after mz', B'mz' + junk(20) + B'InstallShield\0')
    for index, magic in enumerate((
        B'\xEF\xBE\xAD\xDENullsoftInst',
        B'\xEF\xBE\xAD\xDENullSoftInst',
        B'\xED\xBE\xAD\xDENullSoftInst',
        B'\xEF\xBE\xAD\xDEnsisinstall\0',
    )):
        c.marker(F'nsis magic {index}', magic, 'xtnsis')
        c.add(F'nsis first header {index}', struct.pack('<I', 0) + magic + struct.pack('<II', 0x100, 0x200))
    c.add('nsis magic with the fourth flag byte', B'\xED\xBE\xAD\xDENullsoftInst')
    c.add('nsis magic without NUL', B'\xEF\xBE\xAD\xDEnsisinstall')
    c.add('nsis magic without flag bytes', B'NullsoftInst')
    c.marker('pyinstaller magic', B'MEI\x0C\x0B\x0A\x0B\x0E', 'xtpyi')
    c.add('pyinstaller cookie', B'MEI\x0C\x0B\x0A\x0B\x0E' + struct.pack('>IIII', 88, 24, 32, 311) + B'python311.dll' + bytes(51))
    c.add('pyinstaller PYZ magic only', B'PYZ\0' + junk(20))
    c.marker('autoit script magic', B'\xA3\x48\x4B\xBE\x98\x6C\x4A\xA9\x99\x4C\x53\x0A\x86\xD6\x48\x7D', 'a3x')
    c.marker('autoit record magic', B'\x6B\x43\xCA\x52', 'a3x')
    c.add('autoit script header', B'\xA3\x48\x4B\xBE\x98\x6C\x4A\xA9\x99\x4C\x53\x0A\x86\xD6\x48\x7DAU3!EA06' + junk(16))
    c.add('autoit type magic only', B'AU3!EA06' + junk(16))
    c.marker('nexe sentinel', B'<nexe~~sentinel>', 'xtnode')
    pkg = [B'PAYLOAD_POSITION', B'PAYLOAD_SIZE', B'PRELUDE_POSITION', B'PRELUDE_SIZE', B'sourceMappingURL=common.js.map']
    c.add('pkg markers', B' = '.join(pkg))
    c.add('pkg markers in reverse order', B'\n'.join(reversed(pkg)))
    c.add('pkg markers after MZ', B'MZ' + junk(20) + B'\0'.join(pkg) + junk(20))
    for index in range(len(pkg)):
        c.add(F'pkg markers without number {index}', B' '.join(m for k, m in enumerate(pkg) if k != index))
    c.add('pkg markers in lower case', B' '.join(pkg).lower())
    c.add('nexe sentinel and no pkg marker', B"('<nexe~~sentinel>')" + junk(10))

    # -- xtinno ------------------------------------------------------------------------------------
    chunk = B'zlb\x1A'
    inno_markers = [
        B'Inno Setup Setup Data',
        B'Inno Setup Messages',
        B'<description>Inno Setup</description>',
        B'InnoSetupLdrWindow',
        B'This installation was built with Inno Setup',
        B'rDlPtS02\x87eVx',
        B'rDlPtS04\x87eVx',
        B'rDlPtS05\x87eVx',
        B'rDlPtS06\x87eVx',
        B'rDlPtS07\x87eVx',
        B'rDlPtS\xCD\xE6\xD7{\x0B*',
        B'nS5W7dT\x83\xAA\x1B\x0Fj',
    ]
    for index, marker in enumerate(inno_markers):
        c.add(F'inno marker {index} with chunk after MZ', B'MZ' + junk(20) + marker + junk(20) + chunk + junk(8))
        c.add(F'inno marker {index} without chunk after MZ', B'MZ' + junk(20) + marker + junk(20))
        c.add(F'inno marker {index} with chunk, no MZ', junk(20) + marker + junk(20) + chunk)
        c.add(F'inno marker {index} cut, with chunk after MZ', B'MZ' + chunk + junk(20) + marker[:-1])
    c.add('inno chunk only after MZ', B'MZ' + junk(20) + chunk + junk(20))
    c.add('inno chunk directly after MZ with marker', B'MZ' + chunk + B'Inno Setup Messages')
    c.add('inno marker in lower case', B'MZ' + chunk + B'inno setup messages')
    c.add('inno version string', B'MZ' + chunk + B'Inno Setup Setup Data (6.2.0) (u)' + bytes(20))
    c.add('inno magic of an unknown loader', B'MZ' + chunk + B'rDlPtS03\x87eVx')

    # -- xtvhd -------------------------------------------------------------------------------------
    cookie = B'conectix'
    footer = cookie + struct.pack('>IIQ', 2, 0x10000, 0x200) + bytes(512 - 24)
    c.magic('vhd cookie', cookie, 'xtvhd')
    c.magic('vhdx signature', B'vhdxfile', 'xtvhd')
    c.add('vhdx header', B'vhdxfile' + 'Microsoft Windows 10.0'.encode('utf-16le') + bytes(20))
    c.add('vhd footer', footer, 'xtvhd')
    c.add('vhd footer, one byte short', footer[:-1], 'xtvhd')
    c.add('vhd cookie in 512 bytes', cookie + bytes(504), 'xtvhd')
    c.add('vhd cookie in 511 bytes', cookie + bytes(503), 'xtvhd')
    c.add('vhd footer at the end', junk(700) + footer, 'xtvhd')
    c.add('vhd footer at the end, one byte late', junk(700) + B'\0' + footer[:-1], 'xtvhd')
    c.add('vhd footer at the end, one byte early', junk(700) + footer + B'\0', 'xtvhd')
    c.add('vhd footer at both ends', footer + junk(700) + footer, 'xtvhd')
    c.add('vhd footer in the middle', junk(700) + footer + junk(700), 'xtvhd')
    c.add('vhd cookie cut in 512 bytes', cookie[:7] + bytes(505), 'xtvhd')
    c.add('vhdx signature in 512 bytes', B'vhdxfile' + bytes(504), 'xtvhd')
    c.add('vhdx signature at the end', bytes(512) + B'vhdxfile' + bytes(504), 'xtvhd')
    c.add('512 zeros', bytes(512), 'xtvhd', 'xtdmg')

    # -- xtdmg -------------------------------------------------------------------------------------
    koly = B'koly' + struct.pack('>III', 4, 512, 1) + bytes(512 - 16)
    c.magic('koly signature', B'koly', 'xtdmg')
    c.add('koly trailer alone', koly, 'xtdmg')
    c.add('koly trailer alone, one byte short', koly[:-1], 'xtdmg')
    c.add('koly trailer at the end', junk(600) + koly, 'xtdmg')
    c.add('koly trailer at the end, one byte early', junk(600) + koly + B'\0', 'xtdmg')
    c.add('koly header at the front', koly + junk(600), 'xtdmg')
    c.add('koly header at the front, version 3', B'koly' + struct.pack('>III', 3, 512, 1) + bytes(496) + junk(600), 'xtdmg')
    c.add('koly header at the front, size 511', B'koly' + struct.pack('>III', 4, 511, 1) + bytes(496) + junk(600), 'xtdmg')
    c.add('koly header at the front, little endian', B'koly' + struct.pack('<III', 4, 512, 1) + bytes(496) + junk(600), 'xtdmg')
    c.add('koly header at the front, version 3, in 512 bytes', B'koly' + struct.pack('>III', 3, 512, 1) + bytes(496), 'xtdmg')
    c.add('koly header at the front, wrong, with partition map', (
        B'koly' + struct.pack('>III', 5, 512, 1) + bytes(496) + B'PM' + bytes(510)), 'xtdmg')
    c.add('koly header at the front, wrong, with HFS+', (
        B'koly' + struct.pack('>III', 5, 512, 1) + bytes(496) + bytes(512) + B'H+' + bytes(40)), 'xtdmg')
    c.add('partition map', bytes(512) + B'PM\0\0' + struct.pack('>III', 3, 1, 63) + bytes(496), 'xtdmg')
    c.add('partition map in 1023 bytes', bytes(512) + B'PM' + bytes(509), 'xtdmg')
    c.add('partition map in 1024 bytes', bytes(512) + B'PM' + bytes(510), 'xtdmg')
    c.add('partition map and HFS+', bytes(512) + B'PM' + bytes(510) + B'H+' + bytes(40), 'xtdmg')
    c.add('partition map in lower case', bytes(512) + B'pm' + bytes(510), 'xtdmg')
    c.add('partition map one byte late', bytes(513) + B'PM' + bytes(510), 'xtdmg')
    c.add('driver map and partition map', B'ER\x02\0' + bytes(508) + B'PM' + bytes(510), 'xtdmg')
    c.add('HFS+ volume header', bytes(1024) + B'H+\0\x04' + bytes(508), 'xtdmg')
    c.add('HFSX volume header', bytes(1024) + B'HX\0\x05' + bytes(508), 'xtdmg')
    c.add('HFS+ signature in 0x402 bytes', bytes(1024) + B'H+', 'xtdmg')
    c.add('HFS+ signature in 0x401 bytes', bytes(1024) + B'H', 'xtdmg')
    c.add('HFS signature', bytes(1024) + B'BD' + bytes(510), 'xtdmg')
    c.add('HFS+ signature in lower case', bytes(1024) + B'h+' + bytes(510), 'xtdmg')
    c.add('HFS+ signature one byte late', bytes(1025) + B'H+' + bytes(510), 'xtdmg')
    c.add('HFS+ volume with koly trailer', bytes(1024) + B'H+' + bytes(510) + koly, 'xtdmg')
    c.add('1024 zeros', bytes(1024), 'xtdmg')

    # -- xtiso -------------------------------------------------------------------------------------
    def cooked(identifier: bytes, sector: int = 16, kind: int = 1, extra: int = 64) -> bytes:
        image = bytearray(sector * 2048 + extra)
        image[sector * 2048:sector * 2048 + 7] = bytes([kind]) + identifier + B'\x01'
        return bytes(image)

    def raw(identifier: bytes, sector_size: int, mode: int, sector: int = 16, shift: int | None = None) -> bytes:
        image = bytearray((sector + 1) * sector_size)
        sync = B'\x00' + B'\xFF' * 10 + B'\x00'
        for k in range(16, sector + 1):
            image[k * sector_size:k * sector_size + 16] = sync + B'\x00\x02\x16' + bytes([mode])
        if shift is None:
            shift = {1: 16, 2: 24}.get(mode, 16)
        start = sector * sector_size + shift
        image[start:start + 7] = B'\x01' + identifier + B'\x01'
        return bytes(image)

    for identifier in (B'CD001', B'BEA01', B'BOOT2', B'CDW02', B'NSR02', B'NSR03', B'TEA01'):
        c.add(F'iso cooked {identifier.decode()}', cooked(identifier), 'xtiso')
    c.add('iso cooked, unknown identifier', cooked(B'CD002'), 'xtiso')
    c.add('iso cooked, identifier in lower case', cooked(B'cd001'), 'xtiso')
    c.add('iso cooked, sector 17', cooked(B'CD001', 17), 'xtiso')
    c.add('iso cooked, sector 18', cooked(B'NSR03', 18), 'xtiso')
    c.add('iso cooked, sector 19', cooked(B'CD001', 19), 'xtiso')
    c.add('iso cooked, sector 15', cooked(B'CD001', 15, extra=2048 + 64), 'xtiso')
    c.add('iso cooked, cut after the identifier', cooked(B'CD001', extra=6), 'xtiso')
    c.add('iso cooked, cut inside the identifier', cooked(B'CD001', extra=5), 'xtiso')
    c.add('iso cooked, cut before the identifier', cooked(B'CD001', extra=1), 'xtiso')
    c.add('iso cooked, zeros', bytes(16 * 2048 + 64), 'xtiso')
    c.add('iso raw 2352 mode 1', raw(B'CD001', 2352, 1), 'xtiso')
    c.add('iso raw 2352 mode 2', raw(B'CD001', 2352, 2), 'xtiso')
    c.add('iso raw 2448 mode 1', raw(B'CD001', 2448, 1), 'xtiso')
    c.add('iso raw 2448 mode 2', raw(B'BEA01', 2448, 2), 'xtiso')
    c.add('iso raw 2352 mode 0', raw(B'CD001', 2352, 0), 'xtiso')
    c.add('iso raw 2352 mode 3', raw(B'CD001', 2352, 3), 'xtiso')
    c.add('iso raw 2352 mode 1 with the offset of mode 2', raw(B'CD001', 2352, 1, shift=24), 'xtiso')
    c.add('iso raw 2352 mode 2 with the offset of mode 1', raw(B'CD001', 2352, 2, shift=16), 'xtiso')
    c.add('iso raw 2352 mode 1, sector 18', raw(B'TEA01', 2352, 1, sector=18), 'xtiso')
    broken = bytearray(raw(B'CD001', 2352, 1))
    broken[16 * 2352 + 5] = 0xFE
    c.add('iso raw 2352 mode 1, broken sync', broken, 'xtiso')
    c.add('iso raw 2352, header cut', raw(B'CD001', 2352, 1)[:16 * 2352 + 15], 'xtiso')
    c.add('iso identifier at offset one', B'\x01CD001\x01' + bytes(32))
    c.add('iso identifier at offset zero', B'CD001\x01' + bytes(32))

    # -- executables: xtmsi, xt7z, xtrar, xtiex, xtsf, xtnuitka, xtinno, xtiss ---------------------------
    pe_units = (
        'xtmsi', 'xt7z', 'xtrar', 'xtiex', 'xtsf', 'xtnuitka', 'xtinno', 'xtiss', 'xtnsis', 'xtpyi', 'a3x',
        'xtnode', 'dnsfx', 'xtsim', 'xtdoc', 'xtmail',
    )
    sf6 = B'\xE0\xE1\xE2\xE3\xE4\xE5\xE6'
    sf7 = B'\xE0\xE1\xE2\xE3\xE4\xE5\xE6\xE7'
    sf8 = B'\xE0\xE0\xE1\xE1\xE2\xE2\xE3\xE3\xE4\xE4\xE5\xE5\xE6\xE6\xE7\xE7'
    negated = B'\x2F\x30\xEE\x1F\x5E\x4E\xE5\x1E'
    sfx = B';!@Install@!UTF-8!\nTitle="x"\n;!@InstallEnd@!'
    overlays = {
        'no overlay': B'',
        'junk overlay': junk(64),
        'compound file overlay': cfb + B'ProductCode' + bytes(32),
        'word overlay': cfb + wide('WordDocument') + bytes(32),
        'negated compound file overlay': negated + junk(64),
        'negated compound file after a byte': B'\0' + negated + junk(64),
        '7z overlay': sevenzip + junk(64),
        '7z sfx overlay': sfx + sevenzip + junk(64),
        '7z sfx overlay without archive': sfx + junk(64),
        '7z sfx overlay, archive far away': sfx + junk(0x1000) + sevenzip + junk(16),
        'rar 5 overlay': rar5 + junk(64),
        'rar 4 overlay': rar4 + junk(64),
        'rar 1.4 overlay': rar1 + junk(64),
        'rar 5 after junk': junk(64) + rar5 + junk(64),
        'setup factory 6 overlay': sf6 + junk(64),
        'setup factory 7 overlay': sf7 + junk(64),
        'setup factory 8 overlay': sf8 + junk(64),
        'setup factory 8 after a byte': B'\0' + sf8 + junk(64),
        'setup factory 7 cut': sf6[:6] + junk(64),
        'nuitka overlay': B'KAY' + B'a.dll\0' + struct.pack('<Q', 4) + B'abcd\0',
        'nuitka overlay after a byte': B'\0KAY' + B'a.dll\0' + struct.pack('<Q', 4) + B'abcd\0',
        'cabinet overlay': B'MSCF\0\0\0\0' + junk(20) + B'CABINET' + junk(20),
        'installshield overlay': B'InstallShield\0' + junk(40),
        'inno overlay': chunk + junk(20) + B'Inno Setup Setup Data (6.2.0) (u)' + junk(20),
        'nsis overlay': struct.pack('<I', 0) + B'\xEF\xBE\xAD\xDENullsoftInst' + junk(20),
        'pyinstaller overlay': junk(20) + B'MEI\x0C\x0B\x0A\x0B\x0E' + junk(40),
        'zip overlay': zipped,
    }
    stubs = {
        'pe32': build_pe(),
        'pe64': build_pe(machine=0x8664),
        'pe32 dll': build_pe(characteristics=0x2102),
        'pe32 gui': build_pe(subsystem=2),
    }
    for stub_name, stub in stubs.items():
        for name, overlay in overlays.items():
            if stub_name != 'pe32' and name not in (
                'no overlay', 'compound file overlay', '7z sfx overlay', 'rar 5 overlay', 'setup factory 8 overlay',
                'nuitka overlay', 'cabinet overlay',
            ):
                continue
            c.add(F'{stub_name} with {name}', stub + overlay, *pe_units)
    c.add('pe32 with setup factory magic inside', bytes(stub := build_pe())[:0x300] + sf8 + bytes(stub)[0x310:], *pe_units)
    c.add('pe32 with rar magic inside', bytes(stub)[:0x300] + rar5 + bytes(stub)[0x308:], *pe_units)
    c.add('pe32 with compound magic inside', bytes(stub)[:0x300] + ole + bytes(stub)[0x308:], *pe_units)

    # PE headers that are cut or broken: these are small and go to every unit.
    tiny = bytes(build_pe())
    c.add('pe header, 0x100 bytes', tiny[:0x100])
    c.add('pe header, cut after the signature', tiny[:0x84])
    c.add('pe header, cut after the machine', tiny[:0x86])
    c.add('pe header, cut before the characteristics', tiny[:0x80 + 0x17])
    c.add('pe header, cut after the characteristics', tiny[:0x80 + 0x18])
    c.add('pe header, cut before the subsystem', tiny[:0x80 + 0x5C])
    c.add('pe header, cut after the subsystem', tiny[:0x80 + 0x5D])
    c.add('pe header of a dll, cut after the characteristics', bytes(build_pe(characteristics=0x2102))[:0x80 + 0x18])
    c.add('pe header, unknown machine', bytes(build_pe(machine=0xAA64))[:0x100])
    c.add('pe header, subsystem 0', bytes(build_pe(subsystem=0))[:0x100])
    c.add('pe header, subsystem 9', bytes(build_pe(subsystem=9))[:0x100])
    c.add('pe header 64, 0x120 bytes', bytes(build_pe(machine=0x8664))[:0x120])
    c.add('MZ header without PE', tiny[:0x80])
    c.add('MZ header, 0x3D bytes', tiny[:0x3D])
    c.add('MZ header, 0x3E bytes', tiny[:0x3E])
    c.add('MZ header with wrong signature', tiny[:0x80] + B'PE\0\x01' + tiny[0x84:0x100])
    c.add('MZ header with NE signature', tiny[:0x80] + B'NE\0\0' + tiny[0x84:0x100])
    c.add('pe header with CABINET', tiny[:0x100] + B'CABINET')
    c.add('pe header with rar magic', tiny[:0x100] + rar4)
    c.add('pe header with 7z magic', tiny[:0x100] + sevenzip)
    c.add('pe header with setup factory magic', tiny[:0x100] + sf8)
    c.add('pe header with compound magic', tiny[:0x100] + ole)
    c.add('pe header with negated compound magic', tiny[:0x100] + negated)
    c.add('pe header with nuitka magic', tiny[:0x100] + B'KA')
    c.add('pe header, cut, with rar magic', tiny[:0x80 + 0x17] + rar4)
    c.add('pe header, cut, with CABINET', tiny[:0x80 + 0x10] + B'CABINET')
    c.add('MZ and setup factory 8 magic', B'MZ' + junk(30) + sf8)
    c.add('MZ and setup factory 6 magic', B'MZ' + junk(30) + sf6)
    c.add('MZ and setup factory 6 magic, cut', B'MZ' + junk(30) + sf6[:6])
    c.add('setup factory 8 magic alone', sf8)
    c.add('setup factory 7 magic alone', sf7 + junk(10))
    c.add('negated compound magic alone', negated + junk(10))
    c.add('KA after MZ', B'MZKA')
    self_pointing = bytearray(B'MZ' + bytes(0x3E) + B'PE\0\0\x4C\x01' + bytes(0x60))
    self_pointing[0x3C] = 0x40
    c.add('PE signature at 0x40 and zeros', self_pointing)

    # One small executable of the operating system, with and without overlays.
    system = os.path.join(os.environ.get('SystemRoot', 'C:\\Windows'), 'System32')
    candidates = sorted(
        (os.path.getsize(path), path) for path in glob.glob(os.path.join(system, '*.exe'))
        if 0x1000 <= os.path.getsize(path) <= 0x4000)
    if candidates:
        _, path = candidates[0]
        with open(path, 'rb') as stream:
            real = stream.read()
        name = os.path.basename(path)
        c.add(F'{name}', real, *pe_units)
        c.add(F'{name} with 7z sfx overlay', real + sfx + sevenzip + junk(32), 'xt7z', 'xtrar', 'xtsf', 'xtmsi')
        c.add(F'{name} with rar overlay', real + rar5 + junk(32), 'xtrar', 'xt7z')
        c.add(F'{name} with setup factory overlay', real + sf7 + junk(32), 'xtsf')
        c.add(F'{name} with compound file overlay', real + cfb + B'ProductCode', 'xtmsi')
        c.add(F'{name} with nuitka overlay', real + B'KAY' + junk(32), 'xtnuitka')

    # -- real files of the operating system: a cabinet and a help file ---------------------------------
    source = os.path.join(work, 'hello.txt')
    with open(source, 'wb') as stream:
        stream.write(B'hello world\r\n' * 8)
    cabinet = os.path.join(work, 'hello.cab')
    try:
        subprocess.run(['makecab.exe', source, cabinet], check=True, capture_output=True)
        with open(cabinet, 'rb') as stream:
            c.add('cabinet made by makecab', stream.read(), 'xtcab', 'xtiex')
    except Exception as error:
        print(F'no cabinet: {error}', file=sys.stderr)
    for path in sorted(glob.glob(os.path.join(os.environ.get('SystemRoot', 'C:\\Windows'), 'Help', 'mui', '*', '*.chm')))[:1]:
        with open(path, 'rb') as stream:
            c.add(F'header of {os.path.basename(path)}', stream.read(0x60), 'xtchm')

    # -- xtsim -------------------------------------------------------------------------------------
    simname = B'Smart Install Maker v.'
    stub_text = B'This program must be run under Win'

    def sim_footer(strings: int, length: int, runtime: int, content: int, signature: int = 0xF1) -> bytes:
        return struct.pack('<QQQQ?BBB', strings, length, runtime, content, False, 1, 100, signature)

    def sim_image(
        strings: int = 0x1000,
        length: int = 0x100,
        runtime: int = 0x1100,
        content: int = 0x1200,
        signature: int = 0xF1,
        name_at: int | None = 0x1000,
        size: int = 0x1400,
    ) -> bytes:
        image = bytearray(junk(size))
        if name_at is not None:
            image[name_at:name_at + len(simname)] = simname
        image[-0x24:] = sim_footer(strings, length, runtime, content, signature)
        return bytes(image)

    c.add('sim image', sim_image(), 'xtsim')
    c.add('sim image, wrong signature byte', sim_image(signature=0xF0), 'xtsim')
    c.add('sim image, name elsewhere', sim_image(name_at=0x800), 'xtsim')
    c.add('sim image, name at offset zero', sim_image(name_at=0), 'xtsim')
    c.add('sim image, no name', sim_image(name_at=None), 'xtsim')
    c.add('sim image, strings offset too small', sim_image(strings=0xFFF, name_at=0xFFF), 'xtsim')
    c.add('sim image, strings offset equals runtime offset', sim_image(strings=0x1100, name_at=0x1100), 'xtsim')
    c.add('sim image, content offset too small', sim_image(content=0x11FF), 'xtsim')
    c.add('sim image, content offset exact', sim_image(content=0x1200, length=0x100), 'xtsim')
    c.add('sim image, content offset too large', sim_image(content=0x100000000), 'xtsim')
    c.add('sim image, content offset maximal', sim_image(content=0xFFFFFFFF), 'xtsim')
    c.add('sim image, runtime length huge', sim_image(length=0xFFFFFFFFFFFFFFFF), 'xtsim')
    c.add('sim image, strings offset beyond the end', sim_image(strings=0x2000, runtime=0x2100, content=0x2200, name_at=None), 'xtsim')
    c.add('sim image, strings offset beyond the end, name elsewhere', sim_image(
        strings=0x2000, runtime=0x2100, content=0x2200, name_at=0x100), 'xtsim')
    c.add('sim image, 0xFFF bytes', sim_image(name_at=0x800, size=0xFFF), 'xtsim')
    c.add('sim image, 0x1000 bytes, name elsewhere', sim_image(name_at=0x800, size=0x1000), 'xtsim')
    c.add('sim footer alone', sim_footer(0x1000, 0x100, 0x1100, 0x1200), 'xtsim')
    c.add('sim name alone', simname + B'5.04')
    c.add('zeros, 0x1000 bytes', bytes(0x1000), 'xtsim')

    def sim_embedded(
        prefix: int = 0x300,
        name_delta: int = 0x1000,
        strings: int | None = None,
        signature: int = 0xF1,
        filler: bytes | None = None,
        stub_filler: bytes | None = None,
        decoy: bytes = B'',
        tail: int = 0x80,
        length: int = 0x40,
    ) -> bytes:
        """
        An installer that is embedded at an offset: its offsets are relative to its own start.
        """
        strings = name_delta if strings is None else strings
        stub_filler = junk(78) if stub_filler is None else stub_filler
        inner = bytearray(B'MZ' + stub_filler + stub_text + B'32\r\n$')
        inner += junk(name_delta - len(inner) - len(decoy)) + decoy
        inner += simname + B'5.04\0' + junk(0x100)
        footer = bytearray(sim_footer(strings, length, strings + 0x40, strings + 0x80, signature))
        if filler is not None:
            footer[8:35] = filler
        inner += footer
        return junk(prefix) + bytes(inner) + junk(tail)

    c.add('sim embedded', sim_embedded(), 'xtsim')
    c.add('sim embedded at offset zero', sim_embedded(prefix=0), 'xtsim')
    c.add('sim embedded, wrong signature byte', sim_embedded(signature=0xF2), 'xtsim')
    c.add('sim embedded, footer names another offset', sim_embedded(strings=0x1001), 'xtsim')
    c.add('sim embedded, line feed in the stub', sim_embedded(stub_filler=junk(40) + B'\n' + junk(37)), 'xtsim')
    c.add('sim embedded, stub filler too short', sim_embedded(stub_filler=junk(77)), 'xtsim')
    c.add('sim embedded, line feed in the footer', sim_embedded(filler=junk(10) + B'\n' + junk(16)), 'xtsim')
    c.add('sim embedded, runtime length 9', sim_embedded(length=0x09), 'xtsim')
    c.add('sim embedded, runtime length 10', sim_embedded(length=0x0A), 'xtsim')
    c.add('sim embedded, runtime length 11', sim_embedded(length=0x0B), 'xtsim')
    c.add('sim embedded, footer of junk', sim_embedded(filler=junk(27)), 'xtsim')
    c.add('sim embedded, decoy footer first', sim_embedded(
        decoy=struct.pack('<Q', 0x1000) + junk(27) + B'\xF1' + junk(8)), 'xtsim')
    c.add('sim embedded, decoy offset without signature first', sim_embedded(
        decoy=struct.pack('<Q', 0x1000) + junk(27) + B'\xF0' + junk(8)), 'xtsim')
    c.add('sim embedded, name too close', sim_embedded(name_delta=0x800), 'xtsim')
    c.add('sim embedded, no tail', sim_embedded(tail=0), 'xtsim')
    two = sim_embedded(signature=0xF2, tail=0) + sim_embedded(prefix=0)
    c.add('sim embedded twice, the first one broken', two, 'xtsim')
    c.add('sim stub without name', junk(0x200) + B'MZ' + junk(78) + stub_text + junk(0x1000), 'xtsim')
    c.add('sim stub alone', B'MZ' + junk(78) + stub_text)

    return c


def main():
    from refinery.units.formats.archive.xt import xt

    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    handlers = [h for h in xt._handlers() if h.name not in PORTED]
    corpus = build_corpus()
    counts: dict[str, int] = {}
    verdicts: dict[str, int] = {}
    with open(sys.argv[1], 'w', encoding='utf8', newline='\n') as out:
        for label, data, scope in corpus.entries:
            for handler in handlers:
                if scope is not None and handler.name not in scope:
                    continue
                try:
                    result = handler.handles(bytearray(data))
                except Exception as error:
                    verdict = F'raises:{type(error).__name__}'
                else:
                    if result is True:
                        verdict = 'yes'
                    elif result is False:
                        verdict = 'no'
                    elif result is None:
                        verdict = 'maybe'
                    else:
                        raise TypeError(F'{handler.name} returned {result!r} for {label}')
                counts[handler.name] = counts.get(handler.name, 0) + 1
                key = F'{handler.name} {verdict}'
                verdicts[key] = verdicts.get(key, 0) + 1
                out.write(json.dumps(
                    {'unit': handler.name, 'label': label, 'input': data.hex(), 'verdict': verdict},
                    separators=(',', ':')))
                out.write('\n')
    for key in sorted(verdicts):
        print(F'{verdicts[key]:6d} {key}')
    print(F'{sum(counts.values())} vectors for {len(counts)} units from {len(corpus.entries)} buffers')


if __name__ == '__main__':
    main()
