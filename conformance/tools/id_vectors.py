"""
Generates differential test vectors for the file type identification in `refinery.lib.id`,
`refinery.lib.mime` and `refinery.lib.magic`: for a corpus of buffers, the result of every public
detection function and the properties of `FileMagicInfo`.

The corpus is authentic data: prefixes of operating system, toolchain and package files found on
this machine, outputs of the reference implementation's own compressors and encoders applied to
them, truncated prefixes and copies with flipped header bytes. No file is executed and nothing is
taken from user documents. Only the buffers are chosen here; every expected result is computed by
the reference implementation.

The output is a JSON lines file:

- `{"kind": "functions", "names": [...]}`: the order of the results in every buffer record.
- `{"kind": "formats", ...}`: every member of `Fmt` with its properties, and the order relation.
- `{"kind": "maps", ...}`: `MimeByExtension`, `FileTypeMap`, `ENCODINGS`.
- `{"kind": "results", "id": number, "r": [...]}`: a list of results, one per function. A format
  is encoded by the name of its member, a text encoding as `[codec, bom, lsb, step]`, a view as
  `[length, hex of the first 24 bytes, hex of the last 8 bytes]`, an exception as
  `{"error": class name}`, `FileMagicInfo` as `[mime, extension, description, blob]`.
- `{"kind": "buf", "src": label, "data": hex, "r": number}`: one buffer and the number of its list
  of results, which precedes it in the file.
- `{"kind": "offset", ...}`, `{"kind": "slice_offset", ...}`, `{"kind": "pyc", ...}`: the helpers.

usage: id_vectors.py <output.jsonl>
"""
from __future__ import annotations

import codecs
import hashlib
import itertools
import json
import os
import random
import sys
import warnings

from pathlib import Path

from refinery.lib import id as rid
from refinery.lib import mime as rmime
from refinery.lib import magic as rmagic
from refinery.lib.loader import resolve

warnings.simplefilter('ignore')

RNG = random.Random(0x1D)

HOME = Path(os.path.expanduser('~'))
WINDOWS = Path(os.environ.get('SystemRoot', r'C:\Windows'))
PYTHON = Path(sys.base_prefix)
GIT = Path(r'C:\Program Files\Git')

#: The roots that are searched, with a label that replaces the root in the source of a vector
#: and the depth to which the directory tree below it is walked.
ROOTS = [
    ('windows', WINDOWS, 1),
    ('windows/System32', WINDOWS / 'System32', 1),
    ('windows/System32/drivers', WINDOWS / 'System32' / 'drivers', 2),
    ('windows/System32/wbem', WINDOWS / 'System32' / 'wbem', 1),
    ('windows/System32/en-US', WINDOWS / 'System32' / 'en-US', 1),
    ('windows/System32/de-DE', WINDOWS / 'System32' / 'de-DE', 1),
    ('windows/System32/WindowsPowerShell', WINDOWS / 'System32' / 'WindowsPowerShell', 5),
    ('windows/System32/winevt/Logs', WINDOWS / 'System32' / 'winevt' / 'Logs', 1),
    ('windows/System32/CatRoot', WINDOWS / 'System32' / 'CatRoot', 2),
    ('windows/System32/config', WINDOWS / 'System32' / 'config', 1),
    ('windows/System32/Licenses', WINDOWS / 'System32' / 'Licenses', 4),
    ('windows/SysWOW64', WINDOWS / 'SysWOW64', 1),
    ('windows/Fonts', WINDOWS / 'Fonts', 1),
    ('windows/Media', WINDOWS / 'Media', 2),
    ('windows/Web', WINDOWS / 'Web', 4),
    ('windows/INF', WINDOWS / 'INF', 1),
    ('windows/Help', WINDOWS / 'Help', 4),
    ('windows/Cursors', WINDOWS / 'Cursors', 1),
    ('windows/Installer', WINDOWS / 'Installer', 1),
    ('windows/Microsoft.NET', WINDOWS / 'Microsoft.NET' / 'Framework64', 2),
    ('windows/assembly', WINDOWS / 'Microsoft.NET' / 'assembly' / 'GAC_MSIL', 3),
    ('windows/SystemResources', WINDOWS / 'SystemResources', 2),
    ('windows/ImmersiveControlPanel', WINDOWS / 'ImmersiveControlPanel', 3),
    ('windows/SystemApps', WINDOWS / 'SystemApps', 3),
    ('windows/servicing', WINDOWS / 'servicing', 2),
    ('windows/IME', WINDOWS / 'IME', 3),
    ('windows/Globalization', WINDOWS / 'Globalization', 3),
    ('programdata/startmenu', Path(r'C:\ProgramData\Microsoft\Windows\Start Menu\Programs'), 2),
    ('python', PYTHON, 1),
    ('python/Lib', PYTHON / 'Lib', 1),
    ('python/Lib/__pycache__', PYTHON / 'Lib' / '__pycache__', 1),
    ('python/Lib/test', PYTHON / 'Lib' / 'test', 2),
    ('python/Lib/ensurepip', PYTHON / 'Lib' / 'ensurepip', 3),
    ('python/Lib/idlelib', PYTHON / 'Lib' / 'idlelib', 2),
    ('python/Lib/email', PYTHON / 'Lib' / 'test' / 'test_email' / 'data', 1),
    ('python/Lib/xmltestdata', PYTHON / 'Lib' / 'test' / 'xmltestdata', 2),
    ('python/Lib/plistlib', PYTHON / 'Lib' / 'test' / 'test_plistlib', 2),
    ('python/Lib/archivetestdata', PYTHON / 'Lib' / 'test' / 'archivetestdata', 2),
    ('python/Lib/audiodata', PYTHON / 'Lib' / 'test' / 'audiodata', 1),
    ('python/Lib/imghdrdata', PYTHON / 'Lib' / 'test' / 'test_email' / 'data', 1),
    ('python/Lib/tkinter', PYTHON / 'tcl', 4),
    ('python/DLLs', PYTHON / 'DLLs', 1),
    ('python/Doc', PYTHON / 'Doc', 2),
    ('python/site-packages', PYTHON / 'Lib' / 'site-packages', 2),
    ('git', GIT, 1),
    ('git/usr/bin', GIT / 'usr' / 'bin', 1),
    ('git/mingw64/bin', GIT / 'mingw64' / 'bin', 1),
    ('git/mingw64/libexec', GIT / 'mingw64' / 'libexec' / 'git-core', 1),
    ('git/mingw64/share', GIT / 'mingw64' / 'share', 4),
    ('git/usr/share', GIT / 'usr' / 'share', 3),
    ('git/etc', GIT / 'etc', 2),
    ('git/usr/lib', GIT / 'usr' / 'lib', 2),
    ('rustup', HOME / '.rustup' / 'toolchains', 6),
    ('cargo/registry/cache', HOME / '.cargo' / 'registry' / 'cache', 2),
    ('cargo/registry/index', HOME / '.cargo' / 'registry' / 'index', 3),
    ('cargo/bin', HOME / '.cargo' / 'bin', 1),
    ('pip/cache', HOME / 'AppData' / 'Local' / 'pip' / 'cache', 6),
    ('oracle/site-packages', Path(__file__).parent.parent.parent / 'oracle' / '.venv' / 'Lib' / 'site-packages', 3),
]

#: How many files are taken per extension.
WANTED = {
    'exe': 20, 'dll': 16, 'sys': 8, 'mui': 5, 'ocx': 3, 'cpl': 3, 'scr': 2, 'efi': 3, 'com': 3, 'pyd': 4,
    'png': 8, 'jpg': 8, 'jpeg': 3, 'gif': 6, 'ico': 8, 'bmp': 6, 'cur': 4, 'ani': 3, 'tif': 3, 'tiff': 2,
    'wav': 6, 'mp3': 4, 'mid': 4, 'wma': 2, 'mp4': 3, 'avi': 2, 'ogg': 2, 'flac': 2, 'aiff': 2, 'au': 2,
    'ttf': 5, 'ttc': 2, 'fon': 3, 'otf': 2, 'woff': 2,
    'xml': 10, 'json': 16, 'html': 8, 'htm': 6, 'txt': 16, 'ini': 6, 'inf': 6, 'log': 4, 'css': 3,
    'js': 5, 'ps1': 4, 'psd1': 3, 'psm1': 2, 'vbs': 4, 'bat': 3, 'cmd': 3, 'reg': 3, 'manifest': 4,
    'xsd': 3, 'xsl': 3, 'mof': 3, 'mfl': 2, 'rtf': 5, 'svg': 4, 'csv': 3, 'md': 4, 'toml': 3, 'yml': 2,
    'py': 8, 'pyc': 10, 'sh': 5, 'pl': 3, 'pm': 3, 'tcl': 3, 'c': 3, 'h': 3, 'rs': 5, 'cfg': 3, 'conf': 3,
    'eml': 6, 'plist': 6, 'po': 3, 'mo': 3, 'msg': 4, 'pem': 3, 'crt': 3, 'der': 2,
    'cab': 5, 'zip': 6, 'msi': 2, 'msp': 2, 'chm': 5, 'pdf': 4, 'lnk': 8, 'cat': 5, 'cer': 4, 'evtx': 5,
    'whl': 5, 'gz': 6, 'tgz': 2, 'bz2': 4, 'xz': 4, 'tar': 4, 'crate': 5, 'jar': 2, '7z': 2, 'rar': 2,
    'pack': 3, 'idx': 3, 'rlib': 4, 'a': 3, 'lib': 4, 'so': 2, 'o': 2, 'obj': 2, 'pdb': 3, 'rmeta': 3,
    'dat': 6, 'bin': 5, 'db': 4, 'nls': 3, 'tlb': 3, 'cpx': 1, 'hlp': 2, 'wim': 2, 'iso': 1, 'vhd': 1,
    'mum': 3, 'cdxml': 2, 'ps1xml': 2, 'xaml': 2, 'resx': 2, 'config': 4, 'dtd': 2, 'theme': 2,
    'wasm': 2, 'class': 2, 'lua': 1, 'sqlite': 2, 'etl': 2, 'pf': 1, 'cdf-ms': 2, 'body': 4, '': 10,
}

#: Installed software is searched only for formats that the operating system and the toolchains
#: do not ship: executables of other platforms, office documents, media and disk images.
SOFTWARE_ROOTS = [
    ('programfiles', Path(r'C:\Program Files'), 7),
    ('programfiles86', Path(r'C:\Program Files (x86)'), 7),
    ('programdata', Path(r'C:\ProgramData'), 6),
    ('cargo/registry/src', HOME / '.cargo' / 'registry' / 'src', 6),
]

SOFTWARE_WANTED = {
    'aif': 2, 'aiff': 4, 'apk': 2, 'asar': 3, 'avi': 1, 'bz2': 5, 'class': 5, 'dex': 1, 'doc': 5, 'ds_store': 1,
    'dylib': 5, 'elf': 6, 'ex_': 1, 'exr': 3, 'hdr': 1, 'iso': 3, 'jar': 4, 'luac': 3, 'm4a': 3, 'mdb': 1,
    'mid': 3, 'mkv': 3, 'mp4': 4, 'msg': 3, 'nupkg': 3, 'o': 5, 'ods': 3, 'odt': 4, 'plist': 4, 'ppt': 2,
    'pyo': 4, 'pyc': 12, 'lnk': 10, 'reg': 4, 'so': 6, 'swf': 3, 'tif': 3, 'tiff': 4, 'vhd': 2, 'vhdx': 1, 'vsix': 3, 'wasm': 4,
    'webm': 3, 'webp': 3, 'wim': 1, 'xls': 5, 'xz': 4, 'z': 1, 'zst': 5, 'ogg': 3, 'flac': 3, 'psd': 2,
    'jp2': 2, 'heic': 2, 'sqlite': 3, 'pcap': 2, 'pcapng': 2, 'lz4': 2, 'lzma': 2, '7z': 3, 'rar': 3,
    'docx': 4, 'xlsx': 4, 'pptx': 3, 'one': 2, 'accdb': 2, 'eml': 3, 'vbe': 2, 'm3u': 2, 'mpg': 2, 'cpio': 2,
    'dmg': 1, 'djvu': 1, 'qoi': 1, 'evt': 1, 'ppk': 1, 'lz': 2, 'lzo': 2, 'ser': 2,
}

#: Extensions of which more than the usual prefix is kept, for the checks that look far into
#: the data (compound documents, disk images).
DEEP = {'msi': 0x10400, 'iso': 0x9800, 'doc': 0x2000, 'xls': 0x2000, 'ppt': 0x2000}

SKIP_DIRS = {
    'temp', 'tmp', 'logs', 'prefetch', 'softwaredistribution', 'winsxs', 'minidump', 'livekernelreports',
    'dumps', 'users',
}


def walk(root: Path, depth: int):
    try:
        entries = sorted(os.scandir(root), key=lambda e: e.name.lower())
    except OSError:
        return
    for entry in entries:
        try:
            if entry.is_file(follow_symlinks=False):
                yield Path(entry.path)
            elif depth > 1 and entry.is_dir(follow_symlinks=False):
                if entry.name.lower() in SKIP_DIRS:
                    continue
                yield from walk(Path(entry.path), depth - 1)
        except OSError:
            continue


def read_prefix(path: Path, size: int) -> bytes | None:
    try:
        with open(path, 'rb') as stream:
            return stream.read(size)
    except OSError:
        return None


def collect() -> list[tuple[str, bytes]]:
    """
    Returns labelled prefixes of files: per extension the wanted number of files, spread evenly
    over everything that was found with this extension.
    """
    found: dict[str, list[tuple[str, Path]]] = {}
    for label, root, depth in ROOTS:
        for path in walk(root, depth):
            name = path.name
            ext = name.rsplit('.', 1)[1].lower() if '.' in name else ''
            if ext not in WANTED:
                continue
            found.setdefault(ext, []).append((F'{label}/{path.relative_to(root).as_posix()}', path))
    wanted = dict(WANTED)
    for label, root, depth in SOFTWARE_ROOTS:
        for path in walk(root, depth):
            name = path.name
            ext = name.rsplit('.', 1)[1].lower() if '.' in name else ''
            if ext not in SOFTWARE_WANTED:
                continue
            found.setdefault(ext, []).append((F'{label}/{path.relative_to(root).as_posix()}', path))
    for ext, count in SOFTWARE_WANTED.items():
        wanted[ext] = max(wanted.get(ext, 0), count)
    corpus = []
    for ext in sorted(wanted):
        items = found.get(ext, [])
        want = wanted[ext]
        if want > 2:
            want = (want * 2 + 2) // 3
        picks = items if len(items) <= want else [items[k * len(items) // want] for k in range(want)]
        taken = 0
        for index, (label, path) in enumerate(picks):
            if taken >= want:
                break
            size = DEEP.get(ext, (0x2000, 0x800, 0x800, 0x800, 0x1000, 0x800, 0x800, 0x800)[index % 8])
            data = read_prefix(path, size)
            if not data:
                continue
            taken += 1
            corpus.append((label, data))
    # The test data of the Go toolchain: executables of other platforms, archives and
    # compressed streams of many producers, and images. Every kind of file is taken.
    go = Path(r'C:\Program Files\Go\src')
    for sub, limit in (
        ('debug/macho/testdata', 12), ('debug/elf/testdata', 22), ('debug/pe/testdata', 8),
        ('debug/plan9obj/testdata', 3), ('internal/xcoff/testdata', 4), ('archive/zip/testdata', 12),
        ('archive/tar/testdata', 10), ('compress/bzip2/testdata', 9), ('compress/gzip/testdata', 3),
        ('compress/flate/testdata', 4), ('compress/testdata', 3), ('compress/zlib/testdata', 3),
        ('compress/lzw/testdata', 3), ('internal/zstd/testdata', 4), ('image/testdata', 8),
        ('image/png/testdata', 4), ('image/gif/testdata', 3), ('image/jpeg/testdata', 3),
        ('debug/dwarf/testdata', 5), ('encoding/json/testdata', 2), ('mime/testdata', 3),
        ('net/mail/testdata', 3), ('net/http/testdata', 4), ('debug/buildinfo/testdata', 3),
    ):
        root = go / sub
        items = [path for path in walk(root, 1)]
        picks = items if len(items) <= limit else [items[k * len(items) // limit] for k in range(limit)]
        for path in picks:
            data = read_prefix(path, 0x4000)
            if not data:
                continue
            label = F'programfiles/Go/src/{sub}/{path.name}'
            if path.suffix == '.base64':
                import base64
                try:
                    data = base64.b64decode(read_prefix(path, 0x200000) or b'')
                except Exception:
                    continue
                label += ' (decoded)'
            corpus.append((label, data[:0x1000]))
    return corpus


def reference_constants() -> list[bytes]:
    """
    Every byte string constant in the source of `refinery.lib.id`: the signatures and markers
    that its checks look for.
    """
    import ast
    import inspect
    found = []
    for node in ast.walk(ast.parse(inspect.getsource(rid))):
        if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
            value = node.value
            if 2 <= len(value) <= 64 and value not in found:
                found.append(value)
    return found


def complete_small_files() -> list[tuple[str, bytes]]:
    """
    Files that are kept as a whole, because a check needs all of them: managed assemblies whose
    metadata follows the code, and archives with a valid end.
    """
    out = []
    budget = {
        'dll': 3, 'gz': 3, 'zip': 2, 'whl': 1, 'crate': 2, 'docx': 2, 'xlsx': 2, 'pptx': 1, 'odt': 2, 'ods': 1,
        'bz2': 3, 'xz': 2, 'zst': 2, 'jar': 1, 'nupkg': 1, 'json': 8,
    }
    limit = 0x4000
    for label, root, depth in ROOTS + SOFTWARE_ROOTS:
        if not any(budget.values()):
            break
        if label.startswith('windows/System32') and label != 'windows/assembly':
            continue
        for path in walk(root, depth):
            ext = path.suffix.lower().lstrip('.')
            if not budget.get(ext):
                continue
            if ext == 'dll' and label != 'windows/assembly':
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if not 0x200 <= size <= (0xC00 if ext == 'json' else limit):
                continue
            data = read_prefix(path, limit)
            if not data:
                continue
            budget[ext] -= 1
            out.append((F'{label}/{path.relative_to(root).as_posix()} (complete)', data))
    return out


def run_unit(name: str, *argv: str):
    try:
        unit = resolve(name).assemble(*argv)
    except Exception:
        return None

    def apply(data: bytes):
        try:
            return bytes(unit(data))
        except Exception:
            return None
    return apply


#: Units of the reference whose reverse operation produces a compressed or encoded form.
PRODUCERS = [
    ('zl', '-R'), ('zl', '-R', '-l0'), ('zl', '-R', '-l1'), ('zl', '-R', '-l9'), ('zl', '-R', '-z'), ('zl', '-R', '-g'),
    ('bz2', '-R'), ('lzma', '-R'), ('lzma', '-R', '-x'), ('lzma', '-R', '-a'), ('lzma', '-R', '-r'),
    ('zstd', '-R'), ('lz4', '-R'), ('lzf', '-R'), ('lzg', '-R'), ('lzip', '-R'), ('lzjb', '-R'), ('lznt1', '-R'),
    ('lzo', '-R'), ('lzw', '-R'), ('aplib', '-R'), ('blz', '-R'), ('brotli', '-R'), ('jcalg', '-R'),
    ('mscf', '-R'), ('qlz', '-R'), ('szdd', '-R'), ('flz', '-R'), ('nrv2b', '-R'), ('nrv2e', '-R'),
    ('b64', '-R'), ('hex', '-R'), ('b32', '-R'), ('b85', '-R'), ('a85', '-R'), ('url', '-R'), ('esc', '-R'),
    ('u16', '-R'), ('recode', 'utf8', 'utf-16be'), ('recode', 'utf8', 'utf-32le'), ('recode', 'utf8', 'utf-32be'),
    ('recode', 'utf8', 'utf-16'), ('recode', 'utf8', 'utf-32'), ('recode', 'utf8', 'utf7'), ('recode', 'utf8', 'utf-8-sig'),
    ('uuenc', '-R'), ('wshenc', '-R'), ('ppjson',), ('ppxml',), ('pack', '-R'), ('rev',), ('xor', '0x41'),
    ('add', '1'), ('neg',), ('terminate',), ('pad', '0x1000'), ('rep', '3'), ('tar', '-R'), ('zip', '-R'),
]

#: The codecs of `ENCODINGS` and the Unicode transformation formats, for the texts that can be
#: encoded in them.
CODECS = [
    'utf8', 'utf-8-sig', 'utf-16le', 'utf-16be', 'utf-16', 'utf-32le', 'utf-32be', 'utf-32', 'utf7',
    'cp1250', 'cp1251', 'cp1252', 'cp1253', 'cp1254', 'cp1255', 'cp1256', 'cp1257', 'cp1258', 'cp874',
    'gbk', 'big5', 'shift_jis', 'uhc', 'iso_8859_1', 'iso_8859_14', 'euc_jp', 'gb18030', 'koi8_r',
]


def texts() -> list[tuple[str, str]]:
    """
    Authentic texts in many scripts: the test documents of Python's CJK codecs, and the catalogs
    of translated messages that ship with Git and Tcl.
    """
    out = []
    cjk = PYTHON / 'Lib' / 'test' / 'cjkencodings'
    if cjk.is_dir():
        for path in sorted(cjk.glob('*-utf8.txt')):
            try:
                out.append((F'python/Lib/test/cjkencodings/{path.name}', path.read_bytes().decode('utf8')))
            except Exception:
                pass
    for label, root, pattern, limit in (
        ('git/mingw64/share/git-gui/lib/msgs', GIT / 'mingw64' / 'share' / 'git-gui' / 'lib' / 'msgs', '*.msg', 7),
        ('git/mingw64/share/gitk/lib/msgs', GIT / 'mingw64' / 'share' / 'gitk' / 'lib' / 'msgs', '*.msg', 7),
        ('python/tcl/tk/msgs', PYTHON / 'tcl' / 'tk8.6' / 'msgs', '*.msg', 7),
        ('python/tcl/tcl/msgs', PYTHON / 'tcl' / 'tcl8.6' / 'msgs', '*.msg', 10),
    ):
        if not root.is_dir():
            continue
        for path in sorted(root.glob(pattern))[:limit]:
            try:
                text = path.read_bytes().decode('utf8')
            except Exception:
                continue
            # Tcl message catalogs spell characters out as \uXXXX escapes; the characters
            # themselves are what a translated document holds.
            try:
                if '\\u' in text:
                    import re
                    text = re.sub(r'\\u([0-9a-fA-F]{4})', lambda m: chr(int(m[1], 16)), text)
            except Exception:
                pass
            out.append((F'{label}/{path.name}', text[:1800]))
    return out


def fmt(value):
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, rid.Fmt):
        return value.name
    if isinstance(value, rid.TextEncoding):
        return list(value)
    if isinstance(value, (memoryview, bytes, bytearray)):
        value = bytes(value)
        return [len(value), value[:24].hex(), value[-8:].hex()]
    if isinstance(value, rmime.FileMagicInfo):
        return [value.mime, value.extension, value.description, value.blob]
    if isinstance(value, tuple):
        return list(value)
    raise TypeError(type(value))


def call(function, *args, **kwargs):
    try:
        return fmt(function(*args, **kwargs))
    except RecursionError:
        raise
    except Exception as error:
        return {'error': type(error).__name__}


def fallback_magicparse(data):
    return rmagic.MagicType('application/octet-stream', 'data')


def fmi_fallback(data: bytes):
    """
    `FileMagicInfo` as it is computed when the magic database has no answer: `magicparse` is
    replaced by its own exception handler.
    """
    original = rmime.magicparse
    rmime.magicparse = fallback_magicparse
    try:
        return rmime.FileMagicInfo(data)
    finally:
        rmime.magicparse = original


FUNCTIONS = [
    ('get_pe_type', lambda d: rid.get_pe_type(d)),
    ('get_elf_type', lambda d: rid.get_elf_type(d)),
    ('get_macho_type', lambda d: rid.get_macho_type(d)),
    ('get_executable_type', lambda d: rid.get_executable_type(d)),
    ('is_likely_pe', lambda d: rid.is_likely_pe(d)),
    ('is_likely_pe_dotnet', lambda d: rid.is_likely_pe_dotnet(d)),
    ('get_reg_export_type', lambda d: rid.get_reg_export_type(d)),
    ('guess_text_encoding', lambda d: rid.guess_text_encoding(d)),
    ('guess_text_encoding_small', lambda d: rid.guess_text_encoding(d, window_size=0x100, sample_count=4, ascii_ratio=0.9)),
    ('guess_text_encoding_tiny', lambda d: rid.guess_text_encoding(d, window_size=7, sample_count=0, ascii_ratio=0.5)),
    ('xml_or_html', lambda d: rid.xml_or_html(d)),
    ('ascii_view', lambda d: rid.ascii_view(d)),
    ('is_likely_eml', lambda d: rid.is_likely_eml(d)),
    ('is_likely_eml_checked', lambda d: rid.is_likely_eml(d, window_size=0x200, text_checked=True)),
    ('is_likely_vbe', lambda d: rid.is_likely_vbe(d)),
    ('is_likely_json', lambda d: rid.is_likely_json(d)),
    ('get_microsoft_format', lambda d: rid.get_microsoft_format(d)),
    ('get_office_xml_type', lambda d: rid.get_office_xml_type(d)),
    ('get_compression_type', lambda d: rid.get_compression_type(d)),
    ('get_compression_type_params', lambda d: rid.get_compression_type(d, entropy_minimum=0.9, entropy_look_at=0x100)),
    ('get_image_format', lambda d: rid.get_image_format(d)),
    ('get_media_format', lambda d: rid.get_media_format(d)),
    ('get_serialization_format', lambda d: rid.get_serialization_format(d)),
    ('get_quarantine_format', lambda d: rid.get_quarantine_format(d)),
    ('get_misc_binary_formats', lambda d: rid.get_misc_binary_formats(d)),
    ('get_text_format', lambda d: rid.get_text_format(d)),
    ('get_structured_data_type', lambda d: rid.get_structured_data_type(d)),
    ('is_likely_xml', lambda d: rid.is_likely_xml(d)),
    ('is_likely_htm', lambda d: rid.is_likely_htm(d)),
    ('is_likely_msi', lambda d: rid.is_likely_msi(d)),
    ('is_likely_email', lambda d: rid.is_likely_email(d)),
    ('is_likely_doc', lambda d: rid.is_likely_doc(d)),
    ('is_likely_plist', lambda d: rid.is_likely_plist(d)),
    ('magicparse', lambda d: rmagic.magicparse(d)),
    ('FileMagicInfo', lambda d: rmime.FileMagicInfo(d)),
    ('FileMagicInfo_fallback', fmi_fallback),
    ('FileMagicInfo_fallback_nodecompress', lambda d: _fmi_nodc(d)),
]


def _fmi_nodc(data: bytes):
    original = rmime.magicparse
    rmime.magicparse = fallback_magicparse
    try:
        return rmime.FileMagicInfo(data, default='dat', decompress=False)
    finally:
        rmime.magicparse = original


def mutations(label: str, data: bytes):
    """
    Copies of the start of a buffer with damaged header bytes.
    """
    head = data[:0xC0]
    if len(head) < 4:
        return
    out = bytearray(head)
    out[0] ^= 0xFF
    yield F'{label} [flip 0]', bytes(out)
    for _ in range(1):
        out = bytearray(head)
        k = RNG.randrange(min(len(out), 24))
        out[k] ^= 1 << RNG.randrange(8)
        yield F'{label} [bit {k}]', bytes(out)
    out = bytearray(head)
    k = RNG.randrange(min(len(out), 12))
    del out[k]
    yield F'{label} [drop {k}]', bytes(out)
    out = bytearray(head)
    out[0:0] = bytes([RNG.choice(b'\0 \n\xFF\xEF')])
    yield F'{label} [shift]', bytes(out)


def truncations(label: str, data: bytes, dense: bool):
    for size in (16, 64, 256, 1024):
        if size == 1024 and not dense and len(data) % 3:
            continue
        if size < len(data):
            yield F'{label} [:{size}]', data[:size]
    if dense:
        for size in (0, 1, 2, 3, 4, 8, 9, 10, 12, 17, 18, 30, 0x3D, 0x3E, 0x3F, 0x40, 262):
            if size < len(data):
                yield F'{label} [:{size}]', data[:size]
    if data[:2] == b'MZ' and len(data) > 0x40:
        nt = int.from_bytes(data[0x3C:0x3E], 'little')
        for delta in (0, 3, 4, 5, 6, 0x16, 0x17, 0x18, 0x5B, 0x5C, 0x5D, 0x5E):
            size = nt + delta
            if size < len(data):
                yield F'{label} [:nt+{delta:#x}]', data[:size]


def private_markers() -> list[bytes]:
    """
    The names of the user and of this machine, in the spellings in which files hold them: paths
    in logs and compiled Python files, and the tracking data of shortcuts.
    """
    import socket
    names = {os.environ.get('USERNAME', ''), os.environ.get('COMPUTERNAME', ''), HOME.name, socket.gethostname()}
    markers = []
    for name in names:
        name = name.strip().lower()
        if len(name) >= 3:
            markers.append(name.encode('utf8'))
            markers.append(name.encode('utf-16le'))
            markers.append(name.encode('utf-16be'))
    return markers


def main(target: str):
    seen = set()
    records = []
    markers = private_markers()

    def private(data: bytes):
        lowered = data.lower()
        return any(marker in lowered for marker in markers)

    def add(label: str, data: bytes):
        if private(data):
            return False
        key = hashlib.sha1(data).digest()
        if key in seen:
            return False
        seen.add(key)
        records.append((label, data))
        return True

    # A file that names the user or this machine is left out, and nothing is derived from it.
    corpus = [(label, data) for label, data in collect() if not private(data)]
    whole = [(label, data) for label, data in complete_small_files() if not private(data)]
    sys.stderr.write(F'{len(corpus)} file prefixes, {len(whole)} complete files\n')

    dense_done = set()
    for label, data in corpus + whole:
        if not add(label, data):
            continue
        ext = label.rsplit('.', 1)[-1].lower() if '.' in label.rsplit('/', 1)[-1] else ''
        ext = ext.split(' ')[0]
        dense = ext not in dense_done
        dense_done.add(ext)
        if len(data) > 0x2000:
            add(F'{label} [:8192]', data[:0x2000])
        for sublabel, piece in truncations(label, data, dense):
            add(sublabel, piece)
        for sublabel, piece in mutations(label, data):
            add(sublabel, piece)

    # Authentic buffers into which a constant from the source of the reference is spliced: at
    # the start, where the signatures are expected, and inside, where the markers are searched.
    def host(test, size):
        for label, data in corpus:
            if len(data) >= size and test(data):
                return label, data[:size]
        return None

    hosts = [h for h in (
        host(lambda d: d[:4] == b'\xD0\xCF\x11\xE0', 0x130),
        host(lambda d: d[:4] == b'PK\x03\x04', 0x130),
        host(lambda d: rid.get_pe_type(d[:0x400]) is not None, 0x130),
        host(lambda d: rid.guess_text_encoding(d[:0x180]) is not None and d[:1] not in b'<{[', 0x130),
        host(lambda d: d[:2] == b'\x1F\x8B', 0x130),
    ) if h]
    constants = reference_constants()
    sys.stderr.write(F'{len(constants)} constants of the reference, {len(hosts)} hosts\n')
    for constant in constants:
        tag = constant.hex()
        for index, (label, data) in enumerate(hosts):
            if index >= 3:
                add(F'{label} [splice {tag} at 0]', constant + data[len(constant):0x130])
                add(F'{label} [splice {tag} at 0, short]', constant + data[len(constant):len(constant) + 20])
            if index <= 3:
                add(F'{label} [splice {tag} at 144]', data[:0x90] + constant + data[0x90 + len(constant):])
            # the other places where the reference expects a signature: at offset 7, at offset
            # 257, and 512 bytes before the end
            if index == 3 and len(constant) <= 8:
                add(F'{label} [splice {tag} at 7]', data[:7] + constant + data[7 + len(constant):0x30])
            if index == 3 and len(constant) in (4, 5):
                add(F'{label} [splice {tag} at 257]', data[:257] + constant + data[257 + len(constant):0x120])
                host512 = (data * 3)[:0x220]
                add(F'{label} [splice {tag} at -512]', host512[:0x20] + constant + host512[0x20 + len(constant):])

    # the outputs of the compressors and encoders of the reference
    producers = [(spec, run_unit(*spec)) for spec in PRODUCERS]
    producers = [(spec, unit) for spec, unit in producers if unit is not None]
    sys.stderr.write(F'{len(producers)} of {len(PRODUCERS)} producer units are available\n')
    kinds: dict[str, int] = {}
    inputs = []
    for label, data in corpus:
        ext = label.rsplit('.', 1)[-1].lower()
        if kinds.get(ext, 0) >= 1:
            continue
        kinds[ext] = kinds.get(ext, 0) + 1
        inputs.append((label, data))
    for index, (label, data) in enumerate(inputs):
        for position, (spec, unit) in enumerate(producers):
            # every producer sees every 28th input, and the sizes vary
            if (index + position) % 28:
                continue
            size = (0x180, 0x800, 0x1000, 0x2000)[(index + position // 28) % 4]
            result = unit(data[:size])
            if not result:
                continue
            name = ' '.join(spec)
            result = result[:0x1000]
            if add(F'{name} <- {label} [:{size}]', result):
                for sublabel, piece in truncations(F'{name} <- {label} [:{size}]', result, False):
                    add(sublabel, piece)
                first = next(iter(mutations(F'{name} <- {label} [:{size}]', result)), None)
                if first:
                    add(*first)

    # encoded scripts, which have a marker at their start and one at their end
    encoder = run_unit('wshenc', '-R')
    if encoder:
        for label, data in corpus:
            if label.rsplit('.', 1)[-1].lower() not in ('vbs', 'js'):
                continue
            for size in (0x30, 0x200, 0x600):
                result = encoder(data[:size])
                if result and add(F'wshenc -R <- {label} [:{size}]', result):
                    add(F'wshenc -R <- {label} [:{size}] [:-9]', result[:-9])
                    add(F'wshenc -R <- {label} [:{size}] [3:]', result[3:])
                    add(F'wshenc -R <- {label} [:{size}] as utf-16le', result.decode('latin1').encode('utf-16le'))

    # Streams within streams, damaged and truncated streams, and streams of data on which a
    # check of the reference fails: `FileMagicInfo` looks into gzip and bzip2 streams.
    gz = run_unit('zl', '-R', '-g')
    gz0 = run_unit('zl', '-R', '-g', '-l0')
    gz1 = run_unit('zl', '-R', '-g', '-l1')
    bz = run_unit('bz2', '-R')
    bz1 = run_unit('bz2', '-R', '-l1')
    if gz and gz0 and gz1 and bz and bz1:
        picked: dict[str, tuple[str, bytes]] = {}
        for label, data in corpus:
            kind = rid.get_structured_data_type(data[:0x400]) if not (
                data[:2] == b'MZ' and len(data) < 0x400) else None
            if kind is not None and str(kind) not in picked and len(data) >= 0x400:
                picked[str(kind)] = (label, data)
        wanted = ('PE/64/DLL', 'Text/UTF08', 'Text/UTF16', 'Text/JSON', 'PNG', 'ZIP', 'OLE')
        for index, kind in enumerate(wanted):
            if kind not in picked:
                continue
            label, data = picked[kind]
            head = data[:0x200]
            variants = [
                ('gz', gz(head)), ('bz2', bz(head)), ('gz0', gz0(head)), ('gz1', gz1(data[:0x1000])),
                ('gz(gz)', gz(gz(head) or b'')), ('bz2(gz)', bz(gz(head) or b'')), ('gz(bz2)', gz(bz(head) or b'')),
                ('gz(gz(gz))', gz(gz(gz(head) or b'') or b'')), ('bz2(bz2)', bz1(bz(head) or b'')),
                ('gz[:64]', gz(head[:64])), ('gz[:65]', gz(head[:65])), ('bz2[:65]', bz(head[:65])), ('bz2[:64]', bz(head[:64])),
            ]
            if head[:2] == b'MZ':
                nt = int.from_bytes(head[0x3C:0x3E], 'little')
                variants.append(('gz(truncated header)', gz(head[:nt + 0x17])))
                variants.append(('bz2(truncated header)', bz(head[:nt + 0x17])))
                variants.append(('gz(gz(truncated header))', gz(gz(head[:nt + 0x17]) or b'')))
            if index == 1:
                # more than one block of bzip2: a megabyte of repeated text
                variants.append(('bz2 of two blocks', bz((data[:0x1000] * 260)[:1000000])))
                variants.append(('bz2 -l1 of many blocks', bz1((data[:0x1000] * 80))))
                variants.append(('gz of much', gz((data[:0x1000] * 80))))
            for name, stream in variants:
                if not stream or len(stream) > 0x1000:
                    continue
                source = F'{name} <- {label}'
                if not add(source, stream):
                    continue
                n = len(stream)
                full = name in ('gz', 'bz2', 'gz0')
                for cut in (n - 1, n - 4, n - 5, n - 8, n - 9, n - 12, n * 3 // 4, n // 2, 40, 11, 10, 9) if full else (n - 5,):
                    if 0 < cut < n:
                        add(F'{source} [:{cut}]', stream[:cut])
                for position in (n - 1, n - 3, n - 5, n - 7, n - 11, n * 2 // 3, n // 2, n // 3, 30, 14, 12, 11, 10, 4, 3, 2) if full else (n - 3, n // 2):
                    if 0 <= position < n:
                        damaged = bytearray(stream)
                        damaged[position] ^= 1 << (position % 8)
                        add(F'{source} [bit at {position}]', bytes(damaged))
                add(F'{source} + stream', stream + stream)
                add(F'{source} + junk', stream + data[:40])

    # authentic texts in the codecs that the detection knows
    for label, text in texts():
        for codec in CODECS:
            try:
                data = text.encode(codec)
            except Exception:
                continue
            data = data[:0x1100 if 'cjkencodings' in label else 0xA00]
            if add(F'{label} as {codec}', data):
                add(F'{label} as {codec} [:{len(data) // 2 | 1}]', data[:len(data) // 2 | 1])
                add(F'{label} as {codec} [:33]', data[:33])
                unit = len('a'.encode(codec.replace('-sig', '').replace('utf-16', 'utf-16le').replace('utf-32', 'utf-32le').replace('lele', 'le').replace('lebe', 'be')))
                add(F'{label} as {codec} + NUL', data[:0x200] + b'\0' * unit)
            if codec in ('utf7', 'utf-16be', 'utf-32be', 'utf-32le'):
                # with a byte order mark, as an editor writes it
                data = (chr(0xFEFF) + text).encode(codec)[:0x1000 if codec == 'utf7' else 0x600]
                if add(F'{label} as {codec} with mark', data):
                    add(F'{label} as {codec} with mark [:{len(data) // 2 | 1}]', data[:len(data) // 2 | 1])
                    add(F'{label} as {codec} with mark [:{len(data) // 3 & ~3}]', data[:len(data) // 3 & ~3])

    with open(target, 'w', encoding='utf8', newline='\n') as out:
        def emit(record):
            out.write(json.dumps(record, separators=(',', ':'), ensure_ascii=True))
            out.write('\n')

        emit({'kind': 'functions', 'names': [name for name, _ in FUNCTIONS]})

        formats = list(rid.Fmt)
        emit({
            'kind': 'formats',
            'formats': [{
                'name': f.name,
                'category': int(f.category),
                'category_name': f.category.name,
                'extension': f.extension,
                'mnemonic': f.mnemonic,
                'details': f.details,
                'mime': f.mime,
                'str': str(f),
            } for f in formats],
            'le': [''.join('1' if a <= b else '0' for b in formats) for a in formats],
            'eq': [''.join('1' if a == b else '0' for b in formats) for a in formats],
            'details': {key: value.name for key, value in rid.FormatDetails.items()},
        })
        emit({
            'kind': 'maps',
            'MimeByExtension': rid.MimeByExtension,
            'FileTypeMap': rmime.FileTypeMap,
            'ENCODINGS': rid.ENCODINGS,
            'file_extension': [
                [mime, default, rmime.file_extension(mime, default)]
                for mime, default in (('text/plain', 'bin'), ('nothing/known', 'bin'), ('nothing/known', 'dat'), ('image/png', 'x'))
            ],
        })

        # Many buffers have the same results; a list of results is written once and referred to
        # by its number afterwards.
        known: dict[str, int] = {}
        for label, data in records:
            results = [call(function, data) for _, function in FUNCTIONS]
            key = json.dumps(results)
            number = known.get(key)
            if number is None:
                number = known[key] = len(known)
                emit({'kind': 'results', 'id': number, 'r': results})
            emit({'kind': 'buf', 'src': label, 'data': data.hex(), 'r': number})

        # the buffer search
        hay = records[0][1][:0x180] if records else bytes(range(256)) * 4
        text_hay = next((d for l, d in records if l.endswith('.txt') and len(d) > 600), hay)[:0x180]
        count = 0
        for haystack in (hay, text_hay, b''):
            n = len(haystack)
            needles = [b'', haystack[:1], haystack[5:9], haystack[n // 2:n // 2 + 7], haystack[-3:], haystack[10:300],
                       b'\xFF\xFE\xFD\xFC not there', haystack[::-1][:5]]
            for needle in needles:
                for start, end in ((0, None), (3, None), (0, 40), (7, n // 2 + 3), (n // 2, None), (n, None), (n + 5, None), (5, 2)):
                    for back in (False, True):
                        emit({
                            'kind': 'offset',
                            'hay': haystack.hex(),
                            'needle': needle.hex(),
                            'start': start,
                            'end': end,
                            'back': back,
                            'expect': call(rid.buffer_offset, haystack, needle, start, end, back2front=back),
                            'contains': call(rid.buffer_contains, haystack, needle),
                        })
                        count += 1
        values = [None, 0, 1, 2, 5, 8, 9, 16]
        steps = [None, 1, 2, 3]
        for _ in range(1500):
            h = (RNG.choice(values), RNG.choice(values), RNG.choice(steps))
            n = (RNG.choice(values), RNG.choice(values), RNG.choice(steps))
            emit({'kind': 'slice_offset', 'h': list(h), 'n': list(n), 'expect': call(rid.slice_offset, slice(*h), slice(*n))})
        pyc = bytearray()
        for a in range(256):
            for b in range(256):
                for tail in (b'\x0D\x0A', b'\x99\x00'):
                    if rid.PycMagicPattern.fullmatch(bytes((a, b)) + tail):
                        pyc.extend(bytes((a, b)) + tail)
        emit({'kind': 'pyc', 'magics': pyc.hex(), 'negative': [
            [value.hex(), rid.PycMagicPattern.fullmatch(value) is not None]
            for value in (b'', b'\x03\xf3\r', b'\x03\xf3\r\n\0', b'\x02\x99\x99\x00', b'\x04\x99\x99\x00', b'\xcb\r\r\n', b'\xcc\r\r\n')
        ]})

    sys.stderr.write(F'{len(records)} buffers, {count} offset vectors\n')


if __name__ == '__main__':
    main(sys.argv[1])
