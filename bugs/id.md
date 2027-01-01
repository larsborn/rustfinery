# Defects in refinery.lib.id and refinery.lib.mime

Found while porting the file type identification to `src/id/`. Every reproduction below was run
with the oracle (`oracle/.venv/Scripts/python.exe -I`, binary-refinery 0.11.4, pure-magic-rs 0.6.2)
after

    import struct, gzip, lzma
    from refinery.lib import id as rid
    from refinery.lib.mime import FileMagicInfo, FileTypeMap

`temp/id/repro.py` prints the whole transcript. Defects 1, 2, 4, 5 and 6 were first reported by the
port of `decompress` (`temp/bugs/compression.md`) and are confirmed here. "Rust matches" means that
`src/id/` returns what the reference returns, with a one-line comment that mentions PYTHON_BUGS.md
at the place.

## 1. 64-bit little endian ELF files are reported as big endian

    >>> str(rid.get_elf_type(b'\x7fELF\x02\x01\x01' + bytes(0x40)))
    'ELF/64/BE'
    >>> str(rid.get_elf_type(b'\x7fELF\x02\x02\x01' + bytes(0x40)))
    'ELF/64/BE'

The same for the real file `C:\Program Files\Go\src\debug\elf\testdata\gcc-amd64-linux-exec`
(`e_ident` = `7f 45 4c 46 02 01 01`): `ELF/64/BE`. `Fmt.ELF64LE` is never returned.

- Expected: `ELF/64/LE` for `EI_CLASS=2, EI_DATA=1`.
- refinery/lib/id.py:484-485: the branch `abo == B'\x02\x01'` returns `Fmt.ELF64BE`.
- Fix: return `Fmt.ELF64LE` there.
- Rust matches (`get_elf_type`).

## 2. 64-bit little endian Mach-O files are reported as big endian

    >>> str(rid.get_macho_type(struct.pack('<II', 0xFEEDFACF, 0x01000007) + bytes(56)))
    'MachO/64/BE'
    >>> str(rid.get_macho_type(struct.pack('>II', 0xFEEDFACF, 0x01000007) + bytes(56)))
    'MachO/64/BE'

The same for Go's `debug/macho/testdata/gcc-amd64-darwin-exec` (starts `cf fa ed fe 07 00 00 01`).
`Fmt.MACHO64LE` is never returned.

- Expected: `MachO/64/LE` for the first call.
- refinery/lib/id.py:509-510: the branch `magic == 0xFEEDFACF` sets `mtype = Fmt.MACHO64BE`.
- Fix: `mtype = Fmt.MACHO64LE`.
- Rust matches (`get_macho_type`).

## 3. Universal (fat) Mach-O binaries are not recognized; their header is read in the wrong byte order

A fat header is big endian on disk: `ca fe ba be`, number of architectures, then the CPU type of
the first one. The magic is read little endian, so the real magic arrives as `0xBEBAFECA` and is
named `MACHOuvBE`, but `order` stays `'little'` and the CPU type at offset 8 is read little endian
too. A real fat binary (x86-64 first) is therefore not a Mach-O and falls through to the Java check:

    >>> rid.get_macho_type(bytes.fromhex('cafebabe 00000002 01000007 00000003 00001000') + bytes(40))
    None
    >>> str(rid.get_structured_data_type(bytes.fromhex('cafebabe 00000002 01000007 00000003 00001000') + bytes(40)))
    'JavaClass'

The same for Go's `debug/macho/testdata/fat-gcc-386-amd64-darwin-exec` (`None`, `JavaClass`) and
for the five `.dylib` files found on this machine (`get_macho_type` is `None` for all). Only a header whose CPU type is stored
little endian, which no tool writes, is accepted:

    >>> str(rid.get_macho_type(bytes.fromhex('cafebabe 00000002 07000000') + bytes(40)))
    'MachO/Fat/BE'

- Expected: `MachO/Fat/BE` for the first buffer (and a way to tell it from a Java class, whose
  bytes 4-8 are the class file version and not a small count of architectures).
- refinery/lib/id.py:511-516 and 519-520: the two fat branches do not set `order`, and the names
  `MACHOuvLE`/`MACHOuvBE` are attached to the byte-swapped constants.
- Fix: `elif magic == 0xBEBAFECA: order = 'big'; mtype = Fmt.MACHOuvBE; isfat = True` (the bytes
  `ca fe ba be`), and `0xCAFEBABE` (bytes `be ba fe ca`) as the little endian variant.
- Rust matches (`get_macho_type`).

## 4. Truncated PE, ICO, JPEG and .NET serialization headers raise instead of returning None

    >>> pe = b'MZ' + bytes(0x3A) + b'\x40\0\0\0' + b'PE\0\0\x64\x86'
    >>> rid.get_pe_type(pe)
    IndexError: index out of range
    >>> rid.get_structured_data_type(pe)
    IndexError: index out of range
    >>> rid.is_likely_pe(pe)
    IndexError: index out of range
    >>> FileMagicInfo(pe)
    IndexError: index out of range
    >>> rid.get_image_format(b'\0\0\x01\0\x01\0\x10\x10')
    ValueError: not enough values to unpack (expected 4, got 2)
    >>> rid.get_image_format(b'\xFF\xD8\xFF')
    IndexError: index out of range
    >>> rid.get_serialization_format(b'\0\x01\0\0\0\xFF\xFF\xFF\xFF\x01\0\0\0\0\0\0\0')
    IndexError: index out of range

The exception escapes from everything built on these checks: `get_executable_type`,
`is_likely_pe`, `is_likely_pe_dotnet`, `get_structured_data_type`, `FileMagicInfo` and with it the
meta variables `mime`, `ext` and `magic` of a chunk. In the corpus of `conformance/core/id.jsonl`,
199 of 12078 buffers make `get_structured_data_type` raise: 196 prefixes of real executables that
end between `nt + 6` and `nt + 0x17`, and 3 truncated icon and JPEG headers. Inside `FileMagicInfo`, the same exception is
swallowed when it comes from the content of a gzip stream, so that the result silently loses the
inner extension:

    >>> FileMagicInfo(gzip.compress(pe + bytes(8), mtime=0)).extension
    'gz'
    >>> FileMagicInfo(gzip.compress(b'Hello World, this is text. ' * 4, mtime=0)).extension
    'txt.gz'

- Expected: `None` (and `False`, and `bin`/`data` from `FileMagicInfo`) in all cases.
- refinery/lib/id.py:457 `data[nt + 0x17]`; :1310 `w, h, _, r = data[6:10]`; :1320 `data[3]`;
  :1434 `data[17]`. refinery/lib/mime.py:264 and :268 call them without protection.
- Fix: check the length first or use slices (`data[3:4]`), as the subsystem lookup at id.py:459-464
  already does with `try/except IndexError`.
- Rust deviates: `get_pe_type`, `get_image_format`, `get_serialization_format` and everything built
  on them return `None`/`false` for these buffers and the remaining checks run (a truncated PE
  header then usually ends as `None`); `FileMagicInfo::new` and `meta::derive` do not fail. The
  behaviour of the reference is available as `try_get_pe_type`, `try_get_executable_type`,
  `try_is_likely_pe`, `try_is_likely_pe_dotnet`, `try_get_image_format`,
  `try_get_serialization_format`, `try_get_structured_data_type` and `FileMagicInfo::try_with`,
  which return `Error::Index`/`Error::Value`; the test compares these with the reference. The
  swallowed failure inside a gzip or bzip2 stream is reproduced exactly (extension `gz`).

## 5. get_compression_type keeps a shortened view after a failed entropy check

    >>> low = bytearray(b'A' * 0x3000); low[0x1000:0x1004] = b'PK\x03\x04'
    >>> str(rid.get_compression_type(bytes(low)))
    'None'
    >>> low[0:3] = b'BZh'
    >>> str(rid.get_compression_type(bytes(low)))
    'ZIP'

- Expected: `None` twice. After the first signature that matches but fails the entropy threshold,
  `view = view[start:]` rebinds the variable that the loop compares the signatures with, so all
  later signatures are looked for at `start + offset` of the buffer (and further in after every
  further failure); the DMG entry `size - 512` is applied to the shortened view with the size of
  the whole buffer.
- refinery/lib/id.py:1292 (read again at :1287).
- Fix: a separate variable for the entropy window (`window = view[start:]`).
- Rust matches (`get_compression_type_with`).

## 6. The MPEG transport stream check reads the last byte of the buffer

    >>> ts = bytearray(b'\x47' * 0x1000)
    >>> str(rid.get_media_format(bytes(ts)))
    'None'
    >>> ts[-1] = 0
    >>> str(rid.get_media_format(bytes(ts)))
    'MPG'

- Expected: the same answer for both; the check wants to see a byte before a sync byte that is
  not a sync byte, and for `i = 0` it reads `data[-1]`, the end of the buffer.
- refinery/lib/id.py:1420 `any(data[i - 1] != 0x47 for i in range(0, stop, 188))`.
- Fix: `range(188, stop, 188)`.
- Rust matches (`get_media_format`).

## 7. is_likely_xml, is_likely_htm and is_likely_plist raise TypeError for UTF-16 and UTF-32 text

    >>> xml = '<?xml version="1.0"?><root attr="1">text</root>'
    >>> rid.is_likely_xml(xml.encode('utf8'))
    True
    >>> str(rid.get_text_format(xml.encode('utf-16le')))
    'Text/XML'
    >>> rid.is_likely_xml(xml.encode('utf-16le'))
    TypeError: expected string or bytes-like object, got 'memoryview'
    >>> rid.is_likely_htm('<html><body>hello</body></html>'.encode('utf-16'))
    TypeError: expected string or bytes-like object, got 'memoryview'
    >>> rid.is_likely_plist(xml.encode('utf-16le'))
    TypeError: expected string or bytes-like object, got 'memoryview'

`ascii_view` returns a strided memoryview for text with more than one byte per character, and
`re.search` does not accept a view that is not contiguous. The three functions raise for every
buffer that `guess_text_encoding` takes for UTF-16 or UTF-32 with more than one character,
whatever it contains: 912 of 12078 buffers in the corpus. The units `xml`, `ppxml`, `htm`
(`formats/html.py`) and `plist` return these functions from `handles`.

- Expected: `True`, `True`, `False`.
- refinery/lib/id.py:1558-1559, 1567-1568, 1602-1603 (the view comes from :1049).
- Fix: copy a view with a stride first, as `get_text_format` does at :1524-1526
  (`view = bytearray(view)`).
- Rust deviates: `is_likely_xml`, `is_likely_htm` and `is_likely_plist` inspect the low bytes of
  the characters and return the expected answers. `try_is_likely_xml`, `try_is_likely_htm` and
  `try_is_likely_plist` return `Error::Type` exactly where the reference raises; the test compares
  them with the reference.

## 8. The marker `__substg1.0_` for Outlook messages is misspelled by octal escapes and never matches

    >>> ole = b'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1' + bytes(600)
    >>> b'_\0_\0s\0u\0b\0s\0t\0g\01\0.\00\0_\0'
    b'_\x00_\x00s\x00u\x00b\x00s\x00t\x00g\x01\x00.\x00\x00_\x00'
    >>> '__substg1.0_'.encode('utf-16le')
    b'_\x00_\x00s\x00u\x00b\x00s\x00t\x00g\x001\x00.\x000\x00_\x00'
    >>> str(rid.get_microsoft_format(ole + '__substg1.0_3701000D'.encode('utf-16le') + bytes(100)))
    'OLE'
    >>> str(rid.get_microsoft_format(ole + '__nameid_version1.0'.encode('utf-16le') + bytes(100)))
    'MSG'

In `g\01\0.\00\0_\0` the escapes `\01` and `\00` are single bytes: the digits `1` and `0` of the
stream name are swallowed. A compound file whose directory shows only `__substg1.0_...` streams
(an embedded message, or a prefix that ends before `__nameid_version1.0`) is not an MSG.

- Expected: `MSG` for the first document.
- refinery/lib/id.py:1138.
- Fix: `b'_\0_\0s\0u\0b\0s\0t\0g\x001\0.\x000\0_\0'`, or build the markers with
  `'__substg1.0_'.encode('utf-16le')`.
- Rust matches (`get_microsoft_format` searches for the bytes of the reference).

## 9. buffer_offset does not find needles of 257 to 512 bytes in a memoryview, and longer ones only by luck

    >>> blob = bytes((k * 7 + k // 256) & 0xFF for k in range(2000)); view = memoryview(bytearray(blob))[1:]
    >>> [(n, bytes(view).find(blob[100:100 + n]), rid.buffer_offset(view, blob[100:100 + n])) for n in (256, 257, 300, 512, 513, 600)]
    [(256, 99, 99), (257, 99, -1), (300, 99, -1), (512, 99, -1), (513, 99, 99), (600, 99, -1)]

For a memoryview that does not start at offset 0 of a bytes object, the search runs a regular
expression made of the first 256 bytes of the needle, a gap and its end. For a needle of 257 to
512 bytes, `rest` is the length of the suffix and is used as the length of the gap as well, so
the pattern is `rest` bytes longer than the needle and cannot match it. For longer needles the gap
`.{n}` is compiled without `re.DOTALL` and does not match when a line feed lies in it.

- Expected: 99 in every case.
- refinery/lib/id.py:658-672.
- Fix: set `rest = 0` in the `else` branch at :663-664, and pass `flags=re.DOTALL` to `re.finditer`.
- Rust deviates: `buffer_offset` works on slices and is a plain substring search (`bytes.find` /
  `bytes.rfind`), which is what the reference does for bytes and bytearray; all 384 vectors for
  bytes haystacks agree. No function of `id.py` itself searches for a needle that long.

## 10. The default mime type is misspelled `application/ocet-stream`

    >>> rid.MimeByExtension['bin']
    'application/ocet-stream'
    >>> rid.Fmt.LZMA.mime, rid.Fmt.PYC.mime, rid.Fmt.LNK.mime
    ('application/ocet-stream', 'application/ocet-stream', 'application/ocet-stream')
    >>> sum(1 for f in rid.Fmt if f.mime == 'application/ocet-stream'), len(list(rid.Fmt))
    (80, 161)

80 of the 161 formats carry the misspelled type, and it reaches the meta variable `mime` whenever
the format check overrides the magic database, for instance for Python bytecode:

    >>> import importlib.util, refinery.lib.id
    >>> i = FileMagicInfo(open(importlib.util.cache_from_source(refinery.lib.id.__file__), 'rb').read()); (i.mime, i.extension, i.description)
    ('application/ocet-stream', 'pyc', 'Python Bytecode')

- Expected: `application/octet-stream`.
- refinery/lib/id.py:60 and :179.
- Fix: correct the spelling in both places.
- Rust matches (the table in `src/id/formats.rs` is generated from the reference).

## 11. The mime types of the two registry formats are swapped

    >>> rid.Fmt.REG_HIVE.details, rid.Fmt.REG_HIVE.mime
    ('Windows Registry Hive File', 'text/plain')
    >>> rid.Fmt.REG_TEXT.details, rid.Fmt.REG_TEXT.mime
    ('Windows Registry Script', 'application/ocet-stream')

- Expected: `text/plain` for the script that the registry editor exports, and a binary type for
  the hive (`regf`).
- refinery/lib/id.py:286-287: the explicit `'text/plain'` is on `REG_HIVE`.
- Fix: move the argument to `REG_TEXT`.
- Rust matches (generated table).

## 12. FileTypeMap has misspelled keys that the magic database never returns

    >>> [(key, FileTypeMap.get(key)) for key in ('applicaiton/x-bytecode.python', 'application/x-bytecode.python', 'text/x-script.phyton', 'text/x-script.python')]
    [('applicaiton/x-bytecode.python', 'pyc'), ('application/x-bytecode.python', None), ('text/x-script.phyton', 'py'), ('text/x-script.python', None)]

`pure_magic_rs` reports `application/x-bytecode.python` for compiled Python (81 buffers of the
corpus) and `text/x-script.python`, "Python script text executable", for scripts; neither is in
the map, so the extension is `bin` until the format check replaces it (`pyc`, or `txt` for a
script). Two further
entries are doubtful but harmless because the format check overrides them: `audio/mpeg` maps to
`mpg` (MP3 audio) and `application/vnd.ms-outlook` to `eml` (the format is MSG).

- Expected: `pyc` and `py` for the correctly spelled types.
- refinery/lib/mime.py:13 (`applicaiton`), :205 (`phyton`), :133, :58.
- Fix: correct the keys.
- Rust matches (generated table; with the magic database absent, the keys are only reachable
  through `file_extension`).

## 13. PycMagicPattern has an empty alternative and matches a bare CR LF

    >>> rid.PycMagicPattern.search(b'hello\r\nworld')
    <re.Match object; span=(5, 7), match=b'\r\n'>
    >>> rid.PycMagicPattern.fullmatch(b'\r\n')
    <re.Match object; span=(0, 2), match=b'\r\n'>

The group of two-byte version numbers starts with `(?:` followed by a line that begins with `|`,
which adds an empty alternative: the pattern also matches `\r\n` without any version number in
front. `get_misc_binary_formats` is not affected because it requires 0x30 bytes and matches four
of them, but the units `pyc`, `pym`, `pymstr` and `kramer` call `PycMagicPattern.fullmatch(data[:4])`
in `handles`, which is true for the two byte input `\r\n`, and any use of `search` finds every
line break.

- Expected: no match.
- refinery/lib/id.py:200-201.
- Fix: remove the `|` in front of the first alternative `\xca\xfe`.
- Rust matches (`pyc_magic_pattern`, `is_pyc_magic` compile the pattern of the reference).

## 14. XZ streams are reported as LZMA; the entry for XZ is unreachable

    >>> xz = lzma.compress(bytes(range(256)) * 64, format=lzma.FORMAT_XZ); xz[:6]
    b'\xfd7zXZ\x00'
    >>> str(rid.get_compression_type(xz))
    'LZMA'
    >>> i = FileMagicInfo(xz); (i.mime, i.extension, i.description)
    ('application/ocet-stream', 'lzma', 'LZMA')
    >>> str(rid.get_compression_type(xz[:6] + bytes(0x3000)))
    'None'

The signature table lists `(Fmt.LZMA, T, 0, B'\xFD7zXZ')` twelve entries before
`(Fmt.XZ, F, 0, B'\xFD\x37\x7A\x58\x5A\x00')`. Every XZ stream matches the LZMA entry first; when
its entropy check fails, the view has been shortened (defect 5) and the XZ entry is compared with
other bytes. `Fmt.XZ` is never returned, and `FileMagicInfo` replaces the correct answer of the
magic database (`application/x-xz`, "XZ compressed data, checksum CRC64") by extension `lzma`.

- Expected: `XZ/LZMA2` with the extension `xz`.
- refinery/lib/id.py:1238 and :1249.
- Fix: remove the entry at :1238.
- Rust matches (`get_compression_type_with`).

## 15. MP4 files of the brand `isom` are reported as MPEG video

    >>> mp4 = b'\0\0\0\x20ftypisom\0\0\x02\0isomiso2avc1mp41' + bytes(64)
    >>> str(rid.get_media_format(mp4))
    'MPG'
    >>> i = FileMagicInfo(mp4); (i.mime, i.extension, i.description)
    ('video/mpeg', 'mpg', 'MPG')
    >>> str(rid.get_media_format(mp4.replace(b'ftypisom', b'ftypmp42')))
    'None'

`ftypisom` and `ftypMSNV` are brands of the ISO base media format, the container of MP4; the
magic database says `video/mp4`, "ISO Media, MP4 Base Media v1" for this buffer, and
`FileMagicInfo` overrides that with `mpg`. The brand `mp42`, which is as common, is not recognized
at all, only `ftypM4` is an `MP4`.

- Expected: `MP4` for `isom`, `MSNV` and `mp42`.
- refinery/lib/id.py:1409-1413.
- Fix: return `Fmt.MP4` at :1410 and add the brands `mp41`, `mp42`, `avc1`, `iso2`.
- Rust matches (`get_media_format`).

# The magic database

Not a defect of the reference, but the one part that the port does not reproduce:
`refinery.lib.magic` asks `pure_magic_rs` (0.6.2, Python bindings of the Rust crate `pure-magic`
0.5.2 with the embedded database `magic-db` 0.7.2) for mime type and description, and falls back
to `('application/octet-stream', 'data')` only when the database raises. `src/id/mime.rs`
implements that fallback as `magicparse`; `FileMagicInfo` with the fallback agrees with the
reference under the same condition on all 12078 buffers of the corpus
(`FileMagicInfo_fallback` in the vectors, where `magicparse` is replaced by its own exception
handler). Against the real database, the port agrees in the extension for 92.8% of the buffers,
in the mime type for 85.9% and in the description for 52.6%; see the report of the test
(`ID_DATABASE=1`). The largest groups: MZ files that `get_pe_type` rejects (truncated or DOS
executables) are `exe` / `application/x-dosexec` in the reference and `bin` here; valid PE files
have the mime type `application/vnd.microsoft.portable-executable` in the reference and
`application/exe` here; XML is `text/xml` there and `application/xml` here; formats that only the
database knows (fonts, WebP, MP4 brands other than `isom`, COFF objects, archives of `ar`) are
`bin` / `application/octet-stream` / `data` here; and every description that the database writes
("PE32+ executable for MS Windows 6.00 (console), x86-64, 7 sections") is the short text of
`Fmt.details` here.

The scratch program `temp/id/magicprobe` links the crates `pure-magic` 0.5.2 and `magic-db` 0.7.2
(pure Rust, 126 lines of `cargo tree` including `regex`, `pest`, `serde`, `jiff`, `flate2`, `tar`)
and shows that they reproduce the reference exactly: `magicparse` agrees for 12078 of 12078
buffers in mime type and description, and `FileMagicInfo::try_with_database` of the port with
that database agrees with `FileMagicInfo` of the reference for 12078 of 12078 buffers. The
decision to add these dependencies is left open; `magicparse` in `src/id/mime.rs` is the one
function to change, and its documentation holds the body.
