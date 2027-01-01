# Defects in the reference found while porting xtpdf and pdfcrypt

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. The documents are in the
corpus that `conformance/tools/pdf_vectors.py corpus` writes to `temp/pdf/corpus`.

## 1. `pdfcrypt -R -u` sets the owner password anyway

What happens: the switch `-u` ("For encryption: Only set a user password") makes the unit pass
`owner_pw=None` to `Document.save`, but pymupdf then uses the user password as the owner
password (`elif user_pw is not None: opts.opwd_utf8_set_value(user_pw)`). The output is the same
with and without `-u`: the password opens the document as user and as owner.

    $ oracle/.venv/Scripts/python.exe -I -c "
    from refinery.units.formats.pdfcrypt import pdfcrypt; import pymupdf
    d = open('temp/pdf/corpus/basic.pdf','rb').read()
    for a in (['-u','pass'], ['pass']):
        print(a, pymupdf.open(stream=d | pdfcrypt.assemble('-R', *a) | bytes).authenticate('pass'))"
    ['-u', 'pass'] 6
    ['pass'] 6

What should happen: with `-u`, `authenticate('pass')` returns 2 (user access only), which needs
an owner password that differs from the user password (MuPDF treats an empty owner password as
"same as user").

Where: `refinery/units/formats/pdfcrypt.py:58-60` (`opwd = upwd if not self.args.user else None`).

Suggested fix: pass a random owner password for `-u`, e.g. `opwd = os.urandom(16).hex()`.

Rust: matches the reference (`src/units/formats/general/pdfcrypt.rs`, `reverse`).

## 2. A real number that is not valid JSON makes xtpdf fail

What happens: the JSON form of every dictionary is computed while the document is walked
(`blob.to_json(dereference=True)` in the generator). qpdf writes a real as the text of its token
and parses the JSON again; a real like `5.` or `007.5` is not valid JSON, the parser raises, and
the whole unit fails, so no object of the document is extracted.

    $ $PY xtpdf -l < temp/pdf/corpus/damaged_realjson.pdf
    failure in xtpdf: exception of type RuntimeError; JSON: offset 33: numeric literal: incomplete number

The document has `<< /Type /Catalog /Pages 2 0 R /R 5. >>`; Acrobat and qpdf read `5.` as 5.

What should happen: the other objects are extracted; the JSON of that dictionary is skipped or
written from the number value.

Where: `refinery/units/formats/pdf.py:288`.

Suggested fix: compute the JSON lazily in a callable and catch the exception there, so that only
this item fails.

Rust: matches the reference (the unit fails; `src/units/formats/general/xtpdf.rs`).

## 3. A name that is not valid UTF-8 makes xtpdf fail

What happens: pybind11 decodes the keys of a dictionary as UTF-8 when the walk iterates over
`blob.items()`; a name like `/N#c3` raises `UnicodeDecodeError` and the whole unit fails.

    $ $PY xtpdf -l < temp/pdf/corpus/values.pdf
    failure in xtpdf: exception of type UnicodeDecodeError; utf-8

What should happen: the key is shown, for example as `N#c3` or with `surrogateescape`.

Where: `refinery/units/formats/pdf.py:284` (`for key, value in blob.items()`).

Suggested fix: iterate `blob.keys()` inside a `try` and skip (or escape) keys that fail, or read
the raw name bytes with `pikepdf.Name.unparse()`.

Rust: matches the reference (the unit fails).

## 4. pikepdf rewrites the page tree before the walk; a repeated /Pages node makes xtpdf fail

What happens: `pikepdf.open` is called with the default `inherit_page_attributes=True`, so qpdf
runs `pushInheritedAttributesToPage` before anything is extracted. That changes the objects that
`raw/` shows: inheritable attributes (`/Resources`, `/MediaBox`, `/CropBox`, `/Rotate`) are moved
from `/Pages` nodes into the pages (direct values become new indirect objects with numbers that
are not in the file), a page that occurs twice in `/Kids` is copied into a new object, a direct
page dictionary becomes an indirect object, and missing `/Type` entries are added. A page tree
in which an intermediate node is referenced twice fails entirely.

    $ $PY xtpdf raw/Root/Pages.json < temp/pdf/corpus/pagetree.pdf
    (the /Kids array refers to objects 9 and 10, which do not exist in the file)
    $ $PY xtpdf -l < temp/pdf/corpus/pagetree_loop.pdf
    failure in xtpdf: exception of type PdfError; ... Loop detected in /Pages structure (getAllPages)

What should happen: the objects are extracted as they are in the file, for an analysis tool
especially.

Where: `refinery/units/formats/pdf.py:324` (`self._pikepdf.open(stream, password=password_raw)`).

Suggested fix: `pikepdf.open(stream, password=password_raw, inherit_page_attributes=False)`.

Rust: matches the reference (`src/pdf/qpdf/document.rs`, `push_inherited_attributes_to_page`).

## 5. Dead code after `raise` in `xtpdf.unpack`

What happens: the fallback to pypdf can never run: the `except` block starts with `raise`, and
the method `_walk_pypdf2` and the commented-out requirement `_pypdf2` are unreachable.

Where: `refinery/units/formats/pdf.py:325-329` and `_walk_pypdf2` (`pdf.py:139-224`).

Suggested fix: remove the dead code, or remove the `raise` and restore the requirement.

Rust: the fallback is not ported.

## 6. pdfcrypt decrypts unencrypted metadata streams

What happens: a document encrypted with `/EncryptMetadata false` has a plain XMP stream. MuPDF
decrypts every stream that has no explicit `/Crypt` filter (`pdf_open_raw_filter`), so the
decrypted output of `pdfcrypt` contains garbage (RC4) or, with AES, an empty stream (the AES
filter fails on the plain text and MuPDF treats the error as the end of the data) in place of the
metadata. This is a defect of MuPDF that the unit inherits.

    $ $PY xtpdf -p user raw/Root/Metadata < temp/pdf/corpus/enc_r4_aes_nometa_xmp.pdf | head -c 30
    <?xpacket begin="" id="W5M0Mp
    $ $PY pdfcrypt user < temp/pdf/corpus/enc_r4_aes_nometa_xmp.pdf | $PY xtpdf raw/Root/Metadata | wc -c
    0

What should happen: streams with `/Type /Metadata` are left as they are when `EncryptMetadata`
is false (as qpdf does).

Where: MuPDF `source/pdf/pdf-stream.c`, `pdf_open_raw_filter`; used through
`refinery/units/formats/pdfcrypt.py:52`.

Rust: matches the reference.
