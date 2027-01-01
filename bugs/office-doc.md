# Defects in the reference found while porting xtdoc, docmeta and doctxt

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. The inputs are in
`temp/office/doc/corpus/doc/` (written by `temp/office/doc/mkdoc.py`); each is also a vector in
`conformance/vectors/extra/docmeta.jsonl`.

## 1. docmeta: a property part of an OOXML file that is not well-formed stops the unit

What happens: `_json_ooxml` means to skip a property part that is not XML and to log
`failed to parse as XML`, but `refinery.lib.xml.parse` raises a `ValueError` instead of returning
`None`, so the unit fails and the metadata of the other parts is lost.

    $ $PY docmeta < temp/office/doc/corpus/doc/broken_core.docx
    failure in docmeta: exception of type ValueError; ...
    $ $PY docmeta < temp/office/doc/corpus/doc/broken_app.docx
    failure in docmeta: exception of type ValueError; ...

What should happen: the part is skipped with the info message, the other parts are shown.

Where: `refinery/units/formats/office/docmeta.py:159`, `if (dom := xml.parse(page)) is None:`
(dead branch; likewise `:132` for `meta.xml` of OpenDocument files).

Suggested fix: `try: dom = xml.parse(page) except ValueError: ...`.

Rust: matches the reference (fails).

## 2. docmeta: unexpected structure of `docProps/custom.xml` raises `AssertionError` / `KeyError`

What happens: a custom property element with another tag or with more than one child stops the
unit with an `AssertionError`, one without a `name` attribute with a `KeyError`; a document
without a `Properties` element at the start of the first-child chain with an `IndexError`.
`if content is None` can never be true (`XMLNode.content` is a string), so a property with an
empty value gives an empty string.

    $ $PY docmeta < temp/office/doc/corpus/doc/custom_two_children.docx
    failure in docmeta: exception of type AssertionError
    $ $PY docmeta < temp/office/doc/corpus/doc/custom_noname.docx
    failure in docmeta: exception of type KeyError; 'name'
    $ $PY docmeta < temp/office/doc/corpus/doc/core_nochildren.docx
    failure in docmeta: exception of type IndexError; list index out of range

What should happen: such properties are skipped.

Where: `refinery/units/formats/office/docmeta.py:166-174` (and the `while ... dom.children[0]`
loops at `:165`, `:176`, `:183`).

Rust: matches the reference (fails).

## 3. docmeta: `-t` with a `VT_BLOB` property prints a memory address; JSON output fails

What happens: an OLE property of type `VT_BLOB` (other than the thumbnail, which is removed)
is a `memoryview`. The JSON output fails with a `TypeError`, the table output prints the
`repr` of the view, which contains a memory address and differs between runs.

    $ $PY docmeta -t < temp/office/doc/corpus/doc/meta_blob.doc
    title  : <memory at 0x00000236B90AD540>
    author : auth
    $ $PY docmeta < temp/office/doc/corpus/doc/meta_blob.doc
    failure in docmeta: exception of type TypeError; ...

What should happen: the bytes are shown, e.g. as hex.

Where: `refinery/units/formats/office/docmeta.py:107-113` (`_json_ole` passes the values of
`OleMetadata.dump()` on; `_clean_property` in `refinery/lib/ole/file.py:324` converts `bytes` but
not `memoryview`).

Rust: fails in both modes (the address cannot be reproduced); vector listed as
non-deterministic.

## 4. docmeta: digits that `str.isdigit` accepts but `int` does not stop the unit

What happens: `_interpret` converts a value with `int` when `value.isdigit()`; superscript and
circled digits pass `isdigit` but `int` raises `ValueError`, so a document property `²` stops
the unit. (Unicode decimal digits such as `٣٤` are converted to `34`, which is probably not
intended either.)

Where: `refinery/units/formats/office/docmeta.py:31`. Suggested fix: `value.isdecimal()` or
`value.isascii() and value.isdigit()`.

Rust: matches the reference.

## 5. docmeta: references to undeclared XML entities become random UUIDs in the output

What happens: `refinery.lib.xml.ForgivingParse` replaces an undeclared entity such as
`&unknown;` by `str(uuid.uuid4())` and `docmeta` outputs that text, so the output differs on
every run.

    $ $PY docmeta < temp/office/doc/corpus/doc/app_entities.docx
    "Application": "A & B <c> 987ca20b-7155-4fde-ae5d-39b79bab87b0", ...

What should happen: the reference `&unknown;` is kept (as `ppxml` does when it writes XML).

Where: `refinery/lib/xml.py:52` (`_ForgivingEntityResolver`), used through `XMLNode.content`
by `docmeta.py:159-186`.

Rust: keeps `&unknown;` (`crate::xml`); the three vectors of this input are non-deterministic.

## 6. doctxt: typo in the log message

`refinery/units/formats/office/doctxt.py:52`: `failed extractring as ...`. Rust keeps the text.
