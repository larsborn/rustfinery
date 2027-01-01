# Defects in the reference found while porting the office_vba area

`refinery/lib/ole/vba.py`, `refinery/lib/ole/forms.py`, `refinery/units/formats/office/{__init__,vbamc,vbastr}.py`.
Reproductions use the oracle from `the repository root` and the corpus written by
`temp/office/vba/make_corpus.py` into `temp/office/vba/corpus/`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`.

## 1. The data of frames and multipage controls is never read from the `o` stream

What happens: for a site with ClsidCacheIndex 7, 14 or 57, `extract_OleFormVariables` calls
`consume_FormControl(data)`, which is a generator function; the generator object is created and
dropped without running, so nothing is read. Every control after a frame is parsed from the
frame's data, which fails, and the whole form falls back to the printable strings.

    $ $PY vbastr < temp/office/vba/corpus/form_frame.doc
    Project/UserForm1/o.val = b'inside frame'      (expected: Project/UserForm1/TextBox1/TextBox1.val)

What should happen: the frame's FormControl is consumed (`list(consume_FormControl(data))` or
`for _ in ...: pass`), so that the next control is read at its offset.

Where: `refinery/lib/ole/forms.py:765-766`, `769-770`, `783-784`.

Suggested fix: `for _ in consume_FormControl(data): pass` in the three branches.

Rust: matches the reference (`src/ole/forms.rs`, `extract_ole_form_variables`, comment names this file).

## 2. A TabStrip control with a large TabData count makes the unit run for hours

What happens: `consume_TabStripControl` ends with `for _ in range(tab_data): stream.read(4)`;
`tab_data` is a 32-bit value from the file. With `0xFFFFFFFF`, Python performs 2**32 reads of an
exhausted stream (the conformance question generator hung on such a form; the corpus now uses
`0x00100000`, see `form_tabstrip_huge.doc`).

    form = Form('UserForm1', [Control('Raw', 'TS', cci=18, o_data=bytes.fromhex('00020800 00004000 ffffffff 00020000'))])
    (temp/office/vba/ovba.py; wrap with ovba.word_doc(Project(..., forms=[form])) and run vbastr)

What should happen: skip `4 * tab_data` bytes at once (`stream.read(4 * tab_data)`), or stop at the
end of the stream.

Where: `refinery/lib/ole/forms.py:696-697`.

Rust: deviates in run time only: it advances the position by `4 * tab_data` in one step; the
output is the same.

## 3. TabStrip DataBlock: `fSize` read as a 4-byte field, `fItems` ignored

What happens: MS-OFORMS 2.2.9.3 stores the Size of a TabStrip in the extra data block (8 bytes)
and has an `ItemsSize` field in the DataBlock when `fItems` (bit 5) is set. The parser consumes 4
bytes for `fSize` in the DataBlock and nothing for `fItems`, so `TabData` is read from the wrong
place for every TabStrip that sets either bit; with `fSize` set (Office always sets it), the
value taken as `TabData` is the width of the control, which leads to defect 2.

Where: `refinery/lib/ole/forms.py:674-692`.

Suggested fix: remove `fSize` from the DataBlock list, add `TabStripPropMask.fItems: 4`, and read
the extra data block (Size, Items, ...) after the DataBlock.

Rust: matches the reference. `temp/office/vba/ovba.py` writes TabStrips without `fSize`.

## 4. Strings in the extra data block of a site are not aligned to four bytes

What happens: MS-OFORMS 2.2.10.12.5 pads the Name, Tag and ControlTipText strings of the
SiteExtraDataBlock to multiples of four bytes. `consume_OleSiteConcreteControl` reads them back
to back, so for a name whose length is not a multiple of four the position and the control tip
text are read from the wrong offsets.

    $ $PY vbastr < temp/office/vba/corpus/form_padded.doc
    Project/UserForm1/Abc/Abc.tip = b'\x00'        (the control tip text is 't')

Where: `refinery/lib/ole/forms.py:501-509`.

Suggested fix: after each string read, skip to the next multiple of four relative to the start
of the extra data block.

Rust: matches the reference.

## 5. A control without a name comes out under the folder `None`

What happens: a site without `fName` has the name `None`; `vbastr` formats it into the path.

    $ $PY vbastr -l < temp/office/vba/corpus/form_noname.doc
    Project/UserForm1/None/None.val
    Project/UserForm1/None/None.cap

What should happen: a generated name (for example `site<ID>`), or the variable is skipped.

Where: `refinery/units/formats/office/vbastr.py:73-80`.

Rust: matches the reference.

## 6. Copy tokens that reach before the start of the output read from its end

What happens: `decompress_stream` copies from `len(decompressed) - offset`; for an offset larger
than the output so far, the index is negative and Python's indexing reads from the end of the
buffer instead of failing (MS-OVBA 2.4.1.3.19.3 requires the source to lie inside the chunk).

    $ oracle/.venv/Scripts/python.exe -I -c "from refinery.lib.ole.vba import decompress_stream as d; print(d(bytes.fromhex('0104b0044142 0030'.replace(' ',''))))"
    bytearray(b'ABAAA')

What should happen: `ValueError` (invalid copy token), as for the other malformed chunks.

Where: `refinery/lib/ole/vba.py:241-245`.

Rust: matches the reference (`src/ole/vba/mod.rs`, `decompress_stream`, with a comment).

## 7. An MHTML header line without a colon drops the whole document

What happens: `_mhtml_containers` replaces the header pattern of `email.feedparser` with
`^(From |[\041-\071\073-\176]{1,}:?|[\t ])`, so every printable line in a header block counts as
a header; `FeedParser._parse_headers` then asserts that the line has a colon. The
`AssertionError` is caught by the `except Exception` of `_mhtml_containers`, which returns no
containers.

    $ $PY vbamc < temp/office/vba/corpus/mhtml_badline.mht     -> (no output)
    $ $PY vbamc < temp/office/vba/corpus/mhtml.mht             -> 3 modules

(`mhtml_badline.mht` only adds the header line `X-Not-A-Header` to `mhtml.mht`.)

What should happen: the line ends the headers (or is ignored), and the parts are found.

Where: `refinery/lib/ole/vba.py:405-411`; the assertion is in `email/feedparser.py`
(`_parse_headers`).

Suggested fix: keep the colon mandatory in the loose pattern
(`[\041-\071\073-\176]{1,}:`), which still accepts what the stricter standard pattern rejects
for the field name.

Rust: matches the reference (`src/ole/vba/mhtml.rs`, `parse_headers`).
