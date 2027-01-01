# Defects in the reference found while porting asn1, pkcs7, pkcs7sig, winreg and evtx

## asn1, pkcs7, pkcs7sig and refinery.lib.asn1

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. The corpus files are
written by `temp/formats2/asn1/build_corpus.py`, `extra_cases.py` and the probe scripts named
below.

### 1. `pkcs7sig` (and `pemeta`) crash when a location attribute of the signer is not a string

What happens: when the subject of the certificate of a signer holds a localityName,
stateOrProvinceName or countryName whose value is not text (here an INTEGER), describing the
signature fails.

    $ emit temp/formats2/asn1/corpus/sig_location_int.p7 | $PY pkcs7sig
    TypeError: sequence item 0: expected str instance, int found

What should happen: the certificate is described; values that are not strings are skipped in
`SubjectLocation` or shown as text.

Where: `refinery/units/formats/pe/pemeta.py:282-284` (`_certificate_info`):
`', '.join(filter(None, location))` with values that `json_data` left as numbers, lists or
dictionaries.

Suggested fix: `location = [v for v in location if isinstance(v, str) and v]`.

Rust: matches the reference (`src/asn1/describe.rs`, `certificate_info`, raises the same
TypeError).

### 2. An EC certificate can carry a key of another curve, and signatures by it verify

What happens: `_ec_key` passes the bytes of the subjectPublicKey BIT STRING to
`ECC.import_key(..., curve_name=curve)`. PyCryptodome treats bytes that start with `0x30` as a
whole DER key (SubjectPublicKeyInfo, PKCS#8, SEC1), bytes that start with `-----` as PEM and
`ecdsa-sha2-` as OpenSSH, and ignores `curve_name` for all of them. A certificate that names
P-256 but holds a P-384 SubjectPublicKeyInfo in its BIT STRING verifies signatures made with the
P-384 key:

    $ oracle/.venv/Scripts/python.exe -I temp/formats2/asn1/probe_ecder.py
    {'CONTENT_TYPE': None, 'CONTENT_DIGEST': None, 'SIGNATURE': None} True

(the script writes the message to `temp/formats2/asn1/deviating/sig_ec_spki_in_point.p7`).

What should happen: the BIT STRING of an `ecPublicKey` holds an encoded point (SEC1, first byte
2, 3 or 4) on the named curve; anything else is malformed.

Where: `refinery/lib/asn1/signatures.py:483-491`.

Suggested fix: refuse keys whose first byte is not 2, 3 or 4 before calling `ECC.import_key`.

Rust: deviates. `src/asn1/crypto.rs` (`Curve::import`) imports SEC1 points only; the signature
check of such a certificate fails with `MALFORMED`. The message is not part of the vectors.

### 3. Dead code in `refinery.lib.asn1.cms`

What happens: `_unsign` is only called on integers (`json_data` calls it for `type(item) is int`),
so its branches for dictionaries and lists never run; `_attributes` handles list items that are
not records, but the decoder only ever puts records into the list of attributes.

Where: `refinery/lib/asn1/cms.py:28-33` and `cms.py:57-59`.

Suggested fix: remove the branches.

Rust: not ported (`src/asn1/cms.rs`, `unsign` takes an integer).

### 4. Known: `asn1 -d <unit>` fails for every byte string that is not UTF-8

The JSONEncoderUnit defect described in `temp/bugs/extract.md` (2) also applies to `asn1`:
`emit h:0c0461eda080 | $PY asn1 -d md5` raises UnicodeDecodeError. The shared Rust encoder does
what was meant, so the five vectors `x915a5238875`, `x2455ef9e543`, `xd5e66afa188`,
`xd5efb2e4f21` and `x3f8f8846ffe` in `conformance/vectors/extra/asn1.jsonl` fail.

## winreg (and python-registry)

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I -X utf8 conformance/tools/pyunit.py"`. The corpus files
are written by `temp/formats2/winreg/build_corpus.py` (hives with own writer `regf_writer.py`,
`app.dat` by `appkey.py` through `RegLoadAppKeyW` into a new private hive file).

### 5. Relative multi-component path patterns find nothing in a hive

What happens: `winreg` prunes the walk over the hive with `PathPattern.reach`, which is checked
against the key path *including the name of the root key*. A pattern with several components and
no wildcard at its ends, like `Run/Updater`, is reduced to the "stops" `*run*` and `*updater*`;
the root key (`HKLM`, or the GUID that Windows writes into app hives) contains neither, so the
whole hive is pruned at the root and nothing is listed. The automatic retry with increasing
fuzziness, which the documentation of every path extractor promises, never gets a candidate.

    $ $PY winreg Run/Updater < temp/formats2/winreg/corpus/tree.hive        ->  (no output)
    $ $PY winreg -r Run/Updater -l < temp/formats2/winreg/corpus/tree.hive  ->  HKLM/SOFTWARE/Microsoft/Windows/CurrentVersion/Run/Updater
    $ $PY winreg Software/Vendor/BigEndian < temp/formats2/winreg/corpus/app.dat  ->  (no output)

The same pattern works on a `.reg` export of the same keys, because that path does not prune.
Since every key path starts with the root name, pruning can only ever happen at the root: it is
all-or-nothing and saves no work for any pattern that can match.

What should happen: `Run/Updater` finds `HKLM/.../Run/Updater` like the regular expression does.

Where: `refinery/units/formats/winreg.py:147-150` (`_walk` prunes on `p.reach(here)`), with
`refinery/units/formats/__init__.py:114-132` (`PathPattern.reach`, which "does not model fuzzy
matching").

Suggested fix: do not prune unless exact matching (`-e`) is set, or drop the pruning in
`winreg._walk`.

Rust: matches the reference (`src/units/formats/general/winreg/mod.rs`, `reach_patterns`).

### 6. `winreg.handles` rejects registry exports in UTF-16, the format regedit writes

What happens: `get_reg_export_type` only recognizes the ASCII header
`Windows Registry Editor Version`. The registry editor writes exports in UTF-16LE with a byte
order mark, which `winreg` itself reads fine, but `handles` returns `False` for them.

    $ oracle/.venv/Scripts/python.exe -I -c "from refinery.units.formats.winreg import winreg; print(winreg.handles(open('temp/formats2/winreg/corpus/export_utf16.reg','rb').read()))"
    False

What should happen: `True`, as for the UTF-8 variant of the same file.

Where: `refinery/lib/id.py:714` (`get_reg_export_type`).

Suggested fix: also accept `b'\xff\xfe' + 'Windows Registry Editor Version'.encode('utf-16le')`
(and the variant without byte order mark, which `_unpack_file` accepts as well).

Rust: matches the reference (`crate::id::get_reg_export_type`, not part of this port).

### 7. A hive with a cyclic subkey list crashes with RecursionError

What happens: a subkey list that refers back to a key on the path makes `_walk` recurse until
Python's recursion limit.

    $ $PY winreg < temp/formats2/winreg/corpus/cycle.hive
    failure in winreg: exception of type RecursionError; maximum recursion depth exceeded

The limit also decides about legitimate input: a hive whose keys nest 984 levels deep (as seen
through `conformance/tools/ask.py`; the exact depth depends on the Python call stack of the caller)
fails the same way (`deep984.hive`, `rinest983.hive`).

What should happen: the unit reports the malformed hive (or skips the repeated key) instead of
exhausting the stack.

Where: `refinery/units/formats/winreg.py:160-161` (recursion without a set of visited keys).

Suggested fix: pass a set of visited key offsets (`key._nkrecord.offset()`) down the recursion
and stop at a key that is already on the path.

Rust: fails like the reference, at the nesting depth measured with `ask.py`
(`regf::MAX_NESTING`); see the comment there.

### 8. Resident REG_DWORD_BIG_ENDIAN and REG_MULTI_SZ data is read wrongly (python-registry)

What happens: `RegistryValue.raw_data()` of the third-party package `python-registry` (which
`winreg` uses to produce its output) treats data that is stored in the value record itself
(length with the high bit set, as Windows does for every value of at most four bytes) wrongly
for two types:

- REG_DWORD_BIG_ENDIAN: it reads a cell header at the data field and returns the four bytes after
  it, which are the type field of the value record, i.e. always `05 00 00 00`.
- REG_MULTI_SZ: it returns an empty string, assuming that four resident bytes are all zero.

Windows writes REG_DWORD_BIG_ENDIAN values resident, so every such value of a real hive comes
out as `05000000`:

    $ $PY winreg '*/BigEndian' < temp/formats2/winreg/corpus/app.dat | xxd    ->  0500 0000   (stored: 12345678)
    $ $PY winreg be_res < temp/formats2/winreg/corpus/resident.hive | xxd     ->  0500 0000   (stored: 01020304)
    $ $PY winreg multi2 < temp/formats2/winreg/corpus/resident.hive | xxd     ->  (empty)     (stored: 43 00)

The same branch reads REG_QWORD and REG_SZ/REG_EXPAND_SZ values whose length is below five but
lacks the resident bit from behind the record header.

What should happen: the four (or fewer) resident bytes, as for REG_BINARY.

Where: `oracle/.venv/Lib/site-packages/Registry/RegistryParse.py:1083-1086` (REG_MULTI_SZ) and
`:1099-1102` (REG_DWORD_BIG_ENDIAN, `HBINCell(self._buf, data_offset, self)` for resident data);
refinery uses it in `refinery/units/formats/winreg.py:153-154`.

Suggested fix: in `winreg`, read resident data (`raw_data_length() >= 0x80000000`) directly as
`raw_data_length() & 0x7FFFFFFF` bytes at offset 8 of the value record instead of calling
`raw_data()`, or fix the package.

Rust: matches the reference (`regf::Hive::raw_data`).

### 9. A DWORD with a sign in a registry export becomes `0x-1`

What happens: `REG_DWORD` decodes `dword:` data with `int(data, 16)`, which accepts a sign,
underscores and a `0x` prefix, and formats the result with `F'0x{value:X}'`, so a negative number
yields a malformed literal; a value of more than 32 bits is accepted as well.

    $ printf 'Windows Registry Editor Version 5.00\n[K]\n"a"=dword:-1\n' | $PY winreg   ->  0x-1

What should happen: an error for data that is not eight hexadecimal digits (what regedit
accepts), or at least `0xFFFFFFFF`.

Where: `refinery/units/formats/winreg.py:186-188`.

Suggested fix: validate with `re.fullmatch('[0-9a-fA-F]{1,8}', data.strip())`.

Rust: matches the reference (`export::reg_dword`).

## evtx (and python-evtx)

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. The input files are made by
`temp/formats2/evtx/gen_corpus.py` (into `corpus/`) and `temp/formats2/evtx/hangs.py` (into
`hang/`). The unit (`refinery/units/formats/evtx.py`) delegates everything to the third-party
package `python-evtx` (`oracle/.venv/Lib/site-packages/Evtx/`); most defects are in that package,
but they surface in the unit, which has no error handling of its own.

### 10. A loop in the string hash table of a chunk hangs the unit

What happens: `ChunkHeader._load_strings` follows the `next_offset` chain of each of the 64 hash
buckets without remembering where it has been. A name string whose `next_offset` points to itself
(or to an earlier member of the chain) makes it loop forever.

    $ $PY evtx < temp/formats2/evtx/hang/string_chain_cycle.evtx      # never returns

What should happen: the chain ends (or the chunk is rejected); the record renders as `<R>x</R>`.

Where: `Evtx/Evtx.py:358-365` (`while ofs > 0: string_node = self.add_string(ofs); ofs =
string_node.next_offset()`), reached from `refinery/units/formats/evtx.py:29-30`.

Suggested fix: keep a set of visited offsets per chain and stop when an offset repeats.

Rust: deviates on purpose; a chain ends at the first repeated offset
(`src/units/formats/general/evtx.rs`, `Parser::load_strings`).

### 11. A loop in the template hash table of a chunk hangs the unit

What happens: the same as 1. for `ChunkHeader._load_templates`: a template whose `next_offset`
points to itself loops forever.

    $ $PY evtx < temp/formats2/evtx/hang/template_chain_cycle.evtx    # never returns

What should happen: the record renders as `<R>x</R>`.

Where: `Evtx/Evtx.py:389-407`.

Suggested fix: as in 1.

Rust: deviates on purpose, the chain ends at the first repeated offset (`Parser::load_templates`).

### 12. A string array (type 0x81) that ends in an odd non-NUL byte hangs the unit

What happens: `WstringArrayTypeNode.string` loops while data remains; if the remaining data neither
contains a two-byte non-NUL character nor starts with a NUL byte (for example the single byte
`b"b"`, which is what remains of `00 00 62`), nothing is consumed and the loop never ends.

    $ $PY evtx < temp/formats2/evtx/hang/wstring_array_odd.evtx       # never returns

What should happen: an error for the malformed value, or the remaining byte is ignored.

Where: `Evtx/Nodes.py:1546-1566`.

Suggested fix: break (or raise `ParseException`) when an iteration consumes nothing.

Rust: deviates on purpose: the unit fails with a `ValueError` at that record (`wstring_array`).

### 13. The string array parser drops and misplaces strings

What happens: the search for the next string, `re.search(b"((?:[^\x00].)+)", binary)`, is not
anchored, but the code then removes `len(frag) + 2` bytes from the *start* of the remaining data.
When the data starts with empty strings (NUL pairs), the first non-empty string is reported first
and the empty strings vanish or are counted wrongly. The `.` in the pattern also does not match
`\n`, so a character whose high byte is `0x0A` (U+0A00..U+0AFF) splits a string. A string whose
code units have a NUL low byte (U+0100, U+0200, ...) is never found at all.

    $ $PY evtx < temp/formats2/evtx/corpus/t_wstrarr_raw.evtx
    record 2, value 00 00 00 00 61 00:
    <Root><V>&lt;string&gt;a&lt;/string&gt;
    &lt;string&gt;a&lt;/string&gt;
    </V>

What should happen: `<string></string>` twice, then `<string>a</string>` once: split the data into
UTF-16 code units and cut at NUL characters.

Where: `Evtx/Nodes.py:1546-1566`.

Suggested fix: `binary.decode('utf-16le').split('\x00')` (dropping the terminator).

Rust: matches the reference.

### 14. An inline value of type NULL crashes every record that uses the template

What happens: a `ValueNode` (token 0x05) of type 0x00 creates a `NullTypeNode`, which is not a
`BXmlNode` and has no `find_end_of_stream`; `_children` calls that method on every child and fails
with `AttributeError`, which ends the unit.

    $ $PY evtx < temp/formats2/evtx/corpus/value_null.evtx
    failure in evtx: exception of type AttributeError; 'NullTypeNode' object has no attribute ...

What should happen: an empty value, as for a NULL substitution.

Where: `Evtx/Nodes.py:1088-1114` (class `NullTypeNode`), called from `Nodes.py:158`.

Suggested fix: give `NullTypeNode` `find_end_of_stream` returning `None`, or derive it from
`VariantTypeNode`.

Rust: matches the reference (the unit fails at that record).

### 15. CDATA sections read the wrong number of characters

What happens: `CDataSectionNode` treats its length word as a byte count for the size of the node
(`tag_length = 3 + string_length`) but reads `string_length - 2` UTF-16 characters, i.e.
`2 * string_length - 4` bytes. Depending on the length, the text is cut short or runs into the
following tokens (which can also raise `UnicodeDecodeError` or `OverrunBufferException`).

    $ $PY evtx < temp/formats2/evtx/corpus/tok_cdata_long.evtx
    <C><![CDATA[abcdefgh&#261;afte]]>after</C>     (the bytes of the following text token show up)

What should happen: the length is the number of characters, the node spans `3 + 2 * n` bytes, and
the text is exactly those characters.

Where: `Evtx/Nodes.py:577-598`.

Suggested fix: `declare_field("wstring", "cdata", length=self.string_length())` and
`tag_length = 3 + 2 * self.string_length()`.

Rust: matches the reference.

### 16. Character references are dropped, entity references are double escaped

What happens: the XML view has no branch for `CharacterReferenceNode` (token 0x08), so the
character disappears. An `EntityReferenceNode` (token 0x09) is rendered as `escape_value("&name;")`,
i.e. `&amp;name;`; a processing instruction target as `&lt;?name` and its data as ` data?&gt;`.

    $ $PY evtx < temp/formats2/evtx/corpus/tok_charref.evtx     ->  <C>ab</C>
    $ $PY evtx < temp/formats2/evtx/corpus/tok_entity.evtx      ->  <C>&amp;amp;&amp;lt;...</C>

What should happen: `<C>a&#x0041;b&#xffff;</C>` (or the characters) and `<C>&amp;&lt;...</C>`,
and `<?target data?>` unescaped.

Where: `Evtx/Views.py:107-170` (`render_root_node_with_subs.rec`).

Suggested fix: add a branch for `CharacterReferenceNode` that appends `entity_reference()`, and
append entity references and processing instructions without `escape_value`.

Rust: matches the reference.

### 17. Element names are written without escaping or validation

What happens: the opening tag name is appended as is; only the closing tag and attribute names go
through `validate_name`, and that only checks the *first* character (`NAME_PATTERN.match`). Names
like `a<b&c"d`, or names with non-ASCII characters, produce XML that is not well-formed.

    $ $PY evtx < temp/formats2/evtx/corpus/name_odd_chars_ok.evtx
    <a<b&c"d k-y:z="v" _x<="w"><Züber></Züber>
    </a<b&c"d>
    $ $PY evtx < temp/formats2/evtx/corpus/name_odd_chars.evtx
    failure in evtx: exception of type RuntimeError; invalid xml name: über
    $ $PY evtx < temp/formats2/evtx/corpus/name_bom.evtx   ->  <a>x</a>   (the name is U+FEFF a;
      the utf16 codec takes the leading U+FEFF for a byte order mark and removes it)

The names are not escaped either, and whether a name fails depends only on its first character.

What should happen: validate the whole name with `fullmatch` (and the opening tag too), or escape.

Where: `Evtx/Views.py:77-92, 111-127`.

Suggested fix: `NAME_PATTERN.fullmatch(s)` with a pattern for real XML names, and
`validate_name` for the opening tag.

Rust: matches the reference.

### 18. FILETIME values render as 0001-01-01 depending on the platform

What happens: `parse_filetime` converts through `datetime.fromtimestamp(t, timezone.utc)` and maps
`ValueError`/`OSError` to `datetime.min`. On Windows (where the oracle runs) the C runtime only
accepts times from 1969-12-31 12:00:00 to 3001-01-19 21:59:59 UTC, so every FILETIME before 1970
(e.g. 1601-01-01 00:00:00.0000001, the value 1) or after 3001 renders as `0001-01-01 00:00:00`,
while Linux renders the real date. The value also goes through a float, so the last digit of the
100 ns ticks is lost and rounding depends on the magnitude.

    $ $PY evtx < temp/formats2/evtx/corpus/t_filetime.evtx      ->  2nd record: <V>0001-01-01 00:00:00</V>

What should happen: `1601-01-01 00:00:00.000000` (computed as `datetime(1601,1,1) +
timedelta(microseconds=q // 10)`), independent of the platform.

Where: `Evtx/BinaryParser.py:105-113`.

Suggested fix: compute with `timedelta` from the 1601 epoch, without floats and the C runtime.

Rust: matches the Windows reference (`filetime_string`).

### 19. One damaged record ends the extraction of the whole file

What happens: every exception raised while rendering a record (`OverrunBufferException`, `KeyError`
for an unknown name or template, `UnicodeDecodeError`, `ValueError` for an invalid SYSTEMTIME,
`RuntimeError` for a name) propagates out of `process`, so all following records and chunks are
lost. This includes plain truncation: a file whose tail is zeroed fails in XML mode, while `-r`
still extracts the records.

    $ $PY evtx < temp/formats2/evtx/corpus/zero_tail_01.evtx    ->  failure (OverrunBufferException)
    $ $PY evtx -r < temp/formats2/evtx/corpus/zero_tail_01.evtx ->  1 record
    $ $PY evtx < temp/formats2/evtx/corpus/t_systemtime_bad_day.evtx -> failure, no records

What should happen: the damaged record is reported (`log_warn`) and skipped; the next record and
the next chunk are processed.

Where: `refinery/units/formats/evtx.py:28-30`.

Suggested fix: wrap `record.xml()` in `try`/`except Exception` and log; catch errors of
`chunk.records()` per chunk.

Rust: matches the reference (the unit fails after the records emitted so far).
