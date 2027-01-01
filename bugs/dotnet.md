# Defects in the reference found while porting `refinery.lib.dotnet` and the .NET units

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"` for units and
`oracle/.venv/Scripts/python.exe -I -c ...` for the library. Corpus files are in
`temp/dotnet/corpus` (benign, compiled locally or copied from the Windows/.NET installation).

## 1. `CodePath` subtracts the image base from a relative address: every offset maps to the last method

What happens: `CodePath._method` converts a file offset with LIEF's `offset_to_virtual_address`,
which returns a relative virtual address, and then subtracts the image base a second time. The
result is negative for every offset, so `min(..., key=lambda m: (m.RVA > rva, rva - m.RVA))`
always selects the method with the largest RVA. `dnarrays` therefore files every array under the
same method, and `dnfields` gives every field the same path.

    $ oracle/.venv/Scripts/python.exe -I -c "from refinery.lib import lief; d=open('temp/dotnet/corpus/own/rare.dll','rb').read(); pe=lief.load_pe(d); print(hex(pe.imagebase), hex(pe.offset_to_virtual_address(592)))"
    0x10000000 0x2050
    # CodePath(DotNetHeader(d)).method_spec(o) is 'ns7::type7.method_000026C6' for every method offset o

What should happen: `method_spec(592)` names the method whose body starts at RVA 0x2050.

Where: `refinery/units/formats/pe/dotnet/__init__.py:43-46` (`rva -= header.pe.imagebase`).

Suggested fix: drop the subtraction (LIEF 0.17 returns an RVA without a slide).

Rust: matches the reference (`src/dotnet/codepath.rs`, `CodePath::compute`).

## 2. `ArrayTypeSig.name` writes one comma less than the rank needs

What happens: a two-dimensional array is named like a vector.

    $ oracle/.venv/Scripts/python.exe -I -c "from refinery.lib.dotnet.signatures import parse_signature as p; print(p(bytes([6,0x14,8,2,0,0])).field_type.name, p(bytes([6,0x14,8,3,0,0])).field_type.name)"
    Int32[] Int32[,]

What should happen: `Int32[,] Int32[,,]`.

Where: `refinery/lib/dotnet/signatures.py:171`, `','.join([''] * (self.rank - 1))` joins
`rank - 1` empty strings with `rank - 2` commas.

Suggested fix: `',' * (self.rank - 1)`.

Rust: matches the reference (`src/dotnet/signatures.rs`, `TypeSig::name`).

## 3. Characters are read as one byte (`read_char`) in BinaryFormatter streams and resources

What happens: `PrimitiveTypeCode.Char` and `RsrcPrimitive.Char` are read with
`StructReader.read_char`, which returns `chr` of one byte. BinaryFormatter writes a `char` as
UTF-8 (one to three bytes), and `ResourceWriter` writes it as a UInt16. Any non-ASCII character
desynchronizes the BinaryFormatter parser, which then fails on the next record code.

    $ $PY dnds < temp/dotnet/corpus/own/bf/prim_char_umlaut.bin     # a boxed 'ä'
    -> the stream breaks; with -vv: KeyError 164
    $ oracle/.venv/Scripts/python.exe -I -c "from refinery.lib.dotnet.deserialize import BinaryFormatterParser as B; B(open('temp/dotnet/corpus/own/bf/arr_char.bin','rb').read())"
    KeyError: 165

What should happen: the character is decoded (UTF-8 for BinaryFormatter, UTF-16LE code unit for
resources) and parsing continues.

Where: `refinery/lib/dotnet/deserialize.py:166` (`PrimitiveTypeCode.Char: read_char`) and
`refinery/lib/dotnet/resources.py:55` (`RsrcPrimitive.Char: read_char`).

Rust: matches the reference (`src/dotnet/deserialize.rs`, `Parser::primitive`;
`src/dotnet/resources.rs`, `primitive`).

## 4. CIL arguments of `ldc.r8` crash the disassembler output; `ldc.r4` shows the bits as an integer

What happens: `Float64` and `Float32` do not override `OpArgument.unpack`, which always does
`struct.unpack('<I', value)`. For the eight bytes of `ldc.r8` that raises `struct.error`, so
`dnopc` fails on every method that loads a double constant, and `dnasm` fails unless `-O` is
given. A `float32` is shown as the hex of its bits.

    $ printf '\x23\x00\x00\x00\x00\x00\x00\xf8\x3f\x2a' | $PY dnopc
    failure in dnopc: exception of type error; unpack requires a buffer of 4 bytes
    $ printf '\x22\x00\x00\x20\x40' | $PY dnasm
    /* 2200002040   */ IL_0000: ldc.r4(0x40200000)

What should happen: `ldc.r8(1.5)` / `ldc.r4(2.5)`, or at least no crash.

Where: `refinery/lib/dotnet/disassembler/model.py:102-110` (`Float32`, `Float64`).

Suggested fix: `unpack` with `'<f'` and `'<d'` and a float formatting in `OutputFactory`.

Rust: matches the reference (`src/dotnet/disassembler/mod.rs`, `ArgKind::unpack`).

## 5. `dnds` fails on every stream that contains a TimeSpan

What happens: `read_dn_time_span` returns a `datetime.timedelta`, which the JSON writer cannot
convert (`standard_conversions` knows `datetime`, `date`, `time`, `UUID`, sets and tuples only).

    $ $PY dnds < temp/dotnet/corpus/own/bf/arr_timespan.bin
    failure in dnds: exception of type TypeError

What should happen: the time span is shown, for example as a number of seconds or as `str(td)`.

Where: `refinery/lib/dotnet/header.py:163-164` together with `refinery/lib/json.py:48-79`.

Rust: matches the reference (`src/dotnet/deserialize.rs`, `Deserialized::to_json`).

## 6. `buffer_contains` misses needles of 257 to 512 bytes in a read-only memoryview

What happens: for a haystack that is a memoryview which `meminfo` cannot place (read-only views
of `bytes`), `buffer_offset` builds a regular expression from the first 256 bytes and the last
`rest` bytes of the needle, but separates them by a gap of `rest` bytes, so the pattern is longer
than the needle and never matches. For longer needles the gap uses `.` without `re.DOTALL` and
misses needles with a line feed in the middle. In `NetManifestResource` this marks a correctly
deserialized resource (an icon of 446 bytes) as an error when the resource data is `bytes`; with
a `bytearray` (the unit case) the identity shortcut finds it.

    $ oracle/.venv/Scripts/python.exe -I -c "from refinery.lib.dotnet.resources import NetStructuredResources as N; d=open('temp/dotnet/corpus/own/rsrc/all.resources','rb').read(); print([e.Error for e in N(d) if e.Name=='Icon'], [e.Error for e in N(bytearray(d)) if e.Name=='Icon'])"
    ['The computed entry value is not a substring of the entry data.'] [None]

What should happen: `[None] [None]`.

Where: `refinery/lib/id.py:657-672` (`suffix = needle[-rest:]` keeps `rest`, then
`B'.{%d}%s' % (rest, suffix)`), and the missing `re.DOTALL` in `re.finditer(pattern, hs)`.

Suggested fix: use a gap of `nc - len(prefix) - len(suffix)` bytes and compile with `re.DOTALL`.

Rust: the library vectors are generated with `bytearray` input, the case of the units; the Rust
`crate::id::buffer_contains` is a plain substring search.

## 7. `dnfields` ignores the `GetBytes` check for the first MemberRef

What happens: `fn_index = fn_token and int.from_bytes(fn_token, 'little') - 1 or None` turns the
index 0 into `None`, so a string assignment that passes through a call to MemberRef row 1 is
accepted whatever that member is; and a token 0 yields -1, the last MemberRef.

Where: `refinery/units/formats/pe/dotnet/dnfields.py:240`.

Suggested fix: `fn_index = None if fn_token is None else int.from_bytes(fn_token, 'little') - 1`.

Rust: matches the reference (`src/units/formats/dotnet/dnfields.rs`).

## 8. `dnasm` crashes on meta variables whose name starts with `t` and a hex digit

What happens: every meta variable whose name matches `t[0-9a-f]+` at its start is taken as a
token label and converted with `int(k[1:], 16)`, so a variable like `tex` or `t1_name` raises
`ValueError`, and a variable like `tab` labels token 0xAB.

    vector in conformance/vectors/extra/dnasm.jsonl: dnasm with the meta variable tex = 'boom'
    -> ValueError: invalid literal for int() with base 16: 'ex'

What should happen: only names that are entirely `t` plus hex digits are labels
(`re.fullmatch`), others are ignored.

Where: `refinery/units/sinks/dnasm.py:45-46`.

Rust: matches the reference (`src/units/formats/dotnet/opcodes.rs`, `DnAsm::process`).

## 9. Index errors in `dnarrays`, `dnfields` and `dncode` on odd tokens

What happens: tokens from the IL that point outside of a table raise `IndexError` and abort the
whole unit, and a token of zero silently selects the last row through Python's negative indexing:
- `dnarrays.py:66`: `tables.TypeRef[stt - 1]` for the `newarr` token.
- `dnfields.py:84`: `tables[r][j - 1].TypeName` for the `newarr` token (`j = 0` gives the last row).
- `dncode.py:28-31`: a `TypeDef` with `MethodList` 0 has the range `range(-1, ...)`, and
  `method_owners[-1] = typedef` assigns the last method to that type.

What should happen: the match is skipped.

Rust: matches the reference (the same failures and the same negative indexing).

## 10. `DateTime` values of kind Local depend on the time zone of the machine

What happens: `read_dn_date_time` uses `datetime.now().astimezone().tzinfo` for kind 2, so the
output of `dnds` (and resource values) depends on the time zone and the date of the run.

Where: `refinery/lib/dotnet/header.py:172-173`.

Suggested fix: show local times without a time zone, or with the offset that the stream implies.

Rust: matches the reference with the current offset (`src/dotnet/deserialize.rs`,
`format_date_time`). Vectors with such values are not deterministic across machines.

## 11. The output of `dnds` for deeply nested streams depends on the Python stack depth

What happens: the parser recurses per nested record; when the recursion limit is hit, the
`RecursionError` is swallowed by `ignore_errors` (the default without `-vv`) and parsing resumes
in the middle of a record. The recorded vector `55fce8142d27`
(`test_struct_holding_a_chain_of_150_structs_of_its_own_type...`) has garbage records
(`SerializedStreamHeader` with `RootId: 1761935360`) and an `Overflow`, while the same unit on the
same input run through `pyunit.py` prints 1968 bytes and the Python test itself expects the full
chain of 150 links. The result depends on how deep the caller's stack already is.

Where: `refinery/lib/dotnet/deserialize.py` (recursive `Record.Parse`), `BinaryFormatterParser`
`except Exception: ... continue`.

Rust: emulates a fixed frame budget (`FRAME_LIMIT` in `src/dotnet/deserialize.rs`) and produces the
full chain for this input; the two recorded vectors `55fce8142d27` and `44aed2efe5fe` diverge.

## 12. The size of a resource entry assumes a type code of one byte

What happens: `NetManifestResource` sets `Size = next.Offset - Offset - 1`, but the type code is a
7-bit encoded integer; for type codes from 0x80 on (more than 64 user types) the data of an entry
includes the first byte of the next one. The last entry of a file whose data section ends exactly
at its offset gets `Size = -1`, and `read_exactly(-1)` returns the rest of the data instead of
failing.

Where: `refinery/lib/dotnet/resources.py:129` and `:135`.

Rust: matches the reference (`src/dotnet/resources.rs`).
