# Defects in the reference found while porting formats (part 1)

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`.

## 1. `dsphp`: an object used as an array key becomes its memory address

What happens: PHP's `unserialize` rejects objects as array keys; the reference accepts them,
stores the `_phpobject` instance as a dictionary key, and the JSON encoder renders the key with
the default `repr`, which contains a memory address that changes on every run.

    $ printf 'a:1:{O:1:"A":0:{}i:1;}' | $PY dsphp
    {
      "<refinery.units.formats.deserialize_php._phpobject object at 0x00000287E7A01600>": 1
    }

What should happen: an error (as PHP does), or at least a deterministic key.

Where: `refinery/units/formats/deserialize_php.py:79-90` (`load_array` accepts any key that is
hashable; `_phpobject` is hashable by identity) and `:112-122`.

Suggested fix: in `load_array`, raise `TypeError` when the key is a `_phpobject` (or not an
`int`/`str`).

Rust: deviates; raises `an object cannot be the key of an array` (TypeError)
(`src/units/formats/general/dsphp.rs`). The two vectors (`x47f08fded06`, `xef9788bf31c`) were
removed because their expected output is not deterministic.

## 2. `dsphp` and `pbuf`: the nesting limit is Python's recursion limit

What happens: deeply nested PHP arrays (about 320 levels) and protobuf messages (about 960
levels) fail with `RecursionError` / `maximum recursion depth exceeded`. The exact depth depends
on how deep the Python stack already is when the unit runs (command line, pipeline inside a
script, test harness), so the same input succeeds or fails depending on the caller.

    $ python -c "print('a:1:{i:0;'*400 + 'i:1;' + '}'*400, end='')" | $PY dsphp
    (RecursionError)

What should happen: an explicit, documented nesting limit independent of the call stack, or an
iterative parser.

Where: `refinery/units/formats/deserialize_php.py` (`_PhpReader.unserialize` /
`load_array`, mutual recursion) and `refinery/units/formats/pbuf.py` (recursive message decoding).

Suggested fix: count the depth explicitly and raise a `ValueError` with a fixed limit.

Rust: uses fixed limits (320 for `dsphp`, 960 for `pbuf`) that match the oracle under
`ask.py`. Vectors whose result depends on the exact limit were removed (dsphp: `xce05ab0973f`,
`x71b8f928c7e`, `xfaa824d97fe`, `x1dd71ad9a46`, `xf36ab19a63d`; pbuf: 31 vectors near or above
the limit, which also produced up to 2 MB of output each).

## 3. `swf`: a rectangle with zero bits per value raises "negative shift count"

What happens: the frame rectangle of an SWF file may use zero bits per coordinate (the value
`Nbits` of `RECT` is 0, all coordinates are 0). The reference reads each coordinate with
`read_integer(0, signed=True)`, and the conversion to a signed value shifts by `bitsize - 1`,
which is -1 here.

    $ python -c "import sys,struct; b=bytes([0])+struct.pack('<HH',0x1800,1)+b'\0\0'; sys.stdout.buffer.write(b'FWS\x0a'+struct.pack('<I',len(b)+8)+b)" | $PY swf
    (ValueError: negative shift count)

What should happen: all four values are 0 and the tags are read.

Where: `refinery/units/formats/swf.py:84-91` (`SWFRect`), through
`refinery/lib/structures.py` (`signed`, `k >> (bitsize - 1)`).

Suggested fix: in `signed`, return 0 for `bitsize == 0`, or skip the reads when `nbits == 0`.

Rust: matches the reference (`src/units/formats/general/swf.rs`, `parse`).

## 4. `swf`: LZMA-compressed files (`ZWS`) lose the last five bytes of their data

What happens: the header of a `ZWS` file has the length of the compressed data, which does not
count the five bytes of LZMA properties that follow it. The reference slices the data as
`rest[9:4 + compressed_length]`, which ends five bytes early. The decoder then misses the end
of the range coder's data (or the end marker) and fails with `LZMAError` (Corrupt input data, or
data that ended before the end-of-stream marker), so files written by Flash tools cannot be
unpacked.

Where: `refinery/units/formats/swf.py:120-125`.

Suggested fix: `lzma_data = bytes(rest[9:9 + compressed_length])`.

Rust: matches the reference. Only data whose length field is five bytes too large decodes; the
corpus has such files (`gen_swf.py`, `zws(..., extra=5)`), and they fail in both because the
Python LZMA encoder always writes an end marker, which liblzma refuses for a stream of known
size.

## 5. `httprequest`: GET parameters are never extracted

What happens: for a GET request without body, the reference parses the query string of the
path, but takes the separator of `path.partition(B'?')` instead of what follows it. The result
is a single empty chunk named `?` (or nothing when the path has no `?`).

    $ printf 'GET /x?a=1&b=2 HTTP/1.1\r\n\r\n' | $PY httprequest [| cfmt {name}={} ]
    ?=

What should happen: two chunks `a` = `1` and `b` = `2`.

Where: `refinery/units/formats/httprequest.py:72` (`body = path.partition(B'?')[1]`).

Suggested fix: `body = path.partition(B'?')[2]`.

Rust: matches the reference (`src/units/formats/general/httprequest.rs`).

## 6. `dsstore`: a bookmark whose table of contents points to itself hangs

What happens: `_parse_bookmark` follows the chain of tables of contents through the field
"next TOC offset" without remembering where it has been. A bookmark blob (record types `pBBk`,
or any blob or plist data that starts with `book`) whose TOC names its own offset as the next
one loops forever. Similarly, an array record (type 0x0601) that contains its own offset
recurses until `RecursionError`.

Reproduction: a `.DS_Store` with one `blob` record whose data is
`b'book' + bytes(44) + struct.pack('<I', 4) + struct.pack('<IIIII', 0, 0xFFFFFFFE, 1, 4, 0)`
(TOC at relative offset 4, next TOC also 4). `emit x.DS_Store | dsstore` does not return.
(Not recorded as a vector, because `ask.py` would not return either.)

Where: `refinery/units/formats/dsstore.py:93-114` (`while toc_abs and ...`) and `:61-67`.

Suggested fix: keep a set of visited TOC offsets (and data offsets in the recursion) and stop at
the first repetition.

Rust: deviates: after 1,000,000 tables of contents it raises an error; the recursion of arrays
stops at a depth of 900 with an error (`src/units/formats/general/dsstore.rs`).
