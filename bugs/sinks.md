# Defects in the reference implementation: groups `sinks`, `formats-network`, `formats-exe` (Java), `malware`

All reproductions use the oracle interpreter from `the repository root`:

    P=oracle/.venv/Scripts/python.exe
    U="$P -I conformance/tools/pyunit.py"

`temp/sinks/probe.py '<pipeline>' '<input>'` runs a whole pipeline in the root of the project and
lists the files below `temp/sinks/work` afterwards. Line numbers refer to the checkout in
`refinery`.

## 1. `peek`: the address column of a hex dump counts blocks, not bytes, when `-B` is greater than 1

- Reproduction: `$P -c "import sys; sys.stdout.buffer.write(bytes(range(64)))" | $U peek -2 -r -B4 -W4`
- Output:

      00: 00010203 04050607 08090A0B 0C0D0E0F  .... .... .... ....
      04: 10111213 14151617 18191A1B 1C1D1E1F  .... .... .... ....
      08: 20212223 24252627 28292A2B 2C2D2E2F  .!"# $%&' ()*+ ,-./
      0C: 30313233 34353637 38393A3B 3C3D3E3F  0123 4567 89:; <=>?

- Expected: the offsets of the lines in the data: `00`, `10`, `20`, `30`.
- Cause: `hexdump` in `refinery/units/sinks/__init__.py:179` prints `lno * columns`, and `columns`
  is the number of blocks in a line. The step of the loop, `columns * metrics.block_size`, is the
  number of bytes (line 97).
- Suggested fix: print `offset`, which the loop already has (line 102).
- Rustfinery: matches the reference (`src/units/sinks/hexdump.rs`).

## 2. `peek`: a third `-m` does nothing

- Reproduction: `printf Hello | $U peek -2 -mm -l0` and `printf Hello | $U peek -2 -mmm -l0`
- Output: both show `crc32`, `entropy`, `magic`, `sha256` and `size`, and nothing else.
- Expected: according to the help text ("Specify multiple times to populate more variables"), the
  third level shows the remaining derived variables: `ext`, `mime`, `ic`, `md5`, `sha1`, `sha512`.
- Cause: `refinery/units/sinks/peek.py:296-298` evaluates `meta[name]` for every derivation. That
  only fills the cache of the oracle; the loop in `_peekmeta` iterates the stored variables, and
  only `meta.derive(name)` stores one.
- Suggested fix: `meta.derive(name)` in that loop.
- Rustfinery: matches the reference; the third level has no effect (`src/units/sinks/peek.rs`).

## 3. `peek -d`: tabs are only expanded in lines that are cut off

- Reproduction:
  `printf 'a\tb\nlong line with a\ttab that is longer than thirty characters\n' | $U peek -2 -r -d -W 30 | cat -v`
- Output:

      ---------------------[utf8]---
      a	b
      long line with a    tab tha^[[91m...^[[0m
      ------------------------------

- Expected: the tab in the first line is replaced by four spaces like the one in the second line.
- Cause: `refinery/units/sinks/peek.py:189-192`: `line = line.replace('\t', ...)` changes the loop
  variable, and `continue` skips the only assignment to `decoded[k]` for a line that fits.
- Suggested fix: assign `decoded[k] = line` before the length check.
- Rustfinery: matches the reference.

## 4. `peek --stdout -d`: the marker of a cut-off line is coloured in the output that is not meant to be coloured

- Reproduction: the same command as for defect 3; the output on standard output contains
  `^[[91m...^[[0m`.
- Expected: no colour sequences; `process` computes `colorize = not self.args.gray and not use_stdout`
  for exactly that reason (`peek.py:92`), and the hex dump honours it.
- Cause: `_trydecode` (`peek.py:194-200`) decides by `self.args.gray` alone.
- Suggested fix: pass `colorize` to `_trydecode` and use it there.
- Rustfinery: matches the reference.

## 5. `peek -d`: line breaks count as unprintable, so text with short lines is shown as UTF-16 garbage

- Reproduction: `printf 'one\n\n\ntwo\n' | $U peek -2 -r -d`
- Output: a separator that ends in `[utf-16le]---` and the line `湯੥ਊ睴੯`.
- Expected: the four lines of the text, decoded as UTF-8.
- Cause: `refinery/units/sinks/peek.py:173-185` counts every character of the categories Cc, Cf, Co
  and Cs as unprintable, which includes `\n`, `\r` and `\t`. Here 4 of 10 characters are line
  breaks, the ratio of 0.6 is below the limit of 0.8, UTF-8 and both code pages are rejected, and
  the next codec that decodes the bytes at all is UTF-16, in which every pair of bytes is one
  "printable" CJK character.
- Suggested fix: do not count white space (`c.isspace()`) as unprintable.
- Rustfinery: matches the reference.

## 6. `peek`: the text column of a coloured hex dump is not padded

- Reproduction: `printf abc | $U peek -r -W 8 2>&1 >/dev/null | cat -A` against the same with `-g`.
- Output: the coloured line is `0: 61 62 63                 abc`, the gray one is
  `0: 61 62 63                 abc     ` (padded to eight columns).
- Expected: the same width in both modes; other units rely on lines of equal length.
- Cause: `refinery/units/sinks/__init__.py:176` pads `_asc.getvalue()` with `:<{columns}`, and the
  value contains the colour sequences, which are longer than the padding width.
- Suggested fix: pad by the number of bytes in the line, e.g. `' ' * (columns - len(chunk))`.
- Rustfinery: matches the reference.

## 7. `dump -p`: file names are formatted although formatting is turned off

- Reproduction: `$P -I temp/sinks/probe.py 'emit coca cola code [| dump -p temp/sinks/work/x{index} ]'`
- Output: the file `x0` with the content `coca`; the other two chunks are forwarded.
- Expected: one file with the literal name `x{index}` ("Never apply any formatting to file names").
- Cause: `refinery/units/sinks/dump.py:87` only uses `plain` to decide whether the list of names
  is cycled; the filter formats every name that has a field (`dump.py:238`), and the option is
  not even stored (`dump.py:85`).
- Suggested fix: store the option and skip the formatting in the filter when it is set.
- Rustfinery: matches the reference (`src/units/sinks/dump.rs`).

## 8. `dump`: a chunk whose file cannot be opened vanishes, even with `--tee`

- Reproduction: `$P -I temp/sinks/probe.py 'emit coca cola [| dumprel -t /temp/sinks/work/zz{index} ]'`
  (any target that cannot be opened will do; here `dumprel` refuses the absolute path).
- Output: two warnings and no output at all.
- Expected: with `-t`, "Forward all inputs to STDOUT": both chunks; without it, at least a
  chunk that was not written should not be lost silently from the frame.
- Cause: `refinery/units/sinks/dump.py:242-246`: the filter logs the error and `continue`s, which
  skips the `yield chunk`; the chunk never reaches `process`.
- Suggested fix: yield the chunk and let `process` forward it (`self.stream` is `None` then, which
  needs its own branch there instead of the one for calls from Python code).
- Rustfinery: matches the reference.

## 9. `dumprel`: a path with `..` leaves the working directory

- Reproduction (the file lands below `temp/sinks/work`, one level above the working directory):

      mkdir -p temp/sinks/work/jail && cd temp/sinks/work/jail
      ../../../../oracle/.venv/Scripts/python.exe -I -c "from refinery.lib.loader import load_pipeline as L; b'escaped' | L('dumprel ../outside-the-jail.txt') | bytes"
      ls ..

- Output: `outside-the-jail.txt` exists in the parent directory.
- Expected: `PermissionError: the target path is not relative to ...`; the unit exists "to ensure
  that all dumped files are contained within the current directory".
- Cause: `refinery/units/sinks/dump.py:269-275`: `Path.absolute()` does not remove `..`, and
  `relative_to` compares the paths as they are written. The same holds for a symbolic link in the
  path.
- Suggested fix: compare `os.path.normpath` (or `Path.resolve()`) of the target with the working
  directory.
- Rustfinery: deviates; the path is normalized before the check and the file is refused
  (`State::open` in `src/units/sinks/dump.rs`).

## 10. `iemap`: the bar of the first chunk bypasses `colorama`

- Reproduction: `$P -I temp/sinks/probe.py 'emit a bb ccc [| iemap {index} ]' 2>&1 | cat -v`
  (standard error is a pipe).
- Output: the first bar contains the colour sequences (`[^[[37m^[[90m### 0 ####...`), the second
  and third do not (`[### 1 ####...`).
- Expected: the same treatment for every chunk: no sequences when the stream is not a terminal.
- Cause: `refinery/units/sinks/iemap.py:39-41` runs `from sys import stderr` before
  `colorama.init(...)`, which replaces `sys.stderr` by a wrapper. The first call writes to the
  stream it took hold of before; later calls get the wrapper. On a Windows console without
  support for the sequences, the first bar is garbage for the same reason.
- Suggested fix: call `colorama.init` first, or write to `sys.stderr` at the time of writing.
- Rustfinery: matches the reference (`src/units/sinks/iemap.rs`).

## 11. `jvstr`: the order of the strings changes from run to run

- Reproduction:
  `for seed in 1 2 3; do PYTHONHASHSEED=$seed $P conformance/tools/pyunit.py jvstr < src/units/formats/exe/testdata/unicode_strings.class | head -c 12 | xxd -p; done`
- Output: `e38390e382a4e3838ae383aa`, `e38390e382a4e3838ae383aa`, `d091d0b8d0bdd0b0d180d0bd`: the
  first string differs.
- Expected: the order of the constant pool.
- Cause: `refinery/lib/java.py:616-617` builds `self.strings` with a set comprehension although it
  is annotated as a list.
- Suggested fix: `list(dict.fromkeys(...))`.
- Rustfinery: deviates; the strings are emitted in the order of the constant pool, each once
  (`src/units/formats/exe/jvstr.rs`).

## 12. `jvdasm`: branch offsets are read as unsigned numbers

- Reproduction: `$U jvdasm '*loop*' < src/units/formats/exe/testdata/Sample.class | grep goto`
- Output: `0000002F: a7 ff f4       goto            65524` and `00000038: a7 ff cd       goto            65485`
  next to `00000017: a7 00 1b       goto            0x00000032`.
- Expected: `goto 0x00000023` and `goto 0x00000005`; a backward jump is the usual end of a loop.
- Cause: `refinery/lib/java.py:436-487`: `OPC_ARGMAP` reads the offsets of all `if*`, `goto` and
  `jsr` instructions with `H` and those of `goto_w` and `jsr_w` with `L`. The offsets of the switch
  tables are read with `L` as well (lines 532-539).
- Suggested fix: `h` and `l`.
- Rustfinery: matches the reference (`src/units/formats/exe/javalib.rs`).

## 13. `jvdasm`: a method handle constant is shown as the address of a Python object

- Reproduction: `$P -I temp/sinks/probe_handle.py`, twice. The script points the operand of one
  `ldc2_w` of the test class at a method handle of its constant pool.
- Output: `ldc2_w          <refinery.lib.java.JvMethodHandle object at 0x0000017F4B4BF390>`, with
  another address in the second run.
- Expected: a description of the handle, e.g. its kind and the method it refers to.
- Cause: `JvMethodHandle` and `JvDynamic` (`refinery/lib/java.py:143-156`) have no `__repr__`, and
  `_color` in `refinery/units/formats/java/jvdasm.py:140` falls back to `repr(arg)`.
- Suggested fix: a `__repr__` for both classes.
- Rustfinery: deviates; it prints `<refinery.lib.java.JvMethodHandle object>` without an address.

## 14. `jvdasm`: a class without a package is shown with a leading dot

- Reproduction: `$U jvdasm < src/units/formats/exe/testdata/Plain.class | grep ::`
- Output: `.Plain Plain::same(.Plain)` and `.Plain[] Plain::both(.Plain, java.lang.String, int[])`.
- Expected: `Plain Plain::same(Plain)`.
- Cause: `refinery/units/formats/java/jvdasm.py:40-42` joins the (empty) list of package names and
  always puts a dot behind it.
- Suggested fix: only add the dot when `ns` is not empty.
- Rustfinery: matches the reference (`src/units/formats/exe/jvdasm.rs`).

## 15. `ppjson -t` (every `JSONTableUnit`): a document without values fails with `max() iterable argument is empty`

- Reproduction: `printf '[[],{}]' | $U ppjson -t`
- Output: `failure in ppjson: exception of type ValueError; max() iterable argument is empty`
- Expected: no output, like for `[]`, or an empty table.
- Cause: `refinery/units/formats/__init__.py:655`: `max(len(key) for key, _ in table)` on an
  empty table. The check in line 647 only catches documents that are false themselves.
- Suggested fix: `max(..., default=0)`.
- Rustfinery: matches the reference; `ppjson` returns the same error (`src/units/sinks/ppjson.rs`).

## 16. `httprequest`: the query of a GET request is replaced by a question mark

- Reproduction:

      printf 'GET /a?b=c HTTP/1.1\r\nHost: h\r\n\r\n' | $P -I -c "
      import sys
      from refinery.units.formats.httprequest import httprequest
      for c in sys.stdin.buffer.read() | httprequest: print(bytes(c), dict(c.meta.current))"

- Output: `b'' {<MV.NAME: 'name'>: ?, <MV.METHOD: 'method'>: GET}`: one empty chunk with the name `?`.
- Expected: the chunk `c` with the name `b`.
- Cause: `refinery/units/formats/httprequest.py:73`: `path.partition(B'?')[1]` is the separator;
  the query is item 2.
- Suggested fix: `[2]`.
- Rustfinery: the unit belongs to another group. It shows in `pcap [| tcp | http ]`, which emits
  what `httprequest` produces (`src/units/formats/network/http.rs`).
