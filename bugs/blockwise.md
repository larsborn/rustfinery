# Defects in the reference implementation: group `blockwise`

All reproductions use the oracle interpreter from `the repository root`:

    P=oracle/.venv/Scripts/python.exe
    printf 'ABCDEFGHIJ' | $P -I conformance/tools/pyunit.py <unit> <args>

Line numbers refer to the checkout in `refinery`.

## 1. `alu`: an exception in an expression makes the unit return garbage instead of failing

- Reproduction: `printf 'ABCDEFGHIJ' | $P -I conformance/tools/pyunit.py alu -P0 'B//(K-3)' | xxd`
- Output: two warnings (`unable to inline this operation: integer division or modulo by zero`,
  `falling back all the way to failsafe method`) and then `41 21 16 11 0d 0b 0a 09 08 07`.
- Expected: the unit fails with the `ZeroDivisionError` that block 3 raises (`K-3 == 0`).
- Cause: `ArithmeticUnit.process` (`refinery/units/blockwise/__init__.py:445-457`) catches any
  exception of the inlined loop and runs the failsafe loop over the data again, with the *same*
  argument iterators. For `alu` these are the index counter and the state `S` in `context`, which
  have already advanced: the second pass starts at block 0 with `K = 4`, so every block is computed
  with the wrong index (and the wrong state, if there is one). The error is not raised again
  because `K` never returns to 3.
- Suggested fix: in the `except Exception` branch, only fall back when the failure happened before
  the first block was produced (i.e. when `iterspread` itself failed to inline), or rebuild the
  arguments (and, for `alu`, the state) before the failsafe pass; otherwise re-raise.
- Rustfinery: returns the error (`src/units/blockwise/alu.rs`).

## 2. `xor`: additional arguments are silently ignored for block sizes other than 1, 2, 4, 8

- Reproduction:
  `printf 'ABCDEFGHIJ' | $P -I conformance/tools/pyunit.py xor -B3 1 2 | xxd` gives
  `40 42 43 45 45 46 46 48 49 4b` (the same as `xor -B3 1`), while
  `printf 'ABCDEFGHIJ' | $P -I conformance/tools/pyunit.py xor -B4 1 2` fails with
  `TypeError; xor.operate() takes 2 positional arguments but 3 were given`.
- Expected: the same outcome for every block size (an error; a binary operation has one argument).
- Cause: `xor._fastblock_fallback` (`refinery/units/blockwise/xor.py:20-27`) only reads
  `self.args.argument[0]`. It runs whenever numpy has no dtype for the block size, and also for
  every block size when numpy is not installed, so the behaviour additionally depends on whether
  numpy is available.
- Suggested fix: raise in `_fastblock_fallback` if `len(self.args.argument) != 1`, or better, check
  the number of arguments in `BinaryOperation.__init__` (`__init__.py:470-473`).
- Rustfinery: always an error (`src/units/blockwise/arith.rs`).

## 3. `pack`: for bases above ten, the pattern accepts one letter too many

- Reproduction: `echo '12 1g 5' | $P -I conformance/tools/pyunit.py pack 16`
- Output: `failure in pack: exception of type ValueError; invalid literal for int() with base 16: b'1g'`
- Expected: `12 01 05`; `g` is not a hexadecimal digit and should separate numbers like any other
  letter does.
- Cause: `refinery/units/blockwise/pack.py:152` builds the character class with
  `B'[-+]?[0-9a-%c]{1,20}' % (0x57 + base)`. `0x57 + 10` is `a`, the digit with value 10, so the
  last valid digit of base `b` is `0x56 + b`; the pattern is off by one. For base 36 the class
  ends at `{`.
- Suggested fix: `% (0x56 + base)`.
- Rustfinery: matches the reference (a literal that contains the extra letter is an error); see
  the comment in `src/units/blockwise/pack.rs`.

## 4. `map`: the default value cannot be used with single-byte blocks

- Reproduction: `printf 'ABCDEFGHIJ' | $P -I conformance/tools/pyunit.py map ABC XYZ Q`
- Output: `failure in map: exception of type TypeError; 'itertools.cycle' object cannot be interpreted as an integer`
- Expected: `XYZQQQQQQQ` (what `map -B2` does for two-byte blocks, per the documentation of the
  `default` argument).
- Cause: `refinery/units/blockwise/map.py:65-67`: `d = iter(cycle(default))` and then
  `mapping.get(c, d)` puts the iterator itself into the translation table instead of `next(d)`.
  (A table of 256 entries could also not represent a default *sequence* that is consumed per
  input block, as the non-bytestream path does.)
- Suggested fix: when a default is given, do not build a table; use the generic
  `BlockTransformation.process` path also for block size 1, or build the table with `next(d)` only
  if `len(default) == 1`.
- Rustfinery: matches the reference (an error), see `src/units/blockwise/map.rs`.

## 5. `shl`, `shr`, `rotl`, `rotr`: the shift count is reduced with the block mask

- Reproduction:
  `printf 'ABCDEFGHIJ' | $P -I conformance/tools/pyunit.py shl 256` prints
  `warning in shl: reduced argument to 0x00; original value was 0x100` and returns the input
  unchanged (`ABCDEFGHIJ`), while `shl 8` returns ten zero bytes.
  `printf 'ABCDEFGHIJ' | $P -I conformance/tools/pyunit.py rotl -B3 16777217 | xxd` gives
  `82 84 86 88 8a 8c 8e 90 92 94` (a rotation by 1), while `16777217 % 24 == 17` and
  `rotl -B3 17` gives `84 86 82 8a 8c 88 90 92 8e 00`.
- Expected: a shift by 256 bits clears a one-byte block; a rotation count is reduced modulo the
  number of bits in a block.
- Cause: `ArithmeticUnit._mask_argument` (`refinery/units/blockwise/__init__.py:193-219`, and the
  same reduction in `_fastblock`, lines 350-355) reduces *every* argument with `fmask`. That is
  right for an operand of `add`/`sub`/`xor`, but a shift count is not a block value: `n & fmask`
  is a different shift whenever `n >= 2**bits`, and it is only congruent to `n` modulo the bit
  count if the bit count is a power of two.
- Suggested fix: let the shift and rotation units opt out of the reduction (for instance through
  `_argument_parse_hook` returning `masked=True` after reducing the count themselves: modulo
  `fbits` for rotations, `min(count, fbits)` for shifts).
- Rustfinery: matches the reference (`src/units/blockwise/base.rs`, `Raw::operand`).

## 6. `add`, `sub`, `xor`: a negative argument without a block size takes the slow path with a warning

- Reproduction: `printf 'ABCDEFGHIJ' | $P -I conformance/tools/pyunit.py add e:-1`
- Output: `warning in add: falling back to default method after fast block failed with error:
  Python integer -1 out of bounds for uint8`, then the correct result `@ABCDEFGHI`.
- Expected: no warning; `add -B1 e:-1` is silent because the argument is reduced there.
- Cause: `BinaryOperationWithAutoBlockAdjustment._argument_parse_hook`
  (`refinery/units/blockwise/__init__.py:488-502`) reports the argument as already masked
  (`masked := isinstance(it, int)`) but only reduces it in the `else` branch, i.e. when a block
  size was given. Without one, the unreduced negative number reaches numpy.
- Suggested fix: reduce the argument with `self.fmask` after the block size was chosen, in both
  branches.
- Rustfinery: not affected (same result, no warning).

## 7. `alu`: the seed expression is given one variable named `IAMNVRLX`

- Source: `refinery/units/blockwise/alu.py:193`:
  `PythonExpression(seed, 'IAMNVRLX', constants=context, mask=fmask)`; the other expressions use
  `*'IBEASMNVRLX'` (line 136). Without the star, the permitted variable is the single name
  `IAMNVRLX`.
- Effect: none on results, because the permitted names are extended by the keys of `context`
  (`N`, `I`, `U`, `R`, `L`, `X`, `M` and the meta variables), and `A` and `V` have no value before
  the first block anyway; but `alu B -s A` fails with `ParserVariableMissing` ("the following
  variable names are unknown") instead of a `NameError`, and the intent is obscured.
- Reproduction: `printf 'ABCDEFGHIJ' | $P -I conformance/tools/pyunit.py alu B -s A`
- Suggested fix: `PythonExpression(seed, *'IMNRLXU', constants=context, mask=fmask)`.
- Rustfinery: an unknown name in the seed is an error as well.

## 8. `map`: a single integer as index never returns and consumes all memory

- Reproduction: `printf 'ABCDEFGHIJ' | timeout 10 $P -I conformance/tools/pyunit.py map 0x41 0x42`
  (exit code 124 from `timeout`; without it, the process grows until memory is exhausted). The
  same happens for a list with one element, e.g. `map e:[65] e:[66]`, because `numseq` turns it
  into a single integer.
- Expected: `A` is replaced by `B` (or an error that the index is not a sequence).
- Cause: `refinery/units/blockwise/map.py:59`, `len(set(index))`. A numeric argument arrives as
  `refinery.lib.types.RepeatedInteger` (`refinery/lib/types.py:461`), which iterates forever, so
  `set(index)` never finishes.
- Suggested fix: in `map._process`, turn an `int` into a one-element list first
  (`if isinstance(index, int): index = [int(index)]`, same for `image`).
- Rustfinery: an error (`src/units/blockwise/map.rs`).

## 9. `shl`: large shift counts fail with `MemoryError`, depending on block size and data

- Reproduction: `printf 'ABCDEFGHIJK' | $P -I conformance/tools/pyunit.py shl -B8 e:-4`
- Output: `warning in shl: reduced argument to 0xFFFFFFFFFFFFFFFC; original value was 0x-4`,
  `falling back to default method after fast block failed with error: MemoryError`, and finally
  `failure in shl: exception of type MemoryError`. With eight input bytes (`ABCDEFGH`, no
  incomplete block) the same command returns eight zero bytes, and `shl -B3 e:-4` returns zeros
  after computing integers of two megabytes per block.
- Expected: zero bytes in all cases; a shift by at least the block width clears the block.
- Cause: `shl.operate` (`refinery/units/blockwise/shl.py:12`) computes `a << b` with unbounded
  Python integers before the result is reduced. Numpy does the shift natively, but the incomplete
  last block and all block sizes other than 1, 2, 4, 8 go through `operate`
  (`refinery/units/blockwise/__init__.py:381` and `:446`). The huge count comes from defect 5: a
  negative argument is reduced to `2**bits - n`.
- Suggested fix: `return a << b if b < bits else 0` (as a method with access to `self.fbits`),
  and the same guard in `alu` is not needed because its expressions are reduced per operation.
- Rustfinery: returns zero blocks (`ShlOp` in `src/units/blockwise/arith.rs`).
