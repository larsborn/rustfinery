# Defects in the reference found while porting the VBA p-code disassembler and decompiler

All reproductions build synthetic module streams with `temp/office/pcode/pcbuild.py` and run
`refinery.lib.ole.pcode._pcode_dump` and `refinery.lib.ole.decompiler.PCodeParser` on them:

    oracle/.venv/Scripts/python.exe -I temp/office/pcode/bug_repro.py <case>

The Rust port (`src/ole/pcode`, `src/ole/decompiler`) matches the reference in every case below,
because none of them is a crash of the unit: the decompiler catches the exceptions per line and
prints their messages into the output, which the port reproduces.

## 1. `Private Type` / `Private Enum` is rendered as `Type DimScope(keywords=['Private'])`

What happens: the disassembler gives the `Type` opcode a `DimScope` operand for the scope bits of
its op type (`Global`, `Public`, `Private`, `Static`), followed by the record. `_op_type` takes the
first operand as the record and prints the repr of the `DimScope`:

    $ ... bug_repro.py enum
    Enum DimScope(keywords=['Private'])
    End Enum

What should happen: `Private Enum Colors` (the record names the scope already:
`(Private) Colors`).

Where: `refinery/lib/ole/pcode.py:1494` (`'Type'` in the `Dim` branch) and
`refinery/lib/ole/decompiler.py:1735` (`rec = args[0]`).

Suggested fix: in `_op_type`, use the first `RecordInfo` operand (or the last operand) as the
record, or do not add a `DimScope` for `Type`.

Rust: matches the reference.

## 2. `Event` declarations never decompile

What happens: `EventDecl` has one operand (the function), but `_op_eventdecl` reads `args[1]`
and always raises `IndexError`:

    $ ... bug_repro.py event
    ' a generic exception occured at line 0: tuple index out of range
    '	# EventDecl FuncInfo(scope='', ..., name='Changed', ...)

What should happen: `Event Changed()` (rendered like a procedure declaration).

Where: `refinery/lib/ole/decompiler.py:902-906` (written for the text format of pcodedmp, where
the arguments were whitespace-separated words).

Suggested fix: render the `FuncInfo` with `_render_func` and replace the kind by `Event`.

Rust: matches the reference.

## 3. `ArgsMemSetWith` uses `!` instead of `.`

What happens: `Set .Item(1) = Nothing` inside a `With` block comes out as a dictionary access:

    $ ... bug_repro.py memsetwith
    Set !Item(1) = Nothing

Where: `refinery/lib/ole/decompiler.py:612-616` (`_op_argsmemsetwith` is a copy of
`_op_argsdictsetwith`).

Suggested fix: `F'Set .{var}({...}) = {...}'`.

Rust: matches the reference.

## 4. Negative octal literals print as `&Oo5&`

What happens: `LitOI4` with a negative value uses `oct(v)[2:]`, which strips `-0` from `-0o5`:

    $ ... bug_repro.py oi4
    x = &Oo5&

What should happen: VBA writes negative octal literals as two's complement, `&O37777777773`.

Where: `refinery/lib/ole/decompiler.py:1378-1384`.

Suggested fix: format `v & 0xFFFFFFFF` (or do not sign-convert at all).

Rust: matches the reference.

## 5. An infinite or NaN float literal fails the line

What happens: `_op_litr4` and `_op_litr8` evaluate `value == int(value)` first; `int()` raises
`OverflowError` / `ValueError` for infinity and NaN:

    $ ... bug_repro.py r8inf
    ' a generic exception occured at line 0: cannot convert float infinity to integer

What should happen: the line is decompiled with some notation for the value.

Where: `refinery/lib/ole/decompiler.py:1413` and `:1423`; the `isinf`/`isnan` checks come after
`int(value)`.

Suggested fix: test `math.isfinite(value)` before `int(value)`.

Rust: matches the reference.

## 6. An infinite or NaN `Single`/`Double` default value ends the disassembly of the module

What happens: `_format_default_value` raises `OverflowError` for an optional argument whose
default is an infinite float (same order of tests as in 5). The exception leaves
`_pcode_dump`, which logs it and drops the rest of the module, including the line of the
procedure definition:

    $ ... bug_repro.py r4default
    p-code disassembly error: cannot convert float infinity to integer
    y = x

Where: `refinery/lib/ole/pcode.py:1179` and `:1183`.

Suggested fix: as in 5.

Rust: matches the reference (the fault ends the disassembly).

## 7. Identifier codes just below the identifier table pick names from its end

What happens: in VBA7, `_get_id` subtracts 4 (and 3 more for 64-bit) from the index of a
project identifier. Codes `0x200` to `0x20E` give a negative index, which Python accepts and
counts from the end of the list, so the name of an unrelated identifier is shown:

    $ ... bug_repro.py negid
    first = id_0200

(`0x202` becomes index -3 of `['first', 'second', 'last']`.)

What should happen: `id_0202`, like `id_0200` for index -4.

Where: `refinery/lib/ole/pcode.py:784-791`.

Suggested fix: raise `IndexError` for a negative index.

Rust: matches the reference (`get_id` in `src/ole/pcode/context.rs`).

## 8. `LdLHS` and `DimImplicit` report argument errors instead of their messages

What happens: `LdLHS` has a name operand, but `_op_ldlhs` takes none, so the line reports
`VBADecompiler._op_ldlhs() takes 1 positional argument but 2 were given` instead of
`not implemented: LdLHS`. `DimImplicit` with scope bits gets a `DimScope` operand, and
`_op_dimimplicit` takes none either.

Where: `refinery/lib/ole/decompiler.py:464`, `:800`.

Rust: matches the reference.
