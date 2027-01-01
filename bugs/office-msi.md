# Defects in the reference found while porting xtmsi and refinery.lib.cab

All reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. The inputs are in
`temp/office/doc/corpus/msi2/` (written by `temp/office/doc/mkmsi2.py`); each of them is also a
vector in `conformance/vectors/extra/xtmsi.jsonl`.

## 1. A database with an empty string pool fails with `max() iterable argument is empty`

What happens: an MSI whose `_StringPool` holds only the header (code page and the unknown field)
and whose `_Columns` and `_Tables` are empty cannot be opened at all; none of its streams are
extracted.

    $ $PY xtmsi -l < temp/office/doc/corpus/msi2/pool_only_header.msi
    failure in xtmsi: exception of type ValueError; max() iterable argument is empty

What should happen: the streams of the database and an empty `MsiTables.json` are listed.

Where: `refinery/units/formats/msi.py:536`,
`w2 = len(str(max(max(strings.computed_ref_count), max(strings.provided_ref_count))))`; the
width is computed only for a debug message, but before the loop and for every input.

Suggested fix: `max(..., default=0)` for both lists, or compute the width inside the loop.

Rust: matches the reference (fails), `src/units/formats/office/xtmsi.rs`, marked with a comment.

## 2. A table without the expected number of columns stops the whole extraction

What happens: the unit indexes the raw row of three tables by position without checking its
length: `MsiFileHash` (`row[2]` to `row[5]`), `CustomAction` (`row[1]`) and, when a custom action
of type 0x33 is formatted, `Property` (`row[1]`), `File` (`row[2]`), `Component` (`row[2]`). A
database that defines one of these tables with fewer columns fails with an `IndexError`, and none
of its streams or files are extracted.

    $ $PY xtmsi -l < temp/office/doc/corpus/msi2/filehash_short.msi
    failure in xtmsi: exception of type IndexError; list index out of range
    $ $PY xtmsi -l < temp/office/doc/corpus/msi2/ca_one_column.msi
    failure in xtmsi: exception of type IndexError; list index out of range
    $ $PY xtmsi -l < temp/office/doc/corpus/msi2/ca_property_one_column.msi
    failure in xtmsi: exception of type IndexError; list index out of range

What should happen: the table is shown without the derived column (`Hash`, `Comment`), and the
formatting treats missing values as undefined.

Where: `refinery/units/formats/msi.py:472` (`entry['Hash'] = struct.pack(... row[2] ...)`),
`:480` (`code = row[1] & 0x3F`), `:164-166` (`_formatting_tables`).

Suggested fix: check `len(row)` before the access, or look the columns up by name in `entry`.

Rust: matches the reference (fails).

## 3. A cell that is an integer where the unit expects a string stops the whole extraction

What happens: a column may have an integer type in a database that does not follow the schema of
Windows Installer. When such a value is used as a string, the unit fails with an
`AttributeError` (or a `TypeError` when it is joined into a formatted string): the `Value` of a
property that anchors a directory (`value.replace`), a `DefaultDir` (`default_dir.partition`), a
`FileName` (`dst_name.partition`), a property value inserted by `[name]` into a formatted target.

    $ $PY xtmsi -l < temp/office/doc/corpus/msi2/int_property_values.msi
    failure in xtmsi: exception of type AttributeError; 'int' object has no attribute 'replace'
    $ $PY xtmsi -l < temp/office/doc/corpus/msi2/cab_int_filename.msi
    failure in xtmsi: exception of type AttributeError; 'int' object has no attribute 'partition'

What should happen: the value is converted with `str` first.

Where: `refinery/units/formats/msi.py:223` (`_property_segments`), `:206`
(`_default_dir_target`), `:578` (file names), `_format` / `_formatted_name`.

Rust: matches the reference (fails); the cells are kept as integer or string (`Val`) for this.

## 4. A string reference of zero in `_Columns` or `_Tables` raises `AssertionError`

What happens: `MSIStringData.ref` asserts `index > 0`, so a null string reference in a system
table (and an index beyond the pool, `IndexError`) stops the extraction.

    $ $PY xtmsi -l < temp/office/doc/corpus/msi2/columns_zero_id.msi
    failure in xtmsi: exception of type AssertionError
    $ $PY xtmsi -l < temp/office/doc/corpus/msi2/tables_zero_id.msi
    failure in xtmsi: exception of type AssertionError

What should happen: the reference is skipped with a warning (an assertion is also removed by
`python -O`, after which index 0 silently returns the last string of the pool).

Where: `refinery/units/formats/msi.py:336` (`assert index > 0`) and `:340`.

Rust: matches the reference (fails).

## 5. The warnings about table names come in an order that depends on string hashing

What happens: `for name in table_names_known - table_names_given` and the converse iterate over
set differences, whose order depends on the hash seed of the process (`PYTHONHASHSEED`), so two
runs on the same input can log the warnings in different orders.

    $ PYTHONHASHSEED=1 $PY xtmsi -l < temp/office/doc/corpus/msi2/tables_unknown.msi
    $ PYTHONHASHSEED=2 $PY xtmsi -l < temp/office/doc/corpus/msi2/tables_unknown.msi

(visible with two or more unknown names).

Where: `refinery/units/formats/msi.py:437-440`.

Suggested fix: iterate over the names in the order of `tables` and of the `_Tables` stream.

Rust: logs in the order of `_Columns` and of `_Tables`.
