# Defects in the reference found while porting `xtone` (and the parts of pyOneNote it uses)

Reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. The files are written by
`temp/office/one/onecorpus.py` (into `temp/office/one/corpus/one`); `bug_cycle.one` by the snippet
in entry 1. pyOneNote is a third-party package (`pyOneNote/FileNode.py`, `OneDocument.py` in the
oracle venv); entries 1, 4, 5, 6 and 7 are defects of that package that `xtone` inherits.

## 1. A cycle in the fragments of a file node list makes `xtone` hang forever

What happens: `FileNodeList.__init__` follows `nextFragment` references until one is nil, with no
check for fragments it has already read. A fragment whose `nextFragment` points at itself (or any
cycle) makes the unit loop forever while the list of fragments grows.

    oracle/.venv/Scripts/python.exe -I -c "
    import sys, struct; sys.path.insert(0,'temp/office/one'); from onegen import *
    d=bytearray(build(standard([('268ad1c2-aafb-4d3b-91f8-74977fee1cc7', b'x', '.txt')])))
    stp,cb=struct.unpack_from('<QI',d,172); struct.pack_into('<QI',d,stp+cb-20,stp,cb)
    open('temp/office/one/bug_cycle.one','wb').write(d)"
    timeout 20 $PY xtone < temp/office/one/bug_cycle.one; echo $?     ->  124 (killed)

What should happen: an error (or the files read so far).

Where: `pyOneNote/FileNode.py:21-28`.

Suggested fix: remember the `(stp, cb)` of every fragment and stop (or raise) on a repeat; in
refinery, run pyOneNote with a guard or replace it.

Rust: deviates; fails with "the fragments of a file node list form a cycle"
(`src/ole/onenote.rs`, `node_list`). No conformance vector (the oracle does not terminate).

## 2. A file that is only declared aborts the whole extraction with `TypeError`

What happens: `get_files` creates an entry `{'extension': '', 'content': '', ...}` for every
GUID it sees. A file that has an `ObjectDeclarationFileData3RefCountFND` but no file data store
object keeps the *string* `''` as content; `xtone` yields `UnpackResult(path, '')`, and turning it
into a chunk raises, which ends the unit even for files that were fine.

    $PY xtone < temp/office/one/corpus/one/fd3_only.one
    failure in xtone: exception of type TypeError; string argument without an encoding

What should happen: such entries are skipped (or extracted as empty chunks).

Where: `refinery/units/formats/office/xtone.py:23-29` (and `pyOneNote/OneDocument.py:56,65`).

Suggested fix: `if not isinstance(chunk, (bytes, bytearray, memoryview)): continue`.

Rust: matches the reference (fails with a `TypeError` when such an item is extracted; `-l` lists
it), `src/units/formats/office/xtone.rs`.

## 3. The extension fallback of `xtone` is dead code

What happens: `xtone` derives an extension from the content with `FileMagicInfo` when the entry
has no `extension` key, but pyOneNote always sets the key (to `''` when the file was not
declared). Embedded files without a declaration are extracted with no extension at all.

    $PY xtone -l < temp/office/one/corpus/one/store_only.one
    268ad1c2-aafb-4d3b-91f8-74977fee1cc7          (a PNG; expected ...cc7.png)

Where: `refinery/units/formats/office/xtone.py:25-28`.

Suggested fix: `extension = file.get('extension') or F'.{FileMagicInfo(chunk).extension}'`.

Rust: matches the reference.

## 4. A missing global identification entry aborts the extraction with `KeyError`

What happens: `get_files` computes `str(node.data.oid)` for the identity of every declared file,
which looks the compact ID up in the global identification table of the revision that was current
when the node was read. If the table has no such entry, `KeyError` ends the unit, although `xtone`
never uses the identity. The table is keyed by `ExtendedGUID` objects that have no `__eq__`, so
two revision manifests with the same ID still have separate tables.

    $PY xtone < temp/office/one/corpus/one/nogid.one
    failure in xtone: exception of type KeyError; ExtendedGUID:(guid:aaaaaaaa-..., n:1)

Where: `pyOneNote/OneDocument.py:68`, `pyOneNote/FileNode.py:472-475`.

Suggested fix: compute the identity lazily or catch `KeyError`.

Rust: matches the reference (`src/ole/onenote.rs`, `get_files`).

## 5. Nodes of types that pyOneNote does not parse are not skipped

What happens: `FileNode.__init__` reads the data of the node types it knows; for all others it
reads nothing and does not use the `size` field of the header, so the next node is read from the
middle of the unknown node's data. Four zero bytes in the body of an unknown node read as a node
with ID 0 and end the fragment early (files in later nodes are silently lost); other bodies make
the parser fail.

    $PY xtone -l < temp/office/one/corpus/one/unknown_before_empty.one   ->  268ad1c2-aafb-4d3b-91f8-74977fee1cc7
    $PY xtone -l < temp/office/one/corpus/one/unknown_before.one         ->  (no output)

(the same section, except that the unknown node `0x02D` in front of the file data store list has
a body of four zero bytes in the second file)

Where: `pyOneNote/FileNode.py:176-177` (`else: p = 1`).

Suggested fix: seek to `node start + size` after every node.

Rust: matches the reference.

## 6. A property of type 0x11 (property set) raises `TypeError`

What happens: `PropertySet.__init__` handles the type `0x11` with `PropertySet(file)`, which lacks
four required arguments.

    $PY xtone < temp/office/one/corpus/one/props_nested.one
    failure in xtone: exception of type TypeError; PropertySet.__init__() missing 4 required positional arguments: ...

Where: `pyOneNote/FileNode.py:642-643`.

Suggested fix: `PropertySet(file, OIDs, OSIDs, ContextIDs, document)`.

Rust: matches the reference (fails).

## 7. A file node list that contains itself recurses until Python gives up

What happens: child lists are parsed recursively without a check for lists already being read; a
list that references itself fails with `RecursionError` after about 330 levels.

    $PY xtone < temp/office/one/corpus/one/self_child.one
    failure in xtone: exception of type RecursionError; maximum recursion depth exceeded

Where: `pyOneNote/FileNode.py:180-181`.

Suggested fix: track the references of the lists on the current path.

Rust: matches in effect (fails at a nesting depth of 300, `MAX_DEPTH` in `src/ole/onenote.rs`).
