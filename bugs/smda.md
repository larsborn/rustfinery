# Defects found while porting `vmemref` and the parts of smda it uses

smda 1.14.3 in the oracle environment (`oracle/.venv/Lib/site-packages/smda`), refinery in
`refinery`. Reproductions use the oracle interpreter from `the repository root`:
`PY="oracle/.venv/Scripts/python.exe -I conformance/tools/pyunit.py"`. The inputs marked
`bug_*` are built by `bug_inputs()` in `conformance/tools/smda_corpus.py`; to write them:

    oracle/.venv/Scripts/python.exe -I -c "import sys; sys.path.insert(0, 'conformance/tools'); from smda_corpus import bug_inputs; [open(F'temp/smda/bugs/{n}', 'wb').write(d) for n, d in bug_inputs()]"

All of them are also smda core vectors (`conformance/core/smda_functions_2.jsonl`) and vmemref
vectors. Unless noted, the Rust port matches the reference (an error where Python raises).

## 1. `vmemref` fails with an `AttributeError` whenever smda's analysis fails

What happens: smda catches every exception of the analysis and returns an error report whose
`xcfg` is `None`; `vmemref` then fails on `graph.xcfg.items()` / `graph.getFunctions()`.

    $ $PY vmemref -t 16 < temp/smda/bugs/bug_ff25_at_end
    failure in vmemref: exception of type AttributeError; 'NoneType' object has no attribute 'items'

What should happen: a message that the disassembly failed (with smda's `graph.message`).

Where: `refinery/units/formats/exe/vmemref.py:154` and `:160`; smda
`Disassembler.disassembleUnmappedBuffer` (`smda/Disassembler.py:101`).

Suggested fix: `if graph.status == 'error': raise ValueError(graph.message)` after line 134.

Rust: errors as well (`src/units/formats/exe/vmemref.rs`), with smda's exception as message.

## 2. smda aborts on `FF 25` / `FF 15` in the last five bytes of a 32-bit image

What happens: `locateReferenceCandidates` resolves every `FF 25` and `FF 15` in the image with
`resolvePointerReference`, which unpacks 4 bytes after the pattern without a length check:
`struct.error: unpack requires a buffer of 4 bytes`, the analysis fails, and `vmemref` fails
as in 1. Input `bug_ff25_at_end`: an ordinary PE32 whose last section ends in `FF 25`.

Where: `smda/intel/FunctionCandidateManager.py:364-365`.

Suggested fix: return `None` if `len(addr_block) < 4`.

## 3. smda aborts on a jump table that is valid up to the end of the image

What happens: `_resolveExplicitTable` reads entries with
`struct.unpack("I", self.disassembly.getBytes(...))` without a guard; once the table leaves the
image `getBytes` returns `None` and the analysis fails with `TypeError`. Input
`bug_table_at_end`: `cmp eax, 0x7f; ja; jmp dword ptr [eax*4 + end-16]` with four valid entries at
the end of the image.

Where: `smda/intel/JumpTableAnalyzer.py:153-156`.

Suggested fix: stop when `getBytes` returns `None` or fewer than `entry_size` bytes.

## 4. smda aborts on a register call whose value is read from the last bytes of the image

What happens: `IndirectCallAnalyzer.getDword` unpacks `getBytes(addr, 4)` unguarded;
`mov eax, dword ptr [end-3]; call eax` fails with `struct.error`. Input `bug_getdword_at_end`.

Where: `smda/intel/IndirectCallAnalyzer.py:26`.

Suggested fix: return `None` if fewer than 4 bytes are available.

## 5. ELF files with a zero alignment crash the loader

What happens: `ElfFileLoader.getCodeAreas` computes `section_size % section.alignment` for every
executable section and `segment_size % segment.alignment` for every segment it considers, and
an alignment of 0 (legal, and common for `PT_GNU_STACK`) raises `ZeroDivisionError` outside of
smda's exception handler.

    $ $PY vmemref < temp/smda/bugs/bug_zero_section_align
    failure in vmemref: exception of type ZeroDivisionError; integer modulo by zero

Where: `smda/utility/ElfFileLoader.py:206` and `:215`.

Suggested fix: only align when `alignment > 1`.

## 6. ELF segments are tested for the section flag `SHF_EXECINSTR`

What happens: `getCodeAreas` tests `segment.flags.value & lief.ELF.Section.FLAGS.EXECINSTR.value`
(4), which for segments is `PF_R`. Every readable segment (data included) becomes a code area,
so the code filter for function candidates admits data. Visible in every ELF vector: functions
found in `.rodata`/`.data` pages are possible.

Where: `smda/utility/ElfFileLoader.py:211-212`.

Suggested fix: test `lief.ELF.Segment.FLAGS.X` (1).

Rust: matches (`src/smda/loader.rs`, `elf_code_areas`).

## 7. The ELF entry point is added to the image base

What happens: `BinaryInfo.getOep` returns `header.entrypoint` for ELF files, an absolute address,
and `IntelDisassembler.analyzeBuffer` adds `base_addr + oep` as a symbol candidate; for a
non-PIE ELF (`base 0x8048000`, entry `0x8048080`) the candidate is `0x10090080`, which the code
filter then drops. The real entry point is only found through the ELF symbol provider.

Where: `smda/common/BinaryInfo.py:43-44`, `smda/intel/IntelDisassembler.py:446-447`.

Rust: matches.

## 8. Mach-O files other than x86-64 crash the loader

What happens: `MachoFileLoader.getBitness` refers to `lief.MachO.Header.CPU_TYPES`, which does
not exist in LIEF 0.17 (and `Header` in the next branch is not imported):

    $ python -c "import base64,sys; sys.stdout.buffer.write(base64.b64decode(open(r'C:\Program Files\Go\src\debug\macho\testdata\gcc-386-darwin-exec.base64','rb').read()))" | $PY vmemref
    failure in vmemref: exception of type AttributeError; type object 'lief._lief.MachO.Header' has no attribute 'CPU_TYPES'

Where: `smda/utility/MachoFileLoader.py:130-134`.

Suggested fix: `lief.MachO.Header.CPU_TYPE.X86` and `lief.MachO.Header.CPU_TYPE.ARM64`.

## 9. The LIEF lookup of the Go label provider can never succeed

`GoSymbolProvider.update` compares with `lief.EXE_FORMATS`, which LIEF 0.17 removed; the
`AttributeError` is swallowed and only the byte signature scan remains (it also parses the
mapped image, where section offsets would be wrong anyway).
Where: `smda/common/labelprovider/GoLabelProvider.py:25-35`. Rust: ports only the scan.

## 10. Dead comparisons in the language heuristics

`LanguageAnalyzer` compares `str` objects with the `bytes` strings of the binary
(`"MSVBVM60.DLL" in self.getStrings()`, `"mscoree.dll"`, `"Borland\\locales"`) and
`getRawBytes(...) == "\xDB\x4D\x00\x79"`; all are always false, so Visual Basic is never
recognized and the .NET score is at most 0.8.
Where: `smda/intel/LanguageAnalyzer.py:47-48, 53, 60, 66`. Rust: matches (the terms are omitted).

## 11. A 16-byte alignment can never be detected

`FunctionCandidate.__init__` checks `addr % 4 == 0` before `addr % 16 == 0`, so `alignment` is
never 16 and `_identifyAlignment` never returns 16.
Where: `smda/intel/FunctionCandidate.py:19-22`. Rust: matches.

## 12. Negative RIP-relative displacements of calls and jumps are read as positive

`_analyzeCallInstruction` and `_analyzeJmpInstruction` compute `rip + getReferencedAddr(op_str)`
for `qword ptr [rip - 0x10]`, i.e. `rip + 0x10`.
Where: `smda/intel/IntelDisassembler.py:167, 253`. Rust: matches.

## 13. `lea reg, [addr]` is treated as a memory load when resolving register calls

`IndirectCallAnalyzer.processBlock` dereferences the address of a `lea` (which loads the address
itself), so `lea eax, [func]; call eax` resolves to the first dword of the function.
Where: `smda/intel/IndirectCallAnalyzer.py:84-100`. Rust: matches.

## 14. Register call resolution depends on the iteration order of a set

`processBlock` walks the predecessors of a block in the order of the set
`FunctionAnalysisState.code_refs` and stops at the first one that resolves the register; with
several predecessors the candidate that is added depends on CPython's set layout. Not a crash,
but implementation-defined behaviour. Rust: reproduces CPython 3.13's set order
(`src/smda/pyset.rs`, checked by `tests/smda.rs`).
Where: `smda/intel/IndirectCallAnalyzer.py:133-140`.

## 15. `vmemref -b` mixes two address spaces

What happens: with a custom base, `Executable` works with the rebased addresses, but smda always
uses the image base from the headers: the function addresses given on the command line are
matched against image-base addresses, and the data references that smda reports (image base)
are looked up in the rebased executable. Nothing (or unrelated data) is returned.

    $ $PY vmemref -t 16 < temp/smda/bugs/plain32.exe | wc -c          ->  169
    $ $PY vmemref -t 16 -b 0x10000000 < temp/smda/bugs/plain32.exe | wc -c   ->  0

(`plain32.exe` is any synthetic PE32, e.g. `build_pe(program(3001, 32, 4, {'switch'}))`.)

Where: `refinery/units/formats/exe/vmemref.py:118, 159, 174`.

Suggested fix: translate with `exe.rebase_img_to_usr` / `rebase_usr_to_img` between smda and
the executable.

Rust: matches.

## 16. `vmemref ADDR` on an executable without functions

`min(graph.xcfg.items(), ...)` raises `ValueError: min() iterable argument is empty` when smda
finds no function and an address is given (e.g. `b'MZ' + 100 zero bytes`, or an ELF object file).
Where: `refinery/units/formats/exe/vmemref.py:159`. Rust: matches (error).

## 17. Cross-run state in `MnemonicTfIdf`

`MnemonicTfIdf.idf` is a class attribute that every instance updates, so after a 64-bit
analysis the 32-bit table keeps the 64-bit-only mnemonics; the TF/IDF confidence of a function
depends on what was analyzed before in the same process. Without effect on `vmemref` (the
confidence threshold is 0). Where: `smda/intel/MnemonicTfIdf.py:11, 24-25`. Rust: not ported.
