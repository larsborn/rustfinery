"""
Differential vectors for the port of smda (`src/smda`, test `tests/smda.rs`), computed by smda
1.14.3 in the oracle environment:

- `smda_functions_*.jsonl`: one line per input file of `smda_corpus.py` (synthetic files,
  a few odd inputs, and small real executables from the Go test data and from Windows) with what `Disassembler(cfg).disassembleUnmappedBuffer(data)` returns for the
  configuration of `vmemref`: `{"name", "input": "h:..", "error": bool, "base", "size",
  "bitness", "functions": [[offset, [[block, [[address, hexbytes, mnemonic, operands, refs],
  ...]], ...]], ...]}`. The functions are listed in the order of `xcfg`, the blocks by
  address; `refs` is the list of `getDataRefs()` or `null` if it raises.
- `smda_pyset.jsonl`: random sequences of insertions and removals of integer pairs and the
  iteration order of the resulting `set` (`{"ops": [[+1|-1, a, b], ...], "order": [[a, b],
  ...]}`), for the model of CPython's set.
- `smda_detail.jsonl`: x86 instructions and the immediate and memory operands of capstone's
  detail (`{"mode": 32|64, "code": hex, "address": int, "ops": [[mem, value, rip], ...]}` per
  instruction, for the last instruction capstone decodes from `code`).

usage: smda_vectors.py [count]
"""
from __future__ import annotations

import json
import random
import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from smda_corpus import bug_inputs, build_elf, build_pe, corpus, program, real_inputs  # noqa: E402

from refinery.lib.shared.smda import smda  # noqa: E402
from refinery.lib.tools import NoLogging  # noqa: E402

ROOT = Path(__file__).parent.parent / 'core'


def disassemble(data: bytes):
    cfg = smda.Disassembler.SmdaConfig()
    cfg.CALCULATE_SCC = False
    cfg.CALCULATE_HASHING = False
    cfg.CALCULATE_NESTING = False
    cfg.TIMEOUT = 600
    dsm = smda.Disassembler.Disassembler(cfg)
    with NoLogging():
        return dsm.disassembleUnmappedBuffer(data)


def dump(name: str, data: bytes) -> dict:
    record = {'name': name, 'input': 'h:' + data.hex()}
    try:
        graph = disassemble(data)
    except Exception as error:
        record['error'] = True
        record['message'] = F'{type(error).__name__}: {error}'[:200]
        return record
    if graph.status == 'error' or graph.xcfg is None:
        record['error'] = True
        record['message'] = (graph.message or '').strip().splitlines()[-1][:200]
        return record
    record['error'] = False
    record['base'] = graph.base_addr
    record['size'] = graph.binary_size
    record['bitness'] = graph.bitness
    functions = []
    for offset, function in graph.xcfg.items():
        blocks = []
        for block_offset, block in sorted(function.blocks.items()):
            instructions = []
            for ins in block:
                try:
                    with NoLogging():
                        refs = [int(r) for r in ins.getDataRefs()]
                except Exception:
                    refs = None
                instructions.append([ins.offset, ins.bytes, ins.mnemonic, ins.operands, refs])
            blocks.append([block_offset, instructions])
        functions.append([offset, blocks])
    record['functions'] = functions
    return record


def odd_inputs():
    """Inputs for error paths and unusual layouts."""
    p = program(1000, 32, 4, {'switch', 'regcall'})
    pe = build_pe(p)
    yield 'pe32_truncated_headers', pe[:0x150]
    yield 'pe32_truncated_text', pe[:0x500]
    yield 'pe32_no_sections', pe[:0x40] + pe[0x40:0x46] + b'\0\0' + pe[0x48:0x200]
    yield 'mz_only', b'MZ' + b'\0' * 100
    yield 'mz_tiny', b'MZ'
    p = program(1001, 64, 5, {'switch', 'imports', 'exports'})
    pe = build_pe(p, pdata=False)
    yield 'pe64_nopdata', pe
    yield 'pe64_base', build_pe(program(1001, 64, 5, {'switch'}), reloc_base=0x180000000)
    p = program(1002, 32, 3, set())
    yield 'elf32_zero_section_align', build_elf(p, zero_align='section')
    p = program(1002, 32, 3, set())
    yield 'elf32_zero_segment_align', build_elf(p, zero_align='segment')
    p = program(1003, 64, 6, {'switch', 'regcall', 'tailcall'})
    elf = build_elf(p)
    yield 'elf64_truncated', elf[:len(elf) // 2]
    yield 'elf_header_only', elf[:64]
    # a PE whose machine is unknown: bitness from the heuristic
    p = program(1004, 32, 6, {'regcall'})
    pe = bytearray(build_pe(p))
    pe[0x44:0x46] = b'\x4c\x01'[::-1]
    yield 'pe_unknown_machine', bytes(pe)
    pe[0x44:0x46] = b'\0\0'
    yield 'pe_zero_machine', bytes(pe)
    # many functions with several callers for the alignment heuristic
    yield 'pe32_many', build_pe(program(1005, 32, 40, {'regcall', 'switch', 'imports'}))
    yield 'pe64_many', build_pe(program(1006, 64, 40, {'regcall', 'switch', 'imports', 'exports'}))
    yield 'elf32_many', build_elf(program(1007, 32, 40, {'regcall', 'switch', 'junk'}))
    yield 'elf64_many', build_elf(program(1008, 64, 40, {'regcall', 'switch', 'junk', 'tailcall'}))
    yield from bug_inputs()


def pyset_vectors(count: int):
    rng = random.Random(7)
    out = []
    for k in range(count):
        s = set()
        ops = []
        pool = [(rng.randint(0, 1 << rng.choice([8, 16, 32, 48])), rng.randint(0, 1 << 33)) for _ in range(rng.randint(1, 60))]
        for _ in range(rng.randint(1, 300)):
            a, b = rng.choice(pool)
            if rng.random() < 0.75:
                s.update([(a, b)])
                ops.append([1, a, b])
            elif (a, b) in s:
                s.remove((a, b))
                ops.append([-1, a, b])
        out.append({'ops': ops, 'order': [list(x) for x in s]})
    return out


def detail_vectors(count: int):
    from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM
    rng = random.Random(11)
    samples = [
        '68 00 10 40 00', 'b8 44 33 22 11', 'a1 00 20 40 00', 'c7 05 00 30 40 00 05 00 00 00', 'ff 15 00 20 40 00',
        '8b 04 85 00 20 40 00', 'ff 24 85 10 10 40 00', 'e8 00 00 00 00', 'c2 08 00', '6a 05', '83 c0 05',
        '48 8d 05 10 00 00 00', '48 8b 05 f0 ff ff ff', 'c7 05 00 01 00 00 05 00 00 00', '48 b8 88 77 66 55 44 33 22 11',
        'a4', 'a5', 'f3 a4', 'ac', 'aa', 'ae', 'a6', 'e4 10', 'cd 80', 'ea 00 00 00 00 10 00', '9a 00 00 00 00 10 00',
        'c8 10 00 01', '0f 1f 44 00 00', '66 0f 1f 84 00 00 00 00 00', 'd9 3c 24', '9b d9 3c 24', 'f2 ff 25 00 01 00 00',
        'ff 25 00 20 40 00', '8d 04 24', '8d 44 24 04', '8d 80 00 10 00 00', '0f b6 05 00 20 40 00', '64 a1 30 00 00 00',
        '65 48 8b 04 25 60 00 00 00', 'a0 00 10 40 00 00 00 00 00', 'c6 44 24 10 41', '80 3d 00 20 40 00 00',
    ]
    out = []
    for mode in (32, 64):
        cs = Cs(CS_ARCH_X86, CS_MODE_64 if mode == 64 else CS_MODE_32)
        cs.detail = True
        codes = [bytes.fromhex(s) for s in samples]
        for _ in range(count):
            n = rng.randint(1, 15)
            codes.append(bytes(rng.randint(0, 255) for _ in range(n)))
        for code in codes:
            address = rng.choice([0, 0x401000, 0x140001000, rng.randint(0, 1 << 40)])
            insns = list(cs.disasm(code, address))
            record = {'mode': mode, 'code': code.hex(), 'address': address}
            if insns:
                last = insns[-1]
                ops = []
                for op in last.operands:
                    if op.type == X86_OP_IMM:
                        ops.append([False, op.imm, False])
                    elif op.type == X86_OP_MEM:
                        ops.append([True, op.mem.disp, last.reg_name(op.mem.base) == 'rip'])
                record['ops'] = ops
                record['n'] = len(insns)
            else:
                record['ops'] = None
            out.append(record)
    return out


def write(path: Path, records):
    with open(path, 'w', encoding='utf8', newline='\n') as stream:
        for record in records:
            stream.write(json.dumps(record, sort_keys=True))
            stream.write('\n')
    print(F'{path.name}: {path.stat().st_size} bytes')


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    records = [dump(name, data) for name, data in corpus(count)]
    records.extend(dump(name, data) for name, data in odd_inputs())
    half = len(records) // 2
    write(ROOT / 'smda_functions_1.jsonl', records[:half])
    write(ROOT / 'smda_functions_2.jsonl', records[half:])
    real = [dump(name, data) for name, data in real_inputs()]
    write(ROOT / 'smda_functions_3.jsonl', real)
    records.extend(real)
    write(ROOT / 'smda_pyset.jsonl', pyset_vectors(300))
    write(ROOT / 'smda_detail.jsonl', detail_vectors(12000))
    errors = sum(1 for r in records if r['error'])
    print(F'{len(records)} inputs, {errors} errors')


if __name__ == '__main__':
    main()
