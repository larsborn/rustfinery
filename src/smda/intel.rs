//! `smda/intel/IntelDisassembler.py` with `FunctionCandidateManager.py`,
//! `FunctionCandidate.py`, `JumpTableAnalyzer.py`, `IndirectCallAnalyzer.py`, the candidate
//! `PriorityQueue` and the parts of `DisassemblyResult.py` that the analysis reads.
//!
//! Configuration: the defaults of `SmdaConfig` 1.14.3 (`PriorityQueue`, alignment detection,
//! symbols as candidates, register call resolution, high accuracy, no tail call resolution).

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;

use super::definitions::*;
use super::language::{self, View};
use super::loader;
use super::state::{Block, Ins, State};
use super::util::{find_all, index, int16, referenced_addr, slice, take, unpack_u32, unpack_u64};
use super::SmdaError;
use crate::disasm::{self, Arch};
use crate::pyre::{Flags, Regex};

type R<T> = Result<T, SmdaError>;

struct Candidate {
    addr: i128,
    bytes: Vec<u8>,
    bitness: u32,
    lang_spec: bool,
    call_ref_sources: Vec<i128>,
    finished: bool,
    is_symbol: bool,
    alignment: u32,
    is_stub: bool,
    is_exception_handler: bool,
}

impl Candidate {
    fn start_score(&self) -> i64 {
        for length in [5usize, 3, 1] {
            let sequence = &self.bytes[..self.bytes.len().min(length)];
            if let Some(score) = common_prologue(length, self.bitness, sequence) {
                return score;
            }
        }
        0
    }

    fn score(&self) -> i64 {
        let mut score = 0;
        if self.is_symbol {
            score += 10000;
        }
        if self.is_exception_handler {
            score += 5000;
        }
        if self.is_stub {
            score += 1000;
        }
        if self.lang_spec {
            score += 100;
        }
        score += self.start_score();
        let n = self.call_ref_sources.len() as i64;
        let refs = if n >= 10 { 10 + n / 10 } else { n };
        score += 10 * refs;
        if self.alignment != 0 {
            score += 1;
        }
        score
    }

    fn add_call_ref(&mut self, source: i128) {
        if !self.call_ref_sources.contains(&source) {
            self.call_ref_sources.push(source);
        }
    }
}

struct Regexes {
    jump_tables: Regex,
    stub_block: Regex,
    stub_item: Regex,
    plt_block: Regex,
    cet_block: Regex,
    cet_item: Regex,
    jt_cmp: Regex,
    jt_mov: Regex,
    jt_lea: Regex,
    jt_bonus: Regex,
    ic_reg_reg: Regex,
    ic_reg_val: Regex,
    ic_reg_dword: Regex,
    ic_reg_rip: Regex,
    ic_lea_mem: Regex,
}

impl Regexes {
    fn new() -> Regexes {
        let c = |p: &[u8]| Regex::new(p, Flags::NONE).expect("smda pattern");
        Regexes {
            jump_tables: c(br"(\x48|\x4c)\x8d.{5}(.\x63|\x77|.\x89..\x63)"),
            stub_block: c(br"(?P<block>(\xFF\x25[\S\s]{4}){2,})"),
            stub_item: c(br"\xFF\x25(?P<function>[\S\s]{4})"),
            plt_block: c(br"(?P<block>(\xFF\x25[\S\s]{4}\x68[\S\s]{4}\xE9[\S\s]{4}){2,})"),
            cet_block: c(br"(?P<block>(\xF3\x0F\x1E\xFA\xF2\xFF\x25[\S\s]{4}\x0F\x1F\x44\x00\x00){2,})"),
            cet_item: c(br"\xF3\x0F\x1E\xFA\xF2\xFF\x25(?P<function>[\S\s]{4})"),
            jt_cmp: c(br"[a-z0-9]{2,4}, (([0-9])|(0x[0-9a-f]+))"),
            jt_mov: c(br"[a-z0-9]{2,3}, dword ptr \[[^ ]+ \+ 0x[0-9a-f]+\]"),
            jt_lea: c(br"[a-z0-9]{2,3}, \[rip (\+|\-) 0x[0-9a-f]+\]"),
            jt_bonus: c(br"[a-z0-9]{2,3},.*0x[0-9a-f]+\]"),
            ic_reg_reg: c(br"(?P<reg1>[a-z]{3}), (?P<reg2>[a-z]{3})$"),
            ic_reg_val: c(br"(?P<reg>[a-z]{3}), (?P<val>0x[0-9a-f]{,8})$"),
            ic_reg_dword: c(br"(?P<reg>[a-z]{3}), dword ptr \[(?P<addr>0x[0-9a-f]{,8})\]$"),
            ic_reg_rip: c(br"(?P<reg>[a-z]{3}), qword ptr \[rip \+ (?P<addr>0x[0-9a-f]{,8})\]$"),
            ic_lea_mem: c(br"(?P<reg>[a-z]{3}), \[(?P<addr>0x[0-9a-f]{,8})\]$"),
        }
    }
}

fn rmatch<'r, 's>(re: &'r Regex, text: &'s str) -> Option<crate::pyre::Match<'r, 's>> {
    re.match_at(text.as_bytes(), 0, usize::MAX)
}

fn group(m: &crate::pyre::Match, name: &str) -> String {
    String::from_utf8_lossy(m.name(name).unwrap_or(b"")).into_owned()
}

fn value_error(text: &str) -> SmdaError {
    SmdaError::new("ValueError", format!("invalid literal for int() with base 16: {:?}", text))
}

/// The result of the analysis: the function starts in the order in which they were found,
/// with their blocks.
pub(crate) struct Analysis {
    pub binary: Vec<u8>,
    pub base_addr: i128,
    pub bitness: u32,
    pub functions: IndexMap<i128, Vec<Block>>,
}

pub(crate) struct Disassembler {
    binary: Vec<u8>,
    base_addr: i128,
    binary_size: i128,
    bitness: u32,
    code_areas: Vec<(i128, i128)>,
    // DisassemblyResult
    code_map: HashMap<i128, i128>,
    data_map: HashSet<i128>,
    functions: IndexMap<i128, Vec<Block>>,
    function_borders: HashMap<i128, (i128, i128)>,
    ins2fn: HashMap<i128, i128>,
    guess_is_go: bool,
    // label providers
    apis: HashSet<i128>,
    // FunctionCandidateManager
    candidates: IndexMap<i128, Candidate>,
    heap: Vec<i128>,
    candidate_offsets: HashSet<i128>,
    all_call_refs: HashMap<i128, i128>,
    symbol_addresses: Vec<i128>,
    identified_alignment: u32,
    function_gaps: Vec<(i128, i128, i128)>,
    gap_pointer: Option<i128>,
    previously_analyzed_gap: i128,
    // JumpTableAnalyzer
    table_offsets: HashSet<i128>,
    current_calling_addr: i128,
    re: Regexes,
}

impl Disassembler {
    fn mask(&self) -> i128 {
        if self.bitness == 64 {
            0xFFFF_FFFF_FFFF_FFFF
        } else {
            0xFFFF_FFFF
        }
    }

    fn arch(&self) -> Arch {
        if self.bitness == 64 {
            Arch::X64
        } else {
            Arch::X32
        }
    }

    fn disasm_lite(&self, code: &[u8], address: i128) -> Vec<disasm::Insn> {
        disasm::disasm(self.arch(), code, address as u64, 0).unwrap_or_default()
    }

    fn window(&self, addr: i128) -> &[u8] {
        let rel = addr - self.base_addr;
        slice(&self.binary, rel, rel + 15)
    }

    fn within(&self, addr: i128) -> bool {
        self.base_addr <= addr && addr < self.base_addr + self.binary_size
    }

    fn get_bytes(&self, addr: i128, n: i128) -> Option<&[u8]> {
        if self.within(addr) {
            Some(take(&self.binary, addr - self.base_addr, n))
        } else {
            None
        }
    }

    fn raw_bytes(&self, offset: i128, n: i128) -> &[u8] {
        take(&self.binary, offset, n)
    }

    fn deref_dword(&self, addr: i128) -> Option<i128> {
        let b = self.get_bytes(addr, 4)?;
        if b.len() < 4 {
            return None;
        }
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i128)
    }

    /// `struct.unpack("I", self.disassembly.getBytes(addr, 4))[0]`, raising where Python does.
    fn unpack_dword_at(&self, addr: i128) -> R<i128> {
        match self.get_bytes(addr, 4) {
            None => Err(SmdaError::new("TypeError", "a bytes-like object is required, not 'NoneType'")),
            Some(b) => Ok(unpack_u32(b)? as i128),
        }
    }

    // ----------------------------------------------------------------------------------------
    // candidates

    fn passes_code_filter(&self, addr: i128) -> bool {
        if self.code_areas.is_empty() {
            return true;
        }
        self.code_areas.iter().any(|a| a.0 <= addr && addr < a.1)
    }

    /// `ensureCandidate`
    fn ensure_candidate(&mut self, addr: i128) -> bool {
        if self.candidates.contains_key(&addr) {
            return false;
        }
        let rel = addr - self.base_addr;
        let bytes = take(&self.binary, rel, 5).to_vec();
        let alignment = if addr.rem_euclid(4) == 0 { 4 } else { 0 };
        self.candidates.insert(
            addr,
            Candidate {
                addr,
                bytes,
                bitness: self.bitness,
                lang_spec: false,
                call_ref_sources: Vec::new(),
                finished: false,
                is_symbol: false,
                alignment,
                is_stub: false,
                is_exception_handler: false,
            },
        );
        true
    }

    fn less(&self, a: i128, b: i128) -> bool {
        let ca = &self.candidates[&a];
        let cb = &self.candidates[&b];
        let (sa, sb) = (ca.score(), cb.score());
        if sa == sb {
            return ca.addr > cb.addr;
        }
        sa < sb
    }

    fn siftdown_max(&mut self, start: usize, mut pos: usize) {
        let item = self.heap[pos];
        while pos > start {
            let parent_pos = (pos - 1) >> 1;
            let parent = self.heap[parent_pos];
            if self.less(parent, item) {
                self.heap[pos] = parent;
                pos = parent_pos;
                continue;
            }
            break;
        }
        self.heap[pos] = item;
    }

    fn siftup_max(&mut self, mut pos: usize) {
        let end = self.heap.len();
        let start = pos;
        let item = self.heap[pos];
        let mut child = 2 * pos + 1;
        while child < end {
            let right = child + 1;
            if right < end && !self.less(self.heap[right], self.heap[child]) {
                child = right;
            }
            self.heap[pos] = self.heap[child];
            pos = child;
            child = 2 * pos + 1;
        }
        self.heap[pos] = item;
        self.siftdown_max(start, pos);
    }

    fn heapify(&mut self) {
        let n = self.heap.len();
        for i in (0..n / 2).rev() {
            self.siftup_max(i);
        }
    }

    fn queue_add(&mut self, addr: i128) {
        self.heap.push(addr);
        let last = self.heap.len() - 1;
        self.siftdown_max(0, last);
    }

    fn queue_next(&mut self) -> Option<i128> {
        let last = self.heap.pop()?;
        if self.heap.is_empty() {
            return Some(last);
        }
        let result = self.heap[0];
        self.heap[0] = last;
        self.siftup_max(0);
        Some(result)
    }

    fn set_initial_candidate(&mut self, _addr: i128) {
        // `is_initial_candidate` only influences the confidence, which smda does not use to
        // filter functions with the default threshold of 0.0.
    }

    fn abort(&mut self, addr: i128) {
        if let Some(c) = self.candidates.get_mut(&addr) {
            c.finished = true;
        }
    }

    fn finish(&mut self, addr: i128) {
        if let Some(c) = self.candidates.get_mut(&addr) {
            c.finished = true;
        }
    }

    fn add_candidate(&mut self, addr: i128, reference_source: Option<i128>) {
        if !self.passes_code_filter(addr) {
            return;
        }
        self.ensure_candidate(addr);
        if let Some(source) = reference_source {
            if source != 0 {
                self.candidates.get_mut(&addr).unwrap().add_call_ref(source);
            }
        }
        self.queue_add(addr);
        self.heapify();
    }

    fn add_reference_candidate(&mut self, addr: i128, source: i128) {
        if !self.passes_code_filter(addr) {
            return;
        }
        if self.ensure_candidate(addr) {
            self.all_call_refs.insert(source, addr);
        }
        self.candidates.get_mut(&addr).unwrap().add_call_ref(source);
    }

    fn add_prologue_candidate(&mut self, addr: i128) {
        if self.passes_code_filter(addr) {
            self.ensure_candidate(addr);
        }
    }

    fn update_candidates(&mut self, state: &State) {
        let conflicts = state.identify_call_conflicts(&self.all_call_refs);
        if !conflicts.is_empty() {
            for (candidate, sources) in conflicts {
                let c = self.candidates.get_mut(&candidate).unwrap();
                c.call_ref_sources.retain(|s| !sources.contains(s));
            }
            self.heapify();
        }
    }

    fn resolve_pointer_reference(&self, offset: usize) -> R<Option<i128>> {
        let block = self.raw_bytes(offset as i128 + 2, 4);
        let pointer = unpack_u32(block)? as i128;
        Ok(self.deref_dword(pointer))
    }

    fn locate_candidates(&mut self, language: &language::Language) -> R<()> {
        // symbols
        for addr in self.symbol_addresses.clone() {
            if self.passes_code_filter(addr) {
                self.ensure_candidate(addr);
                self.candidates.get_mut(&addr).unwrap().is_symbol = true;
            }
        }
        // references
        let n = self.binary.len();
        let base = self.base_addr;
        let mask = self.mask();
        for k in 0..n {
            if self.binary[k] != 0xE8 || !self.passes_code_filter(base + k as i128) {
                continue;
            }
            if n - k > 5 {
                let b = &self.binary[k + 1..k + 5];
                let rel = i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i128;
                if rel == 0 {
                    continue;
                }
                let dest = (base + rel + k as i128 + 5) & mask;
                if self.within(dest) {
                    self.add_reference_candidate(dest, base + k as i128);
                    self.set_initial_candidate(dest);
                }
            }
        }
        if self.bitness == 32 {
            for needle in [b"\xFF\x25", b"\xFF\x15"] {
                for k in find_all(&self.binary, needle) {
                    let Some(function_addr) = self.resolve_pointer_reference(k)? else { continue };
                    if !self.passes_code_filter(function_addr) {
                        continue;
                    }
                    if self.within(function_addr) {
                        self.add_reference_candidate(function_addr, base + k as i128);
                        self.set_initial_candidate(function_addr);
                    }
                }
            }
        }
        // prologues
        for prologue in DEFAULT_PROLOGUES {
            for k in find_all(&self.binary, prologue) {
                let addr = base + k as i128;
                if !self.passes_code_filter(addr) {
                    continue;
                }
                self.add_prologue_candidate(addr & mask);
                self.set_initial_candidate(addr & mask);
            }
        }
        // language specific
        for (addr, _) in &language.candidates {
            if self.passes_code_filter(*addr) {
                self.ensure_candidate(*addr);
                self.candidates.get_mut(addr).unwrap().lang_spec = true;
            }
        }
        // stub chains
        let binary = std::mem::take(&mut self.binary);
        let mut stubs: Vec<(i128, Vec<i128>)> = Vec::new();
        for (block_re, item_re, data) in [
            (&self.re.stub_block, &self.re.stub_item, 0..0),
            (&self.re.plt_block, &self.re.stub_item, 6..16),
            (&self.re.cet_block, &self.re.cet_item, 7..12),
        ] {
            for block in block_re.find_iter(&binary, 0, usize::MAX) {
                let (bs, be) = block.span(1).unwrap();
                for item in item_re.find_iter(&binary[bs..be], 0, usize::MAX) {
                    let stub = base + bs as i128 + item.start() as i128;
                    stubs.push((stub, data.clone().map(|d| stub + d).collect()));
                }
            }
        }
        self.binary = binary;
        for (stub, data) in stubs {
            if !self.passes_code_filter(stub) {
                continue;
            }
            self.add_prologue_candidate(stub & mask);
            self.set_initial_candidate(stub & mask);
            match self.candidates.get_mut(&stub) {
                Some(c) => c.is_stub = true,
                None => return Err(SmdaError::new("KeyError", format!("{}", stub))),
            }
            self.data_map.extend(data);
        }
        Ok(())
    }

    fn locate_exception_handler_candidates(&mut self, raw: &[u8]) {
        if self.bitness != 64 {
            return;
        }
        for (name, start, end) in loader::pe_sections(raw, self.base_addr) {
            if name != ".pdata" {
                continue;
            }
            let (rva_start, rva_end) = (start - self.base_addr, end - self.base_addr);
            let mut offset = rva_start;
            while offset < rva_end + 1 {
                let packed = slice(&self.binary, offset, offset + 4);
                let mut candidate = None;
                if packed.len() == 4 {
                    let rva = u32::from_le_bytes([packed[0], packed[1], packed[2], packed[3]]) as i128;
                    candidate = Some(rva);
                    let addr = self.base_addr + rva;
                    if self.passes_code_filter(addr) {
                        self.ensure_candidate(addr);
                        self.candidates.get_mut(&addr).unwrap().is_exception_handler = true;
                    }
                }
                if candidate.unwrap_or(0) == 0 {
                    break;
                }
                offset += 12;
            }
        }
    }

    fn identify_alignment(&self) -> u32 {
        let num = self.candidates.values().filter(|c| c.call_ref_sources.len() > 1).count();
        let num4 = self.candidates.values().filter(|c| c.call_ref_sources.len() > 1 && c.alignment >= 4).count();
        let mut alignment = 0;
        if num > 0 {
            let ratio4 = num4 as f64 / num as f64;
            if num > 20 && ratio4 > 0.95 {
                alignment = 4;
            }
        }
        alignment
    }

    // ----------------------------------------------------------------------------------------
    // gaps

    fn update_function_gaps(&mut self) {
        let mut gaps = Vec::new();
        let mut keys: Vec<i128> = self.code_map.keys().copied().collect();
        keys.sort();
        let min_code = keys.first().copied().unwrap_or(self.mask());
        let max_code = keys.last().copied().unwrap_or(0);
        for &(a0, a1) in &self.code_areas {
            if a0 < min_code && min_code < a1 && min_code != a0 {
                gaps.push((a0, min_code, min_code - a0));
            }
            if a0 < max_code && max_code < a1 && max_code != a1 {
                gaps.push((max_code, a1, a1 - max_code));
            }
        }
        let mut prev = 0i128;
        for ins in keys {
            if prev != 0 && ins - prev > 1 {
                gaps.push((prev + 1, ins, ins - prev));
            }
            prev = ins;
        }
        gaps.sort();
        self.function_gaps = gaps;
    }

    fn init_gap_search(&mut self) {
        if self.gap_pointer.is_none() {
            self.gap_pointer = Some(self.mask());
            self.update_function_gaps();
            if let Some(first) = self.function_gaps.first() {
                self.gap_pointer = Some(first.0);
            }
        }
    }

    fn get_next_gap(&self, dont_skip: bool) -> i128 {
        let gp = self.gap_pointer.unwrap();
        let mut next_gap = self.mask();
        for gap in &self.function_gaps {
            if gap.0 > gp {
                next_gap = gap.0;
                break;
            }
        }
        if dont_skip && self.code_map.contains_key(&gp) {
            let function = self.ins2fn[&gp];
            next_gap = next_gap.min(self.function_borders[&function].1);
        }
        next_gap
    }

    fn next_gap_candidate(&mut self, start: Option<i128>) -> R<Option<i128>> {
        if self.gap_pointer.is_none() {
            self.init_gap_search();
        }
        if let Some(s) = start {
            if s != 0 {
                self.gap_pointer = Some(s);
            }
        }
        loop {
            let gp = self.gap_pointer.unwrap();
            if self.base_addr + self.binary_size < gp {
                return Ok(None);
            }
            let gap_offset = gp - self.base_addr;
            if gap_offset >= self.binary_size {
                return Ok(None);
            }
            let Some(byte) = index(&self.binary, gap_offset) else {
                return Err(SmdaError::new("UnboundLocalError", "cannot access local variable 'byte'"));
            };
            if matches!(byte, 0x90 | 0xCC | 0x00) {
                self.gap_pointer = Some(gp + 1);
                continue;
            }
            let ins = self.disasm_lite(self.raw_bytes(gap_offset, 15), gap_offset);
            if let Some(first) = ins.first() {
                if first.mnemonic == "nop" {
                    self.gap_pointer = Some(gp + first.size as i128);
                    continue;
                }
            }
            let mut found = false;
            for length in (2..=MAX_GAP).rev() {
                if is_gap_sequence(self.raw_bytes(gap_offset, length as i128)) == Some(true)
                    && self.raw_bytes(gap_offset, length as i128).len() == length
                {
                    self.gap_pointer = Some(gp + length as i128);
                    found = true;
                    break;
                }
            }
            if found {
                continue;
            }
            if self.data_map.contains(&gp) {
                self.gap_pointer = Some(gp + 1);
                continue;
            }
            if self.code_map.contains_key(&gp) {
                self.gap_pointer = Some(self.get_next_gap(false));
                continue;
            }
            if self.previously_analyzed_gap == gp {
                self.gap_pointer = Some(self.get_next_gap(true));
            } else {
                self.previously_analyzed_gap = gp;
                if self.passes_code_filter(gp) {
                    self.ensure_candidate(gp);
                }
                return Ok(Some(gp));
            }
        }
    }

    fn is_alignment_sequence(&self, sequence: &[disasm::Insn]) -> bool {
        let mut result = false;
        let mut analyzed = 0usize;
        if let Some(first) = sequence.first() {
            let mut current = first.address as i128;
            for ins in sequence {
                if is_gap_sequence(&ins.bytes) == Some(true) {
                    analyzed += 1;
                    current += ins.bytes.len() as i128;
                    if current.rem_euclid(16) == 0 {
                        result = true;
                        break;
                    }
                } else {
                    break;
                }
            }
        }
        if sequence.len() > analyzed && matches!(sequence[analyzed].mnemonic.as_str(), "leave" | "ret" | "retn") {
            result = false;
        }
        result
    }

    // ----------------------------------------------------------------------------------------
    // instruction handlers

    fn handle_call_target(&self, state: &mut State, from: i128, to: i128) {
        if to != 0 && self.within(to) {
            state.add_code_ref(from, to, false);
        }
    }

    fn analyze_call(&self, ins: &disasm::Insn, state: &mut State) {
        let addr = ins.address as i128;
        let op = ins.op_str.as_str();
        let destination = referenced_addr(op);
        if op.starts_with("dword ptr [") {
            if op.starts_with("dword ptr [0x") {
                if let Some(deref) = self.deref_dword(destination) {
                    state.add_code_ref(addr, deref, false);
                    self.handle_call_target(state, addr, deref);
                }
            }
        } else if op.starts_with("qword ptr [rip") {
            let rip = addr + ins.size as i128;
            let destination = rip + referenced_addr(op);
            state.add_code_ref(addr, destination, false);
        } else if op.starts_with("0x") {
            self.handle_call_target(state, addr, destination);
        } else {
            let lower = op.to_lowercase();
            if REGS_32BIT.contains(&lower.as_str()) || REGS_64BIT.contains(&lower.as_str()) {
                state.call_register_ins.push(addr);
            }
        }
    }

    fn analyze_cond_jmp(&self, ins: &disasm::Insn, state: &mut State) -> R<()> {
        let addr = ins.address as i128;
        let op = ins.op_str.as_str();
        state.add_block_to_queue(addr + ins.size as i128);
        let destination = referenced_addr(op);
        if destination != 0 {
            let target = int16(op).ok_or_else(|| value_error(op))?;
            if self.functions.contains_key(&destination) {
                state.is_sanely_ending = true;
            } else if self.candidate_offsets.contains(&destination) {
            } else {
                state.add_block_to_queue(target);
            }
            state.add_code_ref(addr, target, true);
        }
        state.is_block_ending_instruction = true;
        Ok(())
    }

    fn analyze_loop(&self, ins: &disasm::Insn, state: &mut State) -> R<()> {
        let addr = ins.address as i128;
        let op = ins.op_str.as_str();
        if referenced_addr(op) != 0 {
            let target = int16(op).ok_or_else(|| value_error(op))?;
            state.add_code_ref(addr, target, true);
        }
        state.add_block_to_queue(addr + ins.size as i128);
        state.is_block_ending_instruction = true;
        Ok(())
    }

    fn analyze_jmp(&mut self, ins: &disasm::Insn, state: &mut State) -> R<()> {
        let addr = ins.address as i128;
        let op = ins.op_str.as_str();
        if op.contains(':') {
        } else if op.starts_with("dword ptr [0x") {
            let destination = referenced_addr(op);
            state.add_code_ref(addr, destination, true);
        } else if op.starts_with("qword ptr [rip") {
            let destination = addr + ins.size as i128 + referenced_addr(op);
            state.add_code_ref(addr, destination, true);
        } else if op.starts_with("0x") {
            let destination = referenced_addr(op);
            let target = int16(op).ok_or_else(|| value_error(op))?;
            if self.functions.contains_key(&destination) {
                state.is_sanely_ending = true;
            } else if self.candidate_offsets.contains(&destination) {
            } else if !state.is_first_instruction() {
                state.add_block_to_queue(target);
            }
            state.add_code_ref(addr, target, true);
        } else {
            for target in self.jump_targets(ins, state)? {
                if self.within(target) {
                    state.add_block_to_queue(target);
                    state.add_code_ref(addr, target, true);
                }
            }
        }
        state.is_next_instruction_reachable = false;
        state.is_block_ending_instruction = true;
        Ok(())
    }

    fn analyze_end(&self, state: &mut State) {
        state.is_sanely_ending = true;
        state.is_next_instruction_reachable = false;
        state.is_block_ending_instruction = true;
    }

    // ----------------------------------------------------------------------------------------
    // jump tables

    fn find_jump_tables(&self) -> HashSet<i128> {
        let mut out = HashSet::new();
        for m in self.re.jump_tables.find_iter(&self.binary, 0, usize::MAX) {
            let b = self.raw_bytes(m.start() as i128 + 3, 4);
            let rel = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i128;
            let table = self.base_addr + m.start() as i128 + rel + 7;
            if self.within(table) {
                out.insert(table);
            }
        }
        out
    }

    fn jump_table_size(&self, backtracked: &[Ins]) -> R<i128> {
        for ins in backtracked.iter().rev() {
            if ins.mnemonic.starts_with("ret") {
                break;
            }
            if ins.mnemonic == "cmp" && rmatch(&self.re.jt_cmp, &ins.op_str).is_some() {
                let last = ins.op_str.split(',').next_back().unwrap_or("").trim();
                return Ok(int16(last).ok_or_else(|| value_error(last))? + 1);
            }
        }
        Ok(0)
    }

    fn direct_handler(&self, op: &str, state: &mut State, backtracked: &[Ins]) -> Option<i128> {
        let register = op.to_lowercase();
        for ins in backtracked.iter().skip(1).rev() {
            if ins.mnemonic == "mov" && rmatch(&self.re.jt_mov, &ins.op_str).is_some() {
                let off = referenced_addr(&ins.op_str);
                state.add_data_ref(ins.addr, off, 4);
                return Some(off);
            } else if ins.mnemonic == "add" && ins.op_str.starts_with(&register) {
                let off = referenced_addr(&ins.op_str);
                state.add_data_ref(ins.addr, off, 4);
                return Some(off);
            }
        }
        None
    }

    fn x64_handler(&self, state: &mut State, backtracked: &[Ins], target: Option<&str>) -> Option<i128> {
        for ins in backtracked.iter().rev() {
            if ins.mnemonic == "lea" && rmatch(&self.re.jt_lea, &ins.op_str).is_some() {
                if let Some(t) = target {
                    if !ins.op_str.contains(t) {
                        continue;
                    }
                }
                let mut offset = referenced_addr(&ins.op_str);
                if !ins.op_str.contains('+') {
                    offset = -offset;
                }
                let off = ins.addr + ins.size + offset;
                state.add_data_ref(ins.addr, off, 4);
                return Some(off);
            }
        }
        None
    }

    fn bonus_offset(&self, backtracked: &[Ins]) -> i128 {
        for ins in backtracked.iter().rev().take(3) {
            if ins.mnemonic == "mov" && rmatch(&self.re.jt_bonus, &ins.op_str).is_some() {
                return referenced_addr(&ins.op_str);
            }
        }
        0
    }

    fn extract_direct(&self, size: i128, off: Option<i128>) -> Vec<i128> {
        let mut targets = std::collections::BTreeSet::new();
        if let Some(off) = off {
            if size != 0 && off != 0 && self.within(off) {
                for k in 0..size {
                    if let Some(b) = self.get_bytes(off + k * 4, 4) {
                        if let Ok(v) = unpack_u32(b) {
                            targets.insert(v as i128);
                        }
                    }
                }
            }
        }
        targets.into_iter().collect()
    }

    fn extract_relative(&self, size: i128, off: Option<i128>, alternative: Option<i128>, bonus: i128) -> Vec<i128> {
        let size = if size != 0 { size } else { 0xFF };
        let mut targets = std::collections::BTreeSet::new();
        let alternative = alternative.filter(|a| *a != 0);
        let jump_base = alternative.or(off);
        if let (Some(off), Some(jump_base)) = (off, jump_base) {
            if off != 0 && self.within(off) {
                for k in 0..size {
                    let rebased = off + bonus - self.base_addr;
                    let Ok(entry) = unpack_u32(self.raw_bytes(rebased + k * 4, 4)) else { continue };
                    let entry = entry as i128;
                    if k != 0 && self.table_offsets.contains(&(off + k * 4)) {
                        break;
                    }
                    if !self.within(jump_base + entry) {
                        break;
                    }
                    if entry != 0 {
                        targets.insert((jump_base + entry) & self.mask());
                    } else if alternative.is_none() {
                        break;
                    }
                }
            }
        }
        targets.into_iter().collect()
    }

    fn resolve_explicit_table(&self, addr: i128, state: &mut State, table: i128, size: i128) -> R<Vec<i128>> {
        let mut out = Vec::new();
        let entry_size = if self.bitness == 32 { 4 } else { 8 };
        if self.within(table) {
            for k in 0..size {
                let at = table + k * entry_size;
                let bytes = self
                    .get_bytes(at, entry_size)
                    .ok_or_else(|| SmdaError::new("TypeError", "a bytes-like object is required, not 'NoneType'"))?;
                let entry = if self.bitness == 32 { unpack_u32(bytes)? as i128 } else { unpack_u64(bytes)? as i128 };
                if !self.within(entry) {
                    break;
                }
                state.add_data_ref(addr, at, entry_size);
                out.push(entry);
            }
        }
        Ok(out)
    }

    fn jump_targets(&self, ins: &disasm::Insn, state: &mut State) -> R<Vec<i128>> {
        let addr = ins.address as i128;
        let op = ins.op_str.as_str();
        let backtracked = state.backtrack(addr, 50);
        let sequence = backtracked.iter().rev().take(3).map(|i| i.mnemonic.as_str()).collect::<Vec<_>>().join("-");
        let mut size = self.jump_table_size(&backtracked)?;
        let mut table = Vec::new();
        if op.starts_with("dword ptr [") || op.starts_with("qword ptr [") {
            let off = referenced_addr(op);
            table = self.resolve_explicit_table(addr, state, off, size)?;
        } else if sequence.starts_with("mov") {
            let off = self.direct_handler(op, state, &backtracked);
            table = self.extract_direct(size, off);
        } else if sequence.starts_with("add-movsxd") {
            size = self.jump_table_size(&backtracked)?;
            let off = self.x64_handler(state, &backtracked, None);
            let mut alternative = Some(0);
            if backtracked.last().map(|i| i.op_str.contains("rsi")).unwrap_or(false) {
                alternative = self.x64_handler(state, &backtracked, Some("rsi"));
            }
            table = self.extract_relative(size, off, alternative, 0);
        } else if sequence.starts_with("lea") || sequence.starts_with("add-add") || sequence.starts_with("add-shr") {
            size = self.jump_table_size(&backtracked)?;
            let off = self.x64_handler(state, &backtracked, None);
            table = self.extract_relative(size, off, None, 0);
        } else if sequence.starts_with("add-mov") {
            size = self.jump_table_size(&backtracked)?;
            let off = self.x64_handler(state, &backtracked, None);
            let bonus = self.bonus_offset(&backtracked);
            table = self.extract_relative(size, off, None, bonus);
        }
        Ok(table)
    }

    // ----------------------------------------------------------------------------------------
    // register calls

    fn get_dword(&self, addr: i128) -> R<Option<i128>> {
        if !self.within(addr) {
            return Ok(None);
        }
        Ok(Some(self.unpack_dword_at(addr)?))
    }

    fn search_block(state: &State, address: i128) -> Block {
        for block in state.cached_blocks() {
            if block.iter().any(|i| i.addr == address) {
                return block.clone();
            }
        }
        Vec::new()
    }

    fn resolve_register_calls(&mut self, state: &mut State) -> R<()> {
        state.ensure_blocks();
        let mut calls_per_block: HashMap<i128, usize> = HashMap::new();
        for calling_addr in state.call_register_ins.clone() {
            self.current_calling_addr = calling_addr;
            let start_block: Block =
                Self::search_block(state, calling_addr).into_iter().filter(|i| i.addr <= calling_addr).collect();
            let Some(first) = start_block.first() else { return Ok(()) };
            let count = calls_per_block.entry(first.addr).or_insert(0);
            *count += 1;
            if *count > 50 {
                break;
            }
            let register = start_block.last().unwrap().op_str.clone();
            let mut processed = Vec::new();
            self.process_block(state, start_block, HashMap::new(), register, &mut processed, 3)?;
        }
        Ok(())
    }

    fn process_block(
        &mut self,
        state: &State,
        block: Block,
        mut registers: HashMap<String, i128>,
        mut register: String,
        processed: &mut Vec<Block>,
        depth: i32,
    ) -> R<bool> {
        if block.is_empty() || processed.contains(&block) {
            return Ok(false);
        }
        processed.push(block.clone());
        let mut found = false;
        for ins in block.iter().rev() {
            let op = ins.op_str.as_str();
            if ins.mnemonic == "mov" {
                if let Some(m) = rmatch(&self.re.ic_reg_reg, op) {
                    if group(&m, "reg1") == register {
                        register = group(&m, "reg2");
                    }
                }
                if let Some(m) = rmatch(&self.re.ic_reg_val, op) {
                    let val = group(&m, "val");
                    let value = int16(&val).ok_or_else(|| value_error(&val))?;
                    let reg = group(&m, "reg");
                    registers.insert(reg.clone(), value);
                    if reg == register {
                        found = true;
                    }
                }
                if let Some(m) = rmatch(&self.re.ic_reg_dword, op) {
                    let text = group(&m, "addr");
                    let addr = int16(&text).ok_or_else(|| value_error(&text))?;
                    let reg = group(&m, "reg");
                    if self.apis.contains(&addr) {
                        registers.insert(reg.clone(), addr);
                        if reg == register {
                            found = true;
                        }
                    } else if let Some(dword) = self.get_dword(addr)? {
                        if dword != 0 {
                            registers.insert(reg.clone(), dword);
                            if reg == register {
                                found = true;
                            }
                        }
                    }
                }
                if let Some(m) = rmatch(&self.re.ic_reg_rip, op) {
                    let rip = ins.addr + ins.size;
                    let text = group(&m, "addr");
                    let value = int16(&text).ok_or_else(|| value_error(&text))?;
                    if let Some(dword) = self.get_dword(rip + value)? {
                        if dword != 0 {
                            let reg = group(&m, "reg");
                            registers.insert(reg.clone(), rip + dword);
                            if reg == register {
                                found = true;
                            }
                        }
                    }
                }
            } else if ins.mnemonic == "lea" {
                for re in [&self.re.ic_reg_dword, &self.re.ic_lea_mem] {
                    if let Some(m) = rmatch(re, op) {
                        let text = group(&m, "addr");
                        let value = int16(&text).ok_or_else(|| value_error(&text))?;
                        if let Some(dword) = self.get_dword(value)? {
                            if dword != 0 {
                                let reg = group(&m, "reg");
                                registers.insert(reg.clone(), dword);
                                if reg == register {
                                    found = true;
                                }
                            }
                        }
                    }
                }
            }
            if found {
                if let Some(&candidate) = registers.get(&register) {
                    if candidate != 0 {
                        if self.apis.contains(&candidate) {
                        } else if self.within(candidate) {
                            let source = self.current_calling_addr;
                            self.add_candidate(candidate, Some(source));
                        }
                    }
                }
                return Ok(true);
            }
        }
        if depth >= 0 {
            let start = block[0].addr;
            let seen: HashSet<i128> = processed.iter().flat_map(|b| b.iter().map(|i| i.addr)).collect();
            let refs_in: Vec<i128> =
                state.code_refs.iter().filter(|(fr, to)| *to == start && !seen.contains(fr)).map(|(fr, _)| fr).collect();
            let blocks: Vec<Block> = refs_in.iter().map(|i| Self::search_block(state, *i)).collect();
            for b in blocks {
                if self.process_block(state, b, registers.clone(), register.clone(), processed, depth - 1)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    // ----------------------------------------------------------------------------------------
    // function analysis

    fn finalize(&mut self, state: &mut State, as_gap: bool) -> bool {
        if as_gap && !state.is_sanely_ending {
            if state.instructions.len() == 1 && state.instructions[0].mnemonic == "jmp" {
                let a = state.instructions[0].addr;
                if self.within(a) && self.binary[(a - self.base_addr) as usize] == 0xEB {
                    return false;
                }
            } else if state.num_blocks_analyzed == 1
                && matches!(state.instructions.last().map(|i| i.mnemonic.as_str()), Some("jmp") | Some("call"))
            {
            } else {
                return false;
            }
        }
        if state.num_blocks_analyzed > 0 {
            let fn_min = state.instructions.iter().map(|i| i.addr).min().unwrap();
            let fn_max = state.instructions.iter().map(|i| i.addr + i.size).max().unwrap();
            self.function_borders.insert(state.start_addr, (fn_min, fn_max));
            for ins in &state.instructions {
                for k in 0..ins.size {
                    self.code_map.insert(ins.addr + k, ins.addr);
                    self.ins2fn.insert(ins.addr + k, state.start_addr);
                }
            }
            self.data_map.extend(state.data_bytes.iter().copied());
            let blocks = state.get_blocks();
            self.functions.insert(state.start_addr, blocks);
        }
        true
    }

    fn analyze_function(&mut self, start_addr: i128, as_gap: bool) -> R<Option<State>> {
        let mut state = State::new(start_addr);
        if self.code_map.contains_key(&start_addr) {
            self.abort(start_addr);
            return Ok(None);
        }
        while state.has_unprocessed_blocks() {
            state.choose_next_block();
            let block_start = state.block_start;
            let mut cache = self.disasm_lite(self.window(block_start), block_start);
            let mut cache_pos: i128 = 0;
            let mut previous: Option<(i128, String, String)> = None;
            loop {
                let mut broke = false;
                for ins in &cache {
                    let addr = ins.address as i128;
                    let size = ins.size as i128;
                    let op_str = ins.op_str.trim().to_string();
                    let rel = addr - self.base_addr;
                    let bytes = take(&self.binary, rel, size).to_vec();
                    cache_pos += size;
                    state.is_next_instruction_reachable = true;
                    if bytes == b"\x00\x00" {
                        state.suspicious_ins_count += 1;
                        if state.suspicious_ins_count > 1 {
                            self.abort(start_addr);
                            return Ok(Some(state));
                        }
                    }
                    let noprefix = ins.mnemonic.split(' ').next_back().unwrap_or("").to_string();
                    let prev_addr = previous.as_ref().map(|p| p.0).filter(|a| *a != 0);
                    if CALL_INS.contains(&noprefix.as_str()) {
                        self.analyze_call(ins, &mut state);
                    } else if JMP_INS.contains(&noprefix.as_str()) {
                        self.analyze_jmp(ins, &mut state)?;
                    } else if LOOP_INS.contains(&noprefix.as_str()) {
                        self.analyze_loop(ins, &mut state)?;
                    } else if CJMP_INS.contains(&noprefix.as_str()) {
                        self.analyze_cond_jmp(ins, &mut state)?;
                    } else if noprefix.starts_with('j') {
                    } else if RET_INS.contains(&noprefix.as_str()) {
                        self.analyze_end(&mut state);
                        if let (Some(_), Some(p)) = (prev_addr, previous.as_ref()) {
                            if p.1 == "push" {
                                let destination = referenced_addr(&p.2);
                                if self.within(destination) {
                                    state.add_block_to_queue(destination);
                                    state.add_code_ref(addr, destination, true);
                                }
                            }
                        }
                    } else if noprefix == "int3" || noprefix == "hlt" {
                        self.analyze_end(&mut state);
                    } else if let (Some(pa), true, Some(true)) =
                        (prev_addr, addr != start_addr, previous.as_ref().map(|p| p.1 == "call"))
                    {
                        let sequence = self.disasm_lite(self.window(addr), addr);
                        let alignment = self.is_alignment_sequence(&sequence);
                        if (!self.guess_is_go && alignment) || self.candidates.contains_key(&addr) {
                            if !state.instruction_start_bytes.iter().any(|a| *a > addr) {
                                state.remove_code_ref(pa, addr);
                                state.is_block_ending_instruction = true;
                                state.end_block();
                                state.is_sanely_ending = true;
                                if alignment {
                                    let next_aligned = pa + (16 - pa.rem_euclid(16));
                                    if self.passes_code_filter(next_aligned) {
                                        self.ensure_candidate(next_aligned);
                                        self.queue_add(next_aligned);
                                        self.heapify();
                                    }
                                }
                                broke = true;
                                break;
                            }
                        }
                    }
                    previous = Some((addr, noprefix, op_str.clone()));
                    if !self.code_map.contains_key(&addr) && !self.data_map.contains(&addr) && !state.is_processed(addr)
                    {
                        state.add_instruction(Ins { addr, size, mnemonic: ins.mnemonic.clone(), op_str, bytes });
                    } else if self.code_map.contains_key(&addr) {
                        state.is_block_ending_instruction = true;
                        state.colliding_addresses.insert(addr);
                    } else {
                        state.is_block_ending_instruction = true;
                    }
                    if state.is_block_ending_instruction {
                        state.end_block();
                        broke = true;
                        break;
                    }
                }
                if broke {
                    break;
                }
                let next = block_start + cache_pos;
                cache = self.disasm_lite(self.window(next), next);
                if cache.is_empty() {
                    break;
                }
            }
        }
        let result = self.finalize(&mut state, as_gap);
        if result {
            self.resolve_register_calls(&mut state)?;
        }
        self.finish(start_addr);
        self.update_candidates(&state);
        Ok(Some(state))
    }

    // ----------------------------------------------------------------------------------------

    /// `IntelDisassembler.analyzeBuffer`, for the binary info that `disassembleUnmappedBuffer`
    /// builds.
    pub(crate) fn analyze(raw: &[u8], loaded: loader::Loaded, oep: Option<i128>) -> R<Analysis> {
        let loader::Loaded { binary, base_addr, bitness, code_areas } = loaded;
        let binary_size = binary.len() as i128;
        let apis = loader::api_addresses(raw, base_addr);
        let mut symbols: Vec<i128> = loader::elf_symbol_addresses(raw);
        symbols.extend(language::go_symbols(&binary).into_keys());
        let bitness = if bitness == 32 || bitness == 64 { bitness } else { language::determine_bitness(&binary) };
        let mut seen = HashSet::new();
        let mut symbol_addresses: Vec<i128> = symbols.into_iter().filter(|a| seen.insert(*a)).collect();
        if let Some(oep) = oep {
            symbol_addresses.push(base_addr + oep);
        }
        let mut d = Disassembler {
            binary,
            base_addr,
            binary_size,
            bitness,
            code_areas,
            code_map: HashMap::new(),
            data_map: HashSet::new(),
            functions: IndexMap::new(),
            function_borders: HashMap::new(),
            ins2fn: HashMap::new(),
            guess_is_go: false,
            apis,
            candidates: IndexMap::new(),
            heap: Vec::new(),
            candidate_offsets: HashSet::new(),
            all_call_refs: HashMap::new(),
            symbol_addresses,
            identified_alignment: 0,
            function_gaps: Vec::new(),
            gap_pointer: None,
            previously_analyzed_gap: 0,
            table_offsets: HashSet::new(),
            current_calling_addr: 0,
            re: Regexes::new(),
        };
        d.table_offsets = d.find_jump_tables();
        // FunctionCandidateManager.init
        let language = {
            let view = View { binary: &d.binary, base_addr: d.base_addr, code_areas: &d.code_areas };
            language::analyze(&view)?
        };
        d.guess_is_go = language.guess_is_go;
        d.locate_candidates(&language)?;
        d.locate_exception_handler_candidates(raw);
        d.identified_alignment = d.identify_alignment();
        d.candidate_offsets = d.candidates.keys().copied().collect();
        d.heap = d.candidates.keys().copied().collect();
        d.heapify();
        // first pass: candidates
        while let Some(addr) = d.queue_next() {
            let c = &d.candidates[&addr];
            if c.finished || c.score() == 0 {
                continue;
            }
            if d.identified_alignment != 0 && c.alignment < d.identified_alignment {
                continue;
            }
            d.analyze_function(addr, false)?;
        }
        // second pass: gaps
        let mut gap = d.next_gap_candidate(None)?;
        while let Some(candidate) = gap {
            d.analyze_function(candidate, true)?;
            if !d.functions.contains_key(&candidate) {
                d.abort(candidate);
            }
            let next_gap = d.get_next_gap(true);
            gap = d.next_gap_candidate(Some(next_gap))?;
        }
        // packaging: the TF/IDF score of a function without blocks fails on an empty `max()`
        for addr in d.candidates.keys() {
            if let Some(blocks) = d.functions.get(addr) {
                if blocks.is_empty() {
                    return Err(SmdaError::new("ValueError", "max() iterable argument is empty"));
                }
            }
        }
        Ok(Analysis { binary: d.binary, base_addr: d.base_addr, bitness: d.bitness, functions: d.functions })
    }
}
