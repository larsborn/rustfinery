//! `smda/intel/FunctionAnalysisState.py`.

use std::collections::{HashMap, HashSet};

use super::definitions::{CALL_INS, END_INS};
use super::pyset::PairSet;

/// An instruction tuple `(address, size, mnemonic, op_str, bytes)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ins {
    pub addr: i128,
    pub size: i128,
    pub mnemonic: String,
    pub op_str: String,
    pub bytes: Vec<u8>,
}

pub(crate) type Block = Vec<Ins>;

pub(crate) struct State {
    pub start_addr: i128,
    pub block_queue: Vec<i128>,
    pub current_block_len: usize,
    blocks: Vec<Block>,
    pub num_blocks_analyzed: usize,
    pub instructions: Vec<Ins>,
    pub instruction_start_bytes: HashSet<i128>,
    pub processed_blocks: HashSet<i128>,
    pub processed_bytes: HashSet<i128>,
    pub jump_targets: HashSet<i128>,
    pub call_register_ins: Vec<i128>,
    pub block_start: i128,
    pub data_bytes: HashSet<i128>,
    pub code_refs: PairSet,
    pub code_refs_from: HashMap<i128, HashSet<i128>>,
    pub code_refs_to: HashMap<i128, HashSet<i128>>,
    pub suspicious_ins_count: usize,
    pub is_jmp: bool,
    pub is_next_instruction_reachable: bool,
    pub is_block_ending_instruction: bool,
    pub is_sanely_ending: bool,
    pub colliding_addresses: HashSet<i128>,
}

impl State {
    pub fn new(start_addr: i128) -> State {
        State {
            start_addr,
            block_queue: vec![start_addr],
            current_block_len: 0,
            blocks: Vec::new(),
            num_blocks_analyzed: 0,
            instructions: Vec::new(),
            instruction_start_bytes: HashSet::new(),
            processed_blocks: HashSet::new(),
            processed_bytes: HashSet::new(),
            jump_targets: HashSet::new(),
            call_register_ins: Vec::new(),
            block_start: 0xFFFF_FFFF,
            data_bytes: HashSet::new(),
            code_refs: PairSet::default(),
            code_refs_from: HashMap::new(),
            code_refs_to: HashMap::new(),
            suspicious_ins_count: 0,
            is_jmp: false,
            is_next_instruction_reachable: true,
            is_block_ending_instruction: false,
            is_sanely_ending: false,
            colliding_addresses: HashSet::new(),
        }
    }

    pub fn choose_next_block(&mut self) -> i128 {
        self.is_block_ending_instruction = false;
        self.block_start = self.block_queue.pop().unwrap();
        self.processed_blocks.insert(self.block_start);
        self.block_start
    }

    pub fn add_block_to_queue(&mut self, block_start: i128) {
        if !self.processed_blocks.contains(&block_start) {
            self.block_queue.push(block_start);
        }
    }

    pub fn end_block(&mut self) {
        if self.current_block_len > 0 {
            self.num_blocks_analyzed += 1;
        }
        self.current_block_len = 0;
    }

    pub fn add_instruction(&mut self, ins: Ins) {
        let (addr, size) = (ins.addr, ins.size);
        self.instruction_start_bytes.insert(addr);
        self.instructions.push(ins);
        self.current_block_len += 1;
        for k in 0..size {
            self.processed_bytes.insert(addr + k);
        }
        if self.is_next_instruction_reachable {
            let by_jump = self.is_jmp;
            self.add_code_ref(addr, addr + size, by_jump);
        }
        self.is_jmp = false;
    }

    pub fn add_code_ref(&mut self, from: i128, to: i128, by_jump: bool) {
        self.code_refs.insert((from, to));
        self.code_refs_from.entry(from).or_default().insert(to);
        self.code_refs_to.entry(to).or_default().insert(from);
        if by_jump {
            self.is_jmp = true;
            self.jump_targets.insert(to);
        }
    }

    pub fn remove_code_ref(&mut self, from: i128, to: i128) {
        self.code_refs.remove((from, to));
        if let Some(set) = self.code_refs_from.get_mut(&from) {
            set.remove(&to);
        }
        if let Some(set) = self.code_refs_to.get_mut(&to) {
            set.remove(&from);
        }
        self.jump_targets.remove(&to);
    }

    pub fn add_data_ref(&mut self, _from: i128, to: i128, size: i128) {
        for k in 0..size {
            self.data_bytes.insert(to + k);
        }
    }

    /// `backtrackInstructions`
    pub fn backtrack(&self, addr_from: i128, num: usize) -> Vec<Ins> {
        let mut sorted: Vec<&Ins> = self.instructions.iter().collect();
        sorted.sort_by_key(|i| i.addr);
        let mut out = Vec::new();
        for ins in sorted {
            if ins.addr >= addr_from {
                break;
            }
            out.push(ins.clone());
        }
        let skip = out.len().saturating_sub(num);
        out.split_off(skip)
    }

    /// `identifyCallConflicts`: candidate address -> conflicting call sources.
    pub fn identify_call_conflicts(&self, all_refs: &HashMap<i128, i128>) -> Vec<(i128, Vec<i128>)> {
        let mut conflicts: Vec<(i128, Vec<i128>)> = Vec::new();
        for (src, candidate) in all_refs {
            if self.processed_bytes.contains(src) && !self.instruction_start_bytes.contains(src) {
                match conflicts.iter_mut().find(|(c, _)| c == candidate) {
                    Some((_, v)) => v.push(*src),
                    None => conflicts.push((*candidate, vec![*src])),
                }
            }
        }
        conflicts
    }

    pub fn is_processed(&self, addr: i128) -> bool {
        self.processed_bytes.contains(&addr)
    }

    pub fn is_first_instruction(&self) -> bool {
        self.instructions.is_empty()
    }

    pub fn has_unprocessed_blocks(&self) -> bool {
        self.block_queue.iter().any(|b| !self.processed_blocks.contains(b))
    }

    /// Computes the blocks unless they are cached.
    pub fn ensure_blocks(&mut self) {
        self.get_blocks();
    }

    /// The blocks, after `ensure_blocks`.
    pub fn cached_blocks(&self) -> &[Block] {
        &self.blocks
    }

    /// `getBlocks`
    pub fn get_blocks(&mut self) -> Vec<Block> {
        if !self.blocks.is_empty() {
            return self.blocks.clone();
        }
        self.instructions.sort_by(|a, b| {
            (a.addr, a.size, &a.mnemonic, &a.op_str, &a.bytes).cmp(&(b.addr, b.size, &b.mnemonic, &b.op_str, &b.bytes))
        });
        let index: HashMap<i128, usize> = self.instructions.iter().enumerate().map(|(k, i)| (i.addr, k)).collect();
        let mut potential: HashSet<i128> = self.jump_targets.clone();
        potential.insert(self.start_addr);
        let mut starts: Vec<i128> = potential.iter().copied().collect();
        starts.sort();
        let n = self.instructions.len();
        let mut blocks = Vec::new();
        for start in starts {
            let Some(&first) = index.get(&start) else { continue };
            let mut block = Vec::new();
            for i in first..n {
                let current = self.instructions[i].clone();
                block.push(current.clone());
                if let Some(refs) = self.code_refs_from.get(&current.addr) {
                    if !CALL_INS.contains(&current.mnemonic.as_str()) && i != n - 1 {
                        let next = self.instructions[i + 1].addr;
                        if refs.iter().any(|r| *r != next) {
                            break;
                        }
                    }
                    let next_addr = current.addr + current.size;
                    let reachable_any = refs.iter().any(|r| self.colliding_addresses.contains(r));
                    let is_next = refs.contains(&next_addr) && self.colliding_addresses.contains(&next_addr);
                    if reachable_any && is_next {
                        self.remove_code_ref(current.addr, next_addr);
                        break;
                    }
                }
                if i != n - 1 {
                    let next = self.instructions[i + 1].addr;
                    if let Some(to) = self.code_refs_to.get(&next) {
                        if to.len() > 1 || potential.contains(&next) {
                            break;
                        }
                    }
                }
                if END_INS.contains(&current.mnemonic.as_str()) {
                    break;
                }
            }
            if !block.is_empty() {
                blocks.push(block);
            }
        }
        self.blocks = blocks.clone();
        blocks
    }
}
