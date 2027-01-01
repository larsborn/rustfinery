//! Port of capstone's `MCInst.c` and `SStream.c` (the parts the ported architectures use).

pub(crate) const MAX_MC_OPS: usize = 48;
pub(crate) const SSTREAM_BUF_LEN: usize = 512;
pub(crate) const HEX_THRESHOLD: i64 = 9;

pub(crate) const K_INVALID: u8 = 0;
pub(crate) const K_REGISTER: u8 = 1;
pub(crate) const K_IMMEDIATE: u8 = 2;

/// An operand. In C, `RegVal` (32 bit) and `ImmVal` (64 bit) share a union; `val` models that
/// storage so that reading an immediate from a register operand behaves like the C code.
#[derive(Clone, Copy, Default)]
pub(crate) struct MCOperand {
    pub kind: u8,
    pub val: u64,
}

impl MCOperand {
    pub fn is_reg(&self) -> bool {
        self.kind == K_REGISTER
    }
    pub fn is_imm(&self) -> bool {
        self.kind == K_IMMEDIATE
    }
    pub fn reg(&self) -> u32 {
        self.val as u32
    }
    pub fn imm(&self) -> i64 {
        self.val as i64
    }
}

/// An immediate or memory operand of capstone's x86 detail (`cs_x86_op`), as far as it is
/// recorded: for a memory operand `value` is `mem.disp` and `base` the (LLVM) base register.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DetailOp {
    /// A register operand (only counted, for capstone's post printer).
    pub reg: bool,
    pub mem: bool,
    pub value: i64,
    pub base: u32,
}

/// The machine instruction. As in `cs_disasm`, one value is reused for all instructions of a
/// call, and `init` resets only the fields that `MCInst_Init` resets.
#[derive(Clone)]
pub(crate) struct MCInst {
    /// `CS_OPT_DETAIL`: when set, the x86 printer records its immediate and memory operands
    /// here (register operands are not recorded).
    pub detail: Option<Vec<DetailOp>>,
    pub opcode: u32,
    pub opcode_pub: u32,
    pub size: u8,
    pub operands: [MCOperand; MAX_MC_OPS],
    pub op1_size: u8,
    pub x86opsize: u8,
    pub address: u64,
    pub imm_size: u8,
    pub x86_prefix: [u8; 4],
    pub xacquire_release: u8,
    pub popcode_adjust: u8,
    /// `flat_insn->size` at print time (the full instruction size)
    pub insn_size: u16,
    /// `flat_insn->id`, the public instruction id
    pub insn_id: u32,
    /// `csh->mode`
    pub mode: u32,
    pub writeback: bool,
    pub ac_idx: u8,
    /// `csh->doing_mem`: handle state, never reset between instructions
    pub doing_mem: bool,
}

impl MCInst {
    pub fn new(mode: u32) -> Self {
        MCInst {
            detail: None,
            opcode: 0,
            opcode_pub: 0,
            size: 0,
            operands: [MCOperand::default(); MAX_MC_OPS],
            op1_size: 0,
            x86opsize: 0,
            address: 0,
            imm_size: 0,
            x86_prefix: [0; 4],
            xacquire_release: 0,
            popcode_adjust: 0,
            insn_size: 0,
            insn_id: 0,
            mode,
            writeback: false,
            ac_idx: 0,
            doing_mem: false,
        }
    }

    /// `MCInst_Init`
    pub fn init(&mut self) {
        self.operands[0].kind = K_INVALID;
        self.operands[0].val = 0;
        self.opcode = 0;
        self.opcode_pub = 0;
        self.size = 0;
        self.op1_size = 0;
        self.writeback = false;
        self.ac_idx = 0;
        self.popcode_adjust = 0;
        self.xacquire_release = 0;
    }

    /// Appends an operand to the detail, if detail is enabled.
    pub fn detail_push(&mut self, mem: bool, value: i64, base: u32) {
        if let Some(ops) = self.detail.as_mut() {
            ops.push(DetailOp { reg: false, mem, value, base });
        }
    }

    /// Appends a register operand to the detail, if detail is enabled.
    pub fn detail_push_reg(&mut self) {
        if let Some(ops) = self.detail.as_mut() {
            ops.push(DetailOp { reg: true, mem: false, value: 0, base: 0 });
        }
    }

    /// The operand that the detail is currently building, if detail is enabled.
    pub fn detail_last(&mut self) -> Option<&mut DetailOp> {
        self.detail.as_mut().and_then(|ops| ops.last_mut())
    }

    pub fn op(&self, i: usize) -> &MCOperand {
        &self.operands[i]
    }

    pub fn create_reg0(&mut self, reg: u32) {
        let op = &mut self.operands[self.size as usize];
        self.size += 1;
        op.kind = K_REGISTER;
        op.val = (op.val & !0xFFFF_FFFF) | reg as u64;
    }

    pub fn create_imm0(&mut self, val: i64) {
        let op = &mut self.operands[self.size as usize];
        self.size += 1;
        op.kind = K_IMMEDIATE;
        op.val = val as u64;
    }

    pub fn num_operands(&self) -> usize {
        self.size as usize
    }
}

/// `SStream`: a bounded output buffer.
pub(crate) struct SStream {
    pub buffer: Vec<u8>,
}

impl SStream {
    pub fn new() -> Self {
        SStream { buffer: Vec::with_capacity(64) }
    }

    fn fits(&self, len: usize) -> bool {
        self.buffer.len() + len < SSTREAM_BUF_LEN
    }

    /// `SStream_concat0`
    pub fn concat0(&mut self, s: &str) {
        if self.fits(s.len()) {
            self.buffer.extend_from_slice(s.as_bytes());
        }
    }

    /// `SStream_concat` with an already formatted string.
    pub fn concat(&mut self, s: &str) {
        self.concat0(s)
    }

    /// `SStream_concat1`
    pub fn concat1(&mut self, c: u8) {
        if self.fits(1) {
            self.buffer.push(c);
        }
    }

    /// Append the NUL-terminated string at `table[offset..]`.
    pub fn concat_cstr(&mut self, table: &[u8], offset: usize) {
        if offset >= table.len() {
            return;
        }
        let rest = &table[offset..];
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        if self.fits(end) {
            self.buffer.extend_from_slice(&rest[..end]);
        }
    }
}

/// `printInt64` of SStream.c
pub(crate) fn print_int64(o: &mut SStream, val: i64) {
    if val >= 0 {
        if val > HEX_THRESHOLD {
            o.concat(&format!("0x{:x}", val));
        } else {
            o.concat(&format!("{}", val));
        }
    } else if val < -HEX_THRESHOLD {
        if val == i64::MIN {
            o.concat(&format!("-0x{:x}", val as u64));
        } else {
            o.concat(&format!("-0x{:x}", (-val) as u64));
        }
    } else {
        o.concat(&format!("-{}", (-val) as u64));
    }
}

/// `printUInt64` of SStream.c
pub(crate) fn print_uint64(o: &mut SStream, val: u64) {
    if val > HEX_THRESHOLD as u64 {
        o.concat(&format!("0x{:x}", val));
    } else {
        o.concat(&format!("{}", val));
    }
}

/// `printInt32` of SStream.c
pub(crate) fn print_int32(o: &mut SStream, val: i32) {
    if val >= 0 {
        if val as i64 > HEX_THRESHOLD {
            o.concat(&format!("0x{:x}", val));
        } else {
            o.concat(&format!("{}", val));
        }
    } else if (val as i64) < -HEX_THRESHOLD {
        if val == i32::MIN {
            o.concat(&format!("-0x{:x}", val as u32));
        } else {
            o.concat(&format!("-0x{:x}", (-val) as u32));
        }
    } else {
        o.concat(&format!("-{}", (-val) as u32));
    }
}

/// `printUInt32` of SStream.c
pub(crate) fn print_uint32(o: &mut SStream, val: u32) {
    if val as i64 > HEX_THRESHOLD {
        o.concat(&format!("0x{:x}", val));
    } else {
        o.concat(&format!("{}", val));
    }
}

/// `fill_insn` of cs.c: split the printed text into mnemonic and operand string.
pub(crate) fn split_mnemonic(buffer: &[u8]) -> (String, String) {
    let mut mnem = Vec::new();
    let mut i = 0;
    while i < buffer.len() {
        let c = buffer[i];
        if c == b' ' || c == b'\t' {
            break;
        }
        mnem.push(if c == b'|' { b' ' } else { c });
        i += 1;
    }
    let mut op = Vec::new();
    if i < buffer.len() {
        i += 1;
        while i < buffer.len() && (buffer[i] == b' ' || buffer[i] == b'\t') {
            i += 1;
        }
        op.extend_from_slice(&buffer[i..]);
        op.truncate(159);
    }
    (
        String::from_utf8_lossy(&mnem).into_owned(),
        String::from_utf8_lossy(&op).into_owned(),
    )
}
