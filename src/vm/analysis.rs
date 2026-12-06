//! Tier selection, lazy jump validation and the Tier 1 dispatch schedule.
//!
//! The schedule is one contiguous stream of 8-byte words covering every
//! reachable instruction. A block header charges the static gas of its
//! straight-line region and proves its stack bounds once. Instructions that
//! observe gas or leave the frame sit between blocks and see exact gas.
use super::stack::Stack;
use super::*;
use alloy_primitives::map::HashMap;

/// When a contract moves from the raw Tier 0 interpreter to its schedule.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tiering {
    /// Analysis cost scales with code size, so larger contracts must be
    /// entered more often, or loop longer, before they are analyzed.
    #[default]
    Adaptive,
    /// Analyze on the second entry regardless of size. Models a long-running
    /// node whose code cache is already hot.
    Eager,
    /// Switch tiers at the first taken jump of every frame. Exercises the
    /// mid-frame transition for differential testing.
    FirstJump,
}

impl Tiering {
    fn entries(self, len: usize) -> u32 {
        match self {
            Self::Adaptive => 2 + (len / 128) as u32,
            Self::Eager => 2,
            Self::FirstJump => u32::MAX,
        }
    }
    /// Taken jumps one frame executes in Tier 0 before it is promoted.
    pub(super) fn jumps(self, len: usize) -> u32 {
        match self {
            Self::FirstJump => 1,
            // Tier 1 saves a few nanoseconds per jump over Tier 0 and
            // analysis costs a few per code byte, so a frame breaks even
            // after about one taken jump per byte.
            _ => 32 + len as u32,
        }
    }
}

#[derive(Default)]
pub struct CodeCache {
    entries: HashMap<Address, Entry>,
    pub(super) frames: Vec<(Stack, Vec<u8>)>,
    pub(super) tiering: Tiering,
    /// Journal and slot table storage kept between transactions.
    pub(super) scratch: Option<Scratch>,
}

pub(super) struct Scratch {
    pub undo: Vec<Undo>,
    pub slots: super::slots::SlotTable,
    pub touched: alloy_primitives::map::HashSet<Address>,
}
struct Entry {
    raw: Bytes,
    fork: Fork,
    entered: u32,
    schedule: Option<Arc<Schedule>>,
}

impl CodeCache {
    pub fn with_tiering(tiering: Tiering) -> Self {
        Self {
            tiering,
            ..Self::default()
        }
    }
    pub fn set_tiering(&mut self, tiering: Tiering) {
        self.tiering = tiering;
    }

    pub(super) fn enter(
        &mut self,
        at: Address,
        raw: &Bytes,
        fork: Fork,
    ) -> (Bytes, Option<Arc<Schedule>>) {
        if let Some(e) = self.entries.get_mut(&at) {
            if e.fork == fork
                && raw.len() == e.raw.len()
                && (raw.as_ptr() == e.raw.as_ptr() || raw == &e.raw)
            {
                if e.schedule.is_none() {
                    e.entered += 1;
                    if e.entered >= self.tiering.entries(raw.len()) {
                        e.schedule = Some(Arc::new(Schedule::new(raw, fork)));
                    }
                }
                return (e.raw.clone(), e.schedule.clone());
            }
        }
        self.entries.insert(
            at,
            Entry {
                raw: raw.clone(),
                fork,
                entered: 1,
                schedule: None,
            },
        );
        (raw.clone(), None)
    }

    /// Analyze code that became hot inside a running frame. The schedule is
    /// published only while the cache still holds the same code.
    pub(super) fn promote(&mut self, at: Option<Address>, code: &[u8], fork: Fork) -> Arc<Schedule> {
        if let Some(e) = at.and_then(|at| self.entries.get_mut(&at)) {
            if e.fork == fork && e.raw.as_ptr() == code.as_ptr() && e.raw.len() == code.len() {
                return e
                    .schedule
                    .get_or_insert_with(|| Arc::new(Schedule::new(code, fork)))
                    .clone();
            }
        }
        Arc::new(Schedule::new(code, fork))
    }
}

/// Forward bitmap of valid destinations, filled only up to the farthest
/// target requested so far.
#[derive(Default)]
struct JumpMap {
    scanned: usize,
    bits: Vec<u64>,
}
impl JumpMap {
    fn contains(&self, pc: usize) -> bool {
        self.bits
            .get(pc / 64)
            .is_some_and(|x| x & (1u64 << (pc % 64)) != 0)
    }
    fn scan_through(&mut self, code: &[u8], pc: usize) -> bool {
        if self.bits.is_empty() {
            self.bits.resize(code.len() / 64 + 1, 0);
        }
        while self.scanned <= pc {
            let op = code[self.scanned];
            if op == 0x5b {
                self.bits[self.scanned / 64] |= 1u64 << (self.scanned % 64);
            }
            self.scanned += 1 + push_len(op);
        }
        self.contains(pc)
    }
}

/// Tier 0 jump validation without a bytecode scan or a heap allocation.
///
/// A byte is PUSH data only when a PUSH opcode in the 32 bytes before it
/// reaches it. Step backwards over every byte that could be such a PUSH until
/// one position has no candidate. That position starts an instruction, and
/// decoding forward from it settles the target.
pub(super) struct ColdJumps {
    /// Direct-mapped cache of proven destinations, stored as `pc + 1`.
    seen: [u32; SEEN],
    map: Option<Box<JumpMap>>,
}
const SEEN: usize = 64;
const BACKSTEPS: usize = 64;

impl Default for ColdJumps {
    fn default() -> Self {
        Self {
            seen: [0; SEEN],
            map: None,
        }
    }
}

impl ColdJumps {
    #[inline]
    pub fn validate(&mut self, code: &[u8], pc: usize) -> bool {
        if code.get(pc) != Some(&0x5b) {
            return false;
        }
        let key = pc as u32 + 1;
        let line = ((pc as u32).wrapping_mul(0x9e37_79b1) >> 26) as usize;
        if self.seen[line] == key {
            return true;
        }
        let valid = self.prove(code, pc);
        if valid {
            self.seen[line] = key;
        }
        valid
    }
    #[inline(never)]
    fn prove(&mut self, code: &[u8], pc: usize) -> bool {
        if let Some(map) = &mut self.map {
            return map.scan_through(code, pc);
        }
        let Some(start) = instruction_start(code, pc) else {
            // Dense PUSH-like bytes defeat the local proof. The bitmap costs
            // one linear scan, amortized over the frame.
            return self.map.insert(Box::default()).scan_through(code, pc);
        };
        let mut at = start;
        while at < pc {
            at += 1 + push_len(code[at]);
        }
        at == pc
    }
}

/// A position at or before `pc` that provably starts an instruction.
fn instruction_start(code: &[u8], pc: usize) -> Option<usize> {
    let mut at = pc;
    let mut steps = 0;
    'search: while at > 0 {
        let low = at.saturating_sub(32);
        let mut p = at;
        while p > low {
            p -= 1;
            let op = code[p];
            // PUSHn at p covers bytes p+1..=p+n.
            if (0x60..=0x7f).contains(&op) && usize::from(op - 0x5f) >= at - p {
                steps += 1;
                if steps > BACKSTEPS {
                    return None;
                }
                at = p;
                continue 'search;
            }
        }
        break;
    }
    Some(at)
}

pub(super) fn push_len(op: u8) -> usize {
    if (0x60..0x80).contains(&op) {
        (op - 0x5f) as usize
    } else {
        0
    }
}
pub(super) fn immediate(code: &[u8], pc: usize, len: usize) -> U256 {
    // Most PUSH instructions carry a byte, a jump target or a selector.
    // Decode those widths directly from the instruction stream.
    let tail = code.get(pc..).unwrap_or_default();
    match (len, tail) {
        (0, _) => return U256::ZERO,
        (1, [a, ..]) => return U256::from(*a),
        (2, [a, b, ..]) => return U256::from(u16::from_be_bytes([*a, *b])),
        (3, [a, b, c, ..]) => return U256::from(u32::from_be_bytes([0, *a, *b, *c])),
        (4, [a, b, c, d, ..]) => return U256::from(u32::from_be_bytes([*a, *b, *c, *d])),
        _ => (),
    }
    let n = len.min(tail.len());
    U256::from_be_slice(&tail[..n]) << (8 * (len - n))
}

/// Tier 1 operations. A fused operation executes several source instructions.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[rustfmt::skip]
// DUP and SWAP members are produced by offset from the first of their family.
#[allow(dead_code)]
pub(super) enum K {
    Hdr, Step, Jump, JumpI, JumpS, JumpIS, IszeroJumpI, LtJumpI, GtJumpI, EqJumpI,
    PushS, PushW, Pop, PopN, Nip,
    Dup1, Dup2, Dup3, Dup4, Dup5, Dup6, Dup7, Dup8,
    Dup9, Dup10, Dup11, Dup12, Dup13, Dup14, Dup15, Dup16,
    Swap1, Swap2, Swap3, Swap4, Swap5, Swap6, Swap7, Swap8,
    Swap9, Swap10, Swap11, Swap12, Swap13, Swap14, Swap15, Swap16,
    Add, Mul, Sub, Div, Sdiv, Mod, Smod, AddMod, MulMod, SignExtend,
    Lt, Gt, Slt, Sgt, Eq, IsZero, And, Or, Xor, Not, Byte, Shl, Shr, Sar, Clz,
    PushAdd, PushSub, PushMul, PushDiv, PushAnd, PushOr, PushShl, PushShr,
    PushLt, PushGt, PushEq, Mask160,
    Mload, Mstore, Mstore8, PushMload, PushMstore,
    CallDataLoad, CallDataSize, CallValue, Caller, Address,
    Sload, Sstore, Tload, Tstore,
}

impl K {
    /// Whether an operand word accompanies the operation.
    #[inline(always)]
    pub const fn has_operand(self) -> bool {
        matches!(
            self,
            K::Hdr
                | K::Step
                | K::JumpS
                | K::JumpIS
                | K::IszeroJumpI
                | K::LtJumpI
                | K::GtJumpI
                | K::EqJumpI
                | K::PushS
                | K::PushW
                | K::PopN
                | K::PushAdd
                | K::PushSub
                | K::PushMul
                | K::PushDiv
                | K::PushAnd
                | K::PushOr
                | K::PushShl
                | K::PushShr
                | K::PushLt
                | K::PushGt
                | K::PushEq
                | K::PushMload
                | K::PushMstore
        )
    }
    fn offset(self, by: u8) -> K {
        // SAFETY: callers stay inside one contiguous DUP or SWAP family.
        unsafe { std::mem::transmute(self as u8 + by) }
    }
}

/// One stream word: the handler of an operation, or the operand after it.
/// Only the analyzer writes words, so a handler word always holds a handler.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) union Word {
    pub raw: u64,
    pub handler: super::frame::hot::Handler,
}
const _: () = assert!(std::mem::size_of::<Word>() == 8);

pub(super) struct Schedule {
    pub items: Vec<Word>,
    /// Stream index of the header at each JUMPDEST, or u32::MAX.
    pub jump_ip: Vec<u32>,
    pub immediates: Vec<U256>,
}

/// Stack items consumed and produced, and static gas, for opcodes whose cost
/// and stack effect are fixed. Fork availability is separate.
pub(super) const fn shape(op: u8) -> Option<(i32, i32, u64)> {
    Some(match op {
        0x01 | 0x03 | 0x10..=0x14 | 0x16..=0x18 | 0x1a..=0x1d => (2, 1, 3),
        0x02 | 0x04..=0x07 | 0x0b => (2, 1, 5),
        0x08 | 0x09 => (3, 1, 8),
        0x15 | 0x19 => (1, 1, 3),
        0x1e => (1, 1, 5),
        0x30 | 0x33 | 0x34 | 0x36 => (0, 1, 2),
        0x35 => (1, 1, 3),
        0x50 => (1, 0, 2),
        0x51 => (1, 1, 3),
        0x52 | 0x53 => (2, 0, 3),
        // SLOAD charges its whole fork-dependent cost when it runs.
        0x54 => (1, 1, 0),
        0x5c => (1, 1, 100),
        0x5d => (2, 0, 100),
        0x56 => (1, 0, 8),
        0x57 => (2, 0, 10),
        0x58 => (0, 1, 2),
        0x5b => (0, 0, 1),
        0x5f => (0, 1, 2),
        0x60..=0x7f => (0, 1, 3),
        0x80..=0x8f => {
            let n = (op - 0x7f) as i32;
            (n, n + 1, 3)
        }
        0x90..=0x9f => {
            let n = (op - 0x8e) as i32;
            (n, n, 3)
        }
        _ => return None,
    })
}

/// `shape` for the opcodes the fork defines.
pub(super) fn basic(op: u8, f: Fork) -> Option<(i32, i32, u64)> {
    let available = match op {
        0x1b..=0x1d => f >= Fork::Constantinople,
        0x1e => f >= Fork::Osaka,
        0x5c | 0x5d => f >= Fork::Cancun,
        0x5f => f >= Fork::Shanghai,
        _ => true,
    };
    if available { shape(op) } else { None }
}

/// Stack effect of instructions that run through the general interpreter
/// inside a block. They charge their own gas and never observe the amount
/// remaining, so the header may already have charged later instructions.
fn general(op: u8, f: Fork) -> Option<(i32, i32)> {
    Some(match op {
        0x0a | 0x20 => (2, 1),
        0x31 | 0x3b | 0x40 => (1, 1),
        0x32 | 0x38 | 0x3a | 0x41..=0x45 | 0x59 => (0, 1),
        0x37 | 0x39 => (3, 0),
        0x3c => (4, 0),
        0x3d if f >= Fork::Byzantium => (0, 1),
        0x3e if f >= Fork::Byzantium => (3, 0),
        0x3f if f >= Fork::Constantinople => (1, 1),
        0x46 | 0x47 if f >= Fork::Istanbul => (0, 1),
        0x48 if f >= Fork::London => (0, 1),
        0x49 if f >= Fork::Cancun => (1, 1),
        0x4a if f >= Fork::Cancun => (0, 1),
        0x5e if f >= Fork::Cancun => (3, 0),
        0xa0..=0xa4 => (2 + i32::from(op - 0xa0), 0),
        _ => return None,
    })
}

/// Instructions between blocks after which execution can continue in line.
/// Every other instruction outside `basic` and `general` halts the frame.
fn resumes(op: u8, f: Fork) -> bool {
    match op {
        0x55 | 0x5a | 0xf0 | 0xf1 | 0xf2 => true,
        0xf4 => f >= Fork::Homestead,
        0xf5 => f >= Fork::Constantinople,
        0xfa => f >= Fork::Byzantium,
        _ => false,
    }
}

fn plain(op: u8) -> K {
    match op {
        0x01 => K::Add,
        0x02 => K::Mul,
        0x03 => K::Sub,
        0x04 => K::Div,
        0x05 => K::Sdiv,
        0x06 => K::Mod,
        0x07 => K::Smod,
        0x08 => K::AddMod,
        0x09 => K::MulMod,
        0x0b => K::SignExtend,
        0x10 => K::Lt,
        0x11 => K::Gt,
        0x12 => K::Slt,
        0x13 => K::Sgt,
        0x14 => K::Eq,
        0x15 => K::IsZero,
        0x16 => K::And,
        0x17 => K::Or,
        0x18 => K::Xor,
        0x19 => K::Not,
        0x1a => K::Byte,
        0x1b => K::Shl,
        0x1c => K::Shr,
        0x1d => K::Sar,
        0x1e => K::Clz,
        0x30 => K::Address,
        0x33 => K::Caller,
        0x34 => K::CallValue,
        0x35 => K::CallDataLoad,
        0x36 => K::CallDataSize,
        0x50 => K::Pop,
        0x51 => K::Mload,
        0x52 => K::Mstore,
        0x53 => K::Mstore8,
        0x54 => K::Sload,
        0x5c => K::Tload,
        0x5d => K::Tstore,
        0x80..=0x8f => K::Dup1.offset(op - 0x80),
        0x90..=0x9f => K::Swap1.offset(op - 0x90),
        _ => unreachable!("not a plain scheduled opcode"),
    }
}

/// PUSH followed by this opcode fuses when the immediate fits 32 bits.
fn push_fused(op: u8) -> Option<K> {
    Some(match op {
        0x01 => K::PushAdd,
        0x02 => K::PushMul,
        0x03 => K::PushSub,
        0x04 => K::PushDiv,
        0x10 => K::PushLt,
        0x11 => K::PushGt,
        0x14 => K::PushEq,
        0x16 => K::PushAnd,
        0x17 => K::PushOr,
        0x1b => K::PushShl,
        0x1c => K::PushShr,
        0x51 => K::PushMload,
        0x52 => K::PushMstore,
        _ => return None,
    })
}

const MASK160: U256 = U256::from_limbs([u64::MAX, u64::MAX, u32::MAX as u64, 0]);

struct Builder {
    items: Vec<Word>,
    immediates: Vec<U256>,
    /// First word of a static jump, its operand word, and the target pc.
    relocations: Vec<(usize, usize, Option<usize>)>,
    header: Option<usize>,
    gas: u64,
    delta: i32,
    low: i32,
    high: i32,
    /// Source instructions in the open block.
    length: u32,
}

/// Longest block in source instructions. A header is the only point where
/// the stable dispatcher can unwind its native stack, so the distance
/// between headers bounds how deep a build without tail calls can nest.
const BLOCK_LIMIT: u32 = 128;

impl Builder {
    fn emit(&mut self, kind: K, arg: u32) -> (usize, usize) {
        let first = self.items.len();
        self.items.push(Word {
            handler: super::frame::hot::handler(kind),
        });
        if kind.has_operand() {
            self.items.push(Word {
                raw: u64::from(arg) << 32,
            });
        }
        (first, self.items.len() - 1)
    }
    fn open(&mut self) {
        if self.header.is_none() {
            self.header = Some(self.emit(K::Hdr, 0).1);
            (self.gas, self.delta, self.low, self.high, self.length) = (0, 0, 0, 0, 0);
        }
    }
    fn close(&mut self) {
        if let Some(at) = self.header.take() {
            let need = (-self.low).min(1025) as u64;
            let growth = self.high.min(1025) as u64;
            let gas = self.gas.min(u64::from(u32::MAX));
            self.items[at] = Word {
                raw: gas << 32 | growth << 20 | need << 8,
            };
        }
    }
    fn account(&mut self, take: i32, give: i32, gas: u64) {
        self.low = self.low.min(self.delta - take);
        self.delta += give - take;
        self.high = self.high.max(self.delta);
        self.gas += gas;
        self.length += 1;
    }
    fn account_op(&mut self, op: u8, fork: Fork) {
        let (take, give, gas) = basic(op, fork).expect("scheduled opcode");
        self.account(take, give, gas);
    }
    fn static_jump(&mut self, kind: K, target: U256) {
        let (first, operand) = self.emit(kind, 0);
        self.relocations
            .push((first, operand, usize::try_from(target).ok()));
    }
}

impl Schedule {
    pub fn new(code: &[u8], fork: Fork) -> Self {
        let mut b = Builder {
            items: Vec::with_capacity(code.len() / 2 + 8),
            immediates: Vec::new(),
            relocations: Vec::new(),
            header: None,
            gas: 0,
            delta: 0,
            low: 0,
            high: 0,
            length: 0,
        };
        let mut jump_ip = vec![u32::MAX; code.len()];
        let at = |pc: usize| code.get(pc).copied();
        let is_push = |op: u8| (0x5f..=0x7f).contains(&op) && basic(op, fork).is_some();
        let mut pc = 0;
        // Code after an unconditional exit is unreachable up to the next JUMPDEST.
        let mut dead = false;
        while pc < code.len() {
            let op = code[pc];
            let n = push_len(op);
            if op == 0x5b {
                b.close();
                dead = false;
                jump_ip[pc] = b.items.len() as u32;
                b.open();
                b.account(0, 0, 1);
                pc += 1;
                continue;
            }
            if dead {
                pc += 1 + n;
                continue;
            }
            if b.length >= BLOCK_LIMIT {
                b.close();
            }
            if basic(op, fork).is_none() {
                if let Some((take, give)) = general(op, fork) {
                    b.open();
                    b.account(take, give, 0);
                    b.emit(K::Step, pc as u32);
                } else {
                    b.close();
                    if op == 0x55 {
                        b.emit(K::Sstore, 0);
                    } else {
                        b.emit(K::Step, pc as u32);
                    }
                    dead = !resumes(op, fork);
                }
                pc += 1;
                continue;
            }
            b.open();
            b.account_op(op, fork);
            let next = pc + 1 + n;
            match op {
                0x5f..=0x7f => {
                    let value = immediate(code, pc + 1, n);
                    let small = u32::try_from(value).ok();
                    let follow = at(next).filter(|f| basic(*f, fork).is_some());
                    pc = next + 1;
                    match (follow, small) {
                        (Some(0x56), _) => {
                            b.account_op(0x56, fork);
                            b.static_jump(K::JumpS, value);
                            b.close();
                            dead = true;
                        }
                        (Some(0x57), _) => {
                            b.account_op(0x57, fork);
                            b.static_jump(K::JumpIS, value);
                            b.close();
                        }
                        (Some(f), Some(arg)) if push_fused(f).is_some() => {
                            b.account_op(f, fork);
                            b.emit(push_fused(f).unwrap(), arg);
                        }
                        (Some(0x16), None) if value == MASK160 => {
                            b.account_op(0x16, fork);
                            b.emit(K::Mask160, 0);
                        }
                        (_, Some(arg)) => {
                            b.emit(K::PushS, arg);
                            pc = next;
                        }
                        (_, None) => {
                            b.emit(K::PushW, b.immediates.len() as u32);
                            b.immediates.push(value);
                            pc = next;
                        }
                    }
                }
                0x10 | 0x11 | 0x14 | 0x15
                    if at(next).is_some_and(is_push)
                        && at(next + 1 + push_len(code[next])) == Some(0x57) =>
                {
                    let width = push_len(code[next]);
                    b.account_op(code[next], fork);
                    b.account_op(0x57, fork);
                    let kind = match op {
                        0x10 => K::LtJumpI,
                        0x11 => K::GtJumpI,
                        0x14 => K::EqJumpI,
                        _ => K::IszeroJumpI,
                    };
                    b.static_jump(kind, immediate(code, next + 1, width));
                    b.close();
                    pc = next + 2 + width;
                }
                0x56 => {
                    b.emit(K::Jump, 0);
                    b.close();
                    dead = true;
                    pc = next;
                }
                0x57 => {
                    b.emit(K::JumpI, 0);
                    b.close();
                    pc = next;
                }
                0x58 => {
                    b.emit(K::PushS, pc as u32);
                    pc = next;
                }
                0x90 if at(next) == Some(0x50) => {
                    b.account_op(0x50, fork);
                    b.emit(K::Nip, 0);
                    pc = next + 1;
                }
                0x50 => {
                    let mut count = 1u32;
                    pc = next;
                    while at(pc) == Some(0x50) {
                        b.account_op(0x50, fork);
                        count += 1;
                        pc += 1;
                    }
                    if count == 1 {
                        b.emit(K::Pop, 0);
                    } else {
                        b.emit(K::PopN, count);
                    }
                }
                _ => {
                    b.emit(plain(op), 0);
                    pc = next;
                }
            }
        }
        // Running off the end of the code is an implicit STOP.
        b.close();
        b.emit(K::Step, code.len() as u32);
        for (first, operand, target) in std::mem::take(&mut b.relocations) {
            // A relative displacement of zero marks an invalid destination,
            // which traps only when the jump is taken.
            let displacement = target
                .and_then(|pc| jump_ip.get(pc))
                .filter(|ip| **ip != u32::MAX)
                .map_or(0, |ip| (i64::from(*ip) - first as i64) as i32);
            // SAFETY: relocations name operand words written by `emit`.
            let raw = unsafe { b.items[operand].raw };
            b.items[operand] = Word {
                raw: raw | u64::from(displacement as u32) << 32,
            };
        }
        Self {
            items: b.items,
            jump_ip,
            immediates: b.immediates,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lazy_map_crosses_push_data() {
        let code = [0x61, 0x5b, 0x5b, 0x5b, 0x60, 0x5b, 0x5b];
        let mut map = JumpMap::default();
        assert!(!map.scan_through(&code, 1));
        assert_eq!(map.scanned, 3);
        assert!(map.scan_through(&code, 6));
        assert!(map.scan_through(&code, 3));
        assert!(!map.scan_through(&code, 5));
    }
    #[test]
    fn push_data_padded_on_the_right() {
        assert_eq!(immediate(&[0x61, 0xab], 1, 2), U256::from(0xab00));
        assert_eq!(immediate(&[0x61], 1, 2), U256::ZERO);
    }

    /// Every position of pseudo-random and adversarial code gets the same
    /// verdict from the local proof as from a full forward scan.
    #[test]
    fn local_jump_proof_matches_forward_scan() {
        let mut seed = 99u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        };
        let mut programs: Vec<Vec<u8>> = vec![
            vec![0x7f; 300],
            vec![0x5b; 70],
            [vec![0x60; 2100], vec![0x5b; 8]].concat(),
            [vec![0x7f], vec![0x5b; 40], vec![0x60, 0x5b, 0x5b]].concat(),
        ];
        for style in 0..24 {
            let code = (0..1500)
                .map(|_| match (style % 3, next()) {
                    // Bias towards JUMPDEST and PUSH opcodes.
                    (0, x) if x < 90 => 0x5b,
                    (0, x) if x < 180 => 0x60 + x % 32,
                    (1, x) if x < 128 => 0x5b,
                    (1, x) if x < 140 => 0x7f,
                    (_, x) => x,
                })
                .collect();
            programs.push(code);
        }
        for code in &programs {
            let mut reference = JumpMap::default();
            let mut shared = ColdJumps::default();
            for pc in (0..code.len() + 2).rev().chain(0..code.len() + 2) {
                let expected = code.get(pc) == Some(&0x5b) && reference.scan_through(code, pc);
                assert_eq!(ColdJumps::default().validate(code, pc), expected, "pc {pc}");
                assert_eq!(shared.validate(code, pc), expected, "pc {pc} shared");
            }
        }
    }

    #[test]
    fn static_jumps_resolve_to_block_headers() {
        // PUSH1 4; JUMP; INVALID; JUMPDEST; PUSH1 9; JUMP; (dead) STOP; JUMPDEST
        let code = [0x60, 4, 0x56, 0xfe, 0x5b, 0x60, 9, 0x56, 0x00, 0x5b];
        let s = Schedule::new(&code, Fork::Osaka);
        assert_eq!(s.jump_ip.iter().filter(|ip| **ip != u32::MAX).count(), 2);
        assert_ne!(s.jump_ip[4], u32::MAX);
        assert_ne!(s.jump_ip[9], u32::MAX);
        assert!(s.jump_ip[4] < s.jump_ip[9]);
    }
}
