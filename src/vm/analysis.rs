//! Tier selection, lazy jump validation and the Tier 1 dispatch schedule.
//!
//! The schedule is one contiguous stream of 8-byte words covering every
//! reachable instruction. A block header charges the static gas of its
//! straight-line region and proves its stack bounds once. Instructions that
//! observe gas or leave the frame sit between blocks and see exact gas.
use super::stack::Stack;
use super::*;
use alloy_primitives::map::HashMap;
use std::{cell::RefCell, ptr::NonNull};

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
            Self::Adaptive => {
                if len > REGION_BYTES {
                    3
                } else {
                    2 + (len / 128) as u32
                }
            }
            Self::Eager => 2,
            Self::FirstJump => u32::MAX,
        }
    }
    /// Taken jumps one frame executes in Tier 0 before it is promoted.
    pub(super) fn jumps(self, len: usize) -> u32 {
        match self {
            Self::FirstJump => 1,
            Self::Adaptive => REGION_VISITS,
            // Tier 1 saves a few nanoseconds per jump over Tier 0 and
            // analysis costs a few per code byte, so a frame breaks even
            // after about one taken jump per byte.
            _ => 32 + len as u32,
        }
    }
}

#[derive(Default)]
pub struct CodeCache {
    entries: HashMap<Address, Box<Entry>>,
    profile_entries: HashMap<Address, Box<Entry>>,
    // A suspended frame may still refer to an evicted code image.
    pub(super) retired: Vec<Box<Entry>>,
    diagnostic: Option<Box<trace::Recorder>>,
    pub(super) stack: Option<Stack>,
    pub(super) memories: Vec<(Vec<u8>, Option<Box<ColdJumps>>)>,
    pub(super) tiering: Tiering,
    /// Journal and slot table storage kept between transactions.
    pub(super) scratch: Option<Scratch>,
}

pub(super) struct Scratch {
    pub undo: Vec<Undo>,
    pub slots: super::slots::SlotTable,
    pub touched: alloy_primitives::map::HashSet<Address>,
}
pub(super) struct Entry {
    raw: Bytes,
    fork: Fork,
    entered: u32,
    schedule: Option<Arc<Schedule>>,
    directory: Option<Box<RefCell<RegionDirectory>>>,
    retired_plans: Vec<Arc<Schedule>>,
}

impl Entry {
    fn buffer(&self) -> Buffer<'static> {
        // The boxed entry and its immutable bytes survive until drive returns.
        Buffer::Cached(self.raw.as_ptr(), self.raw.len())
    }
}

/// One immutable-code image owns all of its compiled regions. Only its proven
/// destinations are indexed, independently of the span of the contract.
#[derive(Default)]
pub(super) struct RegionDirectory {
    plans: Vec<Arc<Schedule>>,
    targets: HashMap<u32, (u32, u32)>,
}
pub(super) type DirectoryHandle = NonNull<RefCell<RegionDirectory>>;

impl RegionDirectory {
    fn insert(&mut self, plan: Arc<Schedule>) {
        let index = self.plans.len() as u32;
        for &pc in &plan.destinations {
            self.targets
                .insert(pc, (index, plan.jump_ip[pc as usize - plan.base]));
        }
        self.plans.push(plan);
    }
    pub fn lookup(handle: DirectoryHandle, pc: usize) -> Option<(Plan, u32)> {
        // SAFETY: the directory is separately boxed and its entry is retained
        // throughout the drive. All updates go through shared RefCell access.
        let directory = unsafe { handle.as_ref() }.borrow();
        let &(region, ip) = directory.targets.get(&u32::try_from(pc).ok()?)?;
        Some((
            Plan::Cached(
                NonNull::from(&*directory.plans[region as usize]),
                Some(handle),
            ),
            ip,
        ))
    }
}

pub(super) enum Plan {
    Cached(NonNull<Schedule>, Option<DirectoryHandle>),
    Owned(Arc<Schedule>),
}
impl Entry {
    fn handle(&self, plan: &Schedule) -> Plan {
        Plan::Cached(
            NonNull::from(plan),
            self.directory.as_deref().map(NonNull::from),
        )
    }
    fn index_region(&mut self, plan: Arc<Schedule>) {
        self.directory
            .get_or_insert_with(Box::default)
            .borrow_mut()
            .insert(plan);
    }
}
impl std::ops::Deref for Plan {
    type Target = Schedule;
    fn deref(&self) -> &Schedule {
        match self {
            // Each schedule is immutable and separately allocated. Replacements
            // move to regions or retired; only the outer drive releases them.
            Self::Cached(ptr, _) => unsafe { ptr.as_ref() },
            Self::Owned(plan) => plan,
        }
    }
}

impl CodeCache {
    pub fn diagnostic(tiering: Tiering, recorder: trace::Recorder) -> Self {
        Self {
            diagnostic: Some(Box::new(recorder)),
            ..Self::with_tiering(tiering)
        }
    }
    pub fn recorder(&mut self) -> &mut trace::Recorder {
        self.diagnostic.as_deref_mut().expect("diagnostic cache")
    }
    /// Profiled schedules include dispatch metadata. Isolate them even when
    /// a caller uses one cache for both timed and diagnostic transactions.
    pub(crate) fn with_profile_entries<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        std::mem::swap(&mut self.entries, &mut self.profile_entries);
        let result = f(self);
        std::mem::swap(&mut self.entries, &mut self.profile_entries);
        result
    }

    pub fn with_tiering(tiering: Tiering) -> Self {
        Self {
            tiering,
            ..Self::default()
        }
    }
    pub fn set_tiering(&mut self, tiering: Tiering) {
        self.tiering = tiering;
    }

    pub(super) fn enter<const MODE: u8>(
        &mut self,
        at: Address,
        raw: &Bytes,
        fork: Fork,
    ) -> (Buffer<'static>, Option<Plan>) {
        if MODE == 1 || MODE == 3 {
            return (Buffer::Shared(raw.clone()), None);
        }
        if let Some(e) = self.entries.get_mut(&at) {
            if e.fork == fork
                && raw.len() == e.raw.len()
                && (raw.as_ptr() == e.raw.as_ptr() || raw == &e.raw)
            {
                if e.schedule
                    .as_ref()
                    .is_none_or(|plan| self.tiering == Tiering::Eager && plan.partial)
                {
                    e.entered = e.entered.saturating_add(1);
                    if e.entered >= self.tiering.entries(raw.len()) {
                        if MODE == 2 {
                            self.diagnostic.as_deref_mut().unwrap().promotion();
                        }
                        if let Some(previous) = e.schedule.take() {
                            e.retired_plans.push(previous);
                        }
                        let plan = Arc::new(Schedule::build::<MODE>(
                            raw,
                            fork,
                            0,
                            self.tiering == Tiering::Adaptive && raw.len() > REGION_BYTES,
                            None,
                            &mut self.diagnostic,
                        ));
                        if plan.partial {
                            e.index_region(Arc::clone(&plan));
                        }
                        e.schedule = Some(plan);
                    }
                }
                return (e.buffer(), e.schedule.as_deref().map(|plan| e.handle(plan)));
            }
        }
        let entry = Box::new(Entry {
            raw: raw.clone(),
            fork,
            entered: 1,
            schedule: None,
            directory: None,
            retired_plans: Vec::new(),
        });
        let buffer = entry.buffer();
        if let Some(previous) = self.entries.insert(at, entry) {
            self.retired.push(previous);
        }
        (buffer, None)
    }

    /// Analyze code that became hot inside a running frame. The schedule is
    /// published only while the cache still holds the same code.
    pub(super) fn promote<const MODE: u8>(
        &mut self,
        at: Option<Address>,
        code: &[u8],
        fork: Fork,
        pc: usize,
        recent: &ColdJumps,
    ) -> Plan {
        let partial = code.len() > REGION_BYTES && self.tiering != Tiering::Eager;
        if let Some(e) = at.and_then(|at| self.entries.get_mut(&at)) {
            if e.fork == fork && e.raw.as_ptr() == code.as_ptr() && e.raw.len() == code.len() {
                if let Some(plan) = e.schedule.as_deref().filter(|p| p.target(pc).is_some()) {
                    return e.handle(plan);
                }
                if let Some((plan, _)) = e
                    .directory
                    .as_deref()
                    .and_then(|d| RegionDirectory::lookup(NonNull::from(d), pc))
                {
                    return plan;
                }
                let plan = Arc::new(Schedule::build::<MODE>(
                    code,
                    fork,
                    if partial { pc } else { 0 },
                    partial,
                    Some(recent),
                    &mut self.diagnostic,
                ));

                if partial {
                    e.index_region(Arc::clone(&plan));
                } else {
                    if let Some(previous) = e.schedule.replace(Arc::clone(&plan)) {
                        e.retired_plans.push(previous);
                    }
                }
                return e.handle(&plan);
            }
        }
        Plan::Owned(Arc::new(Schedule::build::<MODE>(
            code,
            fork,
            if partial { pc } else { 0 },
            partial,
            Some(recent),
            &mut self.diagnostic,
        )))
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
    visits: [u8; SEEN],
    proven: u8,
    map: Option<Box<JumpMap>>,
}
const SEEN: usize = 64;
const BACKSTEPS: usize = 64;

impl Default for ColdJumps {
    fn default() -> Self {
        Self {
            seen: [0; SEEN],
            visits: [0; SEEN],
            proven: 0,
            map: None,
        }
    }
}

impl ColdJumps {
    #[inline(always)]
    pub fn arrive(&mut self, pc: usize, patience: &mut u32) -> bool {
        if *patience == u32::MAX {
            return false;
        }
        if *patience == REGION_VISITS {
            let line = ((pc as u32).wrapping_mul(0x9e37_79b1) >> 26) as usize;
            self.visits[line] = self.visits[line].saturating_add(1);
            // In large, branch-heavy contracts a shared internal helper can
            // get three visits during a single straight-line transaction.
            // Require more reuse as the working set of targets grows.
            if self.visits[line] < (self.proven / 3).clamp(3, 48) {
                return false;
            }
            *patience = 0;
        } else {
            *patience = patience.wrapping_sub(1);
        }
        *patience == 0
    }
    pub fn needs_proof(&self, code: &[u8], pc: usize) -> bool {
        let line = ((pc as u32).wrapping_mul(0x9e37_79b1) >> 26) as usize;
        code.get(pc) == Some(&0x5b) && self.seen[line] != pc as u32 + 1
    }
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
            if code.len() > REGION_BYTES {
                self.proven = self.proven.saturating_add(1);
            }
            self.seen[line] = key;
            self.visits[line] = 0;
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
    for _ in 0..=BACKSTEPS {
        let back = cover_backstep(code, at);
        if back == 0 {
            return Some(at);
        }
        at -= back;
    }
    None
}

#[inline(always)]
fn cover_backstep(code: &[u8], at: usize) -> usize {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    if at >= 32 {
        use std::arch::x86_64::*;
        const LIMIT: [i8; 32] = [
            126, 125, 124, 123, 122, 121, 120, 119, 118, 117, 116, 115, 114, 113, 112, 111, 110,
            109, 108, 107, 106, 105, 104, 103, 102, 101, 100, 99, 98, 97, 96, 95,
        ];
        // Signed comparison also rejects all instruction bytes above PUSH32.
        // SAFETY: at <= code.len() and the load starts 32 bytes before at.
        let mask = unsafe {
            let window = _mm256_loadu_si256(code.as_ptr().add(at - 32).cast());
            let limit = _mm256_loadu_si256(LIMIT.as_ptr().cast());
            _mm256_movemask_epi8(_mm256_cmpgt_epi8(window, limit)) as u32
        };
        return if mask == 0 {
            0
        } else {
            mask.leading_zeros() as usize + 1
        };
    }
    for distance in 1..=at.min(32) {
        if (0x5f + distance as u8..=0x7f).contains(&code[at - distance]) {
            return distance;
        }
    }
    0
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
    Leave, Land, Hdr, Step, Jump, JumpI, JumpS, JumpIS, IszeroJumpI, LtJumpI, GtJumpI, EqJumpI,
    PushS, PushW, Pop, PopN, Nip,
    Dup1, Dup2, Dup3, Dup4, Dup5, Dup6, Dup7, Dup8,
    Dup9, Dup10, Dup11, Dup12, Dup13, Dup14, Dup15, Dup16,
    Swap1, Swap2, Swap3, Swap4, Swap5, Swap6, Swap7, Swap8,
    Swap9, Swap10, Swap11, Swap12, Swap13, Swap14, Swap15, Swap16,
    Add, Mul, Sub, Div, Sdiv, Mod, Smod, AddMod, MulMod, SignExtend,
    Lt, Gt, Slt, Sgt, Eq, IsZero, And, Or, Xor, Not, Byte, Shl, Shr, Sar, Clz,
    PushAdd, PushSub, PushMul, PushDiv, PushAnd, PushOr, PushShl, PushShr,
    PushLt, PushGt, PushEq, Mask160,
    ConstDupAddMod, ConstDupMulMod, ConstSwapAddMod, ConstSwapMulMod,
    Hash, Msize, Gas, PushRun, DupImmLtJump, DupImmGtJump, DupImmEqJump, Countdown, PushXor, WideAdd, WideAnd, WideOr, WideXor, DupShiftXor,
    LoadSar, DupAddLoad, DupSwapMul, DupSwapAdd, ConstDiv, DupLtJump, DupGtJump, DupEqJump,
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
                | K::Leave
                | K::Land
                | K::PushRun
                | K::DupImmLtJump
                | K::DupImmGtJump
                | K::DupImmEqJump
                | K::Countdown
                | K::PushXor
                | K::ConstDupAddMod
                | K::ConstDupMulMod
                | K::ConstSwapAddMod
                | K::ConstSwapMulMod
                | K::WideAdd
                | K::WideAnd
                | K::WideOr
                | K::WideXor
                | K::DupShiftXor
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
                | K::LoadSar
                | K::DupAddLoad
                | K::ConstDiv
                | K::DupLtJump
                | K::DupGtJump
                | K::DupEqJump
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

// Sentinel for a frame using per-destination heat instead of a jump budget.
pub(super) const REGION_VISITS: u32 = u32::MAX - 1;
pub(super) const REGION_BYTES: usize = 512;

pub(super) struct Schedule {
    pub literal: Option<super::literal::LiteralExit>,
    pub base: usize,
    pub kinds: Vec<K>,
    pub partial: bool,
    pub destinations: Vec<u32>,
    pub items: Vec<Word>,
    /// Stream index of the header at each JUMPDEST, or u32::MAX.
    pub jump_ip: Vec<u32>,
    pub immediates: Vec<U256>,
    pub moduli: Vec<crate::word::Modulus>,
    pub divisors: Vec<crate::word::LimbDivisor>,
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
        0x20 => (2, 1, 30),
        0x59 => (0, 1, 2),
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
        0x20 => K::Hash,
        0x59 => K::Msize,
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
        0x18 => K::PushXor,
        0x1b => K::PushShl,
        0x1c => K::PushShr,
        0x51 => K::PushMload,
        0x52 => K::PushMstore,
        _ => return None,
    })
}

const MASK160: U256 = U256::from_limbs([u64::MAX, u64::MAX, u32::MAX as u64, 0]);

struct Builder<const PROFILE: bool> {
    kinds: Vec<K>,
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

impl<const PROFILE: bool> Builder<PROFILE> {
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
        if PROFILE {
            self.kinds.resize(self.items.len(), kind);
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

fn intern_modulus(table: &mut Vec<crate::word::Modulus>, value: U256) -> u32 {
    // Constant-pool neighbours commonly reuse the same modulus. Keep the
    // lookup bounded even for bytecode with a different literal at every PC.
    if let Some(index) = table.iter().rev().take(4).position(|m| m.value == value) {
        return (table.len() - 1 - index) as u32;
    }
    let index = table.len() as u32;
    table.push(crate::word::Modulus::new(value));
    index
}

impl Schedule {
    pub fn target(&self, pc: usize) -> Option<u32> {
        self.jump_ip
            .get(pc.checked_sub(self.base)?)
            .copied()
            .filter(|ip| *ip != u32::MAX)
    }
    #[cfg(test)]
    pub fn new(code: &[u8], fork: Fork) -> Self {
        Self::compile::<false>(code, fork, 0, false, None)
    }
    fn build<const MODE: u8>(
        code: &[u8],
        fork: Fork,
        start: usize,
        partial: bool,
        recent: Option<&ColdJumps>,
        diagnostic: &mut Option<Box<trace::Recorder>>,
    ) -> Self {
        if MODE == 2 {
            let begin = std::time::Instant::now();
            let mut plan = Self::compile::<false>(code, fork, start, partial, recent);
            let elapsed = begin.elapsed();
            plan.kinds = Self::compile::<true>(code, fork, start, partial, recent).kinds;
            let mut blocks = 0;
            let mut ip = 0;
            while ip < plan.kinds.len() {
                let kind = plan.kinds[ip];
                blocks += usize::from(kind == K::Hdr);
                ip += 1 + usize::from(kind.has_operand());
            }
            diagnostic.as_deref_mut().unwrap().compiled(blocks, elapsed);
            plan
        } else {
            Self::compile::<false>(code, fork, start, partial, recent)
        }
    }
    fn compile<const PROFILE: bool>(
        raw: &[u8],
        fork: Fork,
        start: usize,
        partial: bool,
        recent: Option<&ColdJumps>,
    ) -> Self {
        // Compile the hot destination and the paths that led to it together.
        // Every seed was proved against this exact code by the running frame.
        // A sparse table or embedded PUSH data between paths is never decoded.
        let mut ranges = Vec::new();
        if partial {
            let mut seeds = vec![start];
            if let Some(recent) = recent {
                // An indirect loop can alternate between a few targets on
                // opposite sides of a jump table. Link its hot cycle in one
                // schedule without decoding the intervening table entries.
                let small_cycle = recent.proven <= 12;
                let span = if small_cycle { 32768 } else { 1024 };
                seeds.extend(
                    recent
                        .seen
                        .iter()
                        .zip(&recent.visits)
                        .filter(|(_, visits)| small_cycle || **visits >= 2)
                        .filter_map(|(key, _)| key.checked_sub(1))
                        .map(|pc| pc as usize)
                        .filter(|pc| pc.abs_diff(start) <= span)
                        .take(7),
                );
            }
            seeds.sort_unstable();
            let mut covered = 0;
            for pc in seeds {
                if pc < covered {
                    continue;
                }
                let mut end = pc;
                while end < raw.len() && end - pc < REGION_BYTES {
                    let op = raw[end];
                    end += 1 + push_len(op);
                    if matches!(op, 0 | 0x56 | 0xf3 | 0xfd | 0xfe | 0xff) {
                        break;
                    }
                }
                covered = end.min(raw.len());
                ranges.push(pc..covered);
            }
        } else {
            ranges.push(0..raw.len());
        }
        let base = ranges[0].start;
        let limit = ranges.last().unwrap().end;
        let compiled_bytes: usize = ranges.iter().map(|r| r.len()).sum();
        let mut b = Builder::<PROFILE> {
            kinds: Vec::new(),
            items: Vec::with_capacity(compiled_bytes / 2 + 8),
            immediates: Vec::new(),
            relocations: Vec::new(),
            header: None,
            gas: 0,
            delta: 0,
            low: 0,
            high: 0,
            length: 0,
        };
        let mut moduli: Vec<crate::word::Modulus> = Vec::new();
        let mut divisors = Vec::new();
        let mut jump_ip = vec![u32::MAX; limit - base];
        let mut destinations = Vec::new();
        for range in ranges {
            let end = range.end;
            let code = &raw[..end];
            let at = |pc: usize| code.get(pc).copied();
            let is_push = |op: u8| (0x5f..=0x7f).contains(&op) && basic(op, fork).is_some();
            let mut pc = range.start;
            // Code after an unconditional exit is unreachable up to the next JUMPDEST.
            let mut dead = false;
            while pc < code.len() {
                let op = code[pc];
                let n = push_len(op);
                if op == 0x5b {
                    b.close();
                    dead = false;
                    if partial {
                        destinations.push(pc as u32);
                    }
                    jump_ip[pc - base] = b.items.len() as u32;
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
                        if op == 0x5a {
                            b.emit(K::Gas, 0);
                        } else if op == 0x55 {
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
                let after_push = next + 1 + at(next).map_or(0, push_len);
                match op {
                    0x90..=0x9e
                        if matches!(code.get(next..next+7),
                    Some([0x60, _, 0x90, 3, 0x80, swap, 0x90]) if *swap == op + 1)
                            && at(next + 7).is_some_and(is_push)
                            && at(next + 8 + push_len(code[next + 7])) == Some(0x57) =>
                    {
                        let push = code[next + 7];
                        for byte in [0x60, 0x90, 3, 0x80, op + 1, 0x90, push, 0x57] {
                            b.account_op(byte, fork);
                        }
                        b.static_jump(K::Countdown, immediate(code, next + 8, push_len(push)));
                        b.items.last_mut().unwrap().raw =
                            u64::from(op - 0x8f) | u64::from(code[next + 1]) << 8;
                        b.close();
                        pc = next + 9 + push_len(push);
                    }
                    0x80 if matches!(
                        code.get(next..next + 4),
                        Some([0x60, _, 0x1b | 0x1c, 0x18])
                    ) && fork >= Fork::Constantinople =>
                    {
                        for byte in [0x60, code[next + 2], 0x18] {
                            b.account_op(byte, fork);
                        }
                        b.emit(
                            K::DupShiftXor,
                            u32::from(code[next + 1]) | u32::from(code[next + 2]) << 8,
                        );
                        pc = next + 4;
                    }
                    0x51 if at(next).is_some_and(is_push)
                        && at(next + 1 + push_len(code[next])) == Some(0x1d)
                        && fork >= Fork::Constantinople =>
                    {
                        let n = push_len(code[next]);
                        let shift = immediate(code, next + 1, n).saturating_to::<u32>().min(255);
                        b.account_op(code[next], fork);
                        b.account_op(0x1d, fork);
                        b.emit(K::LoadSar, shift);
                        pc = next + n + 2;
                    }
                    0x80..=0x8f if at(next) == Some(1) && at(next + 1) == Some(0x51) => {
                        b.account_op(1, fork);
                        b.account_op(0x51, fork);
                        b.emit(K::DupAddLoad, u32::from(op - 0x80));
                        pc = next + 2;
                    }
                    0x80 if at(next) == Some(0x91) && matches!(at(next + 1), Some(1 | 2)) => {
                        let arithmetic = code[next + 1];
                        b.account_op(0x91, fork);
                        b.account_op(arithmetic, fork);
                        b.emit(
                            if arithmetic == 1 {
                                K::DupSwapAdd
                            } else {
                                K::DupSwapMul
                            },
                            0,
                        );
                        pc = next + 2;
                    }
                    0x80..=0x8f
                        if at(next).is_some_and(is_push)
                            && push_len(code[next]) <= 2
                            && matches!(at(after_push), Some(0x10 | 0x11 | 0x14))
                            && at(after_push + 1).is_some_and(is_push)
                            && at(after_push + 2 + push_len(code[after_push + 1]))
                                == Some(0x57) =>
                    {
                        let width = push_len(code[next]);
                        let cmp = after_push;
                        let dest = cmp + 1;
                        let size = push_len(code[dest]);
                        for byte in [code[next], code[cmp], code[dest], 0x57] {
                            b.account_op(byte, fork);
                        }
                        let kind = match code[cmp] {
                            0x10 => K::DupImmLtJump,
                            0x11 => K::DupImmGtJump,
                            _ => K::DupImmEqJump,
                        };
                        b.static_jump(kind, immediate(code, dest + 1, size));
                        b.items.last_mut().unwrap().raw =
                            immediate(code, next + 1, width).as_limbs()[0] << 8
                                | u64::from(op - 0x80);
                        b.close();
                        pc = dest + size + 2;
                    }
                    0x80..=0x8f
                        if matches!(at(next), Some(0x80..=0x8f))
                            && matches!(at(next + 1), Some(0x10 | 0x11 | 0x14))
                            && at(next + 2).is_some_and(is_push)
                            && at(next + 3 + push_len(code[next + 2])) == Some(0x57) =>
                    {
                        let cmp = code[next + 1];
                        let push = code[next + 2];
                        for byte in [code[next], cmp, push, 0x57] {
                            b.account_op(byte, fork);
                        }
                        let kind = match cmp {
                            0x10 => K::DupLtJump,
                            0x11 => K::DupGtJump,
                            _ => K::DupEqJump,
                        };
                        let target = immediate(code, next + 3, push_len(push));
                        b.static_jump(kind, target);
                        // Static relocation fills the high half of this operand.
                        b.items.last_mut().unwrap().raw =
                            u64::from(op - 0x80) | u64::from(code[next] - 0x80) << 8;
                        b.close();
                        pc = next + 4 + push_len(push);
                    }
                    0x5f..=0x7f => {
                        let value = immediate(code, pc + 1, n);
                        let small = u32::try_from(value).ok();
                        let follow = at(next).filter(|f| basic(*f, fork).is_some());
                        pc = next + 1;
                        match (follow, small) {
                            (Some(push), _)
                                if is_push(push)
                                    && at(next + 1 + push_len(push)).is_some_and(is_push) =>
                            {
                                let start = b.immediates.len();
                                b.immediates.push(value);
                                pc = next;
                                while let Some(byte) = at(pc).filter(|byte| is_push(*byte)) {
                                    let width = push_len(byte);
                                    let end = pc + 1 + width;
                                    if b.immediates.len() - start >= 16 {
                                        break;
                                    }
                                    // Keep a trailing PUSH available for the next fused instruction.
                                    if at(end).is_some_and(|f| {
                                        push_fused(f).is_some()
                                            || matches!(f, 0x56 | 0x57 | 0x80..=0x9f)
                                    }) {
                                        break;
                                    }
                                    b.account_op(byte, fork);
                                    b.immediates.push(immediate(code, pc + 1, width));
                                    pc = end;
                                }
                                let count = b.immediates.len() - start;
                                let (_, operand) = b.emit(K::PushRun, start as u32);
                                b.items[operand].raw = (start as u64) << 32 | count as u64;
                            }

                            (Some(dup @ 0x80..=0x8f), _)
                                if matches!(at(next + 1), Some(0x80..=0x8f))
                                    && matches!(at(next + 2), Some(8 | 9)) =>
                            {
                                let second = code[next + 1];
                                let op = code[next + 2];
                                for byte in [dup, second, op] {
                                    b.account_op(byte, fork);
                                }
                                let index = intern_modulus(&mut moduli, value);
                                let kind = if op == 8 {
                                    K::ConstDupAddMod
                                } else {
                                    K::ConstDupMulMod
                                };
                                let (_, operand) = b.emit(kind, index);
                                b.items[operand].raw = (u64::from(index) << 32)
                                    | u64::from(dup - 0x80)
                                    | u64::from(second - 0x80) << 8;
                                pc = next + 3;
                            }
                            (Some(0x91), _) if matches!(at(next + 1), Some(8 | 9)) => {
                                let op = code[next + 1];
                                b.account_op(0x91, fork);
                                b.account_op(op, fork);
                                b.emit(
                                    if op == 8 {
                                        K::ConstSwapAddMod
                                    } else {
                                        K::ConstSwapMulMod
                                    },
                                    intern_modulus(&mut moduli, value),
                                );
                                pc = next + 2;
                            }
                            (Some(0x90), _)
                                if at(next + 1) == Some(4)
                                    && value != U256::ZERO
                                    && value.bit_len() <= 64 =>
                            {
                                b.account_op(0x90, fork);
                                b.account_op(4, fork);
                                b.emit(K::ConstDiv, divisors.len() as u32);
                                divisors.push(crate::word::LimbDivisor::new(value.as_limbs()[0]));
                                pc = next + 2;
                            }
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
                            (Some(f @ (1 | 0x16..=0x18)), None) => {
                                let kind = match f {
                                    1 => K::WideAdd,
                                    0x16 => K::WideAnd,
                                    0x17 => K::WideOr,
                                    _ => K::WideXor,
                                };
                                b.account_op(f, fork);
                                b.emit(kind, b.immediates.len() as u32);
                                b.immediates.push(value);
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
            b.emit(if end < raw.len() { K::Leave } else { K::Step }, end as u32);
        }
        for (first, operand, target) in std::mem::take(&mut b.relocations) {
            // A relative displacement of zero marks an invalid destination,
            // which traps only when the jump is taken.
            let dest = target.and_then(|pc| {
                if let Some(&ip) = jump_ip
                    .get(pc.wrapping_sub(base))
                    .filter(|ip| **ip != u32::MAX)
                {
                    Some(ip)
                } else if partial && raw.get(pc) == Some(&0x5b) {
                    // Validate this external target only if execution takes the edge.
                    Some(b.emit(K::Land, pc as u32).0 as u32)
                } else {
                    None
                }
            });
            let displacement = dest.map_or(0, |ip| (i64::from(ip) - first as i64) as i32);
            // SAFETY: relocations name operand words written by `emit`.
            let raw = unsafe { b.items[operand].raw };
            b.items[operand] = Word {
                raw: raw | u64::from(displacement as u32) << 32,
            };
        }
        Self {
            literal: if start == 0 {
                super::literal::LiteralExit::analyze(raw, fork)
            } else {
                None
            },
            kinds: b.kinds,
            base,
            destinations,
            partial,
            items: b.items,
            jump_ip,
            moduli,
            divisors,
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
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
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
