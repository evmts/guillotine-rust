use super::analysis::{ColdJumps, Word, immediate, push_len};
use super::stack::Stack;
use super::*;
use crate::word::{binary, ternary, unary};
use std::ops::Range;

type EvmResult<T> = Result<T, ()>;

pub(super) struct Frame<'a> {
    ctx: Context,
    code: Buffer<'a>,
    input: Buffer<'a>,
    pub stack: Stack,
    pub memory: Vec<u8>,
    pub(super) returned: Vec<u8>,
    pc: usize,
    gas: u64,
    pub(super) jumps: Option<Box<ColdJumps>>,
    /// Taken jumps left before Tier 0 hands this frame to Tier 1.
    patience: u32,
    /// Cache key of the code, absent for initcode.
    source: Option<Address>,
    schedule: Option<analysis::Plan>,
    directory: Option<analysis::DirectoryHandle>,
    // Borrowed from `schedule`, which the frame keeps alive.
    items: *const Word,
    jump_table: *const u32,
    jump_len: usize,
    jump_base: usize,
    immediates: *const U256,
    // Tier 0 dispatch: the code bounds and the fork's opcode handler table.
    code_start: *const u8,
    code_end: *const u8,
    cold_table: *const hot::Handler,
    /// Tier 1 cursor: the stream index at which to resume.
    ip: u32,
    pending: Option<Exit>,
    /// Native stack address below which the stable dispatcher unwinds.
    #[cfg_attr(feature = "nightly-tco", allow(dead_code))]
    native_floor: usize,
}
fn addr(x: U256) -> Address {
    Address::from_slice(&x.to_be_bytes::<32>()[12..])
}
fn as_word(x: Address) -> U256 {
    U256::from_be_slice(x.as_slice())
}
fn words(bytes: usize) -> u64 {
    (bytes as u64).div_ceil(32)
}
fn u64_sat(x: U256) -> u64 {
    u64::try_from(x).unwrap_or(u64::MAX)
}
fn usize_sat(x: U256) -> usize {
    usize::try_from(x).unwrap_or(usize::MAX)
}

pub(super) fn memory_region(
    memory: &mut Vec<u8>,
    gas: &mut u64,
    offset: U256,
    len: U256,
) -> EvmResult<Range<usize>> {
    if len.is_zero() {
        return Ok(0..0);
    }
    let start = usize::try_from(offset).map_err(|_| ())?;
    let end = start
        .checked_add(usize::try_from(len).map_err(|_| ())?)
        .ok_or(())?;
    if end > memory.len() {
        let old = words(memory.len()) as u128;
        let new = words(end) as u128;
        let price = |n: u128| 3 * n + n * n / 512;
        let expansion = u64::try_from(price(new) - price(old)).map_err(|_| ())?;
        *gas = gas.checked_sub(expansion).ok_or(())?;
        let size = usize::try_from(32 * new).map_err(|_| ())?;
        memory.try_reserve(size - memory.len()).map_err(|_| ())?;
        memory.resize(size, 0);
    }
    Ok(start..end)
}

impl<'a> Frame<'a> {
    pub fn new(invocation: Invocation<'a>, stack: Stack, memory: Vec<u8>) -> (Self, Completion) {
        let mut frame = Self {
            ctx: invocation.ctx,
            code: invocation.code,
            input: invocation.input,
            gas: invocation.gas,
            stack,
            memory,
            returned: Vec::new(),
            pc: 0,
            jumps: None,
            patience: invocation.patience,
            source: invocation.source,
            schedule: None,
            directory: None,
            items: std::ptr::null(),
            jump_table: std::ptr::null(),
            jump_len: 0,
            jump_base: 0,
            immediates: std::ptr::null(),
            code_start: std::ptr::null(),
            code_end: std::ptr::null(),
            cold_table: std::ptr::null(),
            ip: 0,
            pending: None,
            native_floor: 0,
        };
        let code = frame.code_bytes().as_ptr_range();
        (frame.code_start, frame.code_end) = (code.start, code.end);
        if let Some(schedule) = invocation.schedule {
            frame.attach(schedule);
        }
        (frame, invocation.completion)
    }
    fn attach(&mut self, schedule: analysis::Plan) {
        if let analysis::Plan::Cached(_, directory) = &schedule {
            self.directory = *directory;
        }
        self.switch(schedule);
    }

    fn known_region(&self, pc: usize) -> bool {
        self.directory
            .and_then(|d| analysis::RegionDirectory::lookup(d, pc))
            .is_some()
    }

    #[inline]
    fn relink(&mut self, pc: usize) -> bool {
        let Some((plan, ip)) = self
            .directory
            .and_then(|d| analysis::RegionDirectory::lookup(d, pc))
        else {
            return false;
        };
        self.switch(plan);
        self.ip = ip;
        true
    }
    fn switch(&mut self, schedule: analysis::Plan) {
        self.items = schedule.items.as_ptr();
        self.jump_table = schedule.jump_ip.as_ptr();
        self.jump_len = schedule.jump_ip.len();
        self.jump_base = schedule.base;
        self.immediates = schedule.immediates.as_ptr();
        self.schedule = Some(schedule);
    }
    /// The executing code. The buffer is immutable and outlives the frame's
    /// execution, so the borrow is detached from `self`.
    #[inline(always)]
    fn code_bytes<'c>(&self) -> &'c [u8] {
        let code: &[u8] = &self.code;
        // SAFETY: see above. Moving the frame does not move the bytes.
        unsafe { &*(code as *const [u8]) }
    }
    #[inline(always)]
    fn input_bytes<'c>(&self) -> &'c [u8] {
        let input: &[u8] = &self.input;
        // SAFETY: as for `code_bytes`.
        unsafe { &*(input as *const [u8]) }
    }
    fn charge(&mut self, gas: u64) -> EvmResult<()> {
        self.gas = self.gas.checked_sub(gas).ok_or(())?;
        Ok(())
    }
    #[inline(always)]
    fn pop(&mut self) -> EvmResult<U256> {
        self.stack.pop()
    }
    #[inline(always)]
    fn push(&mut self, v: U256) -> EvmResult<()> {
        self.stack.push(v)
    }
    fn region(&mut self, offset: U256, len: U256) -> EvmResult<Range<usize>> {
        memory_region(&mut self.memory, &mut self.gas, offset, len)
    }
    fn mem_args(&mut self) -> EvmResult<Range<usize>> {
        let offset = self.pop()?;
        let len = self.pop()?;
        self.region(offset, len)
    }
    fn needs_proof(&self, pc: usize) -> bool {
        self.jumps
            .as_deref()
            .map_or(self.code_bytes().get(pc) == Some(&0x5b), |j| {
                j.needs_proof(self.code_bytes(), pc)
            })
    }
    #[inline]
    fn valid_jump(&mut self, pc: usize) -> bool {
        let code = self.code_bytes();
        self.jumps
            .get_or_insert_with(Box::default)
            .validate(code, pc)
    }
    /// Tier 0 jump. Reports whether the frame has now jumped often enough
    /// to be worth analyzing.
    #[inline(always)]
    fn jump<const MODE: u8>(&mut self, vm: &mut Vm, target: U256) -> EvmResult<bool> {
        let pc = usize::try_from(target).map_err(|_| ())?;
        if MODE == 2 && self.needs_proof(pc) {
            vm.cache.recorder().proof();
        }
        if !self.valid_jump(pc) {
            return Err(());
        }
        self.pc = pc;
        Ok(self.ready_for_tier(pc))
    }
    #[inline]
    fn ready_for_tier(&mut self, pc: usize) -> bool {
        self.known_region(pc)
            || self
                .jumps
                .as_deref_mut()
                .unwrap()
                .arrive(pc, &mut self.patience)
    }
    fn write_access(&self) -> EvmResult<()> {
        if self.ctx.read_only { Err(()) } else { Ok(()) }
    }

    /// Analyze the code and continue in Tier 1 from the JUMPDEST at `pc`.
    #[cold]
    fn promote<const MODE: u8>(&mut self, vm: &mut Vm) {
        if MODE == 2 {
            vm.cache.recorder().promotion();
        }
        if self.relink(self.pc) {
            return;
        }
        let schedule = vm.cache.promote::<MODE>(
            self.source,
            self.code_bytes(),
            vm.fork,
            self.pc,
            self.jumps.as_deref().unwrap(),
        );
        // A validated jump has just landed on this destination.
        self.ip = schedule.target(self.pc).expect("proven destination");
        assert_ne!(self.ip, u32::MAX, "promotion away from a JUMPDEST");
        self.attach(schedule);
    }

    #[cfg(test)]
    pub fn execute(&mut self, vm: &mut Vm) -> EvmResult<Exit> {
        self.execute_mode::<0>(vm)
    }

    pub fn execute_mode<const MODE: u8>(&mut self, vm: &mut Vm) -> EvmResult<Exit> {
        loop {
            if self.schedule.is_some() {
                match (if MODE == 2 {
                    hot::profile(self, vm)
                } else {
                    hot::run(self, vm)
                })? {
                    Exit::ContinueCold => {
                        self.schedule = None;
                        self.patience = analysis::REGION_VISITS;
                        // Both a taken edge and fallthrough arrive at a genuine
                        // instruction boundary. Count heat at this destination.
                        if self.code_bytes().get(self.pc) == Some(&0x5b) {
                            if self.relink(self.pc) {
                                continue;
                            }
                            if MODE == 2 && self.needs_proof(self.pc) {
                                vm.cache.recorder().proof();
                            }
                            if self.valid_jump(self.pc)
                                && self
                                    .jumps
                                    .as_deref_mut()
                                    .unwrap()
                                    .arrive(self.pc, &mut self.patience)
                            {
                                self.promote::<MODE>(vm);
                                continue;
                            }
                        }
                    }
                    exit => return Ok(exit),
                }
            }
            if MODE == 0 {
                match hot::run_cold(self, vm)? {
                    Some(exit) => return Ok(exit),
                    None => self.promote::<MODE>(vm),
                }
            } else {
                loop {
                    let pc = self.pc;
                    let op = self.code_bytes().get(pc).copied();
                    if let Some(op) = op {
                        if MODE == 1 {
                            vm.cache.recorder().step(
                                pc,
                                op,
                                self.gas,
                                self.ctx.depth,
                                self.stack.words(),
                                self.memory.len(),
                                vm.refund,
                                vm.fork,
                            );
                        } else if MODE == 3 {
                            vm.cache.recorder().opcode(op);
                        } else {
                            vm.cache.recorder().raw();
                        }
                    }
                    if let Some(exit) = self.step::<false, MODE>(vm)? {
                        return Ok(exit);
                    }
                    if MODE == 2 && self.patience == 0 {
                        self.promote::<MODE>(vm);
                        break;
                    }
                }
            }
        }
    }

    #[inline(never)]
    fn step_one(&mut self, vm: &mut Vm) -> EvmResult<Option<Exit>> {
        self.step::<false, 0>(vm)
    }

    // The general interpreter. Both tiers call it for single instructions
    // they do not specialize. With COLD set it keeps going until the frame
    // exits or earns promotion, which is the reference Tier 0 loop.
    #[inline(always)]
    fn step<const COLD: bool, const MODE: u8>(&mut self, vm: &mut Vm) -> EvmResult<Option<Exit>> {
        let code = self.code_bytes();
        let fork = vm.fork;
        loop {
            let pc = self.pc;
            let op = code.get(pc).copied().unwrap_or(0);
            self.pc += 1;
            macro_rules! push {
                ($v:expr) => {{
                    let v = $v;
                    self.push(v)?;
                }};
            }
            macro_rules! bin {
                ($gas:expr) => {{
                    self.charge($gas)?;
                    let a = self.pop()?;
                    let b = self.pop()?;
                    push!(binary(op, a, b));
                }};
            }
            macro_rules! field {
                ($v:expr) => {{
                    self.charge(2)?;
                    push!($v);
                }};
            }
            match op {
                0x00 => return Ok(Some(Exit::Halt(Outcome::ok(self.gas, Vec::new())))),
                0x01 | 0x03 | 0x10..=0x14 | 0x16..=0x18 | 0x1a => bin!(3),
                0x02 | 0x04..=0x07 | 0x0b => bin!(5),
                0x08 | 0x09 => {
                    self.charge(8)?;
                    let a = self.pop()?;
                    let b = self.pop()?;
                    let m = self.pop()?;
                    push!(ternary(op, a, b, m));
                }
                0x0a => {
                    let a = self.pop()?;
                    let b = self.pop()?;
                    self.charge(
                        10 + b.bit_len().div_ceil(8) as u64
                            * if fork >= Fork::Spurious { 50 } else { 10 },
                    )?;
                    push!(binary(op, a, b));
                }
                0x15 | 0x19 => {
                    self.charge(3)?;
                    let a = self.pop()?;
                    push!(unary(op, a));
                }
                0x1b..=0x1d if fork >= Fork::Constantinople => bin!(3),
                0x1e if fork >= Fork::Osaka => {
                    self.charge(5)?;
                    let a = self.pop()?;
                    push!(unary(op, a));
                }
                0x20 => {
                    let r = self.mem_args()?;
                    self.charge(30 + 6 * words(r.len()))?;
                    push!(crate::hash::memory_hash(&self.memory[r]));
                }
                0x30 => field!(as_word(self.ctx.address)),
                0x31 => {
                    let a = addr(self.pop()?);
                    self.charge(account_cost(vm, a, 20, 400, 700))?;
                    push!(vm.balance(a));
                }
                0x32 => field!(as_word(vm.env.origin)),
                0x33 => field!(as_word(self.ctx.caller)),
                0x34 => field!(self.ctx.value),
                0x35 => {
                    self.charge(3)?;
                    let idx = usize_sat(self.pop()?);
                    let mut bytes = [0; 32];
                    copy_padded(&mut bytes, self.input_bytes(), idx);
                    push!(U256::from_be_bytes(bytes));
                }
                0x36 => field!(U256::from(self.input_bytes().len())),
                0x37 | 0x39 | 0x3c | 0x3e => {
                    if op == 0x3e && fork < Fork::Byzantium {
                        return Err(());
                    }
                    let external = if op == 0x3c {
                        let a = addr(self.pop()?);
                        self.charge(account_cost(vm, a, 20, 700, 700))?;
                        Some(a)
                    } else {
                        self.charge(3)?;
                        None
                    };
                    let dst = self.pop()?;
                    let src = self.pop()?;
                    let len = self.pop()?;
                    if op == 0x3e
                        && src
                            .checked_add(len)
                            .is_none_or(|v| v > U256::from(self.returned.len()))
                    {
                        return Err(());
                    }
                    let r = self.region(dst, len)?;
                    self.charge(3 * words(r.len()))?;
                    let source = match op {
                        0x37 => self.input_bytes(),
                        0x39 => code,
                        0x3c => vm.code(external.unwrap()),
                        _ => &self.returned,
                    };
                    copy_padded(&mut self.memory[r], source, usize_sat(src));
                }
                0x38 => field!(U256::from(code.len())),
                0x3a => field!(vm.env.gas_price),
                0x3b => {
                    let a = addr(self.pop()?);
                    self.charge(account_cost(vm, a, 20, 700, 700))?;
                    push!(U256::from(vm.code(a).len()));
                }
                0x3d if fork >= Fork::Byzantium => field!(U256::from(self.returned.len())),
                0x3f if fork >= Fork::Constantinople => {
                    let a = addr(self.pop()?);
                    self.charge(account_cost(vm, a, 400, 400, 700))?;
                    push!(if vm.dead(a) {
                        U256::ZERO
                    } else {
                        U256::from_be_slice(keccak256(vm.code(a)).as_slice())
                    });
                }
                0x40 => {
                    self.charge(20)?;
                    let n = u64_sat(self.pop()?);
                    let hash = if n < vm.env.number && vm.env.number - n <= 256 {
                        vm.env.block_hashes.get(&n).copied().unwrap_or_default()
                    } else {
                        B256::ZERO
                    };
                    push!(U256::from_be_slice(hash.as_slice()));
                }
                0x41 => field!(as_word(vm.env.coinbase)),
                0x42 => field!(U256::from(vm.env.timestamp)),
                0x43 => field!(U256::from(vm.env.number)),
                0x44 => field!(if fork >= Fork::Paris {
                    vm.env.prevrandao
                } else {
                    vm.env.difficulty
                }),
                0x45 => field!(U256::from(vm.env.gas_limit)),
                0x46 if fork >= Fork::Istanbul => field!(vm.env.chain_id),
                0x47 if fork >= Fork::Istanbul => {
                    self.charge(5)?;
                    push!(vm.balance(self.ctx.address));
                }
                0x48 if fork >= Fork::London => field!(vm.env.base_fee),
                0x49 if fork >= Fork::Cancun => {
                    self.charge(3)?;
                    let n = usize_sat(self.pop()?);
                    push!(
                        vm.env
                            .blob_hashes
                            .get(n)
                            .map_or(U256::ZERO, |h| U256::from_be_slice(h.as_slice()))
                    );
                }
                0x4a if fork >= Fork::Cancun => field!(vm.env.blob_base_fee),
                0x50 => {
                    self.charge(2)?;
                    self.pop()?;
                }
                0x51..=0x53 => {
                    self.charge(3)?;
                    let pos = self.pop()?;
                    let size = if op == 0x53 { 1 } else { 32 };
                    let r = self.region(pos, U256::from(size))?;
                    match op {
                        0x51 => push!(U256::from_be_slice(&self.memory[r])),
                        0x52 => {
                            let v = self.pop()?;
                            self.memory[r].copy_from_slice(&v.to_be_bytes::<32>());
                        }
                        _ => {
                            let v = self.pop()?;
                            self.memory[r.start] = v.as_limbs()[0] as u8;
                        }
                    }
                }
                0x54 => {
                    let k = self.pop()?;
                    let at = vm.storage_slot(self.ctx.address, k);
                    let cost = if fork >= Fork::Berlin {
                        if vm.warm_slot_at(at) { 2100 } else { 100 }
                    } else if fork >= Fork::Istanbul {
                        800
                    } else if fork >= Fork::Tangerine {
                        200
                    } else {
                        50
                    };
                    self.charge(cost)?;
                    push!(vm.slots.slots[at].value);
                }
                0x55 => self.sstore(vm)?,
                0x56 => {
                    self.charge(8)?;
                    let target = self.pop()?;
                    if self.jump::<MODE>(vm, target)? && COLD {
                        return Ok(None);
                    }
                }
                0x57 => {
                    self.charge(10)?;
                    let target = self.pop()?;
                    if !self.pop()?.is_zero() && self.jump::<MODE>(vm, target)? && COLD {
                        return Ok(None);
                    }
                }
                0x58 => field!(U256::from(pc)),
                0x59 => field!(U256::from(self.memory.len())),
                0x5a => {
                    self.charge(2)?;
                    push!(U256::from(self.gas));
                }
                0x5b => self.charge(1)?,
                0x5c if fork >= Fork::Cancun => {
                    self.charge(100)?;
                    let k = self.pop()?;
                    push!(vm.transient(self.ctx.address, k));
                }
                0x5d if fork >= Fork::Cancun => {
                    self.write_access()?;
                    self.charge(100)?;
                    let k = self.pop()?;
                    let v = self.pop()?;
                    vm.set_transient(self.ctx.address, k, v);
                }
                0x5e if fork >= Fork::Cancun => {
                    let dst = self.pop()?;
                    let src = self.pop()?;
                    let len = self.pop()?;
                    let from = self.region(src, len)?;
                    let to = self.region(dst, len)?;
                    self.charge(3 + 3 * words(to.len()))?;
                    self.memory.copy_within(from, to.start);
                }
                0x5f if fork >= Fork::Shanghai => field!(U256::ZERO),
                0x60..=0x7f => {
                    self.charge(3)?;
                    let len = push_len(op);
                    push!(immediate(code, self.pc, len));
                    self.pc += len;
                }
                0x80..=0x8f => {
                    self.charge(3)?;
                    self.stack.dup(usize::from(op - 0x7f))?;
                }
                0x90..=0x9f => {
                    self.charge(3)?;
                    self.stack.swap(usize::from(op - 0x8f))?;
                }
                0xa0..=0xa4 => {
                    self.write_access()?;
                    let r = self.mem_args()?;
                    let n = (op - 0xa0) as u64;
                    self.charge(375 * (1 + n) + 8 * r.len() as u64)?;
                    let mut topics = [B256::ZERO; 4];
                    let topics = &mut topics[..n as usize];
                    for topic in &mut *topics {
                        *topic = B256::from(self.pop()?.to_be_bytes::<32>());
                    }
                    if let Some(log) = &mut vm.encoded_logs {
                        log.append(self.ctx.address, topics, &self.memory[r]);
                    } else {
                        vm.logs
                            .push((self.ctx.address, topics.to_vec(), self.memory[r].to_vec()));
                    }
                }
                // A call that completes without a child frame continues in
                // line. In Tier 0, returning `None` would request promotion.
                0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xfa
                    if match op {
                        0xf4 => fork >= Fork::Homestead,
                        0xf5 => fork >= Fork::Constantinople,
                        0xfa => fork >= Fork::Byzantium,
                        _ => true,
                    } =>
                {
                    let entered = match op {
                        0xf0 => self.create(vm, false)?,
                        0xf5 => self.create(vm, true)?,
                        _ => self.call::<MODE>(vm, op)?,
                    };
                    if entered.is_some() {
                        return Ok(entered);
                    }
                }
                0xf3 | 0xfd if op == 0xf3 || fork >= Fork::Byzantium => {
                    let r = self.mem_args()?;
                    self.returned.clear();
                    self.returned.extend_from_slice(&self.memory[r]);
                    return Ok(Some(Exit::Halt(Outcome {
                        success: op == 0xf3,
                        reverted: op == 0xfd,
                        gas_remaining: self.gas,
                        output: std::mem::take(&mut self.returned),
                    })));
                }
                0xff => {
                    self.selfdestruct(vm)?;
                    return Ok(Some(Exit::Halt(Outcome::ok(self.gas, Vec::new()))));
                }
                _ => return Err(()),
            }
            if !COLD {
                return Ok(None);
            }
        }
    }
    fn sstore(&mut self, vm: &mut Vm) -> EvmResult<()> {
        let k = self.pop()?;
        let new = self.pop()?;
        self.gas = sstore(vm, &self.ctx, k, new, self.gas)?;
        Ok(())
    }
    fn call<const MODE: u8>(&mut self, vm: &mut Vm, op: u8) -> EvmResult<Option<Exit>> {
        let with_value = matches!(op, 0xf1 | 0xf2);
        let args = self.stack.pop_slice(if with_value { 7 } else { 6 })?;
        let ([out_len, out_offset, in_len, in_offset], call) =
            args.split_first_chunk::<4>().unwrap();
        let (amount, address, requested) = match *call {
            [address, requested] => (U256::ZERO, address, requested),
            [amount, address, requested] => (amount, address, requested),
            _ => unreachable!("CALL operand count"),
        };
        let to = addr(address);
        if op == 0xf1 && !amount.is_zero() && self.ctx.read_only {
            return Err(());
        }
        let from = memory_region(&mut self.memory, &mut self.gas, *in_offset, *in_len)?;
        let out = memory_region(&mut self.memory, &mut self.gas, *out_offset, *out_len)?;
        let mut base = account_cost(vm, to, 40, 700, 700);
        let (delegate, dead) = vm.probe(to);
        if let Some(delegate) = delegate {
            base += if vm.warm_address(delegate) { 2600 } else { 100 };
        }
        if !amount.is_zero() {
            base += 9000;
        }
        if op == 0xf1 && dead && (vm.fork < Fork::Spurious || !amount.is_zero()) {
            base += 25000;
        }
        self.charge(base)?;
        let forwarded = if vm.fork >= Fork::Tangerine {
            u64_sat(requested).min(self.gas - self.gas / 64)
        } else {
            u64::try_from(requested).map_err(|_| ())?
        };
        self.charge(forwarded)?;
        let gas = forwarded + if !amount.is_zero() { 2300 } else { 0 };
        let caller = self.ctx.address;
        let mut child = self.ctx;
        child.depth += 1;
        child.read_only |= op == 0xfa;
        if op != 0xf4 {
            child.caller = caller;
            child.value = amount;
        }
        if op == 0xf1 || op == 0xfa {
            child.address = to;
        }
        let transfer = match op {
            0xf1 => Some((caller, to, amount)),
            0xf2 => Some((caller, caller, amount)),
            0xfa => Some((caller, to, U256::ZERO)),
            _ => None,
        };
        // The child reads its input from this frame's memory, which stays
        // untouched while the frame is suspended.
        let input = &self.memory[from];
        let start = vm.message::<MODE>(
            child,
            to,
            transfer,
            Buffer::Parent(input.as_ptr(), input.len()),
            gas,
            &mut self.returned,
        );
        self.suspend(vm, start, Resume::Call(out))
    }
    fn create(&mut self, vm: &mut Vm, salted: bool) -> EvmResult<Option<Exit>> {
        self.write_access()?;
        let amount = self.pop()?;
        let offset = self.pop()?;
        let len = self.pop()?;
        if vm.fork >= Fork::Shanghai && len > U256::from(49152) {
            return Err(());
        }
        let r = self.region(offset, len)?;
        let salt = if salted { Some(self.pop()?) } else { None };
        let unit = if salted { 6 } else { 0 } + if vm.fork >= Fork::Shanghai { 2 } else { 0 };
        self.charge(32000 + unit * words(r.len()))?;
        self.returned.clear();
        let caller = self.ctx.address;
        let nonce = vm.state.get(&caller).map_or(0, |x| x.nonce);
        if self.ctx.depth >= 1024 || amount > vm.balance(caller) || nonce == u64::MAX {
            self.push(U256::ZERO)?;
            return Ok(None);
        }
        vm.ensure(caller);
        vm.undo.push(Undo::Nonce(caller, nonce));
        vm.state.get_mut(&caller).unwrap().nonce += 1;
        let init = &self.memory[r];
        let a = if let Some(s) = salt {
            let mut bytes = [0u8; 85];
            bytes[0] = 255;
            bytes[1..21].copy_from_slice(caller.as_slice());
            bytes[21..53].copy_from_slice(&s.to_be_bytes::<32>());
            bytes[53..].copy_from_slice(keccak256(init).as_slice());
            Address::from_slice(&keccak256(bytes)[12..])
        } else {
            create_address(caller, nonce)
        };
        if vm.fork >= Fork::Berlin {
            vm.warm_address(a);
        }
        let gas = if vm.fork >= Fork::Tangerine {
            self.gas - self.gas / 64
        } else {
            self.gas
        };
        self.gas -= gas;
        let start = vm.deploy(
            Context {
                address: a,
                caller,
                value: amount,
                read_only: false,
                depth: self.ctx.depth + 1,
            },
            Buffer::Parent(init.as_ptr(), init.len()),
            gas,
        );
        self.suspend(vm, start, Resume::Create(a))
    }

    fn suspend(
        &mut self,
        vm: &mut Vm,
        start: Start<'static>,
        resume: Resume,
    ) -> EvmResult<Option<Exit>> {
        match start {
            Start::Complete(result) => {
                self.resume(resume, result);
                Ok(None)
            }
            Start::Execute(child) => {
                vm.child = Some((child, resume));
                Ok(Some(Exit::Enter))
            }
        }
    }
    pub(super) fn resume(&mut self, resume: Resume, res: Outcome) {
        self.gas += res.gas_remaining;
        let top = match resume {
            Resume::Call(out) => {
                let len = out.len().min(res.output.len());
                self.memory[out.start..out.start + len].copy_from_slice(&res.output[..len]);
                self.returned = res.output;
                U256::from(res.success as u8)
            }
            Resume::Create(a) => {
                if res.reverted {
                    self.returned = res.output;
                }
                if res.success { as_word(a) } else { U256::ZERO }
            }
        };
        // Each CALL/CREATE removed at least three arguments before suspending.
        let _ = self.stack.push(top);
    }
    fn selfdestruct(&mut self, vm: &mut Vm) -> EvmResult<()> {
        self.write_access()?;
        let target = addr(self.pop()?);
        let source = self.ctx.address;
        let balance = vm.balance(source);
        let mut cost = if vm.fork >= Fork::Tangerine { 5000 } else { 0 };
        if vm.fork >= Fork::Berlin && vm.warm_address(target) {
            cost += 2600;
        }
        if vm.fork >= Fork::Tangerine
            && vm.dead(target)
            && (vm.fork < Fork::Spurious || !balance.is_zero())
        {
            cost += 25000;
        }
        self.charge(cost)?;
        let delete = vm.fork < Fork::Cancun || vm.created.contains(&source);
        if delete && vm.destruct.insert(source) {
            vm.undo.push(Undo::Destruct(source));
            if vm.fork < Fork::London {
                vm.refund += 24000;
            }
        }
        vm.transfer(source, target, balance);
        if delete && target == source {
            vm.set_balance(source, U256::ZERO);
        }
        Ok(())
    }
}
/// SSTORE under every fork's metering. Returns the gas left after the write.
fn sstore(vm: &mut Vm, ctx: &Context, k: U256, new: U256, gas: u64) -> EvmResult<u64> {
    if ctx.read_only || (vm.fork >= Fork::Istanbul && gas <= 2300) {
        return Err(());
    }
    let mut gas = gas;
    let mut charge = |amount: u64| -> EvmResult<()> {
        gas = gas.checked_sub(amount).ok_or(())?;
        Ok(())
    };
    let a = ctx.address;
    let at = vm.storage_slot(a, k);
    let old = vm.slots.slots[at].value;
    if vm.fork >= Fork::Berlin && vm.warm_slot_at(at) {
        charge(2100)?;
    }
    let clear = if vm.fork >= Fork::London { 4800 } else { 15000 };
    let cost = if vm.fork == Fork::Constantinople || vm.fork >= Fork::Istanbul {
        let read = if vm.fork >= Fork::Berlin {
            100
        } else if vm.fork >= Fork::Istanbul {
            800
        } else {
            200
        };
        let reset = if vm.fork >= Fork::Berlin { 2900 } else { 5000 };
        let original = vm.slots.slots[at].original;
        if old == new {
            read
        } else if original == old {
            if original.is_zero() {
                20000
            } else {
                if new.is_zero() {
                    vm.refund += clear;
                }
                reset
            }
        } else {
            if !original.is_zero() {
                if old.is_zero() {
                    vm.refund -= clear;
                }
                if new.is_zero() {
                    vm.refund += clear;
                }
            }
            if original == new {
                vm.refund += if original.is_zero() {
                    20000 - read
                } else {
                    reset - read
                };
            }
            read
        }
    } else if old.is_zero() && !new.is_zero() {
        20000
    } else {
        if !old.is_zero() && new.is_zero() {
            vm.refund += 15000;
        }
        5000
    };
    charge(cost as u64)?;
    if old != new {
        vm.set_storage(at, new);
    }
    Ok(gas)
}
fn account_cost(
    vm: &mut Vm,
    address: Address,
    frontier: u64,
    tangerine: u64,
    istanbul: u64,
) -> u64 {
    if vm.fork >= Fork::Berlin {
        if vm.warm_address(address) { 2600 } else { 100 }
    } else if vm.fork >= Fork::Istanbul {
        istanbul
    } else if vm.fork >= Fork::Tangerine {
        tangerine
    } else {
        frontier
    }
}
fn copy_padded(dst: &mut [u8], src: &[u8], offset: usize) {
    let data = src.get(offset..).unwrap_or_default();
    let n = dst.len().min(data.len());
    dst[..n].copy_from_slice(&data[..n]);
    dst[n..].fill(0);
}

#[path = "hot.rs"]
pub(super) mod hot;

#[cfg(test)]
mod tier_tests {
    use super::analysis::Schedule;
    use super::*;

    fn frame<'a>(code: &'a [u8], gas: u64, schedule: Option<Arc<Schedule>>) -> Frame<'a> {
        Frame::new(
            Invocation {
                ctx: Context {
                    address: Address::ZERO,
                    caller: Address::ZERO,
                    value: U256::ZERO,
                    read_only: false,
                    depth: 0,
                },
                code: Buffer::Borrowed(code),
                input: Buffer::Borrowed(&[]),
                gas,
                schedule: schedule.map(analysis::Plan::Owned),
                patience: 1,
                source: None,
                completion: Completion {
                    checkpoint: Checkpoint {
                        parent_floor: 0,
                        undo: 0,
                        logs: 0,
                        refund: 0,
                    },
                    deploy: None,
                    nested: false,
                },
            },
            Stack::default(),
            Vec::new(),
        )
        .0
    }

    #[test]
    fn block_fails_before_running_when_gas_is_short() {
        // PUSH 7; PUSH 255; MLOAD needs 9 static gas plus memory expansion.
        let code = [0x60, 7, 0x60, 255, 0x51];
        let schedule = Arc::new(Schedule::new(&code, Fork::Osaka));
        let mut world = World::default();
        let mut vm = Vm::new(Fork::Osaka, &mut world, Env::default());
        assert!(
            frame(&code, 8, Some(schedule.clone()))
                .execute(&mut vm)
                .is_err()
        );
        assert!(frame(&code, 9, Some(schedule)).execute(&mut vm).is_err());
        assert!(frame(&code, 8, None).execute(&mut vm).is_err());
    }

    #[test]
    fn frame_switches_tiers_at_its_first_taken_jump() {
        // Count down from 5 in a loop, then return the counter slot.
        // PUSH1 5; JUMPDEST; PUSH1 1; SWAP1; SUB; DUP1; PUSH1 2; JUMPI;
        // PUSH0; MSTORE; PUSH1 32; PUSH0; RETURN
        let code = [
            0x60, 5, 0x5b, 0x60, 1, 0x90, 0x03, 0x80, 0x60, 2, 0x57, 0x5f, 0x52, 0x60, 32, 0x5f,
            0xf3,
        ];
        let mut world = World::default();
        let mut vm = Vm::new(Fork::Osaka, &mut world, Env::default());
        let mut switching = frame(&code, 1000, None);
        let Ok(Exit::Halt(switched)) = switching.execute(&mut vm) else {
            panic!("frame did not halt");
        };
        assert!(switching.schedule.is_some());
        let mut cold = frame(&code, 1000, None);
        cold.patience = u32::MAX;
        let Ok(Exit::Halt(reference)) = cold.execute(&mut vm) else {
            panic!("frame did not halt");
        };
        assert!(cold.schedule.is_none());
        assert_eq!(switched, reference);
        assert_eq!(reference.output, [0; 32]);
    }
}
