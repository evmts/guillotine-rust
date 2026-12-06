use super::analysis::{JumpMap, Schedule, immediate, push_len};
use super::*;
use crate::word::{binary, ternary, unary};
use std::ops::Range;

type EvmResult<T> = Result<T, ()>;

pub(super) struct Frame<'a> {
    ctx: Context,
    code: Buffer<'a>,
    input: Buffer<'a>,
    pub(super) child: Option<(Invocation<'static>, Resume)>,
    pub stack: Vec<U256>,
    pub memory: Vec<u8>,
    returned: Vec<u8>,
    pc: usize,
    gas: u64,
    jumps: JumpMap,
    schedule: Option<Arc<Schedule>>,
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

fn memory_region(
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
    pub fn new(
        ctx: Context,
        code: Buffer<'a>,
        input: Buffer<'a>,
        gas: u64,
        mut stack: Vec<U256>,
        memory: Vec<u8>,
        schedule: Option<Arc<Schedule>>,
    ) -> Self {
        if schedule.is_some() {
            // A verified block may write directly up to the protocol limit.
            stack.reserve_exact(1024 - stack.len());
        }
        Self {
            child: None,
            ctx,
            code,
            input,
            gas,
            stack,
            memory,
            returned: Vec::new(),
            pc: 0,
            jumps: JumpMap::default(),
            schedule,
        }
    }
    fn charge(&mut self, gas: u64) -> EvmResult<()> {
        self.gas = self.gas.checked_sub(gas).ok_or(())?;
        Ok(())
    }
    fn pop(&mut self) -> EvmResult<U256> {
        self.stack.pop().ok_or(())
    }
    fn push(&mut self, v: U256) -> EvmResult<()> {
        if self.stack.len() == 1024 {
            return Err(());
        }
        self.stack.push(v);
        Ok(())
    }
    fn region(&mut self, offset: U256, len: U256) -> EvmResult<Range<usize>> {
        memory_region(&mut self.memory, &mut self.gas, offset, len)
    }
    fn mem_args(&mut self) -> EvmResult<Range<usize>> {
        let offset = self.pop()?;
        let len = self.pop()?;
        self.region(offset, len)
    }
    fn jump(&mut self, target: U256) -> EvmResult<()> {
        let pc = usize::try_from(target).map_err(|_| ())?;
        let valid = if let Some(s) = &self.schedule {
            s.jumps.contains(pc)
        } else {
            self.jumps.scan_through(&self.code, pc)
        };
        if !valid {
            return Err(());
        }
        self.pc = pc;
        Ok(())
    }
    fn write_access(&self) -> EvmResult<()> {
        if self.ctx.read_only { Err(()) } else { Ok(()) }
    }

    fn hot(&mut self, s: &Schedule, b: &analysis::Block) -> EvmResult<()> {
        // Every reachable block begins with its validated metadata word.
        let header = unsafe { s.items[b.start as usize].header };
        let len = self.stack.len();
        if len < usize::from(header.need) || len + usize::from(header.growth) > 1024 {
            return Err(());
        }
        self.charge(u64::from(header.gas))?;
        self.pc = b.next;
        let top = unsafe { self.stack.as_mut_ptr().add(len) };
        let mut cursor = VerifiedBlock {
            stack: &mut self.stack,
            top,
            pc: &mut self.pc,
            memory: &mut self.memory,
            gas: &mut self.gas,
            schedule: s,
        };
        cursor.execute(b)
    }

    pub fn execute(&mut self, vm: &mut Vm) -> EvmResult<Exit> {
        let schedule = self.schedule.clone();
        #[cfg(feature = "nightly-tco")]
        {
            return threaded::dispatch(self, vm, schedule.as_deref());
        }
        #[cfg(not(feature = "nightly-tco"))]
        {
            if let Some(s) = schedule.as_deref() {
                loop {
                    if let Some(block) = s.block(self.pc) {
                        self.hot(s, block)?;
                    } else if let Some(outcome) = self.step(vm, false)? {
                        return Ok(outcome);
                    }
                }
            }
            loop {
                if let Some(outcome) = self.step(vm, true)? {
                    return Ok(outcome);
                }
            }
        }
    }

    // A scheduled frame returns to its block headers after one fallback
    // instruction. Cold bytecode stays in the dispatch loop up to a frame exit.
    fn step(&mut self, vm: &mut Vm, run_cold: bool) -> EvmResult<Option<Exit>> {
        loop {
            let pc = self.pc;
            let op = self.code.get(pc).copied().unwrap_or(0);
            self.pc += 1;
            let fork = vm.fork;
            let ctx = self.ctx;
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
                    push!(U256::from_be_slice(keccak256(&self.memory[r]).as_slice()));
                }
                0x30 => field!(as_word(ctx.address)),
                0x31 => {
                    let a = addr(self.pop()?);
                    self.charge(account_cost(vm, a, 20, 400, 700))?;
                    push!(vm.balance(a));
                }
                0x32 => field!(as_word(vm.env.origin)),
                0x33 => field!(as_word(ctx.caller)),
                0x34 => field!(ctx.value),
                0x35 => {
                    self.charge(3)?;
                    let idx = usize_sat(self.pop()?);
                    let mut bytes = [0; 32];
                    copy_padded(&mut bytes, &self.input, idx);
                    push!(U256::from_be_bytes(bytes));
                }
                0x36 => field!(U256::from(self.input.len())),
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
                        0x37 => &self.input[..],
                        0x39 => &self.code[..],
                        0x3c => vm.code(external.unwrap()),
                        _ => &self.returned,
                    };
                    copy_padded(&mut self.memory[r], source, usize_sat(src));
                }
                0x38 => field!(U256::from(self.code.len())),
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
                    push!(vm.balance(ctx.address));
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
                    let cost = if fork >= Fork::Berlin {
                        if vm.warm_slot(ctx.address, k) {
                            2100
                        } else {
                            100
                        }
                    } else if fork >= Fork::Istanbul {
                        800
                    } else if fork >= Fork::Tangerine {
                        200
                    } else {
                        50
                    };
                    self.charge(cost)?;
                    push!(vm.load(ctx.address, k));
                }
                0x55 => self.sstore(vm)?,
                0x56 => {
                    self.charge(8)?;
                    let target = self.pop()?;
                    self.jump(target)?;
                }
                0x57 => {
                    self.charge(10)?;
                    let target = self.pop()?;
                    if !self.pop()?.is_zero() {
                        self.jump(target)?;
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
                    push!(
                        vm.transient
                            .get(&(ctx.address, k))
                            .copied()
                            .unwrap_or_default()
                    );
                }
                0x5d if fork >= Fork::Cancun => {
                    self.write_access()?;
                    self.charge(100)?;
                    let k = (ctx.address, self.pop()?);
                    let v = self.pop()?;
                    vm.undo.push(Undo::Transient(k, vm.transient.insert(k, v)));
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
                    push!(immediate(&self.code, self.pc, len));
                    self.pc += len;
                }
                0x80..=0x8f => {
                    self.charge(3)?;
                    let k = self
                        .stack
                        .len()
                        .checked_sub(usize::from(op - 0x7f))
                        .ok_or(())?;
                    push!(self.stack[k]);
                }
                0x90..=0x9f => {
                    self.charge(3)?;
                    let k = self
                        .stack
                        .len()
                        .checked_sub(usize::from(op - 0x8e))
                        .ok_or(())?;
                    let top = self.stack.len() - 1;
                    self.stack.swap(k, top);
                }
                0xa0..=0xa4 => {
                    self.write_access()?;
                    let r = self.mem_args()?;
                    let n = (op - 0xa0) as u64;
                    self.charge(375 * (1 + n) + 8 * r.len() as u64)?;
                    let mut topics = Vec::with_capacity(n as usize);
                    for _ in 0..n {
                        topics.push(B256::from(self.pop()?.to_be_bytes::<32>()));
                    }
                    vm.logs.push((ctx.address, topics, self.memory[r].to_vec()));
                }
                0xf0 => return self.create(vm, false),
                0xf5 if fork >= Fork::Constantinople => return self.create(vm, true),
                0xf1 | 0xf2 => return self.call(vm, op),
                0xf4 if fork >= Fork::Homestead => return self.call(vm, op),
                0xfa if fork >= Fork::Byzantium => return self.call(vm, op),
                0xf3 | 0xfd if op == 0xf3 || fork >= Fork::Byzantium => {
                    let r = self.mem_args()?;
                    return Ok(Some(Exit::Halt(Outcome {
                        success: op == 0xf3,
                        reverted: op == 0xfd,
                        gas_remaining: self.gas,
                        output: self.memory[r].to_vec(),
                    })));
                }
                0xff => {
                    self.selfdestruct(vm)?;
                    return Ok(Some(Exit::Halt(Outcome::ok(self.gas, Vec::new()))));
                }
                _ => return Err(()),
            }
            if !run_cold {
                return Ok(None);
            }
        }
    }
    fn sstore(&mut self, vm: &mut Vm) -> EvmResult<()> {
        self.write_access()?;
        if vm.fork >= Fork::Istanbul && self.gas <= 2300 {
            return Err(());
        }
        let a = self.ctx.address;
        let k = self.pop()?;
        let new = self.pop()?;
        let old = vm.load(a, k);
        if vm.fork >= Fork::Berlin && vm.warm_slot(a, k) {
            self.charge(2100)?;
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
            let original = *vm.originals.entry((a, k)).or_insert(old);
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
        self.charge(cost as u64)?;
        if old != new {
            vm.store(a, k, new);
        }
        Ok(())
    }
    fn call(&mut self, vm: &mut Vm, op: u8) -> EvmResult<Option<Exit>> {
        let requested = self.pop()?;
        let to = addr(self.pop()?);
        let with_value = matches!(op, 0xf1 | 0xf2);
        let amount = if with_value { self.pop()? } else { U256::ZERO };
        if op == 0xf1 && !amount.is_zero() {
            self.write_access()?;
        }
        let from = self.mem_args()?;
        let out = self.mem_args()?;
        let mut base = account_cost(vm, to, 40, 700, 700);
        if let Some(delegate) = vm.delegate(to) {
            base += if vm.warm_address(delegate) { 2600 } else { 100 };
        }
        if !amount.is_zero() {
            base += 9000;
        }
        if op == 0xf1 && vm.dead(to) && (vm.fork < Fork::Spurious || !amount.is_zero()) {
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
        let start = vm.message(
            child,
            to,
            transfer,
            Buffer::Owned(self.memory[from].to_vec()),
            gas,
        );
        self.suspend(start, Resume::Call(out))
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
            Buffer::Owned(init.to_vec()),
            gas,
        );
        self.suspend(start, Resume::Create(a))
    }

    fn suspend(&mut self, start: Start<'static>, resume: Resume) -> EvmResult<Option<Exit>> {
        match start {
            Start::Complete(result) => {
                self.resume(resume, result);
                Ok(None)
            }
            Start::Execute(child) => {
                self.child = Some((child, resume));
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
        self.stack.push(top);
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
// The header proves that every intermediate stack height lies in 0..=1024.
// While this borrow is live, only the cursor touches the stack allocation.
// On every exit, including an exceptional halt, its Drop commits the height.
pub(super) struct VerifiedBlock<'a> {
    stack: &'a mut Vec<U256>,
    top: *mut U256,
    pc: &'a mut usize,
    memory: &'a mut Vec<u8>,
    gas: &'a mut u64,
    schedule: &'a Schedule,
}
impl Drop for VerifiedBlock<'_> {
    fn drop(&mut self) {
        // SAFETY: pushes initialize before advancing, and top never moves
        // outside this borrowed allocation or past its one-past-end pointer.
        unsafe {
            let len = self.top.offset_from_unsigned(self.stack.as_ptr());
            self.stack.set_len(len);
        }
    }
}
impl VerifiedBlock<'_> {
    #[inline(always)]
    unsafe fn fast_pop(&mut self) -> U256 {
        unsafe {
            self.top = self.top.sub(1);
            self.top.read()
        }
    }
    #[inline(always)]
    unsafe fn fast_push(&mut self, value: U256) {
        unsafe {
            self.top.write(value);
            self.top = self.top.add(1);
        }
    }
    #[inline]
    fn jump(&mut self, destination: U256) -> EvmResult<()> {
        let pc = usize::try_from(destination).map_err(|_| ())?;
        if !self.schedule.jumps.contains(pc) {
            return Err(());
        }
        *self.pc = pc;
        Ok(())
    }
    #[inline(always)]
    unsafe fn fast_op(&mut self, op: u8, v: U256) -> EvmResult<()> {
        unsafe {
            match op {
                0x01..=0x07 | 0x0b | 0x10..=0x14 | 0x16..=0x18 | 0x1a..=0x1d => {
                    let a = self.fast_pop();
                    let b = self.fast_pop();
                    self.fast_push(binary(op, a, b));
                }
                0x08 | 0x09 => {
                    let a = self.fast_pop();
                    let b = self.fast_pop();
                    let m = self.fast_pop();
                    self.fast_push(ternary(op, a, b, m));
                }
                0x15 | 0x19 | 0x1e => {
                    let a = self.fast_pop();
                    self.fast_push(unary(op, a));
                }
                0x50 => {
                    self.fast_pop();
                }
                0x51..=0x53 => {
                    let offset = self.fast_pop();
                    let size = if op == 0x53 { 1 } else { 32 };
                    let r = memory_region(self.memory, self.gas, offset, U256::from(size))?;
                    if op == 0x51 {
                        self.fast_push(U256::from_be_slice(&self.memory[r]));
                    } else {
                        let value = self.fast_pop();
                        if op == 0x52 {
                            self.memory[r].copy_from_slice(&value.to_be_bytes::<32>());
                        } else {
                            self.memory[r.start] = value.as_limbs()[0] as u8;
                        }
                    }
                }
                0x56 => {
                    let t = self.fast_pop();
                    self.jump(t)?;
                }
                0x57 => {
                    let t = self.fast_pop();
                    if !self.fast_pop().is_zero() {
                        self.jump(t)?;
                    }
                }
                0x58 | 0x5f..=0x7f => self.fast_push(v),
                0x5b => {}
                0x80..=0x8f => {
                    let source = self.top.sub(usize::from(op - 0x7f));
                    self.fast_push(source.read());
                }
                0x90..=0x9f => {
                    let tos = self.top.sub(1);
                    std::ptr::swap(tos, tos.sub(usize::from(op - 0x8f)));
                }
                _ => unreachable!(),
            }
        }
        Ok(())
    }
    #[inline(always)]
    unsafe fn static_branch(&mut self, item: analysis::Operation) -> EvmResult<()> {
        unsafe {
            let taken = if item.pair == 0x56 {
                true
            } else if item.pair == 0x57 {
                !self.fast_pop().is_zero()
            } else if item.op == 0x15 {
                self.fast_pop().is_zero()
            } else {
                let a = self.fast_pop();
                let b = self.fast_pop();
                !binary(item.op, a, b).is_zero()
            };
            if taken {
                if item.arg == u32::MAX {
                    return Err(());
                }
                *self.pc = item.arg as usize;
            }
        }
        Ok(())
    }
    #[cfg(feature = "nightly-tco")]
    fn execute(&mut self, b: &analysis::Block) -> EvmResult<()> {
        let words = &self.schedule.items[b.start as usize + 1..b.end as usize];
        threaded::hot_block(self, words)
    }
    #[cfg(not(feature = "nightly-tco"))]
    fn execute(&mut self, b: &analysis::Block) -> EvmResult<()> {
        let schedule = self.schedule;
        for word in &schedule.items[b.start as usize + 1..b.end as usize] {
            // SAFETY: analyzer includes each source instruction, including the
            // intermediate height of fused instructions. Stack capacity is 1024.
            unsafe {
                let item = word.operation;
                let op = item.op;
                if op == 0x50 {
                    self.top = self.top.sub(usize::from(item.count));
                    continue;
                }
                if matches!(item.pair, 0x56 | 0x57) || item.tail == 0x57 {
                    self.static_branch(item)?;
                    continue;
                }
                if item.tail == 0x16 {
                    let [a, b, c, _] = *self.fast_pop().as_limbs();
                    self.fast_push(U256::from_limbs([a, b, c & u32::MAX as u64, 0]));
                    continue;
                }
                let value = if item.count == 0 {
                    schedule.immediates[item.arg as usize]
                } else {
                    U256::from(item.arg)
                };
                if (0x5f..=0x7f).contains(&op) && item.pair != 0 {
                    let rhs = self.fast_pop();
                    self.fast_push(binary(item.pair, value, rhs));
                } else {
                    self.fast_op(op, value)?;
                    if item.pair != 0 {
                        self.fast_op(item.pair, value)?;
                    }
                    if item.tail != 0 {
                        self.fast_op(item.tail, U256::ZERO)?;
                    }
                }
            }
        }
        Ok(())
    }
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

#[cfg(feature = "nightly-tco")]
#[path = "threaded.rs"]
pub(super) mod threaded;

#[cfg(test)]
mod cursor_tests {
    use super::*;

    #[test]
    fn exceptional_exit_commits_cursor_before_frame_recycling() {
        // PUSH 7; PUSH 255; MLOAD. The block pays its fixed gas but
        // cannot afford expansion. MLOAD consumes the offset before failing.
        let code = [0x60, 7, 0x60, 255, 0x51];
        let schedule = Schedule::new(&code, Fork::Osaka);
        let mut frame = Frame::new(
            Context {
                address: Address::ZERO,
                caller: Address::ZERO,
                value: U256::ZERO,
                read_only: false,
                depth: 0,
            },
            Buffer::Borrowed(&code),
            Buffer::Borrowed(&[]),
            9,
            Vec::with_capacity(1024),
            Vec::new(),
            None,
        );
        assert!(frame.hot(&schedule, schedule.block(0).unwrap()).is_err());
        assert_eq!(frame.stack, [U256::from(7)]);
    }
}
