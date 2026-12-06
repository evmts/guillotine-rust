//! Frontier through Osaka execution state and EVM message frames.
use crate::Fork;
use alloy_primitives::map::{HashMap, HashSet};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use std::sync::Arc;

mod access;
mod analysis;
mod frame;
mod literal;
mod slots;
mod stack;
pub mod trace;

pub use analysis::{CodeCache, Tiering};
pub type SlotStore = HashMap<U256, U256>;
/// Accounts by address. Build one with `World::default()` or `collect()`.
pub type World = HashMap<Address, Account>;
pub type Event = (Address, Vec<B256>, Vec<u8>);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub nonce: u64,
    pub balance: U256,
    pub code: Bytes,
    pub storage: SlotStore,
}

impl Account {
    pub fn empty(&self) -> bool {
        self.nonce == 0 && self.balance == U256::ZERO && self.code.is_empty()
    }
}

#[derive(Clone, Debug, Default)]
pub struct Env {
    pub origin: Address,
    pub coinbase: Address,
    pub gas_price: U256,
    pub base_fee: U256,
    pub blob_base_fee: U256,
    pub difficulty: U256,
    pub prevrandao: U256,
    pub chain_id: U256,
    pub number: u64,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub blob_hashes: Vec<B256>,
    pub block_hashes: std::collections::HashMap<u64, B256>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub success: bool,
    pub reverted: bool,
    pub gas_remaining: u64,
    pub output: Vec<u8>,
}

impl Outcome {
    fn ok(gas: u64, output: Vec<u8>) -> Self {
        Self {
            success: true,
            reverted: false,
            gas_remaining: gas,
            output,
        }
    }
    fn fail(gas: u64) -> Self {
        Self {
            success: false,
            reverted: false,
            gas_remaining: gas,
            output: Vec::new(),
        }
    }
}

enum Undo {
    Account(Address, Option<Box<Account>>),
    Nonce(Address, u64),
    Balance(Address, U256),
    /// Slot table index and the value to restore.
    Slot(u32, U256),
    Transient(u32, U256),
    WarmAddress(Address),
    WarmSlot(u32),
    Touched(Address),
    Created(Address),
    Destruct(Address),
}

#[derive(Clone, Copy)]
struct Checkpoint {
    parent_floor: usize,
    undo: usize,
    logs: usize,
    refund: i64,
}

#[derive(Clone, Copy)]
struct Context {
    address: Address,
    caller: Address,
    value: U256,
    read_only: bool,
    depth: u16,
}

enum Buffer<'b> {
    Borrowed(&'b [u8]),
    Shared(Bytes),
    /// Bytes inside the memory of the suspended calling frame.
    Parent(*const u8, usize),
    /// Immutable code retained by the active VM code cache.
    Cached(*const u8, usize),
}
impl std::ops::Deref for Buffer<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Borrowed(b) => b,
            Self::Shared(b) => b,
            // SAFETY: the caller's memory is neither resized nor written
            // until this frame has completed.
            Self::Parent(start, len) | Self::Cached(start, len) => unsafe {
                std::slice::from_raw_parts(*start, *len)
            },
        }
    }
}

struct Completion {
    checkpoint: Checkpoint,
    deploy: Option<Address>,
    nested: bool,
}

struct Invocation<'b> {
    ctx: Context,
    code: Buffer<'b>,
    input: Buffer<'b>,
    gas: u64,
    schedule: Option<analysis::Plan>,
    patience: u32,
    source: Option<Address>,
    completion: Completion,
}

enum Start<'b> {
    Complete(Outcome),
    Execute(Invocation<'b>),
}

enum Resume {
    Call(std::ops::Range<usize>),
    Create(Address),
}

enum Exit {
    ContinueCold,
    Halt(Outcome),
    Enter,
}
pub struct Vm<'a> {
    pub state: &'a mut World,
    pub env: Env,
    pub fork: Fork,
    pub refund: i64,
    pub logs: Vec<Event>,
    pub(crate) encoded_logs: Option<crate::trie::EncodedLogs>,
    pub cache: CodeCache,
    undo: Vec<Undo>,
    undo_floor: usize,
    warm_accounts: access::AccessSet<Address, 8>,
    slots: slots::SlotTable,
    /// Last nonempty code resolved by a child call.
    last_code: Option<(Address, Bytes)>,
    /// The call a frame has just requested, with how to resume its caller.
    child: Option<(Invocation<'static>, Resume)>,
    last_touched: Option<Address>,
    touched: HashSet<Address>,
    created: HashSet<Address>,
    destruct: HashSet<Address>,
}

fn short_address(n: u16) -> Address {
    let mut raw = [0; 20];
    raw[18..].copy_from_slice(&n.to_be_bytes());
    raw.into()
}

pub fn delegation(code: &[u8]) -> Option<Address> {
    (code.len() == 23 && code.starts_with(&[0xef, 1, 0])).then(|| Address::from_slice(&code[3..]))
}

impl<'a> Vm<'a> {
    pub fn new(fork: Fork, state: &'a mut World, env: Env) -> Self {
        Self {
            state,
            env,
            fork,
            refund: 0,
            logs: Vec::new(),
            encoded_logs: None,
            cache: CodeCache::default(),
            undo: Vec::new(),
            undo_floor: 0,
            warm_accounts: Default::default(),
            slots: Default::default(),
            child: None,
            last_code: None,
            last_touched: None,
            touched: HashSet::default(),
            created: HashSet::default(),
            destruct: HashSet::default(),
        }
    }

    pub fn warm_address(&mut self, address: Address) -> bool {
        if self.fork < Fork::Berlin
            || address == self.env.origin
            || (self.fork >= Fork::Shanghai && address == self.env.coinbase)
            || crate::precompile::active(self.fork, address).is_some()
        {
            return false;
        }
        let cold = self.warm_accounts.insert(address);
        if cold {
            self.undo.push(Undo::WarmAddress(address));
        }
        cold
    }
    pub fn warm_slot(&mut self, address: Address, key: U256) -> bool {
        let at = self.slots.find(address, key);
        self.warm_slot_at(at)
    }
    /// Mark a slot warm and report whether it was cold.
    #[inline]
    fn warm_slot_at(&mut self, at: usize) -> bool {
        let slot = &mut self.slots.slots[at];
        let cold = !slot.warm;
        if cold {
            slot.warm = true;
            self.undo.push(Undo::WarmSlot(at as u32));
        }
        cold
    }
    /// Slot table index with the persistent value read from the world state.
    #[inline]
    fn storage_slot(&mut self, address: Address, key: U256) -> usize {
        let at = self.slots.find(address, key);
        let slot = &mut self.slots.slots[at];
        if !slot.loaded {
            let value = self
                .state
                .get(&address)
                .and_then(|x| x.storage.get(&key))
                .copied()
                .unwrap_or_default();
            (slot.value, slot.original, slot.loaded) = (value, value, true);
        }
        at
    }
    #[inline]
    fn set_storage(&mut self, at: usize, value: U256) {
        let slot = &mut self.slots.slots[at];
        if slot.storage_undo <= self.undo_floor {
            self.undo.push(Undo::Slot(at as u32, slot.value));
            slot.storage_undo = self.undo.len();
        }
        slot.value = value;
    }
    #[inline]
    fn transient(&mut self, address: Address, key: U256) -> U256 {
        self.slots
            .get(address, key)
            .map_or(U256::ZERO, |at| self.slots.slots[at].transient)
    }
    #[inline]
    fn set_transient(&mut self, address: Address, key: U256, value: U256) {
        let at = self.slots.find(address, key);
        let slot = &mut self.slots.slots[at];
        if value == slot.transient {
            return;
        }
        if slot.transient_undo <= self.undo_floor {
            self.undo.push(Undo::Transient(at as u32, slot.transient));
            slot.transient_undo = self.undo.len();
        }
        slot.transient = value;
    }
    pub fn touch(&mut self, address: Address) {
        if self.last_touched == Some(address) {
            return;
        }
        self.last_touched = Some(address);
        if self.touched.insert(address) {
            self.undo.push(Undo::Touched(address));
        }
    }

    /// Apply the transaction's storage writes and account deletions to the
    /// world state. Storage written through `call` or `create` is visible in
    /// `state` only after this.
    pub fn finish(&mut self) {
        self.last_touched = None;
        self.last_code = None;
        for group in self.slots.slots.chunk_by(|a, b| a.address == b.address) {
            let mut dirty = group.iter().filter(|s| s.value != s.original).peekable();
            if dirty.peek().is_none() {
                continue;
            }
            if let Some(account) = self.state.get_mut(&group[0].address) {
                for slot in dirty {
                    if slot.value.is_zero() {
                        account.storage.remove(&slot.key);
                    } else {
                        account.storage.insert(slot.key, slot.value);
                    }
                }
            }
        }
        for address in self.destruct.drain() {
            self.state.remove(&address);
        }
        if self.fork >= Fork::Spurious {
            for address in self.touched.drain() {
                if self.state.get(&address).is_some_and(Account::empty) {
                    self.state.remove(&address);
                }
            }
        }
        self.touched.clear();
        self.slots.clear();
        self.undo.clear();
    }

    /// Install a code cache, adopting the journal storage it kept from an
    /// earlier transaction. Call before executing anything.
    pub fn attach_cache(&mut self, cache: &mut CodeCache) {
        std::mem::swap(&mut self.cache, cache);
        if let Some(scratch) = self.cache.scratch.take() {
            debug_assert!(self.undo.is_empty() && self.slots.slots.is_empty());
            (self.undo, self.slots, self.touched) = (scratch.undo, scratch.slots, scratch.touched);
        }
    }

    /// Hand the code cache back after `finish`, with the emptied journal
    /// storage for the next transaction.
    pub fn detach_cache(&mut self, cache: &mut CodeCache) {
        self.cache.scratch = Some(analysis::Scratch {
            undo: std::mem::take(&mut self.undo),
            slots: std::mem::take(&mut self.slots),
            touched: std::mem::take(&mut self.touched),
        });
        std::mem::swap(&mut self.cache, cache);
    }

    fn checkpoint(&mut self) -> Checkpoint {
        let parent_floor = std::mem::replace(&mut self.undo_floor, self.undo.len());
        Checkpoint {
            parent_floor,
            undo: self.undo.len(),
            logs: self
                .encoded_logs
                .as_ref()
                .map_or(self.logs.len(), |log| log.0.len()),
            refund: self.refund,
        }
    }
    fn revert(&mut self, c: Checkpoint, nested: bool) {
        self.last_touched = None;
        self.last_code = None;
        let mut keep_ripemd_touch = false;
        if let Some(log) = &mut self.encoded_logs {
            log.0.truncate(c.logs);
        } else {
            self.logs.truncate(c.logs);
        }
        self.refund = c.refund;
        while self.undo.len() > c.undo {
            match self.undo.pop().unwrap() {
                Undo::Account(a, Some(ac)) => {
                    self.state.insert(a, *ac);
                }
                Undo::Account(a, None) => {
                    self.state.remove(&a);
                }
                Undo::Nonce(a, n) => self.state.get_mut(&a).unwrap().nonce = n,
                Undo::Balance(a, b) => self.state.get_mut(&a).unwrap().balance = b,
                Undo::Slot(at, v) => {
                    let slot = &mut self.slots.slots[at as usize];
                    slot.value = v;
                    slot.storage_undo = 0;
                }
                Undo::Transient(at, v) => {
                    let slot = &mut self.slots.slots[at as usize];
                    slot.transient = v;
                    slot.transient_undo = 0;
                }
                Undo::WarmAddress(a) => {
                    self.warm_accounts.remove(&a);
                }
                Undo::WarmSlot(at) => self.slots.slots[at as usize].warm = false,
                // A reverted nested call passes a RIPEMD touch to its caller.
                Undo::Touched(a) => {
                    keep_ripemd_touch |= nested && a == short_address(3);
                    self.touched.remove(&a);
                }
                Undo::Created(a) => {
                    self.created.remove(&a);
                }
                Undo::Destruct(a) => {
                    self.destruct.remove(&a);
                }
            }
        }
        if keep_ripemd_touch {
            self.touch(short_address(3));
        }
    }
    fn ensure(&mut self, a: Address) -> &mut Account {
        self.state.entry(a).or_insert_with(|| {
            self.undo.push(Undo::Account(a, None));
            Account::default()
        })
    }
    fn balance(&self, a: Address) -> U256 {
        self.state.get(&a).map_or(U256::ZERO, |x| x.balance)
    }
    fn code(&self, a: Address) -> &[u8] {
        self.state.get(&a).map_or(&[], |x| &x.code)
    }
    fn dead(&self, a: Address) -> bool {
        self.state
            .get(&a)
            .is_none_or(|ac| self.fork >= Fork::Spurious && ac.empty())
    }
    fn set_balance(&mut self, a: Address, v: U256) {
        let old = std::mem::replace(&mut self.ensure(a).balance, v);
        self.undo.push(Undo::Balance(a, old));
    }
    fn transfer(&mut self, from: Address, to: Address, value: U256) {
        self.touch(to);
        if value == U256::ZERO {
            if self.fork < Fork::Spurious {
                self.ensure(to);
            }
            return;
        }
        if from != to {
            self.set_balance(from, self.balance(from) - value);
            self.set_balance(to, self.balance(to) + value);
        }
    }
    /// The EIP-7702 delegate of an account and whether the account is dead.
    fn probe(&mut self, a: Address) -> (Option<Address>, bool) {
        if self
            .last_code
            .as_ref()
            .is_none_or(|(address, _)| *address != a)
        {
            let Some(account) = self.state.get(&a) else {
                return (None, true);
            };
            if account.code.is_empty() {
                return (None, self.fork >= Fork::Spurious && account.empty());
            }
            self.last_code = Some((a, account.code.clone()));
        }
        let code = &self.last_code.as_ref().unwrap().1;
        (
            (self.fork >= Fork::Prague)
                .then(|| delegation(code))
                .flatten(),
            false,
        )
    }

    pub fn call(
        &mut self,
        caller: Address,
        to: Address,
        value: U256,
        input: &[u8],
        gas: u64,
    ) -> Outcome {
        self.call_mode::<0>(caller, to, value, input, gas)
    }
    pub(crate) fn call_mode<const MODE: u8>(
        &mut self,
        caller: Address,
        to: Address,
        value: U256,
        input: &[u8],
        gas: u64,
    ) -> Outcome {
        self.last_code = None;
        self.warm_address(to);
        let start = self.message::<MODE>(
            Context {
                address: to,
                caller,
                value,
                read_only: false,
                depth: 0,
            },
            to,
            Some((caller, to, value)),
            Buffer::Borrowed(input),
            gas,
            &mut Vec::new(),
        );
        self.drive::<MODE>(start)
    }
    pub fn create(
        &mut self,
        caller: Address,
        address: Address,
        value: U256,
        init: &[u8],
        gas: u64,
    ) -> Outcome {
        self.create_mode::<0>(caller, address, value, init, gas)
    }
    pub(crate) fn create_mode<const MODE: u8>(
        &mut self,
        caller: Address,
        address: Address,
        value: U256,
        init: &[u8],
        gas: u64,
    ) -> Outcome {
        self.last_code = None;
        self.warm_address(address);
        let start = self.deploy(
            Context {
                address,
                caller,
                value,
                read_only: false,
                depth: 0,
            },
            Buffer::Borrowed(init),
            gas,
        );
        self.drive::<MODE>(start)
    }
    fn message<'b, const MODE: u8>(
        &mut self,
        ctx: Context,
        code_address: Address,
        transfer: Option<(Address, Address, U256)>,
        input: Buffer<'b>,
        gas: u64,
        returned: &mut Vec<u8>,
    ) -> Start<'b> {
        if ctx.depth > 1024
            || transfer.is_some_and(|(from, _, v)| !v.is_zero() && self.balance(from) < v)
        {
            return Start::Complete(Outcome::fail(gas));
        }
        let cp = self.checkpoint();
        if let Some((from, to, v)) = transfer {
            self.transfer(from, to, v);
        }
        let result = if let Some(result) =
            crate::precompile::execute(self.fork, code_address, &input, gas)
        {
            if MODE == 2 {
                self.cache.recorder().precompile(code_address);
            }
            match result {
                Ok((used, data)) if used <= gas => Outcome::ok(gas - used, data),
                _ => Outcome::fail(0),
            }
        } else {
            let mut src = code_address;
            let mut raw = self
                .last_code
                .as_ref()
                .filter(|(at, _)| *at == src)
                .map(|(_, code)| code)
                .or_else(|| self.state.get(&src).map(|a| &a.code));
            if self.fork >= Fork::Prague {
                if let Some(target) = raw.and_then(|code| delegation(code)) {
                    src = target;
                    raw = self.state.get(&src).map(|a| &a.code);
                }
            }
            let raw = raw.unwrap_or_default();
            if raw.is_empty() {
                Outcome::ok(gas, Vec::new())
            } else {
                let patience = self.cache.tiering.jumps(raw.len());
                let (code, schedule) = self.cache.enter::<MODE>(src, raw, self.fork);
                if let Some(literal) = schedule.as_deref().and_then(|s| s.literal.as_ref()) {
                    if MODE == 2 {
                        self.cache.recorder().literal(literal.success);
                    }
                    if let Some(left) = gas.checked_sub(literal.gas) {
                        returned.clear();
                        returned.extend_from_slice(&literal.output);
                        Outcome {
                            success: literal.success,
                            reverted: !literal.success,
                            gas_remaining: left,
                            output: std::mem::take(returned),
                        }
                    } else {
                        Outcome::fail(0)
                    }
                } else {
                    return Start::Execute(Invocation {
                        ctx,
                        code,
                        input,
                        gas,
                        schedule,
                        patience,
                        source: Some(src),
                        completion: Completion {
                            checkpoint: cp,
                            deploy: None,
                            nested: ctx.depth != 0,
                        },
                    });
                }
            }
        };
        if !result.success {
            self.revert(cp, ctx.depth != 0);
        }
        self.undo_floor = cp.parent_floor;
        Start::Complete(result)
    }
    fn deploy<'b>(&mut self, ctx: Context, init: Buffer<'b>, gas: u64) -> Start<'b> {
        if ctx.depth > 1024 || self.balance(ctx.caller) < ctx.value {
            return Start::Complete(Outcome::fail(gas));
        }
        let a = ctx.address;
        if self.state.get(&a).is_some_and(|x| {
            x.nonce != 0 || !x.code.is_empty() || x.storage.values().any(|v| !v.is_zero())
        }) {
            return Start::Complete(Outcome::fail(0));
        }
        let cp = self.checkpoint();
        let balance = self.balance(a);
        self.undo.push(Undo::Account(
            a,
            self.state
                .insert(
                    a,
                    Account {
                        balance,
                        nonce: u64::from(self.fork >= Fork::Spurious),
                        ..Default::default()
                    },
                )
                .map(Box::new),
        ));
        if self.created.insert(a) {
            self.undo.push(Undo::Created(a));
        }
        self.transfer(ctx.caller, a, ctx.value);
        Start::Execute(Invocation {
            ctx,
            patience: self.cache.tiering.jumps(init.len()),
            source: None,
            code: init,
            schedule: None,
            input: Buffer::Borrowed(&[]),
            gas,
            completion: Completion {
                checkpoint: cp,
                deploy: Some(a),
                nested: ctx.depth != 0,
            },
        })
    }

    fn complete(&mut self, completion: Completion, mut res: Outcome) -> Outcome {
        if let Some(a) = completion.deploy.filter(|_| res.success) {
            if (self.fork >= Fork::Spurious && res.output.len() > 24576)
                || (self.fork >= Fork::London && res.output.first() == Some(&0xef))
            {
                res = Outcome::fail(0);
            } else if let Some(left) = res.gas_remaining.checked_sub(res.output.len() as u64 * 200)
            {
                self.last_code = None;
                self.state.get_mut(&a).unwrap().code = res.output.clone().into();
                res.gas_remaining = left;
            } else if self.fork >= Fork::Homestead {
                res = Outcome::fail(0);
            } else {
                res.output.clear();
            }
        }
        if !res.success {
            self.revert(completion.checkpoint, completion.nested);
        }
        self.undo_floor = completion.checkpoint.parent_floor;
        res
    }
    fn enter<'b>(
        &mut self,
        invocation: Invocation<'b>,
        stack: stack::Stack,
    ) -> (frame::Frame<'b>, Completion) {
        let (memory, jumps) = self.cache.memories.pop().unwrap_or_default();
        let (mut frame, completion) = frame::Frame::new(invocation, stack, memory);
        frame.jumps = jumps;
        (frame, completion)
    }

    fn drive<const MODE: u8>(&mut self, start: Start<'_>) -> Outcome {
        let Start::Execute(invocation) = start else {
            let Start::Complete(result) = start else {
                unreachable!()
            };
            return result;
        };
        let stack = self.cache.stack.take().unwrap_or_default();
        let (mut root, completion) = self.enter(invocation, stack);
        let mut children: Vec<(frame::Frame<'_>, Completion, Resume)> = Vec::new();
        loop {
            // A parent stays in place across sibling calls. Only the active
            // leaf owns the stack slab and may grow its memory.
            let frame = children
                .last_mut()
                .map(|child| &mut child.0)
                .unwrap_or(&mut root);
            let outcome = match frame.execute_mode::<MODE>(self) {
                Ok(Exit::ContinueCold) => unreachable!("handled inside frame"),
                Ok(Exit::Enter) => {
                    let (invocation, resume) = self.child.take().expect("child frame");
                    let mut buffer = std::mem::take(&mut frame.returned);
                    buffer.clear();
                    let (mut child, checkpoint) = self.enter(invocation, frame.stack.child());
                    child.returned = buffer;
                    children.push((child, checkpoint, resume));
                    continue;
                }
                Ok(Exit::Halt(res)) => res,
                Err(()) => Outcome::fail(0),
            };
            let mut memory = std::mem::take(&mut frame.memory);
            memory.clear();
            if memory.capacity() > 1024 * 1024 {
                memory = Vec::new();
            }
            let mut jumps = frame.jumps.take();
            if let Some(proofs) = jumps.as_deref_mut() {
                *proofs = Default::default();
            }
            self.cache.memories.push((memory, jumps));
            if let Some((child, action, resume)) = children.pop() {
                let result = self.complete(action, outcome);
                let parent = children
                    .last_mut()
                    .map(|child| &mut child.0)
                    .unwrap_or(&mut root);
                parent.stack.reclaim(child.stack);
                parent.resume(resume, result);
            } else {
                root.stack.clear();
                self.cache.stack = Some(root.stack);
                self.cache.retired.clear();
                return self.complete(completion, outcome);
            }
        }
    }
}
pub fn create_address(caller: Address, nonce: u64) -> Address {
    let bytes = nonce.to_be_bytes();
    let first = bytes.iter().position(|x| *x != 0).unwrap_or(8);
    let mut rlp = Vec::with_capacity(31);
    rlp.extend_from_slice(&[0, 0x94]);
    rlp.extend_from_slice(caller.as_slice());
    if nonce == 0 {
        rlp.push(0x80);
    } else if nonce < 128 {
        rlp.push(nonce as u8);
    } else {
        rlp.push(0x80 + (8 - first) as u8);
        rlp.extend_from_slice(&bytes[first..]);
    }
    rlp[0] = 0xc0 + (rlp.len() - 1) as u8;
    Address::from_slice(&keccak256(rlp)[12..])
}

#[cfg(test)]
mod tests;
