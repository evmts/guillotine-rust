//! Frontier through Osaka execution state and EVM message frames.
use crate::Fork;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_primitives::map::{HashMap, HashSet};
use std::sync::Arc;

mod access;
mod analysis;
mod frame;
mod stack;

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
    Slot(Address, U256, Option<U256>),
    Transient((Address, U256), Option<U256>),
    WarmAddress(Address),
    WarmSlot((Address, U256)),
    Touched(Address),
    Created(Address),
    Destruct(Address),
}

#[derive(Clone, Copy)]
struct Checkpoint {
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
}
impl std::ops::Deref for Buffer<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Borrowed(b) => b,
            Self::Shared(b) => b,
            // SAFETY: the caller's memory is neither resized nor written
            // until this frame has completed.
            Self::Parent(start, len) => unsafe { std::slice::from_raw_parts(*start, *len) },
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
    schedule: Option<Arc<analysis::Schedule>>,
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
    Halt(Outcome),
    Enter,
}
pub struct Vm<'a> {
    pub state: &'a mut World,
    pub env: Env,
    pub fork: Fork,
    pub refund: i64,
    pub logs: Vec<Event>,
    pub cache: CodeCache,
    undo: Vec<Undo>,
    warm_accounts: access::AccessSet<Address, 8>,
    warm_slots: access::AccessSet<(Address, U256), 8>,
    originals: HashMap<(Address, U256), U256>,
    transient: HashMap<(Address, U256), U256>,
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
            cache: CodeCache::default(),
            undo: Vec::new(),
            warm_accounts: Default::default(),
            warm_slots: Default::default(),
            originals: Default::default(),
            transient: Default::default(),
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
        let cold = self.warm_slots.insert((address, key));
        if cold {
            self.undo.push(Undo::WarmSlot((address, key)));
        }
        cold
    }
    pub fn touch(&mut self, address: Address) {
        if self.touched.insert(address) {
            self.undo.push(Undo::Touched(address));
        }
    }

    pub fn finish(&mut self) {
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
    }

    fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            undo: self.undo.len(),
            logs: self.logs.len(),
            refund: self.refund,
        }
    }
    fn revert(&mut self, c: Checkpoint, nested: bool) {
        let mut keep_ripemd_touch = false;
        self.logs.truncate(c.logs);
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
                Undo::Slot(a, k, v) => {
                    let m = &mut self.state.get_mut(&a).unwrap().storage;
                    restore(m, k, v);
                }
                Undo::Transient(k, v) => restore(&mut self.transient, k, v),
                Undo::WarmAddress(a) => {
                    self.warm_accounts.remove(&a);
                }
                Undo::WarmSlot(k) => {
                    self.warm_slots.remove(&k);
                }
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
    fn load(&self, a: Address, k: U256) -> U256 {
        self.state
            .get(&a)
            .and_then(|x| x.storage.get(&k))
            .copied()
            .unwrap_or_default()
    }
    fn store(&mut self, a: Address, k: U256, v: U256) {
        let slots = &mut self.ensure(a).storage;
        let old = if v.is_zero() {
            slots.remove(&k)
        } else {
            slots.insert(k, v)
        };
        self.undo.push(Undo::Slot(a, k, old));
    }
    fn delegate(&self, a: Address) -> Option<Address> {
        if self.fork >= Fork::Prague {
            delegation(self.code(a))
        } else {
            None
        }
    }

    pub fn call(
        &mut self,
        caller: Address,
        to: Address,
        value: U256,
        input: &[u8],
        gas: u64,
    ) -> Outcome {
        self.warm_address(to);
        let start = self.message(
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
        );
        self.drive(start)
    }
    pub fn create(
        &mut self,
        caller: Address,
        address: Address,
        value: U256,
        init: &[u8],
        gas: u64,
    ) -> Outcome {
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
        self.drive(start)
    }
    fn message<'b>(
        &mut self,
        ctx: Context,
        code_address: Address,
        transfer: Option<(Address, Address, U256)>,
        input: Buffer<'b>,
        gas: u64,
    ) -> Start<'b> {
        if ctx.depth > 1024 || transfer.is_some_and(|(from, _, v)| self.balance(from) < v) {
            return Start::Complete(Outcome::fail(gas));
        }
        let cp = self.checkpoint();
        if let Some((from, to, v)) = transfer {
            self.transfer(from, to, v);
        }
        let result = if let Some(result) =
            crate::precompile::execute(self.fork, code_address, &input, gas)
        {
            match result {
                Ok((used, data)) if used <= gas => Outcome::ok(gas - used, data),
                _ => Outcome::fail(0),
            }
        } else {
            let src = self.delegate(code_address).unwrap_or(code_address);
            let raw = self.state.get(&src).map(|x| &x.code).unwrap_or_default();
            if raw.is_empty() {
                Outcome::ok(gas, Vec::new())
            } else {
                let patience = self.cache.tiering.jumps(raw.len());
                let (code, schedule) = self.cache.enter(src, raw, self.fork);
                return Start::Execute(Invocation {
                    ctx,
                    code: Buffer::Shared(code),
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
        };
        if !result.success {
            self.revert(cp, ctx.depth != 0);
        }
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
        res
    }
    fn enter<'b>(&mut self, invocation: Invocation<'b>) -> (frame::Frame<'b>, Completion) {
        let (stack, memory) = self.cache.frames.pop().unwrap_or_default();
        frame::Frame::new(invocation, stack, memory)
    }

    fn drive(&mut self, start: Start<'_>) -> Outcome {
        let (mut current, mut completion) = match start {
            Start::Complete(outcome) => return outcome,
            Start::Execute(invocation) => self.enter(invocation),
        };
        // A nested EVM call suspends its parent in this vector. Native stack
        // consumption is constant even at the protocol's maximum call depth.
        let mut callers = Vec::new();
        loop {
            let outcome = match current.execute(self) {
                Ok(Exit::Enter) => {
                    let (invocation, resume) = current.child.take().expect("child frame");
                    callers.push((current, completion, resume));
                    (current, completion) = self.enter(invocation);
                    continue;
                }
                Ok(Exit::Halt(res)) => res,
                Err(()) => Outcome::fail(0),
            };
            current.stack.clear();
            current.memory.clear();
            if current.memory.capacity() > 1024 * 1024 {
                current.memory = Vec::new();
            }
            self.cache.frames.push((current.stack, current.memory));
            let result = self.complete(completion, outcome);
            let Some((parent, action, resume)) = callers.pop() else {
                return result;
            };
            current = parent;
            completion = action;
            current.resume(resume, result);
        }
    }
}
fn restore<K: std::hash::Hash + Eq, V>(
    m: &mut HashMap<K, V>,
    k: K,
    v: Option<V>,
) {
    if let Some(v) = v {
        m.insert(k, v);
    } else {
        m.remove(&k);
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
