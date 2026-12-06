//! Signed Ethereum transactions and the consensus state transition for one transaction.

use alloy_primitives::{Address, B256, U256, keccak256};
use num_bigint::BigUint;

use crate::Fork;
use crate::trie::{rlp_bytes, rlp_list, rlp_uint};
use crate::vm::{CodeCache, Env, Vm, World, delegation};

mod envelope;
use envelope::recover;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Authorization {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
    pub parity: u8,
    pub r: U256,
    pub s: U256,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    kind: u8,
    signed_chain: Option<U256>,
    frontier_high_s: bool,
    sender: Address,
    nonce: U256,
    to: Option<Address>,
    value: U256,
    gas_limit: U256,
    /// Gas price on legacy/access-list transactions, fee cap on dynamic-fee transactions.
    max_fee: U256,
    priority_fee: U256,
    data: Vec<u8>,
    access_list: Vec<(Address, Vec<U256>)>,
    blob_hashes: Vec<B256>,
    max_blob_fee: U256,
    authorizations: Vec<Authorization>,
}

impl Transaction {
    pub fn sender(&self) -> Address {
        self.sender
    }

    /// Construct a legacy message with an explicitly trusted sender (e.g. for simulation).
    pub fn legacy(
        caller: Address,
        nonce: u64,
        to: Option<Address>,
        gas_limit: u64,
        gas_price: U256,
        value: U256,
        data: Vec<u8>,
    ) -> Self {
        Self {
            kind: 0,
            signed_chain: None,
            frontier_high_s: false,
            sender: caller,
            nonce: U256::from(nonce),
            to,
            value,
            gas_limit: U256::from(gas_limit),
            max_fee: gas_price,
            priority_fee: gas_price,
            data,
            access_list: Vec::new(),
            blob_hashes: Vec::new(),
            max_blob_fee: U256::ZERO,
            authorizations: Vec::new(),
        }
    }

    /// Construct an EIP-2930 message with an explicitly trusted sender.
    pub fn access_list(
        caller: Address,
        nonce: u64,
        to: Option<Address>,
        gas_limit: u64,
        gas_price: U256,
        value: U256,
        data: Vec<u8>,
        entries: Vec<(Address, Vec<U256>)>,
    ) -> Self {
        Self {
            kind: 1,
            access_list: entries,
            ..Self::legacy(caller, nonce, to, gas_limit, gas_price, value, data)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidTx(&'static str);

impl InvalidTx {
    pub fn name(self) -> &'static str {
        self.0
    }
}

impl std::fmt::Display for InvalidTx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for InvalidTx {}

macro_rules! error {
    ($name:ident) => {
        InvalidTx(concat!("TransactionException.", stringify!($name)))
    };
}
use error;

fn require_active(kind: u8, fork: Fork) -> Result<(), InvalidTx> {
    match kind {
        1 if fork < Fork::Berlin => Err(error!(TYPE_1_TX_PRE_FORK)),
        2 if fork < Fork::London => Err(error!(TYPE_2_TX_PRE_FORK)),
        3 if fork < Fork::Cancun => Err(error!(TYPE_3_TX_PRE_FORK)),
        4 if fork < Fork::Prague => Err(error!(TYPE_4_TX_PRE_FORK)),
        0..=4 => Ok(()),
        _ => Err(error!(TYPE_NOT_SUPPORTED)),
    }
}

/// EIP-4844 integer Taylor expansion. Clamp unrepresentable fees to the maximum
/// EVM word. The early bound keeps synthetic headers with huge excess gas cheap.
pub fn blob_base_fee(excess: u64, fraction: u64) -> U256 {
    assert!(
        fraction > 0,
        "invalid blob schedule with zero update fraction"
    );
    if excess == 0 {
        return U256::from(1);
    }
    let denominator = BigUint::from(fraction);
    let limit = (BigUint::from(1u8) << 256usize) * &denominator;
    let mut term = denominator.clone();
    let mut sum = BigUint::default();
    let mut i = 1u64;
    while term != BigUint::default() {
        sum += &term;
        if sum >= limit {
            return U256::MAX;
        }
        term = term * excess / (&denominator * i);
        i += 1;
    }
    U256::from_be_slice(&(sum / denominator).to_bytes_be())
}

fn intrinsic(tx: &Transaction, fork: Fork) -> (u64, u64) {
    let zero = tx.data.iter().filter(|&&b| b == 0).count() as u64;
    let nonzero = tx.data.len() as u64 - zero;
    let mut gas = 21000 + 4 * zero + nonzero * if fork >= Fork::Istanbul { 16 } else { 68 };
    if tx.to.is_none() && fork >= Fork::Homestead {
        gas += 32000;
        if fork >= Fork::Shanghai {
            gas += 2 * (tx.data.len() as u64).div_ceil(32);
        }
    }
    for (_, slots) in &tx.access_list {
        gas += 2400 + 1900 * slots.len() as u64;
    }
    gas += 25000 * tx.authorizations.len() as u64;
    let floor = if fork >= Fork::Prague {
        21000 + 10 * (zero + 4 * nonzero)
    } else {
        0
    };
    (gas, floor)
}

struct Validated {
    gas_limit: u64,
    intrinsic: u64,
    floor: u64,
    price: U256,
    tip: U256,
    upfront: U256,
}

fn validate(
    fork: Fork,
    state: &World,
    env: &Env,
    tx: &Transaction,
    max_blobs: u64,
) -> Result<Validated, InvalidTx> {
    require_active(tx.kind, fork)?;
    if tx.signed_chain.is_some_and(|id| id != env.chain_id) {
        return Err(error!(INVALID_CHAINID));
    }
    if (tx.frontier_high_s && fork >= Fork::Homestead)
        || (tx.kind == 0 && tx.signed_chain.is_some() && fork < Fork::Spurious)
    {
        return Err(error!(INVALID_SIGNATURE_VRS));
    }
    let (intrinsic, floor) = intrinsic(tx, fork);
    if tx.gas_limit < U256::from(intrinsic) {
        return Err(error!(INTRINSIC_GAS_TOO_LOW));
    }
    if tx.gas_limit < U256::from(floor) {
        return Err(error!(INTRINSIC_GAS_BELOW_FLOOR_GAS_COST));
    }
    if tx.nonce >= U256::from(u64::MAX) {
        return Err(error!(NONCE_IS_MAX));
    }
    if tx.to.is_none() && fork >= Fork::Shanghai && tx.data.len() > 49152 {
        return Err(error!(INITCODE_SIZE_EXCEEDED));
    }
    if fork >= Fork::Osaka && tx.gas_limit > U256::from(1 << 24) {
        return Err(error!(GAS_LIMIT_EXCEEDS_MAXIMUM));
    }
    if tx.gas_limit > U256::from(env.gas_limit) {
        return Err(error!(GAS_ALLOWANCE_EXCEEDED));
    }
    if tx.kind == 3 {
        if tx.blob_hashes.len() as u64 > max_blobs {
            return Err(error!(TYPE_3_TX_MAX_BLOB_GAS_ALLOWANCE_EXCEEDED));
        }
        if fork >= Fork::Osaka && tx.blob_hashes.len() > 6 {
            return Err(error!(TYPE_3_TX_BLOB_COUNT_EXCEEDED));
        }
    }
    let base_fee = if fork >= Fork::London {
        env.base_fee
    } else {
        U256::ZERO
    };
    if tx.kind >= 2 && tx.priority_fee > tx.max_fee {
        return Err(error!(PRIORITY_GREATER_THAN_MAX_FEE_PER_GAS));
    }
    if tx.max_fee < base_fee {
        return Err(error!(INSUFFICIENT_MAX_FEE_PER_GAS));
    }
    let tip = if tx.kind >= 2 {
        tx.priority_fee.min(tx.max_fee - base_fee)
    } else {
        tx.max_fee - base_fee
    };
    let price = base_fee + tip;
    let mut max_blob_charge = U256::ZERO;
    let mut blob_charge = U256::ZERO;
    if tx.kind == 3 {
        if tx.blob_hashes.is_empty() {
            return Err(error!(TYPE_3_TX_ZERO_BLOBS));
        }
        if tx.blob_hashes.iter().any(|h| h[0] != 1) {
            return Err(error!(TYPE_3_TX_INVALID_BLOB_VERSIONED_HASH));
        }
        if tx.max_blob_fee < env.blob_base_fee {
            return Err(error!(INSUFFICIENT_MAX_FEE_PER_BLOB_GAS));
        }
        if tx.to.is_none() {
            return Err(error!(TYPE_3_TX_CONTRACT_CREATION));
        }
        let blob_gas = U256::from(tx.blob_hashes.len()) * U256::from(131072);
        max_blob_charge = blob_gas
            .checked_mul(tx.max_blob_fee)
            .ok_or(error!(INSUFFICIENT_ACCOUNT_FUNDS))?;
        blob_charge = blob_gas * env.blob_base_fee;
    }
    if tx.kind == 4 {
        if tx.to.is_none() {
            return Err(error!(TYPE_4_TX_CONTRACT_CREATION));
        }
        if tx.authorizations.is_empty() {
            return Err(error!(TYPE_4_EMPTY_AUTHORIZATION_LIST));
        }
    }
    let sender = state.get(&tx.sender);
    let nonce = U256::from(sender.map_or(0, |a| a.nonce));
    if tx.nonce < nonce {
        return Err(error!(NONCE_MISMATCH_TOO_LOW));
    }
    if tx.nonce > nonce {
        return Err(error!(NONCE_MISMATCH_TOO_HIGH));
    }
    let max_gas_charge = tx
        .max_fee
        .checked_mul(tx.gas_limit)
        .ok_or(error!(GASLIMIT_PRICE_PRODUCT_OVERFLOW))?;
    let required = max_gas_charge
        .checked_add(tx.value)
        .and_then(|v| v.checked_add(max_blob_charge))
        .ok_or(error!(INSUFFICIENT_ACCOUNT_FUNDS))?;
    if sender.map_or(U256::ZERO, |a| a.balance) < required {
        return Err(error!(INSUFFICIENT_ACCOUNT_FUNDS));
    }
    if let Some(sender) = sender {
        if !sender.code.is_empty() && (fork < Fork::Prague || delegation(&sender.code).is_none()) {
            return Err(error!(SENDER_NOT_EOA));
        }
    }
    Ok(Validated {
        gas_limit: tx.gas_limit.to::<u64>(),
        intrinsic,
        floor,
        price,
        tip,
        upfront: tx.gas_limit * price + blob_charge,
    })
}

fn authorize(vm: &mut Vm<'_>, chain_id: U256, auth: &Authorization) {
    if (auth.chain_id != U256::ZERO && auth.chain_id != chain_id)
        || auth.nonce == u64::MAX
        || auth.parity > 1
    {
        return;
    }
    let mut message = vec![5];
    message.extend(rlp_list(&[
        rlp_uint(auth.chain_id),
        rlp_bytes(auth.address.as_slice()),
        rlp_uint(U256::from(auth.nonce)),
    ]));
    let Ok((authority, _)) = recover(&message, auth.r, auth.s, auth.parity, true) else {
        return;
    };
    vm.warm_address(authority);
    if let Some(account) = vm.state.get(&authority) {
        if (!account.code.is_empty() && delegation(&account.code).is_none())
            || account.nonce != auth.nonce
        {
            return;
        }
        vm.refund += 12500;
    } else if auth.nonce != 0 {
        return;
    }
    let account = vm.state.entry(authority).or_default();
    account.code = if auth.address == Address::ZERO {
        Default::default()
    } else {
        let mut designator = Vec::with_capacity(23);
        designator.extend_from_slice(&[0xef, 1, 0]);
        designator.extend_from_slice(auth.address.as_slice());
        designator.into()
    };
    account.nonce += 1;
}

#[derive(Debug)]
pub struct Receipt<L = Vec<crate::vm::Event>> {
    pub success: bool,
    pub gas_used: u64,
    pub output: Vec<u8>,
    pub logs: L,
}

pub fn apply(
    fork: Fork,
    state: &mut World,
    env: &Env,
    tx: &Transaction,
    max_blobs: u64,
) -> Result<Receipt, InvalidTx> {
    apply_cached(fork, state, env, tx, max_blobs, &mut CodeCache::default())
}

pub fn apply_cached(
    fork: Fork,
    state: &mut World,
    env: &Env,
    tx: &Transaction,
    max_blobs: u64,
    cache: &mut CodeCache,
) -> Result<Receipt, InvalidTx> {
    apply_mode::<0, _>(fork, state, env, tx, max_blobs, cache)
}

/// Apply the transaction with logs written directly to a single RLP buffer.
pub fn apply_encoded(
    fork: Fork,
    state: &mut World,
    env: &Env,
    tx: &Transaction,
    max_blobs: u64,
    cache: &mut CodeCache,
) -> Result<Receipt<crate::trie::EncodedLogs>, InvalidTx> {
    apply_mode::<0, _>(fork, state, env, tx, max_blobs, cache)
}

/// Execute a diagnostic replay using the cache's installed recorder.
pub fn apply_diagnostic(
    fork: Fork,
    state: &mut World,
    env: &Env,
    tx: &Transaction,
    max_blobs: u64,
    cache: &mut CodeCache,
) -> Result<Receipt<crate::trie::EncodedLogs>, InvalidTx> {
    if cache.recorder().is_step_trace() {
        apply_mode::<1, _>(fork, state, env, tx, max_blobs, cache)
    } else {
        cache.with_profile_entries(|cache| {
            apply_mode::<2, _>(fork, state, env, tx, max_blobs, cache)
        })
    }
}

/// Count logical source instructions independently of speculative block guards.
pub fn apply_opcode_census(
    fork: Fork,
    state: &mut World,
    env: &Env,
    tx: &Transaction,
    max_blobs: u64,
    cache: &mut CodeCache,
) -> Result<Receipt<crate::trie::EncodedLogs>, InvalidTx> {
    apply_mode::<3, _>(fork, state, env, tx, max_blobs, cache)
}

trait LogOutput {
    const ENCODE: bool;
    fn take(vm: &mut Vm) -> Self;
}
impl LogOutput for Vec<crate::vm::Event> {
    const ENCODE: bool = false;
    fn take(vm: &mut Vm) -> Self {
        std::mem::take(&mut vm.logs)
    }
}
impl LogOutput for crate::trie::EncodedLogs {
    const ENCODE: bool = true;
    fn take(vm: &mut Vm) -> Self {
        vm.encoded_logs.take().unwrap()
    }
}

fn apply_mode<const MODE: u8, L: LogOutput>(
    fork: Fork,
    state: &mut World,
    env: &Env,
    tx: &Transaction,
    max_blobs: u64,
    cache: &mut CodeCache,
) -> Result<Receipt<L>, InvalidTx> {
    let v = validate(fork, state, env, tx, max_blobs)?;
    let sender = state.entry(tx.sender).or_default();
    sender.nonce += 1;
    sender.balance -= v.upfront;

    let mut frame_env = env.clone();
    frame_env.origin = tx.sender;
    frame_env.gas_price = v.price;
    frame_env.blob_hashes.clone_from(&tx.blob_hashes);
    let mut vm = Vm::new(fork, state, frame_env);
    if L::ENCODE {
        vm.encoded_logs = Some(Default::default());
    }
    vm.attach_cache(cache);
    for (address, slots) in &tx.access_list {
        vm.warm_address(*address);
        for slot in slots {
            vm.warm_slot(*address, *slot);
        }
    }
    for auth in &tx.authorizations {
        authorize(&mut vm, env.chain_id, auth);
    }
    let available = v.gas_limit - v.intrinsic;
    let outcome = if let Some(to) = tx.to {
        if fork >= Fork::Prague {
            if let Some(target) = vm
                .state
                .get(&to)
                .and_then(|account| delegation(&account.code))
            {
                vm.warm_address(target);
            }
        }
        vm.call_mode::<MODE>(tx.sender, to, tx.value, &tx.data, available)
    } else {
        let hash = keccak256(rlp_list(&[
            rlp_bytes(tx.sender.as_slice()),
            rlp_uint(tx.nonce),
        ]));
        let address = Address::from_slice(&hash[12..]);
        vm.create_mode::<MODE>(tx.sender, address, tx.value, &tx.data, available)
    };
    let burned = v.gas_limit - outcome.gas_remaining;
    let cap = burned / if fork >= Fork::London { 5 } else { 2 };
    let refunded = cap.min(vm.refund.max(0) as u64);
    let gas_used = (burned - refunded).max(v.floor);
    vm.state.entry(tx.sender).or_default().balance += v.price * U256::from(v.gas_limit - gas_used);
    vm.state.entry(env.coinbase).or_default().balance += v.tip * U256::from(gas_used);
    vm.touch(env.coinbase);
    vm.finish();
    vm.detach_cache(cache);
    Ok(Receipt {
        success: outcome.success,
        gas_used,
        output: outcome.output,
        logs: L::take(&mut vm),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::Account;

    #[test]
    fn eip155_recovers_authenticated_sender_and_checks_chain() {
        let signed = hex::decode(concat!(
            "f86c098504a817c800825208943535353535353535353535353535353535353535",
            "880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d",
            "3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555",
            "c9f3dc64214b297fb1966a3b6d83"
        ))
        .unwrap();
        let tx = Transaction::decode(&signed, Fork::Spurious, U256::from(1)).unwrap();
        assert_eq!(
            tx.sender,
            "0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f"
                .parse::<Address>()
                .unwrap()
        );
        assert_eq!(tx.nonce, U256::from(9));
        assert_eq!(tx.gas_limit, U256::from(21000));
        assert_eq!(
            Transaction::decode(&signed, Fork::Spurious, U256::from(2)),
            Err(error!(INVALID_CHAINID))
        );
        assert_eq!(
            Transaction::decode(&signed, Fork::Homestead, U256::from(1)),
            Err(error!(INVALID_SIGNATURE_VRS))
        );
    }

    #[test]
    fn insufficient_funds_rejects_before_creating_accounts() {
        let tx = Transaction::legacy(
            Address::ZERO,
            0,
            Some(Address::ZERO),
            21000,
            U256::from(1),
            U256::ZERO,
            vec![],
        );
        let mut state = World::default();
        let env = Env {
            gas_limit: 21000,
            ..Default::default()
        };
        assert_eq!(
            apply(Fork::Berlin, &mut state, &env, &tx, 6).unwrap_err(),
            error!(INSUFFICIENT_ACCOUNT_FUNDS)
        );
        assert!(state.is_empty());
    }

    #[test]
    fn prague_floor_settles_actual_price_and_burn() {
        let sender = Address::from([1; 20]);
        let to = Address::from([2; 20]);
        let env = Env {
            gas_limit: 30000,
            base_fee: U256::from(5),
            coinbase: Address::from([3; 20]),
            ..Default::default()
        };
        let mut state = World::from_iter([(
            sender,
            Account {
                balance: U256::from(1000000),
                ..Default::default()
            },
        )]);
        let tx = Transaction::legacy(
            sender,
            0,
            Some(to),
            30000,
            U256::from(8),
            U256::from(7),
            vec![0, 42],
        );
        let result = apply(Fork::Prague, &mut state, &env, &tx, 9).unwrap();
        assert!(result.success);
        assert_eq!(result.gas_used, 21050);
        assert_eq!(state[&sender].nonce, 1);
        assert_eq!(state[&sender].balance, U256::from(1000000 - 21050 * 8 - 7));
        assert_eq!(state[&to].balance, U256::from(7));
        assert_eq!(state[&env.coinbase].balance, U256::from(21050 * 3));
    }

    #[test]
    fn authorization_and_its_refund_survive_exceptional_halt() {
        use k256::ecdsa::SigningKey;
        let key = SigningKey::from_slice(&[42; 32]).unwrap();
        let authority = Address::from_slice(
            &keccak256(&key.verifying_key().to_encoded_point(false).as_bytes()[1..])[12..],
        );
        let target = Address::from([33; 20]);
        let chain_id = U256::from(1);
        let mut signed = vec![5];
        signed.extend(rlp_list(&[
            rlp_uint(chain_id),
            rlp_bytes(target.as_slice()),
            rlp_uint(U256::from(1)),
        ]));
        let (sig, parity) = key
            .sign_prehash_recoverable(keccak256(&signed).as_slice())
            .unwrap();
        let scalars = sig.to_bytes();
        let mut tx = Transaction::legacy(
            authority,
            0,
            Some(authority),
            100000,
            U256::from(1),
            U256::ZERO,
            vec![],
        );
        tx.kind = 4;
        tx.authorizations.push(Authorization {
            chain_id,
            address: target,
            nonce: 1,
            parity: parity.to_byte(),
            r: U256::from_be_slice(&scalars[..32]),
            s: U256::from_be_slice(&scalars[32..]),
        });
        let env = Env {
            chain_id,
            gas_limit: 100000,
            ..Default::default()
        };
        let mut state = World::from_iter([
            (
                authority,
                Account {
                    balance: U256::from(1000000),
                    ..Default::default()
                },
            ),
            (
                target,
                Account {
                    code: vec![0xfe].into(),
                    ..Default::default()
                },
            ),
        ]);
        let receipt = apply(Fork::Prague, &mut state, &env, &tx, 9).unwrap();
        assert!(!receipt.success);
        assert_eq!(receipt.gas_used, 87500);
        assert_eq!(state[&authority].nonce, 2);
        assert_eq!(delegation(&state[&authority].code), Some(target));
    }

    #[test]
    fn blob_fees_reserve_cap_but_burn_base_price() {
        let sender = Address::from([1; 20]);
        let to = Address::from([2; 20]);
        let env = Env {
            gas_limit: 30000,
            blob_base_fee: U256::from(2),
            ..Default::default()
        };
        let mut tx = Transaction::legacy(
            sender,
            0,
            Some(to),
            30000,
            U256::from(1),
            U256::ZERO,
            vec![],
        );
        tx.kind = 3;
        tx.max_blob_fee = U256::from(5);
        tx.blob_hashes = vec![B256::from([1; 32])];
        let cap = 30000 + 5 * 131072;
        let mut state = World::from_iter([(
            sender,
            Account {
                balance: U256::from(cap - 1),
                ..Default::default()
            },
        )]);
        assert_eq!(
            apply(Fork::Cancun, &mut state, &env, &tx, 6).unwrap_err(),
            error!(INSUFFICIENT_ACCOUNT_FUNDS)
        );
        state.get_mut(&sender).unwrap().balance = U256::from(cap);
        let receipt = apply(Fork::Cancun, &mut state, &env, &tx, 6).unwrap();
        assert!(receipt.success);
        assert_eq!(state[&sender].balance, U256::from(cap - 21000 - 2 * 131072));
    }

    #[test]
    fn blob_updates_have_exact_integer_rounding() {
        assert_eq!(blob_base_fee(0, 3338477), U256::from(1));
        assert_eq!(blob_base_fee(3338477, 3338477), U256::from(2));
        assert_eq!(blob_base_fee(20000000, 5007716), U256::from(54));
        assert_eq!(blob_base_fee(u64::MAX, 3338477), U256::MAX);
    }
}
