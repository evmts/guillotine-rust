//! Execute the signed transaction of each GeneralStateTests post fork/vector.
use alloy_primitives::{Address, B256, U256, keccak256};
use guillotine_rust::{
    Fork,
    trie::{EncodedLogs, state_root},
    tx::{self, Transaction},
    vm::{Account, CodeCache, Env, Tiering, World},
};
use rayon::prelude::*;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Deserialize)]
struct Case<'a> {
    env: Block,
    pre: BTreeMap<String, FixtureAccount>,
    #[serde(default)]
    config: Config,
    #[serde(borrow)]
    post: BTreeMap<String, Vec<Post<'a>>>,
}

#[derive(Deserialize, Default)]
struct Config {
    #[serde(default)]
    chainid: Option<String>,
    #[serde(default, rename = "blobSchedule")]
    blob_schedule: BTreeMap<String, BlobSchedule>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlobSchedule {
    max: String,
    base_fee_update_fraction: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Block {
    current_coinbase: String,
    current_gas_limit: String,
    current_number: String,
    current_timestamp: String,
    current_base_fee: Option<String>,
    current_difficulty: Option<String>,
    current_random: Option<String>,
    current_excess_blob_gas: Option<String>,
}

#[derive(Deserialize)]
struct FixtureAccount {
    code: String,
    nonce: String,
    balance: String,
    storage: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Post<'a> {
    hash: &'a str,
    logs: &'a str,
    txbytes: &'a str,
    #[serde(borrow)]
    state: Option<&'a serde_json::value::RawValue>,
    #[serde(rename = "expectException")]
    exception: Option<String>,
    receipt: Option<FixtureReceipt>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureReceipt {
    status: Option<bool>,
    cumulative_gas_used: Option<String>,
}

fn uint(s: &str) -> Result<U256, String> {
    s.parse::<U256>().map_err(|e| format!("quantity {s}: {e}"))
}

fn narrow(s: &str) -> Result<u64, String> {
    u64::try_from(uint(s)?).map_err(|_| format!("quantity exceeds u64: {s}"))
}

fn hex_data(s: &str) -> Result<Vec<u8>, String> {
    hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|e| format!("invalid hex data: {e}"))
}

fn address(s: &str) -> Result<Address, String> {
    s.parse().map_err(|e| format!("address {s}: {e}"))
}

fn hash(s: &str) -> Result<B256, String> {
    s.parse().map_err(|e| format!("hash {s}: {e}"))
}

fn decode_world(accounts: &BTreeMap<String, FixtureAccount>) -> Result<World, String> {
    accounts
        .iter()
        .map(|(key, account)| {
            let mut storage = guillotine_rust::vm::SlotStore::default();
            for (slot, amount) in &account.storage {
                let key = uint(slot)?;
                let value = uint(amount)?;
                if value != U256::ZERO {
                    storage.insert(key, value);
                }
            }
            Ok((
                address(key)?,
                Account {
                    nonce: narrow(&account.nonce)?,
                    balance: uint(&account.balance)?,
                    code: hex_data(&account.code)?.into(),
                    storage,
                },
            ))
        })
        .collect()
}

fn diagnose(actual: &World, encoded: &serde_json::value::RawValue) -> Result<String, String> {
    let dump = serde_json::from_str(encoded.get()).map_err(|e| e.to_string())?;
    let expected = decode_world(&dump)?;
    let mut keys: Vec<_> = actual.keys().chain(expected.keys()).copied().collect();
    keys.sort_unstable();
    keys.dedup();
    for key in keys {
        let (a, e) = match (actual.get(&key), expected.get(&key)) {
            (None, Some(_)) => return Ok(format!("missing account {key}")),
            (Some(_), None) => return Ok(format!("unexpected account {key}")),
            (Some(a), Some(e)) => (a, e),
            _ => unreachable!(),
        };
        if a.nonce != e.nonce {
            return Ok(format!("{key} nonce expected {} got {}", e.nonce, a.nonce));
        }
        if a.code != e.code {
            return Ok(format!(
                "{key} code hash expected {} got {}",
                keccak256(&e.code),
                keccak256(&a.code)
            ));
        }
        // Check the contract's data before its fee balance to reveal incorrect execution.
        for k in e.storage.keys().chain(a.storage.keys()) {
            let want = e.storage.get(k).copied().unwrap_or_default();
            let got = a.storage.get(k).copied().unwrap_or_default();
            if got != want {
                return Ok(format!("{key} slot {k:#x} expected {want:#x} got {got:#x}"));
            }
        }
        if a.balance != e.balance {
            return Ok(format!(
                "{key} balance expected {} got {}",
                e.balance, a.balance
            ));
        }
    }
    Ok("account fields match the fixture state dump".into())
}

impl Case<'_> {
    fn environment(&self, fork: Fork, fork_name: &str) -> Result<(Env, u64), String> {
        let b = &self.env;
        let number = narrow(&b.current_number)?;
        let (max_blobs, fraction) = match self.config.blob_schedule.get(fork_name) {
            Some(s) => (narrow(&s.max)?, narrow(&s.base_fee_update_fraction)?),
            None if fork >= Fork::Prague => (9, 5_007_716),
            None => (6, 3_338_477),
        };
        if fraction == 0 {
            return Err("blobSchedule.baseFeeUpdateFraction must be positive".into());
        }
        let excess = narrow(b.current_excess_blob_gas.as_deref().unwrap_or("0"))?;
        let blob_base_fee = if fork >= Fork::Cancun {
            tx::blob_base_fee(excess, fraction)
        } else {
            U256::ZERO
        };
        let block_hashes = (number.saturating_sub(256)..number)
            .map(|n| (n, keccak256(n.to_string().as_bytes())))
            .collect();
        Ok((
            Env {
                number,
                block_hashes,
                gas_limit: narrow(&b.current_gas_limit)?,
                timestamp: narrow(&b.current_timestamp)?,
                coinbase: address(&b.current_coinbase)?,
                difficulty: uint(b.current_difficulty.as_deref().unwrap_or("0"))?,
                prevrandao: uint(b.current_random.as_deref().unwrap_or("0"))?,
                base_fee: uint(b.current_base_fee.as_deref().unwrap_or("0"))?,
                chain_id: uint(self.config.chainid.as_deref().unwrap_or("1"))?,
                blob_base_fee,
                ..Env::default()
            },
            max_blobs,
        ))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Observed {
    Accepted {
        success: bool,
        gas_used: u64,
        output: Vec<u8>,
    },
    Rejected(&'static str),
}

/// Every replay must reproduce the first pass, which must itself match the fixture.
fn verify_replay(
    first: Result<Observed, String>,
    replays: Vec<(&str, Result<Observed, String>)>,
) -> Result<(), String> {
    let first = match first {
        Ok(observed) => observed,
        Err(first) => {
            let replay = replays
                .into_iter()
                .find_map(|(name, replay)| replay.err().map(|e| format!("; {name} pass: {e}")));
            return Err(format!("first pass: {first}{}", replay.unwrap_or_default()));
        }
    };
    for (name, replay) in replays {
        match replay {
            Ok(replay) if replay == first => (),
            Ok(_) => {
                return Err(format!(
                    "{name} pass differs from first pass in execution status, gas, return data, or exception"
                ));
            }
            Err(replay) => return Err(format!("{name} pass: {replay}")),
        }
    }
    Ok(())
}

fn execute(
    fork: Fork,
    env: &Env,
    max_blobs: u64,
    initial: &World,
    post: &Post<'_>,
    verify_tiers: bool,
) -> Result<(), String> {
    let bytes = hex_data(post.txbytes)?;
    let transaction = Transaction::decode(&bytes, fork, env.chain_id);
    let pass = |cache: &mut CodeCache| {
        let mut world = initial.clone();
        let result = transaction
            .as_ref()
            .map_err(|e| *e)
            .and_then(|tx| tx::apply_encoded(fork, &mut world, env, tx, max_blobs, cache));
        check_post(&world, post, result)
    };
    // The first pass starts in Tier 0 with adaptive promotion.
    let mut cache = CodeCache::default();
    let first = pass(&mut cache);
    if !verify_tiers {
        return first.map(|_| ());
    }
    // Replaying with the same cache runs every re-entered contract in Tier 1.
    cache.set_tiering(Tiering::Eager);
    let scheduled = pass(&mut cache);
    // A fresh cache that promotes at the first taken jump covers the
    // mid-frame switch between tiers.
    let switched = pass(&mut CodeCache::with_tiering(Tiering::FirstJump));
    verify_replay(
        first,
        vec![("scheduled", scheduled), ("switched", switched)],
    )
}

fn check_post(
    world: &World,
    post: &Post<'_>,
    result: Result<tx::Receipt<EncodedLogs>, tx::InvalidTx>,
) -> Result<Observed, String> {
    let mut errors = Vec::new();
    let (observed, logs) = match (post.exception.as_deref(), result) {
        (None, Ok(receipt)) => {
            if let Some(expected) = &post.receipt {
                if let Some(status) = expected.status {
                    if receipt.success != status {
                        errors.push(format!("expected status {status}, got {}", receipt.success));
                    }
                }
                if let Some(amount) = &expected.cumulative_gas_used {
                    let gas = narrow(amount)?;
                    if receipt.gas_used != gas {
                        errors.push(format!("expected gas {gas}, got {}", receipt.gas_used));
                    }
                }
            }
            (
                Observed::Accepted {
                    success: receipt.success,
                    gas_used: receipt.gas_used,
                    output: receipt.output,
                },
                receipt.logs,
            )
        }
        (None, Err(error)) => return Err(format!("unexpected {}", error.name())),
        (Some(expected), Ok(_)) => {
            return Err(format!("expected {expected}, transaction accepted"));
        }
        (Some(expected), Err(error)) => {
            if !expected.split('|').any(|name| name.trim() == error.name()) {
                return Err(format!("expected {expected}, got {}", error.name()));
            }
            (Observed::Rejected(error.name()), EncodedLogs::default())
        }
    };
    let actual_root = state_root(world);
    if actual_root != hash(post.hash)? {
        let detail = post
            .state
            .map(|s| diagnose(world, s))
            .transpose()?
            .map(|s| format!(" ({s})"))
            .unwrap_or_default();
        errors.push(format!(
            "expected state {}, got {actual_root}{detail}",
            post.hash
        ));
    }
    let actual_logs = logs.hash();
    if actual_logs != hash(post.logs)? {
        errors.push(format!("expected logs {}, got {actual_logs}", post.logs));
    }
    if errors.is_empty() {
        Ok(observed)
    } else {
        Err(errors.join("; "))
    }
}

#[derive(Default)]
struct Counts {
    passed: usize,
    failed: usize,
    after_osaka: usize,
}

impl Counts {
    fn merge(self, other: Self) -> Self {
        Self {
            passed: self.passed + other.passed,
            failed: self.failed + other.failed,
            after_osaka: self.after_osaka + other.after_osaka,
        }
    }
}

fn run_file(path: &Path, filter: &str, verify_tiers: bool) -> Result<Counts, String> {
    let display = path.to_string_lossy();
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let cases: BTreeMap<String, Case<'_>> =
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let mut counts = Counts::default();
    let selected_path = display.contains(filter);
    for (name, case) in cases {
        let path_and_name = format!("{display}::{name}");
        let world = std::cell::OnceCell::new();
        for (fork_name, posts) in &case.post {
            if !selected_path && !path_and_name.contains(filter) && !fork_name.contains(filter) {
                continue;
            }
            if fork_name == "Amsterdam"
                || fork_name
                    .strip_prefix("BPO")
                    .is_some_and(|n| n.parse::<u16>().is_ok())
            {
                counts.after_osaka += posts.len();
                continue;
            }
            let setup = fork_name.parse::<Fork>().and_then(|fork| {
                case.environment(fork, fork_name)
                    .map(|(env, max)| (fork, env, max))
            });
            for (index, post) in posts.iter().enumerate() {
                let result = match (world.get_or_init(|| decode_world(&case.pre)), &setup) {
                    (Ok(world), Ok((fork, env, max))) => {
                        execute(*fork, env, *max, world, post, verify_tiers)
                    }
                    (Err(e), _) | (_, Err(e)) => Err(e.clone()),
                };
                match result {
                    Ok(()) => counts.passed += 1,
                    Err(e) => {
                        eprintln!("FAIL {} {name} {fork_name}[{index}] {e}", path.display());
                        counts.failed += 1;
                    }
                }
            }
        }
    }
    Ok(counts)
}

fn find_files(path: &Path, paths: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let ty = entry.file_type().map_err(|e| e.to_string())?;
        let path = entry.path();
        if ty.is_dir() {
            if entry.file_name() != ".meta" {
                find_files(&path, paths)?;
            }
        } else if ty.is_file() && path.extension().is_some_and(|ext| ext == "json") {
            paths.push(path);
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(counts) => {
            let total = counts.passed + counts.failed;
            if counts.after_osaka > 0 {
                eprintln!("post-Osaka vectors outside suite: {}", counts.after_osaka);
            }
            println!(
                "EEST SUMMARY: passed={} failed={} total={total}",
                counts.passed, counts.failed
            );
            if total == 0 {
                eprintln!("no matching post-state vectors");
            }
            if counts.failed == 0 && total > 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<Counts, String> {
    let mut args = env::args().skip(1);
    let mut dir = None;
    let mut filter = String::new();
    let mut verify_tiers = false;
    let mut threads = std::thread::available_parallelism().map_or(1, usize::from);
    while let Some(flag) = args.next() {
        if flag == "--verify-tiers" {
            verify_tiers = true;
            continue;
        }
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--dir" => dir = Some(PathBuf::from(value)),
            "--filter" => filter = value,
            "--threads" => {
                threads = value
                    .parse::<usize>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| format!("invalid thread count {value}"))?
            }
            _ => return Err(format!("unknown flag {flag}")),
        }
    }
    let dir =
        dir.ok_or("usage: guillotine-rust-eest --dir PATH [--filter SUBSTRING] [--threads N] [--verify-tiers]")?;
    let mut paths = Vec::new();
    find_files(&dir, &mut paths)?;
    paths.sort();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .map_err(|e| e.to_string())?;
    Ok(pool.install(|| {
        paths
            .par_iter()
            .map(|path| match run_file(path, &filter, verify_tiers) {
                Ok(counts) => counts,
                Err(error) => {
                    eprintln!("FAIL {} fixture error: {error}", path.display());
                    Counts {
                        passed: 0,
                        failed: 1,
                        after_osaka: 0,
                    }
                }
            })
            .reduce(Counts::default, Counts::merge)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_checks_return_bytes_even_if_both_state_roots_match() {
        let outcome = |byte| {
            Ok(Observed::Accepted {
                success: true,
                gas_used: 21_000,
                output: vec![byte],
            })
        };
        verify_replay(outcome(1), vec![("replay", outcome(1))]).unwrap();
        assert!(
            verify_replay(outcome(1), vec![("replay", outcome(2))])
                .unwrap_err()
                .contains("replay pass")
        );
        assert!(
            verify_replay(outcome(1), vec![("replay", Err("wrong state root".into()))])
                .unwrap_err()
                .contains("replay pass: wrong state root")
        );
    }

    #[test]
    fn rejected_transaction_checks_exception_and_both_commitments() {
        // A signed-transaction envelope of an unassigned type is rejected at admission.
        let mut post = Post {
            txbytes: "0x7f",
            exception: Some(
                "TransactionException.INVALID_CHAINID|TransactionException.TYPE_NOT_SUPPORTED"
                    .into(),
            ),
            state: None,
            hash: "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            logs: "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
            receipt: None,
        };
        let check = |post: &Post<'_>| {
            execute(
                Fork::Frontier,
                &Env::default(),
                0,
                &World::default(),
                post,
                true,
            )
        };
        check(&post).unwrap();
        post.exception = Some("TransactionException.INVALID_CHAINID".into());
        assert!(
            check(&post)
                .unwrap_err()
                .contains("got TransactionException.TYPE_NOT_SUPPORTED")
        );
        post.exception = Some("TransactionException.TYPE_NOT_SUPPORTED".into());
        std::mem::swap(&mut post.hash, &mut post.logs);
        assert!(check(&post).unwrap_err().contains("expected state"));
        post.hash = post.logs;
        assert!(check(&post).unwrap_err().contains("expected logs"));
    }
}
