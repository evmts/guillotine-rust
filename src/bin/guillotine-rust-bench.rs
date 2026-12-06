//! In-process transaction benchmark for guillotine-compare workload JSON.
use alloy_primitives::{Address, U256};
use guillotine_rust::{
    Fork,
    tx::{Transaction, apply_diagnostic, apply_encoded, apply_opcode_census},
    vm::{Account, CodeCache, Env, Tiering, World, trace::Recorder},
};
use serde::Deserialize;
use serde_json::json;
use std::{
    env,
    error::Error,
    fs,
    hint::black_box,
    io::{self, BufWriter, Write},
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

#[derive(Deserialize)]
struct Workload {
    name: String,
    hardfork: String,
    block: Block,
    accounts: Vec<InitialAccount>,
    tx: Call,
}
#[derive(Deserialize)]
struct Block {
    number: String,
    timestamp: String,
    coinbase: Address,
    basefee: String,
    prevrandao: String,
    gas_limit: String,
    chain_id: String,
}
#[derive(Deserialize)]
struct InitialAccount {
    address: Address,
    balance: String,
    nonce: u64,
    code: String,
    storage: Vec<[String; 2]>,
}
#[derive(Deserialize)]
struct Call {
    caller: Address,
    to: Address,
    nonce: u64,
    value: String,
    input: String,
    gas_limit: String,
    gas_price: String,
    #[serde(default)]
    access_list: Vec<Access>,
}
#[derive(Deserialize)]
struct Access {
    address: Address,
    #[serde(alias = "storageKeys")]
    storage_keys: Vec<String>,
}
fn uint(s: &str) -> Result<U256> {
    Ok(s.parse()?)
}
fn small(s: &str) -> Result<u64> {
    Ok(u64::try_from(uint(s)?)?)
}
fn bytes(s: &str) -> Result<Vec<u8>> {
    Ok(hex::decode(s.strip_prefix("0x").unwrap_or(s))?)
}

impl Workload {
    fn setup(&self) -> Result<(Fork, Env, World, Transaction)> {
        let b = &self.block;
        let env = Env {
            number: small(&b.number)?,
            timestamp: small(&b.timestamp)?,
            coinbase: b.coinbase,
            base_fee: uint(&b.basefee)?,
            prevrandao: uint(&b.prevrandao)?,
            gas_limit: small(&b.gas_limit)?,
            chain_id: uint(&b.chain_id)?,
            blob_base_fee: U256::ONE,
            ..Env::default()
        };
        let mut world = World::default();
        for a in &self.accounts {
            let mut state = Account {
                balance: uint(&a.balance)?,
                nonce: a.nonce,
                code: bytes(&a.code)?.into(),
                ..Account::default()
            };
            for [k, v] in &a.storage {
                state.storage.insert(uint(k)?, uint(v)?);
            }
            world.insert(a.address, state);
        }
        let t = &self.tx;
        let gas_limit = small(&t.gas_limit)?;
        let gas_price = uint(&t.gas_price)?;
        let value = uint(&t.value)?;
        let data = bytes(&t.input)?;
        let tx = if t.access_list.is_empty() {
            Transaction::legacy(
                t.caller,
                t.nonce,
                Some(t.to),
                gas_limit,
                gas_price,
                value,
                data,
            )
        } else {
            let entries = t
                .access_list
                .iter()
                .map(|entry| {
                    let slots = entry
                        .storage_keys
                        .iter()
                        .map(|key| uint(key))
                        .collect::<Result<_>>()?;
                    Ok((entry.address, slots))
                })
                .collect::<Result<_>>()?;
            Transaction::access_list(
                t.caller,
                t.nonce,
                Some(t.to),
                gas_limit,
                gas_price,
                value,
                data,
                entries,
            )
        };
        Ok((self.hardfork.parse()?, env, world, tx))
    }
}
struct Options {
    workload: String,
    trace: Option<String>,
    profile: Option<String>,
    mode: String,
    warmup: usize,
    min: usize,
    max: usize,
    target: Duration,
}
impl Options {
    fn parse() -> Result<Self> {
        let mut o = Self {
            workload: String::new(),
            trace: None,
            profile: None,
            mode: "warm".into(),
            warmup: 20,
            min: 15,
            max: 200,
            target: Duration::from_millis(1500),
        };
        let mut args = env::args().skip(1);
        while let Some(key) = args.next() {
            let val = args
                .next()
                .ok_or_else(|| format!("missing value for {key}"))?;
            match key.as_str() {
                "--trace" => o.trace = Some(val),
                "--trace-profile" => o.profile = Some(val),
                "--workload" => o.workload = val,
                "--engine" if val == "guillotine-rust" => (),
                "--mode" if matches!(val.as_str(), "cold" | "warm") => o.mode = val,
                "--warmup" => o.warmup = val.parse()?,
                "--min-samples" => o.min = val.parse()?,
                "--max-samples" => o.max = val.parse()?,
                "--target-ms" => o.target = Duration::from_millis(val.parse()?),
                _ => return Err(format!("unknown argument or value {key} {val}").into()),
            }
        }
        if o.workload.is_empty() || o.min == 0 || o.min > o.max {
            return Err("expected --workload and 1 <= min-samples <= max-samples".into());
        }
        if o.trace.is_some() && o.trace == o.profile {
            return Err("step trace and profile need distinct destinations".into());
        }
        Ok(o)
    }
}

fn writer(path: &str) -> io::Result<Box<dyn Write + Send>> {
    Ok(if path == "-" {
        Box::new(BufWriter::new(io::stdout()))
    } else {
        Box::new(BufWriter::new(fs::File::create(path)?))
    })
}

fn main() -> Result<()> {
    let opts = Options::parse()?;
    let workload: Workload = serde_json::from_slice(&fs::read(&opts.workload)?)?;
    let (fork, env, initial, tx) = workload.setup()?;
    let max_blobs = if fork >= Fork::Prague { 9 } else { 6 };
    if let Some(path) = &opts.trace {
        let mut cache = CodeCache::diagnostic(Tiering::Adaptive, Recorder::steps(writer(path)?));
        let r = apply_diagnostic(fork, &mut initial.clone(), &env, &tx, max_blobs, &mut cache)?;
        let recorder = cache.recorder();
        let summary = json!({"summary":true,"engine":"guillotine-rust","workload":workload.name,
            "success":r.success,"gas_used":r.gas_used,"output_hex":format!("0x{}",hex::encode(r.output)),
            "steps":recorder.step_count()});
        recorder.finish_steps(&summary)?;
        if opts.profile.is_none() {
            return Ok(());
        }
    }
    // A warm sample models a node whose code cache is hot: the cache persists
    // and analyzes code on its second entry. A cold sample starts from an
    // empty cache with adaptive promotion, so every analysis it triggers is
    // inside the timed interval.
    let mut cache = CodeCache::with_tiering(Tiering::Eager);
    let mut sample = || -> Result<_> {
        let mut world = initial.clone();
        if opts.mode == "cold" {
            cache = CodeCache::default();
        }
        let start = Instant::now();
        let r = black_box(apply_encoded(
            fork, &mut world, &env, &tx, max_blobs, &mut cache,
        ))?;
        let elapsed = start.elapsed();
        Ok(((r.success, r.gas_used, r.output), elapsed))
    };
    if let Some(path) = &opts.profile {
        let warm = opts.mode == "warm";
        let mut instrumented = CodeCache::diagnostic(
            if warm {
                Tiering::Eager
            } else {
                Tiering::Adaptive
            },
            Recorder::profile(),
        );
        if warm {
            for _ in 0..2 {
                sample()?;
                apply_diagnostic(
                    fork,
                    &mut initial.clone(),
                    &env,
                    &tx,
                    max_blobs,
                    &mut instrumented,
                )?;
            }
            *instrumented.recorder() = Recorder::profile();
        }
        let (expected, elapsed) = sample()?;
        let r = apply_diagnostic(
            fork,
            &mut initial.clone(),
            &env,
            &tx,
            max_blobs,
            &mut instrumented,
        )?;
        if (r.success, r.gas_used, &r.output) != (expected.0, expected.1, &expected.2) {
            return Err("profile replay disagrees with uninstrumented execution".into());
        }
        let census = apply_opcode_census(
            fork,
            &mut initial.clone(),
            &env,
            &tx,
            max_blobs,
            &mut instrumented,
        )?;
        if (census.success, census.gas_used, &census.output)
            != (expected.0, expected.1, &expected.2)
        {
            return Err("opcode census disagrees with uninstrumented execution".into());
        }
        let mut record = instrumented.recorder().counters(fork);
        record.as_object_mut().unwrap().extend(json!({"schema_version":1,"engine":"guillotine-rust",
            "workload":workload.name,"mode":opts.mode,"success":r.success,"gas_used":r.gas_used,
            "output_hex":format!("0x{}", hex::encode(r.output)),"wall_ns":elapsed.as_nanos() as u64})
            .as_object().unwrap().clone());
        let mut out = writer(path)?;
        serde_json::to_writer(&mut out, &record)?;
        out.write_all(b"\n")?;
        out.flush()?;
        return Ok(());
    }
    let (expected, _) = sample()?;
    if !expected.0 {
        println!(
            "{}",
            json!({"status":"failed","engine":"guillotine-rust","mode":opts.mode,"workload":workload.name,
            "success":false,"gas_used":expected.1,"output_hex":format!("0x{}",hex::encode(&expected.2))})
        );
        return Err("workload execution reverted or halted".into());
    }
    let mut checked = || -> Result<Duration> {
        let (actual, elapsed) = sample()?;
        if actual != expected {
            return Err("success, gas used or return bytes changed between samples".into());
        }
        Ok(elapsed)
    };
    // Promote any code discovered during preflight before timing warm samples.
    if opts.mode == "warm" {
        checked()?;
    }
    for _ in 0..opts.warmup {
        checked()?;
    }
    let mut durations = Vec::new();
    let mut total = Duration::ZERO;
    while durations.len() < opts.max && (durations.len() < opts.min || total < opts.target) {
        let elapsed = checked()?;
        total += elapsed;
        durations.push(elapsed.as_nanos() as u64);
    }
    durations.sort_unstable();
    let n = durations.len();
    let median = (durations[(n - 1) / 2] as f64 + durations[n / 2] as f64) * 0.5;
    println!(
        "{}",
        json!({
            "status":"ok","engine":"guillotine-rust","mode":opts.mode,"workload":workload.name,
            "success":true,"gas_used":expected.1,"output_hex":format!("0x{}",hex::encode(expected.2)),
            "median_ns":median,"mean_ns":total.as_nanos() as f64/n as f64,
            "p95_ns":durations[n-n/20-1],"samples":n
        })
    );
    Ok(())
}
