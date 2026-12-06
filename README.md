# Guillotine Rust

Guillotine Rust is an Ethereum Virtual Machine interpreter written in Rust. This crate implements the interpreter, transaction transition, state journal, bytecode analyzer, and Merkle Patricia trie. The precompile registry selects fork-specific implementations backed by cryptographic libraries including `secp256k1`, `k256`, `p256`, `ark-bn254`, `blst`, and `c-kzg`. `secp256k1`, `blst` and `c-kzg` include native cryptographic kernels.

## Execution

```
            entry                         taken jumps or entries pass threshold
call  --->  Tier 0: raw bytecode  ------------------------------------------>  Tier 1: dispatch schedule
            threaded handlers,            analyze once, switch the running     block gas and stack batching,
            per-instruction checks,       frame at the jump target             fused instructions, resolved jumps
            local jump proof
```

**Tier 0** executes raw bytecode with no analysis. A table maps each opcode to a handler that checks gas and stack for one instruction. A jump target is proven without scanning the contract: the validator steps back over bytes that could be a PUSH covering the target until one position has none in the 32 bytes before it, then decodes forward. A 64-entry inline cache remembers proven targets, and a lazily scanned bitmap is the fallback for adversarial code.

**Tier 1** runs a schedule built in one pass: a contiguous stream of 8-byte words holding a handler, then an operand where one is needed. A block header charges the static gas of a straight-line region and proves its stack bounds once. Static jumps hold the displacement to their target header. The analyzer fuses `PUSH` with arithmetic, comparison, shift, memory and jump opcodes, compare-and-branch sequences, the 160-bit address mask, `SWAP1 POP`, and runs of `POP`. Instructions that observe gas sit between blocks and see exact gas.

**Promotion** is adaptive. A contract is analyzed after `2 + len/128` entries, or when one frame takes `32 + len` jumps in Tier 0, in which case the running frame switches tiers at the jump target. `CodeCache::with_tiering(Tiering::Eager)` analyzes on the second entry instead, for a node whose code cache is hot.

**Dispatch** is threaded in both builds. With `--features nightly-tco`, handlers use the `rust-preserve-none` calling convention and `become`, and carry the cursor, stack pointer, gas and the four limbs of the top stack word in registers. [Rust calling convention documentation](https://doc.rust-lang.org/nightly/unstable-book/language-features/rust-preserve-none-cc.html) On stable, handlers end in a sibling call that optimized builds compile to a jump, and keep the top word in its stack slot. A native stack guard unwinds and re-enters if a build does not make that jump, so stack use is bounded in every build.

**State** for one transaction lives in a slot table. One probe returns a slot's current value, its value at the start of the transaction, its transient value and its EIP-2929 warmth, and undo records refer to slots by index. Storage writes reach the `World` when the transaction finishes, so code that calls `Vm::call` directly must call `Vm::finish` before reading storage from the world state. Words have four little-endian 64-bit limbs. An explicit frame stack drives nested calls and creation. Frame stacks, memory and journal storage return to the code cache for reuse.

## Library

`tx::Transaction::decode` authenticates a signed Ethereum transaction. `tx::apply` executes it against a `vm::World` with the selected `Fork` and `vm::Env`. An accepted transaction returns its status, charged gas, logs, and output. A rejected transaction returns its validation exception. Use `tx::apply_cached` to retain analyzed code and frame allocations across transactions.

## Verification on Cloudflare

The pinned EEST v21.0.3 archive contains **66,652 state-test vectors through Osaka**. The runner executes the signed transaction and verifies the post-state trie root, logs hash, expected rejection, and available receipt fields. It counts 16,907 Amsterdam vectors separately. The archive has no posts labeled Constantinople. It includes 2,525 ConstantinopleFix/Petersburg vectors.

Cloudflare verified all 66,652 cases on stable and nightly Rust with three executions per vector: Tier 0 with adaptive promotion, Tier 1 from a retained cache, and a fresh cache that switches tiers at the first taken jump. Both builds matched Zig on success, gas, and output for **45/45 workloads in each mode**.

| Rust time / Zig time, geometric mean of 45 workloads | Before (`6148047`) | After |
|---|---:|---:|
| Stable, cold | 3.59× | 1.48× |
| Stable, warm | 2.87× | 1.49× |
| Nightly `nightly-tco`, cold | 3.93× | 1.21× |
| Nightly `nightly-tco`, warm | 2.37× | 1.26× |

Each sample starts from the same account and storage state. Cold samples start from an empty code cache. Warm samples retain it. [BENCHMARKS.md](BENCHMARKS.md) has per-workload timings, compiler and fixture identities, and full parity results. [PERF_REVIEW.md](PERF_REVIEW.md) explains where the time went and what is still slow.

The wrapper restores the toolchains and dependencies inside the container. Release builds use native CPU tuning, fat LTO, and one codegen unit.

```sh
USE_BUILD_CACHE=1 SAVE_BUILD_CACHE=1 ./scripts/cf_run.sh 'cargo test --release --locked'

USE_BUILD_CACHE=1 ./scripts/cf_run.sh \
  'cargo +nightly test --release --locked --features nightly-tco'

NEED_EEST=1 USE_BUILD_CACHE=1 ./scripts/cf_run.sh \
  'cargo run --release --locked --bin guillotine-rust-eest -- --dir "$EEST_DIR" --threads 4 --verify-tiers'

NEED_BENCH=1 USE_BUILD_CACHE=1 ./scripts/cf_run.sh \
  'cargo build --release --locked --bins && python3 scripts/compare.py --manifest /tmp/workloads/manifest.json --zig /tmp/bins/guillotine-compare'
```

Use `--filter <substring>` to select EEST paths, cases, or forks. `--verify-tiers` runs each vector three times from its initial state, once per tiering path, and requires all three to agree. To measure a single workload and print its JSON record, use the following command.

```sh
NEED_BENCH=1 USE_BUILD_CACHE=1 ./scripts/cf_run.sh \
  'cargo run --release --locked --bin guillotine-rust-bench -- --workload /tmp/workloads/counter.json --engine guillotine-rust --mode warm --warmup 2 --min-samples 9 --max-samples 75 --target-ms 150'
```

MIT licensed.
