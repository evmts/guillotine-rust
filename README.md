# Guillotine Rust

Guillotine Rust is an Ethereum Virtual Machine interpreter written in Rust. This crate implements the interpreter, transaction transition, state journal, bytecode analyzer, and Merkle Patricia trie. The precompile registry selects fork-specific implementations backed by cryptographic libraries including `k256`, `p256`, `ark-bn254`, `blst`, and `c-kzg`. The latter two include native cryptographic kernels.

## Execution

A cold call reads raw bytecode. A taken jump scans instruction boundaries through its destination and remembers valid JUMPDESTs in a bitmap. A second invocation of the same code on the same fork builds a dispatch schedule. Immutable bytecode handles let both tiers share code, and cache lookup detects replacement code at the same address.

The analyzer batches fixed gas and stack bounds across straight-line instructions, resolves literal jump targets, and fuses common instruction sequences. Gas-observing instructions, calls, and control transfers preserve EVM instruction boundaries. The stable backend loops over eight-byte schedule slots. On nightly, the hot schedule includes typed function pointers and inline operands. Handlers dispatch with explicit tail calls and the `rust-preserve-none` calling convention. [Rust calling convention documentation](https://doc.rust-lang.org/nightly/unstable-book/language-features/rust-preserve-none-cc.html)

Words have four little-endian 64-bit limbs. Narrow arithmetic avoids full-width division and multiplication where possible. Modular arithmetic preserves the extra carry or full product before reduction. An explicit frame stack drives nested calls and creation. Checkpoints reverse persistent and transient storage writes, account changes, logs, refunds, and access-list insertions. Frame stacks and memory allocations return to the code cache for reuse.

## Library

`tx::Transaction::decode` authenticates a signed Ethereum transaction. `tx::apply` executes it against a `vm::World` with the selected `Fork` and `vm::Env`. An accepted transaction returns its status, charged gas, logs, and output. A rejected transaction returns its validation exception. Use `tx::apply_cached` to retain analyzed code and frame allocations across transactions.

## Verification on Cloudflare

The pinned EEST v21.0.3 archive contains **66,652 state-test vectors through Osaka**. The runner executes the signed transaction and verifies the post-state trie root, logs hash, expected rejection, and available receipt fields. It counts 16,907 Amsterdam vectors separately. The archive has no posts labeled Constantinople. It includes 2,525 ConstantinopleFix/Petersburg vectors.

Cloudflare verified all 66,652 cases on stable and nightly Rust, including a replay with the code cache retained. Both builds matched Zig on success, gas, and output for **45/45 workloads in each mode**. On this run, optimization improved stable Rust by 1.07× cold and 1.08× warm over its initial release benchmark. Each sample starts from the same account and storage state. Cold samples discard the code cache. Warm samples retain it. See the measured timings, compiler and fixture identities, and full parity results in [BENCHMARKS.md](BENCHMARKS.md).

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

Use `--filter <substring>` to select EEST paths, cases, or forks. `--verify-tiers` replays each vector from its initial state with the same code cache and verifies both executions. To measure a single workload and print its JSON record, use the following command.

```sh
NEED_BENCH=1 USE_BUILD_CACHE=1 ./scripts/cf_run.sh \
  'cargo run --release --locked --bin guillotine-rust-bench -- --workload /tmp/workloads/counter.json --engine guillotine-rust --mode warm --warmup 2 --min-samples 9 --max-samples 75 --target-ms 150'
```

MIT licensed.
