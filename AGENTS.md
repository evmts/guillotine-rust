# guillotine-rust — Open-Source Pure Rust Guillotine EVM Interpreter

## Mission
Build a complete, production-grade, ultra-fast open-source **pure Rust** reimplementation of the **Guillotine EVM interpreter** (`evmts/guillotine-rust`, completely independent pure-Rust codebase — NOT FFI bindings to Zig!):
1. Pass **100% of Ethereum Execution Spec Tests (EEST `tests@v21.0.3`, 66,652 state-test cases across Frontier through Osaka)** on Cloudflare Containers.
2. Implement Guillotine's signature high-performance architecture idiomatically in Rust:
   - **Adaptive Two-Tier Interpreter**:
     - **Tier 0 (Cold Baseline)**: Raw bytecode execution with lazy JUMPDEST bitmap scanning (`scan_through` on first `JUMP`/`JUMPI`, zero full-contract analysis on 1-shot contracts).
     - **Tier 1 (Fused Dispatch Schedule)**: Single-pass bytecode analyzer emitting a compact flat `Vec<DispatchItem>` (8-byte untagged union / fn-ptr + inline immediate + block header) with **basic-block static gas metering**, **basic-block stack min/max pre-validation** (allowing unchecked pointer stack ops inside verified basic blocks), **static jump resolution**, and **superinstruction / opcode fusion** (`PUSH+ADD/SUB/MUL/DIV/AND/OR/XOR/SHL/SHR`, `ISZERO+PUSH+JUMPI`, `EQ/LT/GT+PUSH+JUMPI`, `PUSH+JUMPI`, `PUSH+JUMP`, `AND_MASK160`, `DUP2+MSTORE`, `SWAP+OP`, `DUP+OP`, multi-`POP`).
   - **Rust Low-Level Performance**:
     - Nightly Rust (`1.102.0-nightly`) `#![feature(explicit_tail_calls)]` `become` tail-call dispatch table (with TOS cached in registers) gated behind a `nightly-tco` feature + ultra-fast stable loop fallback, `RUSTFLAGS="-C target-cpu=native"`, `lto = "fat"`, `codegen-units = 1`.
     - 4-limb little-endian `U256` with narrow 64-bit fast paths, `u128` carry/mul chains, Knuth Algorithm D division, branchless `SDIV`/`SMOD`/`SIGNEXTEND`/`SAR`/`CLZ`, exact 257-bit `ADDMOD` & 512-bit `MULMOD`.
     - Pooled frame stacks & memory slabs, `SlotStore` (`FxHashMap` / open-addressed flat map), flat `UndoLog`, and inline EIP-2929 `AccessList` with checkpoint/revert.
   - **Complete Consensus Coverage (Frontier → Osaka)**:
     - Every opcode including `PUSH0`, `TLOAD`/`TSTORE`, `MCOPY`, `BLOBHASH`/`BLOBBASEFEE`, `CLZ` (Osaka), EIP-6780 `SELFDESTRUCT`, EIP-7702 delegation, EIP-7623 calldata floor, EIP-7825 tx gas cap (`16,777,216`).
     - Every precompile (`0x01`–`0x0a`, BLS12-381 `0x0b`–`0x11`, `0x100` `P256VERIFY`) using the pre-cached Cargo crates (`k256`, `p256`, `blst`, `c-kzg`, `ark-bn254`, `sha2`, `ripemd`, `blake2`, `tiny-keccak`/`keccak-asm`, `num-bigint`, `alloy-primitives`)!
3. Optimize relentlessly using Rust best practices, bytecode analysis, superinstruction fusion, profiling, and cross-EVM benchmarking against Zig Guillotine (`guillotine-compare`).

## HARD RULE: Cloudflare Only — ZERO Local Builds or EEST Downloads!
- **NEVER** run `cargo build` or `cargo test` locally or download EEST fixtures onto this Mac. Keep this local workspace source-only (<5 MB).
- **ALWAYS** run builds, unit tests, EEST runs, and benchmarks inside Cloudflare Containers via `./scripts/cf_run.sh`:
  - Build & unit test: `USE_BUILD_CACHE=1 SAVE_BUILD_CACHE=1 ./scripts/cf_run.sh "cargo test --release"`
  - Run EEST (`66,652` cases at `$EEST_DIR`): `NEED_EEST=1 USE_BUILD_CACHE=1 SAVE_BUILD_CACHE=1 ./scripts/cf_run.sh "cargo run --release --bin guillotine-rust-eest -- --dir \$EEST_DIR --threads 4"`
  - Run 45-workload cross-EVM benchmark vs Zig Guillotine: `NEED_BENCH=1 USE_BUILD_CACHE=1 ./scripts/cf_run.sh "..."`
- Available inside Cloudflare:
  - Rust `1.100.1` (stable) AND `1.102.0-nightly` on `PATH`
  - Pre-warmed Cargo crates cache (`alloy-primitives`, `k256`, `p256`, `blst`, `c-kzg`, `ark-bn254`, `ark-ec`, `ark-ff`, `sha2`, `ripemd`, `blake2`, `tiny-keccak`, `keccak-asm`, `num-bigint`, `ruint`, `serde`, `serde_json`, `hex`, `rustc-hash`, `rayon`)

## Reference EVM
You may inspect `/Users/williamcory/Guillotine` (read-only!) for exact Guillotine architecture, hardfork rules, gas tables, fusion passes, and EEST state-test runner logic.

## Required Binaries & Benchmark CLI Contract
1. `cargo test`: Unit + opcode + MPT/RLP + precompile tests.
2. `guillotine-rust-eest`: Parallel `rayon` EEST state-test runner (`--dir <path>`, `--filter <substr>`, `--threads N`). Verifies exact post-state MPT root, logs hash, and expected tx exceptions across ALL forks Frontier..Osaka. Prints `EEST SUMMARY: passed=X failed=Y total=Z`.
3. `guillotine-rust-bench`: Cross-EVM benchmark CLI compatible with `guillotine-compare` & `evm-hillclimb`:
   - Flags: `--workload <path.json> --engine guillotine-rust --mode cold|warm --warmup N --min-samples N --max-samples N --target-ms N`
   - Prints one JSON line to stdout: `{"status":"ok","engine":"guillotine-rust","mode":"...","workload":"...","success":true,"gas_used":12345,"output_hex":"0x...","median_ns":...,"mean_ns":...,"p95_ns":...,"samples":...}`

## Version Control: `jj` Only & Push Early/Often
- Always use `jj` (NEVER raw `git`).
- Commit and push verified milestones directly to `main`:
  `jj describe -m "feat: ..." && jj bookmark set main -r @ && jj git push --bookmark main && jj new`
- Zero stubs, zero skipped tests, zero ignored errors.
