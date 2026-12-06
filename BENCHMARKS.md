# Guillotine Rust benchmarks

Both Rust builds matched Zig Guillotine on success, charged gas, and every output byte for all 45 workloads in both modes. On the same Cloudflare container, the optimized stable build ran **1.07× faster cold** and **1.08× faster warm** than the Rust baseline at `adc893d2`, by geometric mean of per-workload median speedups.

| Mode | Baseline Rust time / optimized stable time | Stable time / paired Zig time | Nightly time / paired Zig time | Stable time / nightly time |
|---|---:|---:|---:|---:|
| Cold | 1.07× | 3.91× | 4.20× | 0.94× |
| Warm | 1.08× | 3.04× | 2.43× | 1.25× |

A time ratio above one means the numerator took longer. Each Rust backend ran its own paired Zig measurements. These are in-process transaction timings on one container. The harness prepares identical account state outside the timed interval and checks every sample against its preflight result.

An earlier run of the same optimized binaries measured stable speedups of 1.12× cold and 1.14× warm against the same baseline. The table uses the final run.

## Workload measurements

Times are medians in microseconds. The Zig columns use the run paired with stable Rust. Gas was identical across engines and modes.

| Workload | Gas | Cold stable µs | Cold nightly µs | Cold Zig µs | Warm stable µs | Warm nightly µs | Warm Zig µs |
|---|---:|---:|---:|---:|---:|---:|---:|
| snailtracer | 205,087,902 | 151,732.14 | 164,374.73 | 36,774.51 | 137,132.54 | 92,400.93 | 33,323.92 |
| erc20_transfer | 13,529,850 | 10,777.74 | 12,206.51 | 6,113.76 | 10,001.43 | 9,531.19 | 5,863.62 |
| hash_10k | 2,572,907 | 6,101.84 | 6,228.91 | 3,628.73 | 6,020.63 | 4,647.94 | 2,876.25 |
| fibonacci | 84,203 | 107.43 | 134.91 | 14.35 | 88.59 | 57.10 | 13.57 |
| factorial | 87,203 | 140.60 | 146.87 | 9.64 | 106.53 | 64.68 | 13.30 |
| bswap64 | 21,986 | 3.37 | 3.29 | 1.00 | 2.12 | 1.59 | 0.67 |
| counter | 43,363 | 1.58 | 1.71 | 1.17 | 1.12 | 1.30 | 0.62 |
| weth | 51,318 | 7.88 | 10.40 | 3.15 | 3.93 | 3.69 | 2.30 |
| usdc_proxy | 25,644 | 4.24 | 3.59 | 1.56 | 1.70 | 1.15 | 0.82 |
| fiat_token | 23,445 | 10.69 | 12.76 | 1.12 | 1.04 | 0.92 | 0.72 |
| uniswap_v2_pair | 23,568 | 6.08 | 7.06 | 1.41 | 1.59 | 1.35 | 0.56 |
| uniswap_v3_pool | 79,765 | 100.82 | 80.80 | 14.26 | 39.71 | 19.02 | 6.15 |
| seaport | 24,051 | 3.95 | 3.97 | 1.13 | 1.59 | 1.31 | 0.87 |
| curve_stableswap | 157,780 | 175.37 | 223.50 | 48.48 | 151.35 | 86.63 | 42.29 |
| burntpix | 92,399,448 | 148,121.57 | 146,703.02 | 34,316.84 | 127,264.01 | 72,634.50 | 20,441.02 |
| push0_proxy | 23,652 | 1.42 | 1.44 | 0.50 | 1.32 | 1.06 | 0.39 |
| precompile_ecrecover | 25,676 | 175.27 | 222.68 | 27.63 | 179.41 | 166.79 | 27.07 |
| precompile_sha256 | 61,900 | 1.09 | 1.09 | 1.27 | 1.24 | 1.05 | 1.01 |
| precompile_modexp | 3,699,628 | 1,936.54 | 1,943.74 | 1,570.16 | 1,875.02 | 2,033.02 | 1,172.24 |
| precompile_bn254_pairing | 140,120 | 1,316.06 | 1,244.33 | 491.88 | 1,325.00 | 1,252.41 | 673.15 |
| precompile_bls12_381 | 29,320 | 4.15 | 3.55 | 3.01 | 3.51 | 4.26 | 3.43 |
| precompile_kzg | 73,988 | 1,087.28 | 1,329.72 | 768.99 | 1,549.88 | 1,120.02 | 773.92 |
| precompile_p256verify | 30,460 | 196.49 | 196.72 | 43.54 | 267.39 | 192.82 | 45.15 |
| onchain_lm_v2 | 456,640,284 | 1,048,524.47 | 1,082,064.83 | 137,123.82 | 915,250.67 | 618,052.31 | 139,987.94 |
| aggregation_router_v6 | 321,324 | 1,457.89 | 2,123.99 | 313.78 | 244.38 | 248.78 | 152.51 |
| universal_router | 116,932 | 512.54 | 712.07 | 70.54 | 64.15 | 60.28 | 39.52 |
| entry_point_v0_7 | 251,245 | 1,494.96 | 1,271.71 | 181.95 | 443.67 | 424.09 | 130.06 |
| curve_tricrypto2 | 100,307 | 564.25 | 594.13 | 83.76 | 109.08 | 88.82 | 22.10 |
| balancer_vault | 77,348 | 346.17 | 519.84 | 63.77 | 54.37 | 45.38 | 30.41 |
| succinct_staking | 49,735 | 154.73 | 178.45 | 17.12 | 15.50 | 9.76 | 3.55 |
| uniswap_v4_pool_manager | 100,521 | 51.88 | 57.07 | 8.57 | 12.59 | 12.14 | 5.87 |
| curve_3pool | 55,057 | 78.44 | 87.42 | 11.91 | 52.40 | 27.46 | 7.54 |
| usdt | 41,285 | 19.04 | 21.23 | 5.60 | 5.61 | 5.24 | 2.68 |
| univ2_router | 22,601 | 34.20 | 34.62 | 1.34 | 2.31 | 1.92 | 0.64 |
| airdrop | 23,435 | 2.14 | 2.62 | 1.04 | 1.43 | 0.95 | 0.52 |
| bswap64_opt | 21,836 | 2.50 | 2.45 | 1.04 | 1.95 | 1.65 | 0.95 |
| loop_arithmetic | 154,141 | 360.16 | 382.02 | 62.78 | 287.12 | 222.25 | 51.99 |
| loop_memory | 143,910 | 278.21 | 297.79 | 61.59 | 319.17 | 198.88 | 33.29 |
| loop_storage | 427,409 | 265.53 | 236.64 | 35.11 | 258.23 | 195.25 | 30.15 |
| loop_staticcall | 68,576 | 136.27 | 132.15 | 25.06 | 132.51 | 119.59 | 20.25 |
| cold_large_contract | 21,036 | 9.01 | 9.16 | 0.68 | 0.65 | 0.86 | 0.34 |
| loop_keccak_unique | 199,200 | 775.05 | 760.75 | 536.78 | 803.70 | 718.36 | 526.29 |
| loop_transient_storage | 540,116 | 383.07 | 403.29 | 71.92 | 367.67 | 317.98 | 78.22 |
| deep_call_revert | 745,513 | 134.19 | 103.74 | 135.38 | 46.16 | 34.32 | 11.37 |
| loop_create2_deploy | 1,103,743 | 77.89 | 75.34 | 69.87 | 71.48 | 59.92 | 53.36 |

The [machine-readable measurements](benchmarks/results.jsonl) retain the unrounded Rust and Zig medians and the Rust sample counts for each run.

## Changes measured

The baseline already includes lazy jump validation, gas and stack batching, resolved jumps, opcode fusion, and pooled frames. The optimized build shares immutable bytecode across accounts, frames, and cache entries. Short PUSH immediates decode directly, and the cold stable interpreter stays in its opcode loop between frame exits. Verified blocks keep a stack pointer for the duration of the block. Slot maps use foldhash, and Keccak uses the cached assembly backend. The nightly build emits function pointers with inline operands for direct tail-call dispatch within hot blocks.

Individual measurements vary. Comparing the complete stable change set against the baseline, the per-workload medians ranged as follows.

- Cold improved on 29/45 workloads. The largest speedup was 1.59× on `loop_keccak_unique`. The largest slowdown was 1.30× on `entry_point_v0_7`.
- Warm improved on 31/45 workloads. The largest speedup was 1.57× on `loop_keccak_unique`. The largest slowdown was 1.33× on `precompile_p256verify`.

## Verification and provenance

- Both stable and nightly passed 39 release tests with zero failures or ignored tests. Both also reported `EEST SUMMARY: passed=66652 failed=0 total=66652` with `--verify-tiers`. Each vector ran twice against a fresh copy of its pre-state, sharing analyzed code across passes.
- The default debug build also passed all 39 tests. A fresh container rebuilt stable from the source checkout and restored dependency cache, passed the release tests, and repeated the full EEST replay successfully in job `5dd1e74912676be01178a66a`.
- Measurements on 2026-12-06 UTC used Cloudflare job `c5b3122578281153fbbabe52` with four x86-64 AMD EPYC vCPUs. Stable Rust was `1.100.1 (20ddd0171)` and nightly was `1.102.0-nightly (522d96a57)`. Builds used the locked dependencies, native CPU tuning, fat LTO, and one codegen unit.
- Each engine used two requested warmups, at least nine and at most 75 samples, and a 150 ms target per workload and mode. The sample cap can end short workloads before the time target. The suite takes the geometric mean of 45 ratios with equal weight per workload.
- Source fingerprint `29eb208d6e359f4fc8202e6fcbcfd7c5fbbf4597b562b19459b6f90fd824e613` is SHA-256 of the sorted `sha256sum` lines for every file under `src` and `.cargo`. The workload manifest SHA-256 was `0bb700b051bf3b6d05fcfcced330101c568aaa651075f130260d9ba9f46845f6`.
- Rust benchmark binary SHA-256 was `b591f02ee67366337ac21fd74ef65af05ac0cb4bc4ce0d39e5279bbb7a626bd1` on stable and `bf2c14b801efe4d802e956f7d7a4ff7c4f8f289f4bbd38843384b616241136ff` on nightly. The supplied Zig build identified revision `cbf0abf` and had binary SHA-256 `03074a2cd7a456aa766641785727d2aef053c341b911460c911e990c6f019ca7`.

The EEST v21.0.3 post keys break down as follows. All 10,693 JSON files were inventoried. Amsterdam accounts for a further 16,907 vectors outside the requested fork range.

| Fork | Vectors | Fork | Vectors | Fork | Vectors |
|---|---:|---|---:|---|---:|
| Frontier | 813 | Constantinople | 0 | Paris | 3,889 |
| Homestead | 883 | ConstantinopleFix | 2,525 | Shanghai | 4,088 |
| TangerineWhistle | 881 | Istanbul | 2,652 | Cancun | 11,578 |
| SpuriousDragon | 961 | Berlin | 3,593 | Prague | 13,919 |
| Byzantium | 2,332 | London | 3,874 | Osaka | 14,664 |

To reproduce the stable run, use the benchmark bundle inside Cloudflare. For nightly, replace the Cargo build with `cargo +nightly build --release --locked --features nightly-tco --bins` inside the same wrapper command.

```sh
NEED_BENCH=1 USE_BUILD_CACHE=1 ./scripts/cf_run.sh \
  'cargo build --release --locked --bins && python3 scripts/compare.py --manifest /tmp/workloads/manifest.json --zig /tmp/bins/guillotine-compare --warmup 2 --min-samples 9 --max-samples 75 --target-ms 150'
```
