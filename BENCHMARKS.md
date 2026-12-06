# Guillotine Rust benchmarks

## Cross-language tracing and regional compilation

Fleet scores use Zig median time divided by Rust median time, so a score above 1.00× favors Rust. The 214-workload runner weights micro, combination and realistic workloads at 35%, 30% and 35%. Each comparison used paired Rust and Zig measurements in the same Cloudflare container.

| 214 workloads | Warm | Cold | Composite | Warm wins | Cold wins |
|---|---:|---:|---:|---:|---:|
| Fleet board before sprint | 0.908× | 0.849× | | | |
| First tracing milestone (437b171b) | 0.972× | 0.935× | 0.959× | 100/214 | 99/214 |
| Previous regional milestone (4152ba71), nightly PGO | 1.099× | 1.055× | 1.083× | 113/214 | 115/214 |
| Nightly, tail calls | 1.048× | 1.012× | 1.035× | 103/214 | 108/214 |
| Nightly, tail calls and PGO | 1.055× | 1.052× | 1.054× | 111/214 | 110/214 |

The 1.15× target remains open. Both final nightly binaries matched Zig on all 214 workloads in each mode. Both engines ran pinned to the same CPU with three warmups, 15–75 samples and a 120 ms target. The profile-guided build trained on nine workloads from the separate 45-workload suite. The 214 fleet fixtures were held out. The earlier regional milestone ran in a separate container. Its PGO score was higher than the final PGO score. The paired kernel trial below isolates the arithmetic change.

| Selected workload, nightly PGO | Warm speedup | Cold speedup |
|---|---:|---:|
| `keccak_0b_empty_burst` | 1.89× | 2.00× |
| `ctl_jump_table_2048` | 0.96× | 1.02× |
| `tr_tload_miss_2048` | 2.21× | 1.86× |
| `real_zk_poseidon_rollup_osaka` | 1.31× | 1.24× |
| `real_clob_matching_engine_osaka` | 1.06× | 1.01× |
| `curve_stableswap` (45-workload suite) | 0.77× | 0.36× |
| `curve_3pool` (45-workload suite) | 1.04× | 1.06× |
| `loop_staticcall` (45-workload suite) | 0.80× | 1.21× |

In a paired cold run, linking a small cycle across distant regions cut `ctl_jump_table_2048` from 62.89 µs to 16.12 µs. Zig took 14.64 µs in that container. Cloudflare job `03eb2f23df9ce08c0d8b9dc2`.

A paired trial of the BN254 arithmetic kernels cut warm Poseidon rollup execution from 3.65 ms to 3.08 ms on Osaka and from 13.49 ms to 11.28 ms on the longer workload. The analyzer selects the scalar or base field kernel when it sees the corresponding literal modulus. Other moduli keep the generic arithmetic path. Cloudflare job `68b5bd94375485f29ea0fd34`.

| Verification | Stable 1.100.1 | Nightly 1.102.0, tail calls | Nightly, tail calls and PGO |
|---|---:|---:|---:|
| Release unit and binary tests | 53 passed | 53 passed | 53 passed |
| EEST v21.0.3, three tiering paths | 66,652/66,652 | 66,652/66,652 | 66,652/66,652 |
| Zig success, gas and output on 45 workloads × 2 modes | 90/90 | 90/90 | 90/90 |
| Canonical trace and cold/warm profile checks | 4/4 | 4/4 | 4/4 |
| 45-workload warm speedup | 0.706× | 0.845× | 0.866× |
| 45-workload cold speedup | 0.732× | 0.873× | 0.963× |
| Cloudflare job | `18a0316c9b25294cd070287b` | `618fc74c901f9087a39d44aa` | `52ca0b6a41c3cefa1d46b1cd` |

The 45-workload speedups are equal-weight geometric means. The PGO training set overlaps this suite. Per-workload paired medians and sample counts are in [benchmarks/results.jsonl](benchmarks/results.jsonl).

Rust and C++23 matched on step number, PC, opcode, gas, depth, stack, memory size, refund and final receipt for `counter` (54 steps), `loop_staticcall` (6,920), `deep_call_revert` (1,316) and a direct SHA-256 precompile (zero EVM steps). The Rust checks also compared opcode and trigram frequencies against a de-fused trace. File and stdout destinations produced the same records, excluding elapsed times. Cloudflare job `d63f4b6cbdf5a9090ba9c31f`.

To reproduce the PGO build and fleet measurement inside Cloudflare, run the following command.

```sh
NEED_BENCH=1 NEED_HILLCLIMB=1 USE_BUILD_CACHE=1 ./scripts/cf_run.sh '
  ./scripts/pgo.sh
  cpu=$(awk "/Cpus_allowed_list/{print \$2}" /proc/self/status | cut -d, -f1 | cut -d- -f1)
  taskset -c "$cpu" python3 /tmp/hillclimb/runner/hillclimb.py \
    --workloads-dir /tmp/hillclimb/workloads/dev --tier full \
    --engines guillotine,guillotine-rust \
    --engine-bin guillotine-rust=/work/target/release/guillotine-rust-bench:guillotine-rust \
    --warmup 3 --min-samples 15 --max-samples 75 --target-ms 120'
```

## Previous 45-workload baseline

Both Rust builds match Zig Guillotine on success, charged gas, and every output byte for all 45 workloads in both modes. After the optimization sprint recorded in [PERF_REVIEW.md](PERF_REVIEW.md), nightly Rust runs within **1.21× of Zig cold** and **1.26× warm**, down from 3.93× and 2.37×. Stable Rust runs within **1.48× cold** and **1.49× warm**, down from 3.59× and 2.87×.

| Build | Mode | Before: Rust time / Zig time | After | After, repeat run | Workloads at or under Zig | Workloads over 2× |
|---|---|---:|---:|---:|---:|---:|
| Stable | Cold | 3.59× | 1.48× | 1.59× | 9 | 12 |
| Stable | Warm | 2.87× | 1.49× | 1.47× | 6 | 9 |
| Nightly `nightly-tco` | Cold | 3.93× | 1.21× | 1.29× | 13 | 4 |
| Nightly `nightly-tco` | Warm | 2.37× | 1.26× | 1.28× | 11 | 4 |

Each figure is the geometric mean over the 45 workloads of the Rust median divided by the Zig median, with equal weight per workload. "Before" is commit `6148047`. Every build ran in its own Cloudflare container and was paired with Zig measurements taken in that same container, so a ratio compares two engines on one machine. Absolute times for identical code differ between containers by tens of percent, so compare ratios across columns, not microseconds. The repeat run used the same binaries in the same container.

Dividing the before ratio by the after ratio per workload gives a speedup of 2.42× cold and 1.92× warm on stable, and 3.25× cold and 1.88× warm on nightly.

- Stable improved on 41/45 workloads cold and 40/45 warm. Nightly improved on 43/45 cold and 42/45 warm.
- The largest gain was cold `succinct_staking`: 9.7× on stable and 15.8× on nightly.
- The workloads that did not improve are precompile and near-empty transactions whose time is outside the interpreter. The largest apparent slowdown was warm `precompile_p256verify` on stable at 0.66×, which runs unchanged code and reflects container variance.

## Rust time / Zig time per workload

Lower is better. 1.00 is parity.

| Workload | Stable cold before | Stable cold after | Nightly cold before | Nightly cold after | Stable warm before | Stable warm after | Nightly warm before | Nightly warm after |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| snailtracer | 3.40 | 1.31 | 4.58 | 0.83 | 3.70 | 1.40 | 2.95 | 1.10 |
| erc20_transfer | 1.91 | 1.05 | 1.88 | 1.08 | 2.11 | 1.04 | 1.67 | 1.01 |
| hash_10k | 2.21 | 1.07 | 1.83 | 1.01 | 2.25 | 1.09 | 1.46 | 1.13 |
| fibonacci | 5.53 | 1.94 | 9.04 | 1.28 | 4.15 | 2.25 | 4.02 | 1.06 |
| factorial | 9.52 | 2.78 | 9.24 | 1.44 | 8.85 | 2.48 | 5.62 | 1.09 |
| bswap64 | 3.36 | 1.93 | 2.58 | 1.11 | 2.91 | 1.78 | 2.23 | 1.17 |
| counter | 1.34 | 1.05 | 0.93 | 0.99 | 1.66 | 1.08 | 1.55 | 1.23 |
| weth | 1.79 | 1.37 | 2.61 | 0.78 | 2.48 | 1.05 | 1.59 | 1.02 |
| usdc_proxy | 2.86 | 1.11 | 3.08 | 1.42 | 2.56 | 1.57 | 2.03 | 1.38 |
| fiat_token | 7.18 | 1.40 | 13.60 | 1.24 | 2.16 | 1.38 | 2.53 | 1.06 |
| uniswap_v2_pair | 3.04 | 1.00 | 6.35 | 1.57 | 2.00 | 0.95 | 1.46 | 1.23 |
| uniswap_v3_pool | 3.84 | 1.42 | 5.20 | 1.26 | 3.94 | 1.52 | 2.31 | 1.52 |
| seaport | 2.94 | 1.24 | 2.10 | 0.82 | 2.33 | 1.17 | 1.00 | 0.85 |
| curve_stableswap | 5.25 | 4.28 | 5.06 | 3.05 | 5.22 | 1.85 | 2.58 | 1.23 |
| burntpix | 4.18 | 1.42 | 5.15 | 0.90 | 4.42 | 1.55 | 3.03 | 0.96 |
| push0_proxy | 1.86 | 1.73 | 2.79 | 1.94 | 2.49 | 2.80 | 2.33 | 2.72 |
| precompile_ecrecover | 5.54 | 1.64 | 6.42 | 1.55 | 5.22 | 1.37 | 6.65 | 1.64 |
| precompile_sha256 | 0.97 | 0.93 | 1.18 | 1.09 | 1.51 | 0.92 | 0.87 | 1.07 |
| precompile_modexp | 1.82 | 1.59 | 2.16 | 1.64 | 1.76 | 1.55 | 2.11 | 1.60 |
| precompile_bn254_pairing | 2.20 | 2.26 | 2.44 | 2.22 | 2.40 | 2.54 | 2.64 | 2.47 |
| precompile_bls12_381 | 1.21 | 1.51 | 1.59 | 1.20 | 1.25 | 1.30 | 1.52 | 0.84 |
| precompile_kzg | 1.23 | 1.35 | 1.32 | 1.16 | 1.29 | 1.57 | 1.30 | 1.54 |
| precompile_p256verify | 4.80 | 5.51 | 5.19 | 4.67 | 3.75 | 5.67 | 5.08 | 4.44 |
| onchain_lm_v2 | 6.77 | 2.40 | 6.34 | 1.22 | 5.87 | 2.34 | 4.39 | 1.63 |
| aggregation_router_v6 | 5.48 | 0.86 | 8.16 | 0.80 | 1.62 | 1.23 | 1.66 | 0.94 |
| universal_router | 4.75 | 1.05 | 7.59 | 0.71 | 2.20 | 1.38 | 2.00 | 1.05 |
| entry_point_v0_7 | 5.57 | 0.74 | 6.47 | 1.03 | 3.87 | 0.82 | 3.72 | 1.15 |
| curve_tricrypto2 | 5.67 | 0.67 | 6.38 | 0.72 | 4.53 | 1.28 | 3.67 | 1.71 |
| balancer_vault | 6.49 | 0.79 | 8.88 | 1.05 | 2.06 | 0.92 | 2.27 | 0.78 |
| succinct_staking | 8.50 | 0.87 | 10.63 | 0.67 | 3.37 | 1.69 | 2.19 | 1.38 |
| uniswap_v4_pool_manager | 4.37 | 2.22 | 7.46 | 1.27 | 1.34 | 1.18 | 1.28 | 0.82 |
| curve_3pool | 3.13 | 2.43 | 3.86 | 0.88 | 5.54 | 1.65 | 2.84 | 1.21 |
| usdt | 4.58 | 1.51 | 5.34 | 1.26 | 1.74 | 0.83 | 2.14 | 1.08 |
| univ2_router | 16.00 | 2.16 | 13.21 | 1.15 | 3.18 | 1.19 | 1.54 | 1.16 |
| airdrop | 2.09 | 1.05 | 1.79 | 1.19 | 1.88 | 1.07 | 1.83 | 0.89 |
| bswap64_opt | 2.39 | 2.17 | 2.32 | 0.85 | 2.92 | 1.79 | 2.53 | 0.91 |
| loop_arithmetic | 7.18 | 2.66 | 5.93 | 1.55 | 6.65 | 2.51 | 4.65 | 1.47 |
| loop_memory | 7.47 | 2.70 | 5.36 | 1.93 | 8.49 | 2.52 | 6.74 | 1.65 |
| loop_storage | 6.92 | 1.30 | 6.36 | 1.29 | 6.90 | 1.71 | 8.16 | 1.54 |
| loop_staticcall | 6.26 | 3.31 | 4.84 | 2.66 | 4.61 | 3.65 | 4.49 | 3.73 |
| cold_large_contract | 12.88 | 1.86 | 9.20 | 1.44 | 1.69 | 1.41 | 1.61 | 1.47 |
| loop_keccak_unique | 1.58 | 1.11 | 1.25 | 1.07 | 1.79 | 1.11 | 1.14 | 1.05 |
| loop_transient_storage | 5.28 | 1.37 | 5.14 | 1.11 | 4.94 | 1.25 | 4.18 | 0.94 |
| deep_call_revert | 1.02 | 0.61 | 1.05 | 0.63 | 2.99 | 1.37 | 1.98 | 0.90 |
| loop_create2_deploy | 0.92 | 0.80 | 0.92 | 0.92 | 0.96 | 0.90 | 0.90 | 0.80 |

## Median times after optimization

Times are medians in microseconds from the first final run. The Zig columns are the measurements paired with stable Rust. Gas was identical across engines and modes.

| Workload | Gas | Cold stable µs | Cold nightly µs | Cold Zig µs | Warm stable µs | Warm nightly µs | Warm Zig µs |
|---|---:|---:|---:|---:|---:|---:|---:|
| snailtracer | 205,087,902 | 45,460.83 | 30,578.63 | 34,677.66 | 44,456.91 | 32,107.24 | 31,734.93 |
| erc20_transfer | 13,529,850 | 6,528.61 | 6,051.38 | 6,205.54 | 5,599.49 | 5,297.44 | 5,390.19 |
| hash_10k | 2,572,907 | 3,513.24 | 3,218.62 | 3,290.80 | 3,525.80 | 3,165.64 | 3,234.88 |
| fibonacci | 84,203 | 28.94 | 13.90 | 14.89 | 22.53 | 10.86 | 10.02 |
| factorial | 87,203 | 25.81 | 13.54 | 9.30 | 21.64 | 9.92 | 8.74 |
| bswap64 | 21,986 | 1.89 | 1.08 | 0.98 | 1.16 | 0.76 | 0.65 |
| counter | 43,363 | 0.87 | 0.82 | 0.83 | 0.67 | 0.75 | 0.62 |
| weth | 51,318 | 2.98 | 2.40 | 2.17 | 1.84 | 1.76 | 1.75 |
| usdc_proxy | 25,644 | 1.59 | 1.39 | 1.43 | 0.85 | 0.98 | 0.54 |
| fiat_token | 23,445 | 1.08 | 0.94 | 0.77 | 0.65 | 0.74 | 0.47 |
| uniswap_v2_pair | 23,568 | 1.32 | 1.49 | 1.32 | 0.77 | 0.69 | 0.81 |
| uniswap_v3_pool | 79,765 | 24.25 | 14.66 | 17.09 | 13.47 | 9.21 | 8.89 |
| seaport | 24,051 | 1.83 | 1.31 | 1.47 | 1.26 | 0.96 | 1.08 |
| curve_stableswap | 157,780 | 151.90 | 104.34 | 35.45 | 43.12 | 29.50 | 23.31 |
| burntpix | 92,399,448 | 33,105.60 | 19,208.44 | 23,368.03 | 32,193.38 | 18,334.61 | 20,763.71 |
| push0_proxy | 23,652 | 1.07 | 0.99 | 0.62 | 1.09 | 1.01 | 0.39 |
| precompile_ecrecover | 25,676 | 37.38 | 34.35 | 22.86 | 36.31 | 36.31 | 26.60 |
| precompile_sha256 | 61,900 | 1.14 | 1.14 | 1.22 | 1.07 | 1.04 | 1.16 |
| precompile_modexp | 3,699,628 | 1,790.04 | 1,751.22 | 1,128.69 | 1,815.03 | 1,796.64 | 1,173.14 |
| precompile_bn254_pairing | 140,120 | 1,181.18 | 1,259.24 | 522.36 | 1,317.36 | 1,383.42 | 518.69 |
| precompile_bls12_381 | 29,320 | 4.43 | 3.43 | 2.93 | 4.38 | 3.44 | 3.38 |
| precompile_kzg | 73,988 | 1,053.27 | 1,091.57 | 779.98 | 1,244.71 | 1,197.37 | 790.87 |
| precompile_p256verify | 30,460 | 263.75 | 249.44 | 47.84 | 261.09 | 189.26 | 46.04 |
| onchain_lm_v2 | 456,640,284 | 336,617.06 | 155,461.33 | 140,112.63 | 327,353.46 | 207,588.44 | 139,598.33 |
| aggregation_router_v6 | 321,324 | 270.30 | 220.65 | 312.63 | 170.12 | 130.70 | 137.89 |
| universal_router | 116,932 | 76.46 | 59.21 | 72.70 | 44.97 | 36.28 | 32.53 |
| entry_point_v0_7 | 251,245 | 229.32 | 197.18 | 308.91 | 154.24 | 146.80 | 187.26 |
| curve_tricrypto2 | 100,307 | 86.73 | 61.75 | 130.23 | 32.49 | 31.73 | 25.38 |
| balancer_vault | 77,348 | 84.99 | 71.57 | 107.69 | 34.04 | 29.78 | 37.01 |
| succinct_staking | 49,735 | 13.45 | 10.31 | 15.38 | 5.80 | 4.79 | 3.44 |
| uniswap_v4_pool_manager | 100,521 | 13.40 | 8.05 | 6.03 | 6.77 | 4.93 | 5.76 |
| curve_3pool | 55,057 | 30.18 | 17.54 | 12.43 | 12.64 | 8.74 | 7.65 |
| usdt | 41,285 | 6.62 | 4.11 | 4.37 | 3.06 | 2.83 | 3.68 |
| univ2_router | 22,601 | 2.87 | 2.33 | 1.33 | 1.06 | 0.72 | 0.89 |
| airdrop | 23,435 | 1.38 | 1.13 | 1.31 | 0.73 | 0.64 | 0.68 |
| bswap64_opt | 21,836 | 2.23 | 1.17 | 1.03 | 1.13 | 0.82 | 0.63 |
| loop_arithmetic | 154,141 | 142.94 | 83.58 | 53.74 | 129.96 | 79.67 | 51.72 |
| loop_memory | 143,910 | 112.19 | 63.08 | 41.62 | 91.17 | 53.79 | 36.18 |
| loop_storage | 427,409 | 39.12 | 40.54 | 30.19 | 33.29 | 29.51 | 19.44 |
| loop_staticcall | 68,576 | 90.64 | 72.75 | 27.38 | 86.23 | 69.89 | 23.64 |
| cold_large_contract | 21,036 | 0.84 | 0.65 | 0.45 | 0.65 | 0.50 | 0.46 |
| loop_keccak_unique | 199,200 | 582.71 | 555.27 | 526.47 | 568.60 | 545.89 | 512.06 |
| loop_transient_storage | 540,116 | 87.98 | 70.76 | 64.40 | 82.38 | 66.31 | 65.72 |
| deep_call_revert | 745,513 | 71.36 | 81.63 | 117.22 | 15.79 | 13.15 | 11.53 |
| loop_create2_deploy | 1,103,743 | 56.03 | 52.48 | 69.65 | 49.35 | 43.86 | 54.93 |

The [machine-readable measurements](benchmarks/results.jsonl) hold the unrounded Rust and Zig medians and the Rust sample counts for the two baseline runs and the four final runs.

## What cold and warm measure

Each sample applies one transaction to a fresh copy of the account state. The copy is made outside the timed interval. Transaction validation, fee settlement and execution are inside it.

- A **cold** sample starts from an empty code cache with adaptive tiering. Any bytecode analysis the transaction triggers is timed.
- A **warm** sample reuses one code cache with `Tiering::Eager`, which analyzes a contract on its second entry. The harness runs the workload twice before timing, so every sample runs analyzed code. This models a node whose code cache is hot.

The Zig harness times `simulate` on a fresh EVM instance for cold and on a reused instance for warm.

## Verification and provenance

- Stable and nightly each passed 46 release tests (44 library, 2 runner) with zero failures or ignored tests, then reported `EEST SUMMARY: passed=66652 failed=0 total=66652` with `--verify-tiers`, then matched Zig on 90/90 workload runs twice. All of that ran on one binary set per build in Cloudflare jobs `48f39f61274ced45e7743d32` (stable) and `663cf3072fe686a3048a5344` (nightly) on 2026-12-06 UTC.
- `--verify-tiers` runs each vector three times from its initial state. The first pass starts in Tier 0 with adaptive promotion. The second reuses the cache with eager promotion, so re-entered code runs in Tier 1. The third uses a fresh cache that promotes every frame at its first taken jump, which covers the mid-frame switch. All three must agree with each other and with the fixture.
- The default debug build passed the same 46 tests in job `1e29367e20bfb33ea2a482c2`. In a debug build the stable dispatcher's sibling calls are real calls, so this run exercises the native stack guard.
- Baselines are commit `6148047` in jobs `91bd5d5a656fbd873be03f75` (stable) and `7a1621b434c7dd97118a0d72` (nightly).
- Containers had four x86-64 AMD EPYC vCPUs. Stable Rust was `1.100.1 (20ddd0171)` and nightly was `1.102.0-nightly`. Builds used the locked dependencies, native CPU tuning, fat LTO, and one codegen unit.
- Each engine used two requested warmups, at least nine and at most 75 samples, and a 150 ms target per workload and mode. The sample cap can end short workloads before the time target.
- Source fingerprint `9ffbae06114e979cf2186e18b6645e87ea89c1e5af9a12d9e3b6f896e848a0e4` is SHA-256 of the sorted `sha256sum` lines for every file under `src` and `.cargo`. The workload manifest SHA-256 was `0bb700b051bf3b6d05fcfcced330101c568aaa651075f130260d9ba9f46845f6`.
- Rust benchmark binary SHA-256 was `c7429d8b5b2797bb1725a53d4342a524c9c1f45beaec27c3479fe71c8e73a9f4` on stable and `9e4c199885cf7f7481415e37d4a4ab90d7e64bad41f8e0be51972914dd6b5a2c` on nightly. The supplied Zig build identified revision `cbf0abf` and had binary SHA-256 `03074a2cd7a456aa766641785727d2aef053c341b911460c911e990c6f019ca7`.

The EEST v21.0.3 post keys break down as follows. Amsterdam accounts for a further 16,907 vectors outside the requested fork range.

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
