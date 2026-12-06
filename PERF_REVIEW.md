# Performance review

This review diagnoses why the Rust interpreter at `6148047` ran 2.4× to 3.9× slower than Zig Guillotine, records what changed, and lists what is still slow. Every number is a geometric mean over the 45 workloads of Rust time divided by paired Zig time, measured on Cloudflare Containers on 2026-12-06. [BENCHMARKS.md](BENCHMARKS.md) has the per-workload data and provenance.

```
Rust time / Zig time (lower is better, 1.00 is parity)

                 before   after
stable   cold     3.59     1.48   ##############......................
stable   warm     2.87     1.49   ###############..............
nightly  cold     3.93     1.21   ############...........................
nightly  warm     2.37     1.26   #############...........
                                  # after   . removed
```

All 66,652 EEST v21.0.3 state vectors pass on both builds with three-pass tier verification, and all 90 workload runs match Zig on success, gas and output.

## Diagnosis and fixes

### 1. Dispatch

| Finding at `6148047` | Fix |
|---|---|
| The schedule covered only arithmetic, stack, memory and jump opcodes. Every other opcode left the schedule, ran one step in the general interpreter, and looked its next block up by pc. | One contiguous stream now holds every reachable instruction. Opcodes without a dedicated handler run in line through the general interpreter. Only gas-observing instructions (`GAS`, `SSTORE`, calls, creates, exits) split a block. |
| A block entry cost two table lookups, a cursor object and a `Drop`. A static jump stored a pc and repeated the lookup. | Fallthrough is the next word. Static jumps hold a relative displacement to the target header. Dynamic jumps index one table that both validates and resolves. |
| Each operation matched on a runtime opcode byte twice and rebuilt a 256-bit immediate. | Each handler is monomorphized for its opcode. Unreachable code after an unconditional exit is not scheduled. |
| The nightly handlers took a fat slice and a context struct, kept the stack top in memory, and returned `Result`. | Handlers take `(cursor, sp, gas, t0, t1, t2, t3, frame, vm)` under `rust-preserve-none` and end in `become`. The top stack word stays in four registers. Gas is a register. |
| The stable build ran a `match` loop. | Stable handlers end in a sibling call that the optimizer compiles to `jmp`, verified in the disassembly. A native stack guard at block headers unwinds and re-enters when a build does not perform the jump, so stack depth stays bounded. The debug build passes the tests through that path. |
| Stack words were copied with 32-byte vector loads after being written as four scalar limbs. Such a load cannot forward from the store buffer. | Stack loads are four volatile 64-bit reads. Between consecutive Cloudflare runs with no other change, warm `fibonacci` on nightly went from 22.9 µs to 10.5 µs. |

### 2. Cold start

| Finding | Fix |
|---|---|
| Tier 0 scanned bytecode from offset zero to every jump target, per frame. `cold_large_contract` ran in 10.1 µs cold and 1.2 µs warm, and the scan was most of the difference. | A jump target is proven locally. Step back over bytes that could be a PUSH covering the position until one has no candidate in the preceding 32 bytes, then decode forward. A 64-entry inline cache remembers proven targets. The scan bitmap remains as the fallback after 64 back-steps. No heap allocation on the common path. |
| The second entry of any contract analyzed the whole contract, whatever its size. Cold `univ2_router` took 34.6 µs against 4.4 µs warm. | Adaptive tiering. A contract is analyzed after `2 + len/128` entries, or when one frame takes `32 + len` jumps in Tier 0. A frame that earns promotion switches tiers in place at the jump target. |
| Tier 0 was a `match` loop with a `Vec` stack. A single long frame never left it, so cold `snailtracer` ran 3.4× slower than Zig on stable and 4.6× on nightly. | Tier 0 is threaded code over raw bytecode. It reuses the Tier 1 operation bodies with per-instruction gas and stack checks, and promotes long-running frames mid-execution. |
| Each call copied its input and each transaction reallocated the journal. | A child frame borrows its input from the suspended caller's memory. The undo log, slot table and touched set are recycled through the code cache. |

### 3. Fusion and block batching

The analyzer fuses `PUSH+JUMP`, `PUSH+JUMPI`, `ISZERO+PUSH+JUMPI`, `LT/GT/EQ+PUSH+JUMPI`, `PUSH+ADD/SUB/MUL/DIV/AND/OR/SHL/SHR/LT/GT/EQ`, `PUSH+MLOAD`, `PUSH+MSTORE`, `AND` with the 160-bit mask, `SWAP1+POP` and runs of `POP`. A block header charges static gas and proves stack bounds once, so handlers inside a block do neither. `CALLDATALOAD`, `CALLDATASIZE`, `CALLVALUE`, `CALLER`, `ADDRESS`, `SLOAD`, `TLOAD` and `TSTORE` have dedicated in-block handlers.

### 4. Storage, transient storage, memory, calls

| Finding | Fix |
|---|---|
| `SSTORE` made about seven hash lookups: the world map (SipHash) twice, the account's slot map twice, the warm set, the originals map, and the undo path. Warm sets past eight entries fell back to a SipHash set. | One slot table per transaction. A single probe yields current value, original value, transient value and warmth. A 64-entry direct-mapped memo fronts the hash index. Undo records hold a slot index, so reverts do not hash. Writes reach the world state at the end of the transaction. `loop_storage` warm on nightly went from 260.8 µs to 29.5 µs. |
| World, touched, created and destructed sets used SipHash. | All use foldhash. |
| A call looked the target account up five times. | Two lookups, and no balance lookup for zero-value calls. |
| `MLOAD`/`MSTORE` converted through generic big-endian helpers. | Four byte-swapped 64-bit moves with an in-bounds fast path. |

### 5. Arithmetic

`LT`, `GT`, `SLT` and `SGT` are a branchless borrow chain. `EQ` and `ISZERO` are OR-reductions. `SHL`, `SHR` and `SAR` are limb shifts. Fused immediates fold their zero high limbs.

### 6. Precompiles

`ECRECOVER` used `k256`, which recovers the key and then verifies the signature again. It now calls `secp256k1` 0.31, already in `Cargo.lock` and the Cloudflare crate cache, so `--locked` offline builds still work. Warm time on stable went from 217.2 µs to 36.3 µs.

## What is still slow

| Workload | Rust / Zig | Cause |
|---|---|---|
| `precompile_p256verify` | 4.4× to 5.7× | The `p256` crate has no assembly backend. Zig links AWS-LC. No faster P-256 crate is in the Cloudflare cache. |
| `loop_staticcall` | 2.7× to 3.7× | About 300 ns per call against about 80 ns. The remaining cost is frame moves, two atomic reference counts, three hash lookups and one allocation for return data. |
| `curve_stableswap` cold | 3.1× to 4.3× | Analysis covers the whole contract, so a mid-sized contract with moderate loops either pays for all of it or stays in Tier 0. Cold time is 104 µs against 30 µs warm on nightly. Zig translates one block at a time. The per-byte analysis cost has not been measured in isolation. |
| `precompile_bn254_pairing`, `precompile_modexp` | 1.6× to 2.5× | `ark-bn254` and `num-bigint` backends. |
| Stable arithmetic loops (`fibonacci`, `factorial`, `loop_arithmetic`) | 1.9× to 2.8× | The stable calling convention has six integer argument registers. The top stack word lives in memory, so each operation pays a store and a forwarded load that nightly avoids. |

The next change to make is block-at-a-time lazy translation for Tier 1, which removes the analysis cost that the cold numbers above still carry.
