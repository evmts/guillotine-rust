#!/usr/bin/env bash
# Build the fleet binary inside scripts/cf_run.sh with NEED_BENCH=1.
# An optional command runs with the same compiler flags and profile in scope.
set -euo pipefail

workloads=/tmp/workloads
if [[ ! -f "$workloads/manifest.json" || -z "${EEST_DIR:-}" ]]; then
  echo 'Run inside scripts/cf_run.sh with NEED_BENCH=1' >&2
  exit 1
fi
profdata="$(rustc +nightly --print sysroot)/lib/rustlib/$(rustc +nightly -vV | awk '/^host:/ {print $2}')/bin/llvm-profdata"
if [[ ! -x "$profdata" ]]; then
  rustup component add llvm-tools --toolchain nightly
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export RUSTFLAGS="-C target-cpu=native -Cprofile-generate=$tmp/raw"
build=(cargo +nightly build --release --locked --features nightly-tco)
"${build[@]}" --bin guillotine-rust-bench

# Train both execution tiers on applications and opcode loops from the
# independent comparison suite. The 214 scored workloads are held out.
fixtures=(counter fibonacci loop_arithmetic loop_storage deep_call_revert loop_staticcall
          usdc_proxy curve_stableswap onchain_lm_v2)
for name in "${fixtures[@]}"; do
  for mode in cold warm; do
    target/release/guillotine-rust-bench --workload "$workloads/$name.json" \
      --mode "$mode" --warmup 0 --min-samples 1 --max-samples 1 --target-ms 0 >/dev/null
  done
done
"$profdata" merge -o "$tmp/evm.profdata" "$tmp/raw"
export RUSTFLAGS="-C target-cpu=native -Cprofile-use=$tmp/evm.profdata"
"${build[@]}" --bins
if (( $# )); then
  "$@"
fi
