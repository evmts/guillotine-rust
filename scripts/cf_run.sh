#!/usr/bin/env bash
# Run any build/test/EEST/bench command for guillotine-rust on Cloudflare Containers (cfbox).
# Zero local disk usage: Rust stable+nightly, crates, target/, and EEST fixtures stay on Cloudflare/R2.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CFBOX="$HOME/.vibe-orch/bin/cfbox"

NEED_EEST="${NEED_EEST:-0}"
NEED_BENCH="${NEED_BENCH:-0}"
NEED_HILLCLIMB="${NEED_HILLCLIMB:-0}"
USE_BUILD_CACHE="${USE_BUILD_CACHE:-0}"
SAVE_BUILD_CACHE="${SAVE_BUILD_CACHE:-0}"
CMD="${*:-bash -c 'echo Provide a command to run inside /work'}"

RUST_URL=$("$CFBOX" sign --hours 24 cache/guillotine-rust-toolchain.tzst)
EEST_URL=$("$CFBOX" sign --hours 24 cache/guillotine-eest-v21.0.3.tzst)
W45_URL=$("$CFBOX" sign --hours 24 cache/evm2-turbo-workloads-45.tzst)
GUIL_URL=$("$CFBOX" sign --hours 24 cache/evm2-turbo-guillotine-bins.tzst)
HC_URL=$("$CFBOX" sign --hours 24 cache/evm-hillclimb-suite.tzst)
TARGET_URL=$("$CFBOX" sign --hours 24 cache/guillotine-rust-target.tzst)

"$CFBOX" run --cpu 4 --r2 \
  --env "RUST_URL=$RUST_URL" \
  --env "EEST_URL=$EEST_URL" \
  --env "W45_URL=$W45_URL" \
  --env "GUIL_URL=$GUIL_URL" \
  --env "HC_URL=$HC_URL" \
  --env "TARGET_URL=$TARGET_URL" \
  --env "NEED_EEST=$NEED_EEST" \
  --env "NEED_BENCH=$NEED_BENCH" \
  --env "NEED_HILLCLIMB=$NEED_HILLCLIMB" \
  --env "USE_BUILD_CACHE=$USE_BUILD_CACHE" \
  --env "SAVE_BUILD_CACHE=$SAVE_BUILD_CACHE" \
  --env "USER_CMD=$CMD" \
  "$REPO_ROOT" -- bash -euo pipefail -c '
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq clang lld cmake pkg-config libgmp-dev libssl-dev zstd > /dev/null
mkdir -p /tmp/eest /tmp/bins /tmp/hillclimb
curl -fsS "$RUST_URL" | zstd -dcq | tar -xf - -C / &
P1=$!
P2=""; P3=""; P4=""; P5=""; P6=""
if [[ "$NEED_EEST" == "1" ]]; then
  curl -fsS "$EEST_URL" | zstd -dcq | tar -xf - -C /tmp/eest &
  P2=$!
fi
if [[ "$NEED_BENCH" == "1" ]]; then
  curl -fsS "$W45_URL" | zstd -dcq | tar -xf - -C /tmp &
  P3=$!
  curl -fsS "$GUIL_URL" | zstd -dcq | tar -xf - -C /tmp/bins &
  P4=$!
fi
if [[ "$NEED_HILLCLIMB" == "1" ]]; then
  (curl -fsS "$HC_URL" | zstd -dcq | tar -xf - -C /tmp/hillclimb || true) &
  P5=$!
fi
if [[ "$USE_BUILD_CACHE" == "1" ]]; then
  (curl -fsS "$TARGET_URL" 2>/dev/null | zstd -dcq | tar -xf - -C /work || true) &
  P6=$!
fi
wait $P1 ${P2:+$P2} ${P3:+$P3} ${P4:+$P4} ${P5:+$P5} ${P6:+$P6}
export PATH="/root/.cargo/bin:$PATH"
export EEST_DIR=/tmp/eest/fixtures/state_tests
cd /work
bash -euo pipefail -c "$USER_CMD"
if [[ "$SAVE_BUILD_CACHE" == "1" && -d /work/target ]]; then
  tar -cf - -C /work target | zstd -1 -T4 -q -o /tmp/target.tzst
  node /work/scripts/r2_put.mjs /tmp/target.tzst "$TARGET_URL"
  rm -f /tmp/target.tzst
fi
'
