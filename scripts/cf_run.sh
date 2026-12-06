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

exec "$CFBOX" run --cpu 4 --r2 \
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
# Stage large downloads on container disk. A blocked transfer and an expensive
# extraction can then be distinguished in the durable Cloudflare job log.
restore() {
  local label="$1" url="$2" dest="$3"
  local archive="/tmp/guillotine-$label.tzst"
  echo "Downloading $label"
  curl -fsS --retry 3 --speed-limit 1024 --speed-time 90 "$url" -o "$archive"
  echo "Extracting $label ($(stat -c %s "$archive") compressed bytes)"
  tar --warning=no-unknown-keyword --use-compress-program=unzstd -xf "$archive" -C "$dest"
  rm "$archive"
  echo "Restored $label"
}
jobs=()
restore rust "$RUST_URL" / &
jobs+=("$!")
if [[ "$NEED_EEST" == "1" ]]; then
  restore eest "$EEST_URL" /tmp/eest &
  jobs+=("$!")
fi
if [[ "$NEED_BENCH" == "1" ]]; then
  restore workloads "$W45_URL" /tmp &
  jobs+=("$!")
  restore zig "$GUIL_URL" /tmp/bins &
  jobs+=("$!")
fi
if [[ "$NEED_HILLCLIMB" == "1" ]]; then
  restore hillclimb "$HC_URL" /tmp/hillclimb &
  jobs+=("$!")
fi
if [[ "$USE_BUILD_CACHE" == "1" ]]; then
  status=$(curl -sS --retry 2 -w "%{http_code}" -o /tmp/target-cache.tzst "$TARGET_URL")
  case "$status" in
    200) tar --use-compress-program=unzstd -xf /tmp/target-cache.tzst -C /work
         # Cargo checks source mtimes against fingerprints from the cached build.
         # A checkout transported with its original timestamps can look older.
         touch /work/Cargo.toml
         find /work/src -type f -name "*.rs" -exec touch {} +
         ;;
    404) echo "No cached target directory" ;;
    *) echo "Build cache HTTP $status" >&2; exit 1 ;;
  esac
  rm -f /tmp/target-cache.tzst
fi
for job in "${jobs[@]}"; do wait "$job"; done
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
