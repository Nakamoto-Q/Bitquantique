#!/bin/sh
# Build and run the libFuzzer targets locally (disposable build directory).
# Usage: ./fuzz/run_local.sh [seconds_per_target]
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CXX="${CXX:-/usr/local/opt/llvm@22/bin/clang++}"
SECS="${1:-10}"
BUILD="$ROOT/build-fuzz"
cmake -S "$ROOT" -B "$BUILD" -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_PREFIX_PATH=/usr/local -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DNQ_BUILD_FUZZERS=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON >/dev/null
cmake --build "$BUILD" -j >/dev/null
for t in fuzz_p2p fuzz_tx fuzz_block fuzz_sig; do
  echo "== $t (${SECS}s) =="
  mkdir -p "$BUILD/corpus/$t"
  "$BUILD/$t" "$BUILD/corpus/$t" -max_total_time="$SECS" -max_len=65536 \
    -rss_limit_mb=2048 -timeout=10 -print_final_stats=1
done
