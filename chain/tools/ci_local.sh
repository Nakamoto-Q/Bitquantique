#!/bin/sh
# Local CI: zero-ECC guard, Release tests, ASan/UBSan tests, optional fuzzing.
# Disposable build directories: build-ci/ and build-ci-asan/.
# Usage: ./tools/ci_local.sh
#   NQ_CI_FUZZ_SECONDS=60 ./tools/ci_local.sh   # also run each fuzzer briefly
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

echo "== guard: zero ECC =="
./tools/check_guards.sh

echo "== build + tests: Release =="
cmake -S . -B build-ci -DCMAKE_PREFIX_PATH=/usr/local -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build build-ci -j >/dev/null
./build-ci/nq_tests

echo "== build + tests: ASan/UBSan =="
cmake -S . -B build-ci-asan -DCMAKE_PREFIX_PATH=/usr/local \
  -DCMAKE_CXX_FLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer" >/dev/null
cmake --build build-ci-asan -j >/dev/null
./build-ci-asan/nq_tests

if [ -n "${NQ_CI_FUZZ_SECONDS:-}" ]; then
  echo "== fuzzing: ${NQ_CI_FUZZ_SECONDS}s per target =="
  ./fuzz/run_local.sh "$NQ_CI_FUZZ_SECONDS"
fi

if command -v cppcheck >/dev/null 2>&1; then
  echo "== cppcheck (src/tools) =="
  cppcheck --enable=warning,performance,portability --suppress=missingIncludeSystem \
    --std=c++20 --quiet -j 4 src tools
fi

if command -v cbmc >/dev/null 2>&1 && command -v goto-cc >/dev/null 2>&1; then
  echo "== CBMC formal proofs (monetary) =="
  ./formal/cbmc/run_cbmc.sh
fi

echo "CI OK"
