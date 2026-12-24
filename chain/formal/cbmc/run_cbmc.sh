#!/bin/sh
# CBMC formal verification harnesses for NAKAMOTO-Q critical code.
# Disposable build directory under formal/cbmc/build/.
# Usage: ./formal/cbmc/run_cbmc.sh
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
BUILD="$HERE/build"
rm -rf "$BUILD"
mkdir -p "$BUILD"

# Build the proof binaries from the real project sources + harnesses.
goto-cc -I "$HERE/shims" -I "$ROOT/src" \
  "$ROOT/src/monetary.cpp" "$HERE/monetary_harness.cpp" -o "$BUILD/monetary.gb"

goto-cc -I "$HERE/shims" -I "$ROOT/src" \
  "$ROOT/src/monetary.cpp" "$ROOT/src/rules.cpp" "$HERE/rules_harness.cpp" \
  -o "$BUILD/rules.gb"

run_proof() {
  bin="$1"
  fn="$2"
  unwind="$3"
  echo "== $fn (unwind $unwind) =="
  out=$(cbmc "$bin" --function "$fn" \
    --bounds-check --pointer-check --memory-leak-check \
    --signed-overflow-check --unsigned-overflow-check \
    --div-by-zero-check --conversion-check \
    --unwind "$unwind" --unwinding-assertions 2>&1) || true
  printf '%s\n' "$out" | grep -E "VERIFICATION|FAILURE|failed \(|^\*\*"
  if ! printf '%s\n' "$out" | grep -q "VERIFICATION SUCCESSFUL"; then
    echo "CBMC FAILED: $fn" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
}

# Monetary arithmetic (src/monetary.cpp)
run_proof "$BUILD/monetary.gb" prove_money_range 4
run_proof "$BUILD/monetary.gb" prove_block_subsidy 4
run_proof "$BUILD/monetary.gb" prove_total_subsidy 70
run_proof "$BUILD/monetary.gb" prove_total_supply 70
run_proof "$BUILD/monetary.gb" prove_check_outputs 10
run_proof "$BUILD/monetary.gb" prove_check_tx 6

# UTXO / fees
run_proof "$BUILD/rules.gb" prove_add_money 4
run_proof "$BUILD/rules.gb" prove_tx_fee 4
run_proof "$BUILD/rules.gb" prove_coinbase_maturity 4
run_proof "$BUILD/rules.gb" prove_coinbase_reward 4

# Finality / quorum
run_proof "$BUILD/rules.gb" prove_reorg_depth 4
run_proof "$BUILD/rules.gb" prove_checkpoint_order 4
run_proof "$BUILD/rules.gb" prove_authority_params 4
run_proof "$BUILD/rules.gb" prove_signer_index 4
run_proof "$BUILD/rules.gb" prove_signer_indices_unique 8
run_proof "$BUILD/rules.gb" prove_quorum_reached 4

# Mempool policy
run_proof "$BUILD/rules.gb" prove_dust_output 4
run_proof "$BUILD/rules.gb" prove_relay_fee 4
run_proof "$BUILD/rules.gb" prove_mul_u64_overflow 4
run_proof "$BUILD/rules.gb" prove_fee_rate 4
run_proof "$BUILD/rules.gb" prove_capacity_add 4
run_proof "$BUILD/rules.gb" prove_tx_sigops 4

# Difficulty / retarget / chainwork
run_proof "$BUILD/rules.gb" prove_bits_to_target 40
run_proof "$BUILD/rules.gb" prove_target_to_compact 40
run_proof "$BUILD/rules.gb" prove_compare_u256 40
run_proof "$BUILD/rules.gb" prove_pow_target_ok 40
run_proof "$BUILD/rules.gb" prove_retarget_span 4
run_proof "$BUILD/rules.gb" prove_add_u256 40

echo "CBMC: all proofs VERIFICATION SUCCESSFUL"
