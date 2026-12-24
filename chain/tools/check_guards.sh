#!/bin/sh
# Non-regression guard: no classical elliptic-curve primitives in code.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PATTERN='secp256|P-256|ECDSA|Ed25519|EVP_PKEY_EC'
if grep -RInE "$PATTERN" "$ROOT/src" "$ROOT/tools" "$ROOT/tests" "$ROOT/fuzz" \
  --include='*.cpp' --include='*.hpp' --include='*.h'; then
  echo "FAIL: forbidden ECC token in code" >&2
  exit 1
fi
echo "OK: no ECC tokens in code"
