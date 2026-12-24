#!/bin/bash
# Sync CODE + PUBLIC to the USB backup, without ever touching
# keys (wallets/, authorities/) or passphrases (secret/).
# Also writes a verification report (key check + SHA256SUMS) next to the folder.
# Usage:
#   tools/sync_usb.sh /Volumes/MY_USB_DISK/USB
#   tools/sync_usb.sh /Volumes/MY_USB_DISK/USB/Exode_SN2
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 /Volumes/MY_USB_DISK/USB   (or /Volumes/MY_USB_DISK/USB/Exode_SN2)" >&2
  exit 2
fi

SRC="$(cd "$(dirname "$0")/.." && pwd)"
USB="$1"

if [ ! -d "$USB" ]; then
  echo "Error: destination not found: $USB" >&2
  exit 1
fi

if [ "$(basename "$USB")" = "Exode_SN2" ]; then
  DEST="$USB"
else
  DEST="$USB/Exode_SN2"
fi

SRC_REAL="$(cd "$SRC" && pwd -P)"
USB_REAL="$(cd "$USB" && pwd -P)"
if [ "$USB_REAL" = "$SRC_REAL" ]; then
  echo "Refusing: destination is the source folder." >&2
  exit 1
fi
if [ -d "$DEST" ] && [ "$(cd "$DEST" && pwd -P)" = "$SRC_REAL" ]; then
  echo "Refusing: destination is the source folder." >&2
  exit 1
fi

EXPECTED_GENESIS="b2edf77ea4d273ff5e85e377ed80bbf97b218c6bdb6bd77ee5c84c73b240fd4c2055650015bea2ad45d9ebc21938f45c81a9d5eff02d079c1cfd3729bfdf2f68"

json_genesis_hash() {
  local file="$1"
  if [ ! -f "$file" ]; then
    echo "missing"
    return 0
  fi
  python3 - "$file" <<'PY' 2>/dev/null || echo "unreadable"
import json, sys
try:
    print(json.load(open(sys.argv[1])).get("genesis_hash", "missing"))
except Exception:
    print("unreadable")
PY
}

count_enc() {
  local dir="$1"
  if [ -d "$dir" ]; then
    find "$dir" -maxdepth 1 -name '*.enc' -type f 2>/dev/null | wc -l | tr -d ' '
  else
    echo 0
  fi
}

count_files() {
  local dir="$1"
  if [ -d "$dir" ]; then
    find "$dir" -type f 2>/dev/null | wc -l | tr -d ' '
  else
    echo 0
  fi
}

secret_manifest() {
  local dest="$1"
  if [ -d "$dest" ]; then
    (
      cd "$dest"
      for d in wallets authorities secret; do
        [ -d "$d" ] || continue
        find "$d" -type f 2>/dev/null
      done | LC_ALL=C sort | while IFS= read -r f; do
        [ -n "$f" ] && shasum -a 256 "$f"
      done
    )
  fi
}

secret_fp() {
  local dest="$1"
  local manifest
  manifest="$(secret_manifest "$dest" || true)"
  if [ -n "$manifest" ]; then
    printf '%s\n' "$manifest" | shasum -a 256 | awk '{print $1}'
  else
    echo "none"
  fi
}

SUMS_DIR="$(dirname "$DEST")"
BASE="$(basename "$DEST")"
REPORT="$SUMS_DIR/RAPPORT_SYNC_USB.txt"
STAMP="$(date '+%Y-%m-%d %H:%M:%S')"

# --- State before synchronization (key verification) ----------------------
GEN_BEFORE="$(json_genesis_hash "$DEST/genesis_allocation.json")"
W_BEFORE="$(count_enc "$DEST/wallets")"
A_BEFORE="$(count_enc "$DEST/authorities")"
S_BEFORE="$(count_files "$DEST/secret")"
FP_BEFORE="$(secret_fp "$DEST")"

SUMS_BEFORE_STATUS="missing"
SUMS_BEFORE_COUNT="0"
if [ -f "$SUMS_DIR/SHA256SUMS.txt" ]; then
  SUMS_BEFORE_COUNT="$(wc -l < "$SUMS_DIR/SHA256SUMS.txt" | tr -d ' ')"
  if (cd "$SUMS_DIR" && shasum -a 256 -c SHA256SUMS.txt >/dev/null 2>&1); then
    SUMS_BEFORE_STATUS="OK"
  else
    SUMS_BEFORE_STATUS="FAILED"
  fi
fi

mkdir -p "$DEST"

# Copy without --delete: only overwrites newer code/public files.
# wallets/, authorities/ and secret/ folders on the key are never modified.
for item in chain public tools README.md WHITEPAPER.md SECURITY.html genesis_allocation.json genesis_checkpoint.json .gitignore; do
  if [ ! -e "$SRC/$item" ]; then
    continue
  fi
  rsync -a \
    --exclude 'build/' \
    --exclude 'build-*/' \
    --exclude '.DS_Store' \
    --exclude '__pycache__/' \
    --exclude '*/build/' \
    --exclude '*/build-*/' \
    "$SRC/$item" "$DEST/"
done

# --- SHA256SUMS + state after synchronization -----------------------------
SUMS_AFTER_STATUS="unavailable"
SUMS_AFTER_COUNT="0"
SUMS_FILE_SHA="unavailable"
if command -v shasum >/dev/null 2>&1; then
  (
    cd "$SUMS_DIR"
    find "$BASE" -type f -print0 | sort -z | xargs -0 shasum -a 256 > SHA256SUMS.txt
  )
  SUMS_AFTER_COUNT="$(wc -l < "$SUMS_DIR/SHA256SUMS.txt" | tr -d ' ')"
  if (cd "$SUMS_DIR" && shasum -a 256 -c SHA256SUMS.txt >/dev/null 2>&1); then
    SUMS_AFTER_STATUS="OK"
  else
    SUMS_AFTER_STATUS="FAILED"
  fi
  SUMS_FILE_SHA="$(shasum -a 256 "$SUMS_DIR/SHA256SUMS.txt" | awk '{print $1}')"
fi

GEN_AFTER="$(json_genesis_hash "$DEST/genesis_allocation.json")"
W_AFTER="$(count_enc "$DEST/wallets")"
A_AFTER="$(count_enc "$DEST/authorities")"
S_AFTER="$(count_files "$DEST/secret")"
FP_AFTER="$(secret_fp "$DEST")"

SECRETS_UNCHANGED="NO"
if [ "$W_BEFORE" = "$W_AFTER" ] && [ "$A_BEFORE" = "$A_AFTER" ] &&
   [ "$S_BEFORE" = "$S_AFTER" ] && [ "$FP_BEFORE" = "$FP_AFTER" ]; then
  SECRETS_UNCHANGED="YES"
fi

GEN_OK="NO"
if [ "$GEN_AFTER" = "$EXPECTED_GENESIS" ]; then
  GEN_OK="YES"
fi

SECRETS_COMPLETE="NO"
if [ "$W_AFTER" = "4" ] && [ "$A_AFTER" = "7" ] && [ "$S_AFTER" = "2" ]; then
  SECRETS_COMPLETE="YES"
fi

if [ "$GEN_OK" = "YES" ] && [ "$SUMS_AFTER_STATUS" = "OK" ] &&
   [ "$SECRETS_UNCHANGED" = "YES" ] && [ "$SECRETS_COMPLETE" = "YES" ]; then
  VERDICT="GOOD KEY — Exode_SN2 backup verified (genesis, SHA256SUMS, secrets unchanged)"
  RC=0
elif [ "$GEN_OK" = "YES" ] && [ "$SUMS_AFTER_STATUS" = "OK" ] &&
     [ "$SECRETS_UNCHANGED" = "YES" ]; then
  VERDICT="EXODE_SN2 PROJECT verified, but expected secrets are incomplete (4 wallets / 7 authorities / 2 secret files) — new key?"
  RC=0
else
  VERDICT="WARNING — incomplete verification or anomaly, DO NOT trust this copy without checking"
  RC=1
fi

{
  echo "USB SYNCHRONIZATION REPORT — Exode_SN2"
  echo "Date                  : $STAMP"
  echo "Source                : ${SRC/#$HOME/~}"
  echo "Destination           : $DEST"
  echo "Expected genesis      : $EXPECTED_GENESIS"
  echo "Key genesis (before)  : $GEN_BEFORE"
  echo "Key genesis (after)   : $GEN_AFTER  -> $GEN_OK"
  echo "Secrets before        : wallets=$W_BEFORE/4  authorities=$A_BEFORE/7  secret=$S_BEFORE/2"
  echo "Secrets after         : wallets=$W_AFTER/4  authorities=$A_AFTER/7  secret=$S_AFTER/2"
  echo "Secrets fingerprint before : $FP_BEFORE"
  echo "Secrets fingerprint after  : $FP_AFTER  -> unchanged=$SECRETS_UNCHANGED"
  echo "SHA256SUMS before sync     : $SUMS_BEFORE_STATUS ($SUMS_BEFORE_COUNT files)"
  echo "SHA256SUMS after sync      : $SUMS_AFTER_STATUS ($SUMS_AFTER_COUNT files)"
  echo "SHA256 of SHA256SUMS       : $SUMS_FILE_SHA"
  echo "VERDICT                    : $VERDICT"
  echo "Report                     : $REPORT"
} > "$REPORT"

cat "$REPORT"
echo
echo "Report written to: $REPORT"
exit "$RC"
