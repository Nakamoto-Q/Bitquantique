#!/usr/bin/env python3
"""Decrypt an encrypted NAKAMOTO-Q wallet (wallet-N.key.enc).

Usage:
  NQ_PASSPHRASE=... python3 decrypt_wallet.py wallets/wallet-1.key.enc --check
  NQ_PASSPHRASE=... python3 decrypt_wallet.py wallets/wallet-1.key.enc --stdout
Without NQ_PASSPHRASE, reads secret/passphrase.txt (chmod 600).
--check : decrypts and verifies that the content address == envelope address (does not print secrets).
--stdout : writes the plaintext content to stdout (use with caution, do not log).
"""
import argparse
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

ROOT = Path(__file__).resolve().parents[1]


def load_passphrase() -> str:
    env = os.environ.get("NQ_PASSPHRASE")
    if env:
        return env
    path = ROOT / "secret" / "passphrase.txt"
    if not path.exists():
        raise SystemExit("passphrase not found (NQ_PASSPHRASE or secret/passphrase.txt)")
    return path.read_text().strip()


def decrypt(envelope: dict, passphrase: str) -> bytes:
    kdf = envelope["kdf"]
    key = Scrypt(
        salt=base64.b64decode(kdf["salt"]),
        length=32,
        n=kdf["n"],
        r=kdf["r"],
        p=kdf["p"],
    ).derive(passphrase.encode())
    return AESGCM(key).decrypt(
        base64.b64decode(envelope["nonce"]),
        base64.b64decode(envelope["ciphertext"]),
        envelope["aad"].encode(),
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("file", type=Path)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--stdout", action="store_true")
    args = ap.parse_args()

    envelope = json.loads(args.file.read_text())
    if envelope.get("format") != "NQ-WALLET-ENC-v1":
        raise SystemExit("unknown format")
    plain = decrypt(envelope, load_passphrase())

    meta = {}
    for line in plain.decode().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            meta[k.strip()] = v.strip()

    if meta.get("address") != envelope.get("address"):
        raise SystemExit("content address != envelope address")
    expected_address = hashlib.sha3_512(
        b"NQ-ADDR-v1" + bytes.fromhex(meta["public_key"])
    ).hexdigest()
    if expected_address != meta.get("address"):
        raise SystemExit("public key does not match the address")

    if args.stdout:
        sys.stdout.write(plain.decode())
    if args.check:
        print(f"OK wallet {envelope.get('wallet')} address={meta.get('address')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
