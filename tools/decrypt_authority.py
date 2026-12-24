#!/usr/bin/env python3
"""Decrypt an encrypted authority key (authority-N.key.enc).

Usage:
  python3 decrypt_authority.py authorities/authority-0.key.enc --check
  python3 decrypt_authority.py authorities/authority-0.key.enc --stdout
Passphrase: NQ_AUTHORITY_PASSPHRASE or secret/authorities_passphrase.txt.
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
    env = os.environ.get("NQ_AUTHORITY_PASSPHRASE")
    if env:
        return env
    path = ROOT / "secret" / "authorities_passphrase.txt"
    if not path.exists():
        raise SystemExit("passphrase not found")
    return path.read_text().strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("file", type=Path)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--stdout", action="store_true")
    args = ap.parse_args()

    envelope = json.loads(args.file.read_text())
    if envelope.get("format") != "NQ-AUTHORITY-ENC-v1":
        raise SystemExit("unknown format")
    kdf = envelope["kdf"]
    key = Scrypt(
        salt=base64.b64decode(kdf["salt"]),
        length=32,
        n=kdf["n"],
        r=kdf["r"],
        p=kdf["p"],
    ).derive(load_passphrase().encode())
    plain = AESGCM(key).decrypt(
        base64.b64decode(envelope["nonce"]),
        base64.b64decode(envelope["ciphertext"]),
        envelope["aad"].encode(),
    )

    meta = {}
    for line in plain.decode().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            meta[k.strip()] = v.strip()
    if meta.get("authority_id") != envelope.get("authority_id"):
        raise SystemExit("content authority_id != envelope")
    expected_id = hashlib.sha3_512(
        b"NQ-AUTH-v1" + bytes.fromhex(meta["public_key"])
    ).hexdigest()
    if expected_id != meta.get("authority_id"):
        raise SystemExit("public key does not match authority_id")

    if args.stdout:
        sys.stdout.write(plain.decode())
    if args.check:
        print(f"OK authority {envelope.get('index')} authority_id={meta.get('authority_id')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
