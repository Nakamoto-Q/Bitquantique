#!/usr/bin/env python3
"""Encrypt the 7 authority keys (separate from the 4 wallets) and publish their public keys.

Input  : authorities/plain-N.tmp (N = 0..6, chmod 600)
Output : authorities/authority-N.key.enc (encrypted JSON)
         public/authorities_public.json (index, authority_id, public_key)
Dedicated passphrase : secret/authorities_passphrase.txt (chmod 600).
"""
import base64
import json
import os
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

ROOT = Path(__file__).resolve().parents[1]
AUTH = ROOT / "authorities"
PUBLIC = ROOT / "public"
SECRET = ROOT / "secret"

N_LOG2 = 15
R = 8
P = 1
AAD = b"Nakamoto-Q authority v1"


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def parse_kv(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def wipe(path: Path) -> None:
    data = path.read_bytes()
    with open(path, "r+b") as f:
        f.write(b"\x00" * len(data))
        f.flush()
        os.fsync(f.fileno())
    path.unlink()


def main() -> int:
    SECRET.mkdir(exist_ok=True)
    os.chmod(SECRET, 0o700)
    PUBLIC.mkdir(exist_ok=True)

    pass_file = SECRET / "authorities_passphrase.txt"
    if pass_file.exists():
        passphrase = pass_file.read_text().strip()
    else:
        passphrase = secrets.token_hex(32)
        pass_file.write_text(passphrase + "\n")
        os.chmod(pass_file, 0o600)

    public_keys = []
    for i in range(7):
        plain = AUTH / f"plain-{i}.tmp"
        text = plain.read_text()
        meta = parse_kv(text)
        content = text.encode()

        salt = os.urandom(16)
        nonce = os.urandom(12)
        key = Scrypt(salt=salt, length=32, n=2**N_LOG2, r=R, p=P).derive(passphrase.encode())
        ct = AESGCM(key).encrypt(nonce, content, AAD)

        envelope = {
            "format": "NQ-AUTHORITY-ENC-v1",
            "index": i,
            "authority_id": meta["authority_id"],
            "kdf": {"name": "scrypt", "n": 2**N_LOG2, "r": R, "p": P, "salt": b64e(salt)},
            "cipher": "AES-256-GCM",
            "aad": AAD.decode(),
            "nonce": b64e(nonce),
            "ciphertext": b64e(ct),
        }
        enc_path = AUTH / f"authority-{i}.key.enc"
        enc_path.write_text(json.dumps(envelope, indent=2) + "\n")
        os.chmod(enc_path, 0o600)

        key2 = Scrypt(salt=salt, length=32, n=2**N_LOG2, r=R, p=P).derive(passphrase.encode())
        if AESGCM(key2).decrypt(nonce, ct, AAD) != content:
            print(f"round-trip failed for authority {i}", file=sys.stderr)
            return 1

        public_keys.append(
            {
                "index": i,
                "authority_id": meta["authority_id"],
                "public_key": meta["public_key"],
                "public_key_algorithm": "ML-DSA-87 || SLH-DSA-SHAKE-256s",
            }
        )
        wipe(plain)

    (PUBLIC / "authorities_public.json").write_text(
        json.dumps(
            {
                "chain": "Bitquantique",
                "genesis_name": "Exode",
                "committee_size": 7,
                "quorum": 5,
                "note": "PUBLIC authority keys only. Private keys are encrypted in authorities/*.key.enc",
                "authorities": public_keys,
            },
            indent=2,
        )
        + "\n"
    )
    os.chmod(PUBLIC / "authorities_public.json", 0o644)

    print("Encrypted 7 authority keys with scrypt(2^15,8,1) + AES-256-GCM (separate passphrase).")
    print("Encrypted authority keys :", AUTH / "authority-{0..6}.key.enc")
    print("Authorities public keys  :", PUBLIC / "authorities_public.json")
    print("Authority passphrase     :", pass_file)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
