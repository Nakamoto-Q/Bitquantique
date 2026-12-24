#!/usr/bin/env python3
"""Encrypt NAKAMOTO-Q wallets (scrypt + AES-256-GCM) and publish their public keys.

Input  : wallets/plain-N.tmp (text, chmod 600)
Output : wallets/wallet-N.key.enc (encrypted JSON), public/keys_public.json
The passphrase is generated locally in secret/passphrase.txt (chmod 600).
Plaintext files are overwritten and then removed after round-trip verification.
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
WALLETS = ROOT / "wallets"
PUBLIC = ROOT / "public"
SECRET = ROOT / "secret"

N_LOG2 = 15  # scrypt n = 32768
R = 8
P = 1
AAD = b"Nakamoto-Q wallet v1"


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def parse_wallet(text: str) -> dict:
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

    pass_file = SECRET / "passphrase.txt"
    if pass_file.exists():
        passphrase = pass_file.read_text().strip()
    else:
        passphrase = secrets.token_hex(32)
        pass_file.write_text(passphrase + "\n")
        os.chmod(pass_file, 0o600)

    allocation = json.loads((ROOT / "genesis_allocation.json").read_text())
    amounts = {o["wallet"]: o["amount"] for o in allocation["outputs"]}

    public_keys = []
    for i in range(1, 5):
        plain = WALLETS / f"plain-{i}.tmp"
        text = plain.read_text()
        meta = parse_wallet(text)
        content = text.encode()

        salt = os.urandom(16)
        nonce = os.urandom(12)
        key = Scrypt(salt=salt, length=32, n=2**N_LOG2, r=R, p=P).derive(passphrase.encode())
        ct = AESGCM(key).encrypt(nonce, content, AAD)

        envelope = {
            "format": "NQ-WALLET-ENC-v1",
            "wallet": i,
            "address": meta["address"],
            "kdf": {"name": "scrypt", "n": 2**N_LOG2, "r": R, "p": P, "salt": b64e(salt)},
            "cipher": "AES-256-GCM",
            "aad": AAD.decode(),
            "nonce": b64e(nonce),
            "ciphertext": b64e(ct),
        }
        enc_path = WALLETS / f"wallet-{i}.key.enc"
        enc_path.write_text(json.dumps(envelope, indent=2) + "\n")
        os.chmod(enc_path, 0o600)

        # Round-trip verification before destroying the plaintext.
        key2 = Scrypt(salt=salt, length=32, n=2**N_LOG2, r=R, p=P).derive(passphrase.encode())
        decrypted = AESGCM(key2).decrypt(nonce, ct, AAD)
        if decrypted != content:
            print(f"round-trip failed for wallet {i}", file=sys.stderr)
            return 1

        public_keys.append(
            {
                "wallet": i,
                "address": meta["address"],
                "public_key": meta["public_key"],
                "public_key_algorithm": "ML-DSA-87 || SLH-DSA-SHAKE-256s",
                "amount": amounts.get(i),
            }
        )

        wipe(plain)

    (PUBLIC / "keys_public.json").write_text(
        json.dumps(
            {
                "chain": "Bitquantique",
                "genesis_name": "Exode",
                "note": "PUBLIC keys only. Private keys are encrypted in wallets/*.key.enc",
                "keys": public_keys,
            },
            indent=2,
        )
        + "\n"
    )
    os.chmod(PUBLIC / "keys_public.json", 0o644)

    print("Encrypted 4 wallets with scrypt(2^15,8,1) + AES-256-GCM.")
    print("Encrypted private keys :", WALLETS / "wallet-{1..4}.key.enc")
    print("Public keys            :", PUBLIC / "keys_public.json")
    print("Passphrase             :", pass_file)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
