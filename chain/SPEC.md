# NAKAMOTO-Q — Specification v1.0

> **Project: NAKAMOTO-Q · Chain: BitQuantique · Unit: BQT · Block 0: “Exode”**
>
> Nakamoto's Bitcoin suite, quantum-resistant and **hybrid across multiple families**:
> a weakening of one mathematical family (for example a break of ML-KEM or ML-DSA)
> does not bring down the chain.
> Root: `chain/ (in the repository)`

---

## 1. Security promise (quantified, honest)

No crypto is “unbreakable” (no absolute proof). What v1 guarantees, under the standard
assumptions of the chosen primitives:

| Adversary | Minimum work to break a key |
|---|---|
| Classical | ≥ **2²⁵⁶ operations** (NIST level 5 ≈ AES-256) |
| Quantum (Grover, generic bound) | ≥ **2¹²⁸ quantum operations** |
| Order of magnitude | 2¹²⁸ ops at 10¹⁵ ops/s ≈ **1.1 × 10¹⁶ years** |

**Multi-family resilience**: every critical function combines **two independent
mathematical families**. Breaking one is not enough.

| Function | Component A | Component B | If lattices fall | If hashing falls |
|---|---|---|---|---|
| Signature | **ML-DSA-87** (lattices, FIPS 204) | **SLH-DSA-SHAKE-256s** (hashing, FIPS 205) | SLH-DSA holds | nothing holds (root assumption) |
| Key encapsulation (v2; not used in v1 consensus) | **ML-KEM-1024** (lattices, FIPS 203) | **HQC-5** (error-correcting codes, NIST 2025 / FIPS 207 in progress) | HQC holds | — |
| Hashing | **SHA3-512 / SHAKE256** (FIPS 202) | — | — | — |

> Falcon is abandoned: not finalized (FIPS 206 in progress), floating-point based
> (non-deterministic signatures), and from the same “lattice” family as ML-DSA
> — it adds nothing against a weakness of lattices. `FALCON-2048` does not exist.

### Why no elliptic curve

Recent reports of accelerated attacks on classical elliptic curves (P-256, Curve25519)
**do not affect NAKAMOTO-Q**: the chain uses **no** elliptic curve in its protocol
cryptography (neither ECDSA, nor ECDH, nor secp256k1, nor P-256, nor Ed25519, nor
pairings). Tor and I2P are external transports with their own cryptography.

- All critical functions are post-quantum **and hybrid**: if the problems on lattices
  (ML-DSA, ML-KEM) collapse, SLH-DSA (hashing) and HQC (error-correcting codes) still
  hold; this is the same logic as against a decline in the security of lattices.
- No unexplained seed or constant: standard FIPS 202/203/204/205 + HQC spec 5.1
  primitives; only the hybrid combiner is specific to the project.
- **One-time** keys (one pk per output): the exposure of a key is bounded;
  checkpoints run on a 5/7 committee whose keys are distinct from the wallets.
- Verified dependencies: OpenSSL 4.1 is called only through EVP (ML-DSA, SLH-DSA,
  ML-KEM, SHA3/SHAKE) and `RAND_bytes`; liboqs only for HQC. No ECC code.
- Non-regression rule: any PR/addition introducing an elliptic curve or
  a classical primitive (ECDSA, ECDH, RSA, DH) is refused (guard grep on
  `secp256`, `P-256`, `ECDSA`, `Ed25519`, `EVP_PKEY_EC`).

---

## 2. Cryptographic parameters

| Element | Value | Size |
|---|---|---|
| Signature A | ML-DSA-87 (FIPS 204) | pk 2,592 B · sig 4,627 B |
| Signature B | SLH-DSA-SHAKE-256s (FIPS 205) | pk 64 B · sig 29,792 B |
| Hybrid signature | A **AND** B, both verified | pk 2,656 B · sig 34,419 B |
| KEM A | ML-KEM-1024 (FIPS 203) | pk 1,568 B · ct 1,568 B |
| KEM B | HQC-5 (spec 5.1) | pk 7,237 B · ct 14,421 B |
| Hybrid KEM | ct = ctA ‖ ctB; ss = SHA3-512(dom ‖ ssA ‖ ssB) | ct 15,989 B · ss 32 B |
| Hashing | SHA3-512 (txid, blocks, Merkle, addresses) | 64 B |
| Address | SHA3-512("NQ-ADDR-v1" ‖ hybrid_pk) | 64 B |
| Address encoding | Bech32m `bqt1…` (checksummed) or 128-char hex | — |
| KDF | SHA3-512 / SHAKE256 | — |

Rules:
- **Every hybrid verification requires BOTH components** (never “OR”).
- No home-made crypto: primitives via **OpenSSL 4.1** (ML-DSA, SLH-DSA, ML-KEM, SHA3/SHAKE)
  and **liboqs 0.17** (HQC). Only the hybrid **combiner** is specific (standard XOR/KDF).
- **Pure** signatures (no pre-hashing); the signed message is the SHA3-512 sighash.
- RNG: `RAND_bytes` (OpenSSL) for signatures; never a reused nonce.
- **One-time** keys (one pk per output) — reuse of a key is forbidden.

---

## 3. Transaction model (UTXO)

```
Tx = version | inputs[] | outputs[] | locktime
input  = txid(64 B) | vout(u32) | sequence(u32) | witness
witness = hybrid_pk(2,656 B) | hybrid_sig(34,419 B)        ≈ 37,075 B / input
output = value(i64) | script_pubkey = OP_P2QPKH | address(64 B; displayed as bqt1… Bech32m-style or hex, 113 characters — beyond BIP-350's 90-character witness limit)
```

- A 1-input / 2-output tx is ≈ **37.2 KB**; 2 inputs ≈ 74 KB.
- **Block size: 32 MB** (weight), i.e. ~899 simple tx/block (or ~450 two-input tx/block).
- Fee: `sum(inputs) − sum(outputs)`; dust = 546 base units.
- Coinbase maturity: 100 blocks.
- Script: `P2QPKH` (hybrid verification), `HTLC` = SHA3-512 hashlock + `CLTV`/`CSV`.

---

## 4. Consensus

- **PoW: RandomX** (CPU, ASIC/GPU resistant), 10 min target, retarget every 2,016 blocks
  (2-week window, clamp ×4 / ÷4).
  - `pow_hash(header)` = RandomX(serialized header) → 32 B; the PoW value (256 bits)
    must be ≤ the compact target `bits`, itself ≤ `pow_limit_bits()` (`kMainnetPowLimitBits =
    `0x1e0fffff` on mainnet; unit tests use `kDevPowLimitBits = 0x207fffff`).
  - `block_hash` (block identity, prev_hash of following blocks, checkpoints) =
    `SHA3-512("NQ-BLOCK-v1" ‖ header)` (64 B); distinct from the PoW hash.
  - Header: `version, height, prev_hash(64), merkle_root(64), timestamp, bits, nonce`.
  - Timestamping: `timestamp > median of the last 11 blocks` (median-time-past,
    anti time-warp) and future drift bounded to 2 h; the coinbase commits to its height
    (`sequence = height`, BIP34 style) to guarantee a unique txid per block.
  - **Block 0 “Exode”**: special case, not subject to PoW; its identity = the
    genesis commitment `genesis.hash` (the one signed by the genesis checkpoint);
    block 1 points to it via `prev_hash`. The Exode coinbase (4 × 250,000 to
    the 4 addresses) is inscribed in the UTXO set, `coinbase=true, height=0`;
    spendable from height 100 (maturity 100).
  - Any block validation (height ≥ 1) requires: structure + merkle + unique txids
    + size ≤ 32 MB + `check_pow(header)` (RandomX + pow limit).
  - Retarget: `calculate_next_bits(prev_bits, first_ts, last_ts)` with
    `target_timespan = 600 × 2016`; `actual = clamp(last-first, T/4, 4T)`;
    adjusted target `prev × actual / T`, capped at `kPowLimitBits`, then re-encoded
    as compact (`compact_from_target`).
- **No AuxPoW** (inconsistent with its own finality; security would come from the parent).
- **Finality: signed checkpoints** — every 100 blocks, a **5-of-7** quorum of authority
  keys (defined at genesis) signs `SHA3-512("NQ-CHECKPOINT-v1" ‖ height ‖ block_hash)`
  with the hybrid signature. Validation rule:
  - reorg allowed up to **6 blocks** (liveness);
  - any chain that contradicts a known checkpoint is **rejected** (even if longer);
  - checkpoints are **monotonic**: strictly increasing height, never rolling back
    nor a different hash at the same height;
  - a new node starts from the **signed genesis checkpoint** (trust anchor) then
    requires every subsequent checkpoint;
  - a tx is **final** as soon as its block is covered by a checkpoint (≤ 100 blocks);
    for large amounts, wait for the checkpoint rather than 6 confirmations.
- **Anti-51% — what this guarantees and what it does not**:
  - an attacker with 51% of hashrate **can no longer rewrite history beyond the last
    checkpoint** (no deep double-spend, no reorg > 6 blocks);
  - they can still **censor** or make reorgs ≤ 6 blocks (double-spend bounded to
    ~1 h) → hence waiting for the checkpoint on significant amounts;
  - security rests on **5 honest authorities out of 7**: keys are kept offline; the v1
    committee is a disclosed centralisation vector; if ≥ 3 keys are compromised,
    finality falls;
  - **v2 planned**: hybrid PoW + PoS finality with slashing (2/3 of stake) to make
    a 51% attack economically irrational without federation. The 5/7 federation is
    the v1 tier, acknowledged and replaceable by soft fork.
- The committee is an acknowledged federation (centralization risk); it is replaceable
  by a later PoS gadget. Without it, “reorg > 10 blocks” is bypassable.
- Anti-DoS: signature validation is expensive → weight limit **and** “sigops” limit
  (cost 1 = 1 hybrid signature: 2,048/block, 4,096/mempool), capped mempool,
  timeouts + per-peer rate limiting on the transport, banning of invalid peers.
- **Initial synchronization**: a node that completes the handshake sends a
  `GetHeaders` (locator of hashes, from most recent to genesis); the peer replies
  `Headers` (≤ 2,000 headers of the active chain, bounded by the stop hash or the
  locator). Headers are validated (parent link, height, expected bits,
  RandomX PoW) before any request; missing blocks are downloaded via
  `GetData` in bounded batches (16 in flight by default), then accepted via
  `accept_block` (full consensus validation). `GetBlocks` returns a bounded `Inv`
  (≤ 500 hashes) for clients that prefer inventories. Full batches (2,000 headers)
  automatically trigger the next batch once the blocks are received. Anti-DoS bounds:
  64 locators, 10,000 pending headers, strict deserialization with no trailing bytes,
  penalty/ban on invalid header.
- **Transport and anonymity**: BQT1 frames over TCP, non-blocking read/write,
  per-peer rate limiting, bounded queues, timeouts; `connect --socks5` establishes the
  connection through a no-auth SOCKS5 proxy (Tor, `.onion` names resolved by the proxy);
  `connect --i2p-sam <host:port> --peer <destination>` speaks SAM v3 to the local
  I2P gateway (`HELLO VERSION`, transient `SESSION CREATE STYLE=STREAM`,
  `STREAM CONNECT`), destination validated as a safe token (no line injection).
  Listening remains limited to loopback (Tor/I2P hidden service configured on the router).

---

## 5. Monetary policy

| Parameter | Value |
|---|---|
| Base unit | 1 / 10⁸ |
| `MAX_MONEY` | `22,000,000 × 10⁸` = 2,200,000,000,000,000 (fits in int64) |
| Premine (block 0) | `1,000,000 × 10⁸` distributed over **4 public wallets × 250,000** (offline keys); disclosed purposes: protocol development, security/audits, ecosystem, long-term founder reserve |
| Issuance | from block 1: 50 units/block, /2 every 210,000 blocks, eras aligned on block 1 |
| Termination | subsidy reaches zero after 33 halvings (block 6,930,001, about 132 years); the implementation loop bound is 64 eras |
| Actual total issued | **21,999,999.9769** (the 22M cap is never reached or exceeded) |
| Invariants | each output ∈ [0, MAX_MONEY]; sum outputs ≤ MAX_MONEY; sum inputs ≥ sum outputs; checked arithmetic (no overflow) |
| Coinbase maturity | 100 blocks |
| Launch philosophy | Open from the first block: the first coins are earned by whoever expends the CPU time. Early mining by the author is disclosed (addresses and totals published); no hidden allocation exists beyond the disclosed genesis. RandomX PoW is open to anyone; the security of the chain rests on the cost of the work, not on who performs it. |

Block 0: named **“Exode”** — **special** coinbase of 1,000,000 split into
**4 outputs of 250,000** (wallets 1 to 4), inscribed in the UTXO set (unlike
Bitcoin); block 0 does not carry a subsidy of 50.
Genesis message: `Exode - Bitquantique genesis - 21/12/2026 - quantum-resistant hybrid chain`.

---

## 6. Confidentiality (outside v1)

- v1: **none** (amounts and addresses are public, like Bitcoin).
- v2: one-time addresses derived by hybrid KEM (ML-KEM-1024 + HQC-5); the KEM is implemented and tested, not used in v1 consensus.
- v3 (research): hidden amounts via commitments + zk-STARK proof (proofs
  = 45-60 KB, not 500-800 B; Winterfell requires explicit ZK mode).
- Dandelion++: deferred (research, no production code).

---

## 7. Verification (“bug-free” = measurable objective)

- Unit tests: KAT vectors (SHA3-512, ML-DSA-87, SLH-DSA, ML-KEM, HQC),
  signature/KEM round-trips, rejection of altered signature, rejection of missing component.
- Monetary invariants: full-chain simulation (13.44 M blocks) → exact total
  21,999,999.9769; bound and overflow tests.
- Consensus tests: reorg ≤ 6 accepted, reorg > 6 rejected, checkpoint contradiction
  rejected, block with invalid sig rejected, block with two components one of which is
  fake rejected.
- libFuzzer fuzzing 24 h+ (parse tx/blocks, verify signatures), ASan/UBSan, cppcheck,
  clang-tidy; bounded CBMC model-checking checks (`formal/cbmc`, symbolic inputs,
  unwind-bounded, anti-overflow/UB guard): 6 on monetary arithmetic + 22 on critical rules
  (UTXO/fees, finality/quorum, mempool, compact target/retarget/chainwork);
  independent external audit before meaningful value is stored.
- Limit: “proving” the absence of bugs is impossible; we prove the invariants
  and actively search for violations.

---

## 8. Validated choices (“maximum security” defaults)

1. Base: lightweight Bitcoin Core fork (C++20) — modules reused, crypto layer replaced.
2. Finality: signed 5-of-7 checkpoints + reorg ≤ 6.
3. v1 confidentiality: none.
4. Premine: block 0 spendable.
5. Block: 32 MB.

---

## 9. v2 draft (design only — not implemented, not activated)

See [`SPEC_V2.md`](SPEC_V2.md): hybrid PoW + PoS finality with slashing (≥ 2/3 of
active stake), stake bonds on the UTXO model, equivocation slashing, soft-fork
activation replacing the 5/7 committee, and the off-consensus mining-economics
guardrail (`tools/mining_guard/`).

---

## 10. References

- NIST FIPS 202 (SHA-3/SHAKE), 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA)
- NIST IR 8545 (HQC selection, March 2025), HQC spec v5.1 (Nov. 2026)
- NIST IR 8547 (PQC transition, Oct. 2026)
- OpenSSL 4.1.0, liboqs 0.17.0
