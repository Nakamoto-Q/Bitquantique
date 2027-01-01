# BitQuantique (BQT) — Community FAQ and Open Review Questions

> Status: 31 December 2026. Public, English only. This document answers the questions
> Bitcoin users, miners, node operators and reviewers usually ask first. It states
> what is implemented, what is not, and what remains open. Nothing here is financial
> advice or a promise of value.

## 1. Positioning

**Is BitQuantique claiming to be "the successor to Bitcoin"?**

No. BitQuantique is an independent, experimental, open-source (MIT) post-quantum
peer-to-peer electronic cash project. It is not endorsed by, affiliated with, or
controlled by Bitcoin, Satoshi Nakamoto, or any Bitcoin organisation. Whether it is
useful — or whether anyone considers it a continuation of the same ideas — is for
users, miners, node operators and the community to decide, not for the project to
claim. The project only publishes code, rules and results so that anyone can judge.

**Is there a company, ICO, token sale, pre-sale or VC?**

No ICO, no token sale, no pre-sale, no VC funding, no foundation, no dev fee and no
paid promotion. The repository is MIT-licensed. There is no promise of price, listing
or return.

**Who is behind it?**

The pseudonymous author/account **NAKAMOTO-Q**. No personal identity, no company and
no personal data are published. The project is open to review by anyone.

**How is the name written?**

In the documentation the name is written **BitQuantique**. The repository name and the
fixed genesis message use the spelling **Bitquantique** (the genesis message cannot change
without a new chain).

**What is the launch timeline?**

- **21 December 2026** — genesis block "Exode" is fixed in the source (block 0, 1,000,000 BQT over four public addresses).
- **24 December 2026** — first public repository commit (source code, specification and public documents).
- **30 December 2026** — the US National Security Agency urged companies to accelerate migration to post-quantum encryption, citing risks that AI advances pose to current cryptography ([Financial Times](https://www.ft.com/content/6310144b-27b6-4157-816e-99761d277ee7), 30 Dec 2026). The optional block message carried in the coinbase of launch blocks quotes that headline: `US urges companies to accelerate efforts to upgrade encryption — NSA, 30 Dec 2026` (off-consensus data field, `--message`, max 1,024 bytes; it does not change consensus rules).
- **1 January 2027, 00:00 UTC** (00:00 UK, 01:00 CET) — mining opens on mainnet v1 with the initial node set BQT-01 to BQT-30 (4 nodes online at opening).

## 2. Money and supply

| Item | Value |
|---|---|
| Maximum supply (cap) | 22,000,000 BQT |
| Actual total issued | 21,999,999.9769 BQT |
| Base unit | 1 BQT = 100,000,000 qoshi |
| Genesis block (block 0) | "Exode" |
| Genesis allocation (premine) | 1,000,000 BQT = 4 × 250,000 BQT (≈4.55%) |
| Block reward | 50 BQT, halving every 210,000 blocks |
| Reward era end | subsidy reaches zero in base units after 33 halvings (~132 years at a 10-minute target) |
| Target block time | 600 seconds (10 minutes), same target as Bitcoin |
| Coinbase maturity | 100 blocks |
| Dust threshold | 546 qoshi |
| Minimum relay fee | 1,000 qoshi per 1,000 bytes (0.00001 BQT/KB) |

**The premine: why does it exist and is it hidden?**

It is disclosed in the genesis block, the whitepaper, `genesis_allocation.json` and
`public/keys_public.json` — four public addresses of 250,000 BQT each, with four stated
purposes: (1) protocol development, (2) security (external audits and bug bounty),
(3) ecosystem (developer grants, documentation, seed infrastructure), (4) long-term
founder reserve. The private keys are kept offline and are not in the repository.
Honest caveat: many Bitcoin users consider **any** premine a red flag. This is a
legitimate criticism. The allocation is not hidden and it is not called a "fair
launch"; reviewers should weigh it openly. The remaining ~21,000,000 BQT can only be
earned by proof of work.

**Is the supply curve like Bitcoin?**

Yes: 50 BQT per block, halving every 210,000 blocks, 32 MiB blocks, UTXO model,
proof of work, coins only created by coinbase. The cap is 22,000,000 (actual
21,999,999.9769) instead of Bitcoin's 21,000,000, and the genesis carries the
disclosed allocation above.

## 3. Transactions, speed and capacity

**Is the block speed the same as Bitcoin?**

The consensus target is the same: **10 minutes per block** (`kTargetSpacingSeconds =
600`), with difficulty adjusted every 2,016 blocks and a ×4 / ÷4 clamp per adjustment —
the same family of rules as Bitcoin. At launch the network has little hashpower
(RandomX on general-purpose CPUs), so **the first blocks will arrive slower than
10 minutes** until difficulty and participation grow. Example from the project's own
measurements: an iMac Pro ≈64 H/s, an Odroid C2 board ≈6.7 H/s; with the four launch
boards alone the expected wait for the first block is about 11 hours, or about 3.2 hours
with the iMac also mining. This is expected, not hidden.

**How many transactions per second (TPS)?**

Post-quantum hybrid signatures are large: one input carries a hybrid public key and a
hybrid signature (~37 KB per input), and each additional output costs ~76 bytes. A
simple 1-input / 2-output transaction is ≈37,323 bytes. With a 32 MiB block and a
10-minute target, a block holds about **899 simple transactions**, i.e. about
**1.5 transactions per second** for unbatched payments. That is lower than Bitcoin's
classic on-chain throughput, and it is the price of verifying both ML-DSA-87 and
SLH-DSA-SHAKE-256s on every input. This trade-off is stated, not hidden; published
research reports the same order of magnitude for standardised PQ signatures.

For payments at scale, **batched transactions** are supported: one transaction can pay
many recipients, at ~76 bytes per extra output (up to the 1 MiB standard relay
transaction size, about 13,300 outputs per transaction in the wallet/mempool limits).
Batching is the intended way to move many payments per second; simple unbatched spends
remain ~1.5 TPS at the 10-minute target. There is no Lightning-style layer-2 in v1.

**What are the transaction rules?**

UTXO model; hybrid signature on every input (both components verified, never OR);
strict serialisation; fee = inputs − outputs, at least `ceil(size × rate / 1000)`;
dust below 546 qoshi rejected; mempool capped at 1,024 transactions, 8 MiB and 4,096
signature verifications, ordered by fee rate, descendants of low-fee entries evicted
first; conflicting spends rejected (replacement-by-fee is not implemented in v1); block
limit 32 MiB and 2,048 signature verifications; coinbase maturity 100 blocks; median
time past over 11 blocks and a 2-hour future drift bound.

**Is it private like Monero/Zcash?**

No. v1 is transparent like Bitcoin: amounts and addresses are public on-chain.
Confidentiality is not claimed. Planned for later versions: one-time addresses via
hybrid KEM (v2) and hidden amounts via commitments/zk-STARK (v3) — these are planned,
not active.

## 4. Security

**What cryptography is used?**

Everything is post-quantum hybrid and both halves are verified:

- signatures: **ML-DSA-87 AND SLH-DSA-SHAKE-256s** (two independent families);
- key encapsulation: **ML-KEM-1024 AND HQC-5** (implemented and tested for future address/v2 work; not used in v1 consensus);
- hashing: **SHA3-512 / SHAKE256**;
- proof of work: **RandomX** (memory-hard, CPU-oriented);
- **zero elliptic curves**: no ECDSA, secp256k1, Ed25519, RSA or classical DH in the
  protocol's own code and formats — a guard script scans `chain/src`, `chain/tools`,
  `chain/tests` and `chain/fuzz` and rejects any elliptic-curve token; Tor and I2P are
  external transports with their own cryptography.

**Has it been tested and reviewed?**

Published by the project (tests, CBMC harnesses and fuzz targets are reproducible from the repository):
- **1,714 C++ checks** pass in Release and under ASan/UBSan, 0 failure;
- **28 CBMC 6.11.0 bounded model-checking properties** (`VERIFICATION SUCCESSFUL`,
  unwind-bounded) with strict overflow/UB flags (monetary arithmetic and critical
  consensus rules: fees, maturity, reorg ≤ 6, quorum, dust, sigops, retarget clamp,
  256-bit arithmetic);
- **two libFuzzer campaigns**: 24 h (14,586,873,440 executions) and 72 h
  (46,754,432,987 executions), **61,341,306,427 executions total, 0 crash, 0 artifact**;
- cppcheck and clang-tidy clean on `src/` and `tools/`; zero-ECC guard in CI; 30 Python
  mining-guard tests.

**Has it been independently audited?**

**No.** The code has **not yet** undergone an independent external security audit. The
README, whitepaper and security document say so explicitly. Tests, CBMC checks and
fuzzing are strong engineering controls, not a substitute for an external audit. One
stated use of the genesis allocation is to fund audits and a bug bounty. Treat v1 as
experimental software and do not risk funds you cannot afford to lose.

**Is proof of work quantum-resistant?**

No, and the project says so. RandomX is a classical proof of work; Grover's algorithm
would give a quadratic speedup if a cryptographically relevant quantum computer existed
(no such machine is known today). What is post-quantum are the signatures, key exchange
and hashing. This mirrors the honest position of other PQ-PoW projects.

**What about the 5-of-7 checkpoints and reorg limit?**

A committee of seven authorities signs a checkpoint every 100 blocks (5-of-7 quorum,
hybrid signatures); a new node anchors on the signed genesis checkpoint; reorganisations
are limited to 6 blocks; a chain contradicting a checkpoint is rejected. This gives
fast finality and protection against long-range/old-key attacks. **This is the price of
security in v1:** in exchange for finality that does not depend on hashrate and for
bounding reorganisations to 6 blocks (protection against long-range and old-key attacks
during the early phase when hashpower is low), v1 accepts a disclosed 5-of-7 checkpoint
federation. The committee is a trust and governance dependency — a 5-of-7 quorum can fix finality
or reject chains (it cannot spend coins, move funds or forge transactions). Keys are kept
offline. The v1 committee is a disclosed trust and governance centralisation trade-off; replacing
it with the v2 proof-of-stake finality tier (economic finality with slashing) is the
stated plan. That tier is **not active** in v1 and will require testnet rehearsal and audit.

**Anti-DoS / network safety**

TCP framing `BQT1` with bounded messages, per-peer rate limits, bounded queues,
handshake/idle timeouts, max peers, handshake and malformed-message bans, strict
deserialisation, max block 32 MiB, mempool bounds; nodes bind to loopback by default and
reach peers over Tor (SOCKS5, onion v3 services) or I2P (SAM v3). The published monitor
is read-only, shows no IP addresses and no wallet addresses, and its onion service uses
Tor proof-of-work defences plus single-hop rendezvous refusal.

## 5. Mining and nodes

**How does mining work?**

Same principle as Bitcoin: proof of work, block reward plus fees, coinbase maturity,
solo mining — **no pools, no dev fee, no permission, no account**. Algorithm is RandomX
(CPU-oriented). Anyone can mine from the first block. The author may also mine early
blocks openly; mining addresses and totals are public, and nothing exists outside the
disclosed genesis.

**When does mining start?**

1 January 2027 at 00:00 UK time (00:00 UTC, 01:00 CET, epoch 1798761600), enforced by
the mining gate in the node launcher. The initial node set is 30 dedicated full nodes
(BQT-01 to BQT-30): 4 online at opening (BQT-01 to BQT-04), 26 added progressively.
Anyone can run a node and mine from the first block.

**Where can I see the live network?**

A read-only public monitor is published as a Tor onion service:
`http://xs6zhgm74voo2qc5tkwwhy3n2nz7uusggp47pqic7vbdb6np7lz5ilid.onion/` (open it in
Tor Browser). It shows which of the BQT-01..BQT-30 nodes are online, the network
height, whether mining is armed and public totals. It shows no IP addresses and no
wallet addresses, and its onion service uses Tor proof-of-work defences. There is no
clearnet mirror.

An additional public full node, Qhost-01 (node only, no mining), publishes a
read-only status page: `http://523opdazwxhozvamiptbi37fs6exwf5uppbhktjvkclrpw4wmbfvvzyd.onion/` (open it in Tor Browser).
It shows online status, chain height and security guard; no IP addresses and no
wallet addresses.

**How do I join the network and mine?**

Connect to one or more of the 4 public initial nodes' Tor v3 onion services on port 18444 (Qhost-01 is an additional public full node, node only):

```
n2yxx6dftrtjkztff5zwgbzg3q6ej327qvfog55rofmmcibhrdrkziyd.onion:18444  # BQT-01
4on5wktmr6s7cv25sg6qxe35qk5thverd6sm7hle5ryiggg4t3ixxjid.onion:18444  # BQT-02
7hzbvja54ijgnwhk54fonfe2x3w65bpg23sz55pbd4xjwwxcilulq5id.onion:18444  # BQT-03
muj4pntjjjk7sulwz4xqh47z3esu5g36xvvuhxxztsnnhwpmrob5kfad.onion:18444  # BQT-04
6yqnmzi4cygorj65zf7pn4cohthr4y7maysort2r3tmnkl3j5ir2v7id.onion:18444  # Qhost-01 (node only)
```

with a local Tor SOCKS5 proxy (127.0.0.1:9050) and a wallet address from `nq_wallet`:

```bash
./build/nq_node serve --datadir <dir> --port 18444 \
  --peer <onion>:18444 --socks5 127.0.0.1:9050 --mine --address <bqt1...>
```

No account, no permission, no pool: anyone — human or autonomous agent — can join,
sync the chain and mine from the first block; rewards are paid to the `--address`
you choose.

**Can I run a node?**

Yes — MIT code, no account, no permission. It binds to loopback and can sync directly
over TCP, via Tor SOCKS5 or via I2P SAM v3. After the 30-node initial node set, additional
nodes are intended to be operated by humans and autonomous software agents, with no
fixed upper bound. Wallet tooling is CLI (`nq_wallet`, `nq_node`); hardware-wallet
integration and a GUI are not implemented yet.

**Wallets and keys**

Addresses use a Bech32m checksum and a 64-byte payload rendered as a 113-character `bqt1…`
string (longer than BIP-350's 90-character witness limit: the checksum is Bech32m, the
length is a project extension); wallet files are encrypted with scrypt + AES-256-GCM;
passphrases are never stored in the repository. Back up the encrypted wallet and
passphrase offline. Signatures protect against quantum attacks, not against a
compromised host or a leaked passphrase.

## 6. Honest limitations and open review questions

These are the questions the project itself would ask if reviewing BitQuantique:

1. **Premine** — 4.55% is disclosed, but any premine is a serious concern for many
   Bitcoin users; is the allocation and lock-up policy acceptable?
2. **Independent audit** — none yet; the cryptography, consensus and implementation
   still need external review.
3. **Early mining concentration** — low launch hashpower with a 2,016-block retarget
   interval and ×4 clamp (same family as Bitcoin) means a well-equipped early miner
   could take a disproportionate share of early blocks; the difficulty ramp is slow.
4. **Throughput** — ~1.5 TPS unbatched at a 10-minute target because hybrid PQ
   signatures are large; batching helps, a layer-2 or aggregation design is future work.
5. **Checkpoint committee** — 5-of-7 authorities are a finality and governance
   centralisation trade-off; the v2 PoS slashing tier is specified, not active.
6. **PoW quantum caveat** — RandomX mining itself is classical, not quantum-resistant.
7. **Privacy** — v1 is transparent (no confidential amounts/addresses); v2/v3 privacy
   designs are planned, not shipped.
8. **Mempool policy** — no RBF in v1; conflicts are rejected.
9. **Wallet ecosystem** — CLI only, no hardware signer, no mobile/desktop GUI yet.
10. **Decentralisation in practice** — the network starts with 4 boards; real
    decentralisation depends on independent people and agents running nodes and mining.
11. **Authority committee** — the v1 5-of-7 checkpoint committee is a disclosed
    centralisation trade-off (keys kept offline); v2 PoS is intended to replace it.
12. **Name spelling** — prose uses BitQuantique; the repository name and the fixed
    genesis message use Bitquantique.

## 7. How to verify rather than trust

```bash
cd chain
cmake -S . -B build -DCMAKE_PREFIX_PATH=/usr/local -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/nq_tests                 # expected: 1,714 checks, 0 failure
./tools/check_guards.sh          # zero-ECC guard
./formal/cbmc/run_cbmc.sh        # 28 CBMC bounded checks
./fuzz/run_local.sh 10           # short libFuzzer pass
```

Read the code, run the tests, check the genesis allocation (`genesis_allocation.json`),
the genesis checkpoint (`genesis_checkpoint.json`) and the public keys
(`public/`). Anyone can fork it under the MIT licence.

**Bottom line:** BitQuantique does not ask to be trusted and does not call itself a
successor to Bitcoin. It publishes an independent post-quantum proof-of-work chain with
clear rules and clear limitations. If the community finds it useful, the community will
make it live and will decide what it is.
