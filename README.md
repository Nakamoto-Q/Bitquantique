![NAKAMOTO-Q — BitQuantique (BQT)](https://nakamoto-q.github.io/Bitquantique/og-image.png)

# NAKAMOTO-Q — BitQuantique (BQT)

NAKAMOTO-Q is an experimental, free and open-source (MIT) post-quantum, hybrid Bitcoin-like blockchain project.
The chain is **BitQuantique**, its base unit is **BQT**, and its genesis block (block 0)
is named **Exode**.

**Positioning:** NAKAMOTO-Q is an independent, experimental post-quantum electronic
cash project (proof of work, UTXO, fixed scarcity) with fully post-quantum hybrid
cryptography. It does not claim to be a successor to Bitcoin or to be endorsed by
Satoshi Nakamoto; whether it is useful is for users, miners, node operators and the
community to decide.

**Zero elliptic curves (protocol cryptography):** no ECDSA, no secp256k1, no RSA, no
classical public-key cryptography in the chain's own cryptography — signatures are
hybrid ML-DSA-87 + SLH-DSA-SHAKE-256s, hashing is SHA3-512 / SHAKE256, and hybrid
key encapsulation ML-KEM-1024 + HQC-5 is implemented and tested for future v2 addresses
(not used in v1 consensus). External transports (Tor, I2P) keep their own cryptography.

**Genesis allocation:** the 1,000,000 BQT premine (4.55% of maximum supply) is a
disclosed allocation in four public wallets of 250,000 BQT each with distinct purposes:
(1) protocol development, (2) security (external audits, bug bounty), (3) ecosystem
(developer grants, documentation, seed infrastructure), and (4) long-term founder
reserve. Addresses are in [`genesis_allocation.json`](genesis_allocation.json); keys are
kept offline.

**Open from the first block:** the first coins are not assigned; they are earned by
whoever expends the CPU time. The author may mine early blocks — openly: mining addresses
and totals are published, and nothing exists outside the disclosed genesis. Proof of work
is RandomX on general-purpose CPUs, open to anyone; the security of the chain rests on
the cost of the work, not on who performs it.

**Mining opens on 1 January 2027 at 00:00 UK time (00:00 UTC, 01:00 CET).** The initial node set is 30 dedicated full nodes, BQT-01 to BQT-30: 4 nodes are online at opening (BQT-01 to BQT-04) and nodes are
added progressively over time, up to 30 (BQT-05 to BQT-30). The software is open source; anyone can mine from the first block.

**Humans and agents, same rules.** No account, no permission, no custodian: software agents can hold their own keys, build and sign hybrid post-quantum transactions through JSON-speaking command-line tools, pay hundreds of recipients in one batched transaction, and verify the chain themselves over Tor or I2P. Transactions need no trusted intermediary and keys stay with the holder; finality in v1 relies on a disclosed 5-of-7 authority committee (see FAQ) — the price of security in v1: finality independent of hashrate and reorgs bounded to 6 blocks during the early phase, accepting a known trust and governance dependency (keys kept offline) that the v2 proof-of-stake design is intended to replace. As with any key, the operator remains responsible for protecting the wallet file and its passphrase: post-quantum signatures protect against quantum attacks, not against a compromised host or a leaked passphrase.

After the initial node set of 30 nodes (BQT-01 to BQT-30), additional nodes are intended to be operated by autonomous software agents and added progressively over time, with no fixed upper bound: anyone — human or agent — can run a node, the software is open source and needs no account or permission.

**Website:** https://nakamoto-q.github.io/Bitquantique/  
**Repository:** https://github.com/Nakamoto-Q/Bitquantique  
**Community FAQ and open review questions:** [`FAQ.md`](FAQ.md) — https://nakamoto-q.github.io/Bitquantique/faq.html  
**Live network monitor (read-only, Tor onion service; open in Tor Browser):** `http://xs6zhgm74voo2qc5tkwwhy3n2nz7uusggp47pqic7vbdb6np7lz5ilid.onion/` — shows which BQT-01..BQT-30 nodes are online, network height, mining armed/not armed and public totals; no IP addresses, no wallet addresses
**Qhost-01 node status (read-only, Tor onion service; open in Tor Browser):** `http://523opdazwxhozvamiptbi37fs6exwf5uppbhktjvkclrpw4wmbfvvzyd.onion/` — live status of an additional public full node (node only, no mining): online, chain height and security guard; no IP addresses, no wallet addresses

The complete technical specification is in [`chain/SPEC.md`](chain/SPEC.md); the v2 design draft is in [`chain/SPEC_V2.md`](chain/SPEC_V2.md). The public
whitepaper is available as [`WHITEPAPER.md`](WHITEPAPER.md) and as a PDF
([`docs/whitepaper.pdf`](docs/whitepaper.pdf)); the security-focused document is
[`SECURITY.html`](SECURITY.html).

## Provenance and integrity

- Reference release: [v0.1.0](https://github.com/Nakamoto-Q/Bitquantique/releases/tag/v0.1.0) — SSH-signed tag (verified on GitHub).
- [`SHA256SUMS.v0.1.0`](SHA256SUMS.v0.1.0) and [`SHA256SUMS.v0.1.0.ots`](SHA256SUMS.v0.1.0.ots): archived manifest of the v0.1.0 snapshot with its OpenTimestamps proof anchored in Bitcoin (block 981,474), unchanged.
- [`SHA256SUMS`](SHA256SUMS) and [`SHA256SUMS.ots`](SHA256SUMS.ots): SHA-256 manifest of the current `main` snapshot; its OpenTimestamps proof is freshly stamped and completes once the calendar attestation is upgraded to a Bitcoin block.

## Repository layout

```
.
├── README.md                  this file
├── LICENSE                    MIT license
├── WHITEPAPER.md              public whitepaper
├── SECURITY.html              security and design document
├── genesis_allocation.json    genesis block allocation (4 public addresses, 250,000 BQT each)
├── genesis_checkpoint.json    genesis checkpoint signed by 5 of 7 authorities
├── public/
│   ├── keys_public.json       public keys, addresses, and amounts for the 4 genesis outputs
│   └── authorities_public.json public keys for the 7 finality authorities
├── docs/                      public website sources (GitHub Pages)
├── tools/                     Python wallet/authority encryption tools, sync helper and mining-guard tests
└── chain/                     C++20 node, consensus, cryptography, P2P, and tests
    ├── README.md              build, test, fuzzing, and node usage
    ├── SPEC.md                full protocol specification
    ├── CMakeLists.txt         build configuration
    ├── src/                   core C++20 implementation
    ├── tools/                 node, wallet, authority, and CI helper tools
    ├── tests/                 test suite
    ├── fuzz/                  libFuzzer targets and scripts
    └── formal/                CBMC formal verification harnesses
```

## Status and limitations

- **Experimental, unaudited**: the project is under active development. Mainnet v1 opens
  on 1 January 2027 at 00:00 UTC (00:00 UK, 01:00 CET) as an experimental, unaudited
  public network: 4 nodes (BQT-01..BQT-04) online at opening, up to 30 (BQT-05..BQT-30)
  added progressively. Do not store meaningful value until an independent external
  security audit is complete.
- **Not audited**: the cryptographic design, consensus rules, and implementation have not
  yet undergone an independent external security audit.
- **PoW limit**: `pow_limit = 0x1e0fffff` on mainnet; unit tests run with the dev limit
  `0x207fffff`.
- **Public network and transport**: initial synchronization, Tor/SOCKS5 and I2P (SAM v3)
  support are implemented; a read-only Tor monitor is published; two libFuzzer campaigns
  completed — 24 h (24 workers, 14,586,873,440 executions) and 72 h (25 workers,
  46,754,432,987 executions), 61,341,306,427 executions in total, 0 crash, 0 artifact;
  external audit remains future work.
- **Post-quantum hybrid design**: critical functions combine two independent
  cryptographic families and verify both components (never OR):
  - signatures: ML-DSA-87 AND SLH-DSA-SHAKE-256s;
  - key encapsulation (implemented for future v2 addresses, not used in v1 consensus):
    ML-KEM-1024 AND HQC-5;
  - hashing: SHA3-512 / SHAKE256;
  - proof of work: RandomX.
- **No elliptic curves**: no ECDSA, ECDH, secp256k1, P-256, Ed25519, or RSA/DH
  primitives are used in the protocol's own code and formats (the guard script scans
  `chain/src`, `chain/tools`, `chain/tests`, `chain/fuzz`); Tor and I2P are external
  transports with their own cryptography.
- **Quantum margin**: breaking a key needs about 2^128 = 3.40×10^38 generic quantum
  operations — even with 10 billion quantum robots at ~7.8 iterations/s each, about
  10 billion times the age of the Universe (13.8 billion years); generic bound only
  (does not cover implementation bugs, side channels or key theft).

## Security notes

- This repository contains **no private keys and no passphrases**.
- Private keys are kept offline and are never stored in the repository. Only public
  keys, addresses, the public genesis allocation, and the signed genesis checkpoint are
  published here.
- Never commit secrets, private keys, passphrases, or personal credentials.
- `public/keys_public.json` and `public/authorities_public.json` contain public material
  only and are intended to be reproducible and publicly verifiable.

## Build and tests

Dependencies: CMake ≥ 3.20, C++20, OpenSSL 4.1.0 (ML-DSA, SLH-DSA, ML-KEM,
SHA3/SHAKE), liboqs 0.17.0 (HQC-5), and the bundled RandomX static library under
`chain/third_party/`.

```bash
cd chain
cmake -S . -B build -DCMAKE_PREFIX_PATH=/usr/local -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/nq_tests
```

Sanitizer build:

```bash
cd chain
cmake -S . -B build-asan -DCMAKE_PREFIX_PATH=/usr/local \
  -DCMAKE_CXX_FLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer"
cmake --build build-asan -j
./build-asan/nq_tests
```

Local checks (zero-ECC guard, Release and ASan/UBSan tests, optional fuzzing and CBMC):

```bash
cd chain
./tools/ci_local.sh
```

Specific verification helpers:

```bash
cd chain
./tools/check_guards.sh
./fuzz/run_local.sh 10          # 10 seconds per libFuzzer target
./formal/cbmc/run_cbmc.sh       # 28 CBMC bounded model-checking checks
```

## Local node

The node currently binds to loopback by default:

```bash
./build/nq_node serve --datadir <dir> --port <p> [--max-seconds <n>]
./build/nq_node connect --datadir <dir> --peer 127.0.0.1:<p> [--max-seconds <n>]
```

Optional SOCKS5 (Tor) and I2P SAM v3 connections:

```bash
./build/nq_node connect --datadir <dir> --peer <host.onion>:<p> \
  --socks5 127.0.0.1:9050 [--max-seconds <n>]
./build/nq_node connect --datadir <dir> --peer <destination.i2p> \
  --i2p-sam 127.0.0.1:7656 [--max-seconds <n>]
```

## Join the network

The 4 public initial nodes (BQT-01 to BQT-04) and one additional public full node
(Qhost-01, node only, no mining) are reachable as Tor v3 onion services on port 18444:

```
n2yxx6dftrtjkztff5zwgbzg3q6ej327qvfog55rofmmcibhrdrkziyd.onion:18444  # BQT-01
4on5wktmr6s7cv25sg6qxe35qk5thverd6sm7hle5ryiggg4t3ixxjid.onion:18444  # BQT-02
7hzbvja54ijgnwhk54fonfe2x3w65bpg23sz55pbd4xjwwxcilulq5id.onion:18444  # BQT-03
muj4pntjjjk7sulwz4xqh47z3esu5g36xvvuhxxztsnnhwpmrob5kfad.onion:18444  # BQT-04
6yqnmzi4cygorj65zf7pn4cohthr4y7maysort2r3tmnkl3j5ir2v7id.onion:18444  # Qhost-01 (node only)
```

To sync and mine (a local Tor SOCKS5 proxy on 127.0.0.1:9050 and a wallet address
from `nq_wallet` are required):

```bash
./build/nq_node serve --datadir <dir> --port 18444 \
  --peer n2yxx6dftrtjkztff5zwgbzg3q6ej327qvfog55rofmmcibhrdrkziyd.onion:18444 \
  --peer 4on5wktmr6s7cv25sg6qxe35qk5thverd6sm7hle5ryiggg4t3ixxjid.onion:18444 \
  --socks5 127.0.0.1:9050 --mine --address <bqt1...>
```

No account, no permission, no fee: the software is MIT and any node — human or
autonomous agent — can join, sync and mine. Block rewards are paid to the
`--address` you pass on the command line, under the same rules for everyone.

## Warning

This is experimental research software. Do not use it to store or transact real value
until the code has been independently audited. Mainnet v1 opens on 1 January 2027 at
00:00 UTC as an experimental, unaudited network. Nothing in this repository is financial
advice or a promise of return.

## License

MIT — see [LICENSE](LICENSE). Third-party components bundled in `chain/third_party/`
(e.g. RandomX) remain under their own licenses (see their respective `LICENSE` files).

## Donations

Bitcoin (BTC, native SegWit / Bech32):

```
bc1qw935v06jv7ng7ajh8lg26sm0pdxmuwnp453u0g
```
