# NAKAMOTO-Q

Post-quantum Nakamoto suite, hybrid across multiple families (lattices + hashing + codes).
Full spec: [`SPEC.md`](SPEC.md).

- **BitQuantique** chain, unit **BQT** (NAKAMOTO-Q project).
- Block 0 = **Exode** (premine 1,000,000 BQT over 4 public wallets × 250,000 BQT; disclosed purposes: protocol development, security/audits, ecosystem, long-term founder reserve; keys offline). Launch is open from the first block; early author mining is disclosed (addresses/totals published).
- Signatures: **ML-DSA-87 AND SLH-DSA-SHAKE-256s** (both verified).
- KEM: **ML-KEM-1024 AND HQC-5** (secrets combined by SHA3-512; implemented and tested for future v2 addresses, not used in v1 consensus).
- Hashing: **SHA3-512 / SHAKE256**.
- Proof: `passed=1714 failed=0` (1,714 checks in Release and under ASan/UBSan).

## Current status

| Module | File | Status |
|---|---|---|
| SHA3-512 / SHAKE256 hashing | `src/pqc/hash.*` | ✅ tested (NIST vectors) |
| Hybrid signature | `src/pqc/sig.*` | ✅ tested (pk size 2,656 B, sig 34,419 B) |
| Hybrid KEM | `src/pqc/kem.*` | ✅ tested (ct 15,989 B, ss 32 B) |
| SHA3-512 address | `src/pqc/address.*` | ✅ tested (64 B) |
| Money / issuance | `src/monetary.*` | ✅ tested (total 21,999,999.9769) |
| Chain parameters | `src/chainparams.hpp` | ✅ block 0 = Exode |
| Finality / anti-51% | `src/finality.*` | ✅ checkpoints 5/7, reorg ≤ 6, monotonicity |
| Genesis + 4×250,000 premine | `src/genesis.*`, `tools/mint_genesis.cpp` | ✅ validated + `make_genesis_state` (Exode block, 4 coinbase UTXOs) |
| Transactions + txid/wtxid/sighash | `src/tx.*` | ✅ tested (witness excluded from txid, P2QPKH) |
| SHA3-512 Merkle | `src/merkle.*` | ✅ tested (domain-separated leaves/nodes) |
| Blocks + structure validation | `src/block.*` | ✅ tested (merkle, coinbase, duplicates, 32 MB) |
| UTXO + `connect_block` | `src/utxo.*` | ✅ tested (maturity 100, fees, double-spend, atomicity, undo/disconnect) |
| RandomX PoW + difficulty | `src/pow.*` | ✅ tested (deterministic 32 B hash, compact target, retarget ×4/÷4, pow limit) |
| Chain state | `src/chainstate.*` | ✅ tested (index, tip, chainwork, genesis → block 1 link, retarget, reorg ≤ 6, checkpoints 5/7, conservation) |
| Mempool & fees | `src/mempool.*` | ✅ tested (dust 546, min fee, double-spend, parent/child dependencies, fee-rate selection, eviction, remove_for_block) |
| Wallet & addresses | `src/wallet.*`, `src/address_codec.*`, `tools/nq_wallet.cpp` | ✅ tested (Bech32m `bqt1…` + hex, `.key.enc` decryption in C++, coin selection, fees, hybrid signature, self-check) |
| Authority tool (checkpoints) | `src/authority.*`, `tools/nq_authority.cpp` | ✅ tested (`.key.enc` decryption, checkpoint signature, 5/7 assembly, JSON identical to genesis) |
| Local P2P network (regtest) | `src/p2p.*` | ✅ tested (Version/VerAck, Inv/GetData, Tx/Block, Checkpoint gossip, Ping/Pong, invalid-peer ban, anti-DoS limits, strict tx/block deserialization) |
| Local TCP transport (BQT1) | `src/transport.*`, `nq_node serve/connect` | ✅ tested (bounded incremental framing, loopback sockets, 3 real nodes, timeouts, rate limiting, queue bounds) |
| Timestamping / anti-DoS / coinbase | `src/chainstate.*`, `src/block.*`, `src/mempool.*` | ✅ tested (11-block median-time-past, 2 h future drift, `sequence=height`, sigops 2,048/block + 4,096/mempool) |
| Persistence + node CLI | `src/storage.*`, `tools/nq_node.cpp` | ✅ tested (atomic state.dat, validated replay, init/mine/balance/utxos/submit-tx/checkpoint) |
| Wallet `create` | `tools/nq_wallet.cpp` | ✅ tested (generation + encryption + reload) |
| Tor / I2P + initial sync | `src/p2p.*`, `src/transport.*`, `nq_node connect --socks5 --i2p-sam` | ✅ initial sync (GetBlocks/GetHeaders/Headers, bounded batches, auto on handshake, real TCP); ✅ SOCKS5 client (Tor, `.onion`); ✅ I2P SAM v3 client (transient session + STREAM CONNECT, mock bridge tests) |
| Fuzzing / static analysis | `fuzz/`, `tools/check_guards.sh` | ✅ 6 libFuzzer targets + cppcheck/clang-tidy (24 h campaign: 14,586,873,440 execs; 72 h campaign: 46,754,432,987 execs; total 61,341,306,427 execs, 0 crash, 0 artifact, 0 OOM) |
| CBMC bounded model checking | `formal/cbmc/` | ✅ 28 unwind-bounded symbolic `VERIFICATION SUCCESSFUL` properties: `monetary.cpp` (6: money range, subsidies, outputs, conservation) + `rules.cpp` (22: UTXO/fees, finality/quorum, mempool, compact target/retarget/chainwork) |

**v2 (design draft, not implemented, not activated):** hybrid PoW + PoS finality with
slashing (≥ 2/3 of active stake) replacing the 5/7 committee — see
[`SPEC_V2.md`](SPEC_V2.md). The off-consensus mining-economics guardrail lives in
`tools/mining_guard/` (repository root).

## Dependencies

- OpenSSL **4.1.0** (ML-DSA, SLH-DSA, ML-KEM, SHA3/SHAKE) — install via your package manager or build from source
- liboqs **0.17.0** (HQC-5) — install via your package manager or build from source
- RandomX (source in `third_party/RandomX`, static library `third_party/lib/librandomx.a`)
- CMake ≥ 3.20, C++20

## Build & tests

```bash
cmake -S . -B build -DCMAKE_PREFIX_PATH=/usr/local -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/nq_tests
```

Sanitizers:

```bash
cmake -S . -B build-asan -DCMAKE_PREFIX_PATH=/usr/local \
  -DCMAKE_CXX_FLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer"
cmake --build build-asan -j
./build-asan/nq_tests
```

libFuzzer fuzzing (clang with fuzzer runtime, disposable `build-fuzz/`):

```bash
./fuzz/run_local.sh 10   # 10 s per target (fuzz_p2p, fuzz_tx, fuzz_block, fuzz_sig)
```

CBMC bounded model checking (6.11.0, `goto-cc` + `cbmc --bounds-check --pointer-check --memory-leak-check --signed-overflow-check --unsigned-overflow-check --div-by-zero-check --conversion-check`):

```bash
./formal/cbmc/run_cbmc.sh   # 28 bounded checks on the real src/monetary.cpp + src/rules.cpp
```

Static analysis + zero-ECC guard:

```bash
./tools/check_guards.sh
cppcheck --project=build/compile_commands.json --enable=warning,performance,portability \
  --suppress=missingIncludeSystem --std=c++20 -j 4
```

Local CI (zero-ECC guard + Release + ASan/UBSan + CBMC if installed, + optional fuzzing):

```bash
./tools/ci_local.sh
NQ_CI_FUZZ_SECONDS=60 ./tools/ci_local.sh
```

Local node (BQT1 TCP transport, loopback bind only for now):

```bash
./build/nq_node serve --datadir <dir> --port <p> [--max-seconds <n>]
./build/nq_node connect --datadir <dir> --peer 127.0.0.1:<p> [--max-seconds <n>]
# Through a SOCKS5 (Tor) proxy: the host name (e.g. .onion) is resolved by the proxy
./build/nq_node connect --datadir <dir> --peer <host.onion>:<p> \
  --socks5 127.0.0.1:9050 [--max-seconds <n>]
# Through the local I2P SAM v3 gateway (b32/base64 destination, no port)
./build/nq_node connect --datadir <dir> --peer <destination.i2p> \
  --i2p-sam 127.0.0.1:7656 [--max-seconds <n>]
```

Initial synchronization starts automatically after the handshake
(`GetHeaders` with locator, batches of at most 2,000 headers, bounded block downloads
with 16 in flight, continuation with the next batch).
