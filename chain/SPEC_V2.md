# NAKAMOTO-Q — Specification v2 (draft): hybrid PoW + PoS finality with slashing

> **Status: DESIGN DRAFT — NOT IMPLEMENTED, NOT ACTIVATED.**
> This document specifies the intended v2 consensus upgrade. No v2 consensus code exists
> in v1.0. Implementation starts only after review, with a testnet rehearsal and an
> external audit before any activation. Parameters marked *(proposed)* are candidates
> to be confirmed; they are not commitments.
>
> Root: `chain/ (in the repository)`. Supersedes nothing in `SPEC.md`: v2 extends v1.

---

## 1. Goal

Replace the v1 **5-of-7 signed-checkpoint federation** by an **economic finality
gadget**:

- **PoW (RandomX)** keeps producing blocks and provides Sybil resistance / liveness.
- **PoS** validators bond BQT and sign epoch checkpoints. A checkpoint is **final**
  once validators holding **at least two-thirds of the active stake** have signed it.
- **Slashing**: a validator proven to have signed two conflicting checkpoints for the
  same height loses its bond (burned). Attacking finality must cost more than it can
  gain.

What changes for users: finality no longer depends on 7 authority keys. A 51%
hashrate attacker can still censor or reorg the unfinalized tail (≤ 6 blocks), but
cannot finalize a conflicting checkpoint without controlling two-thirds of the stake,
and equivocation burns that stake.

Non-goals of v2: confidentiality (v3 research: hidden amounts / zk-STARK), block
production by PoS, validator rewards redesign, changes to cryptography, supply,
premine or genesis.

---

## 2. Cryptography (unchanged)

v2 introduces **no new cryptographic primitive** and **no elliptic curve**:

- Validator identity and votes use the v1 hybrid signature:
  **ML-DSA-87 + SLH-DSA-SHAKE-256s**, both components verified (never OR).
- Hashing/domain separation: **SHA3-512**.
- No VRF, no BLS, no pairing, no aggregate signature. PQ signatures are large
  (~34,419 B each); v2 budgets for that explicitly (see §8).

Reuse rule: all vote/evidence parsing and verification goes through the existing
strict decoders and `hybrid_verify` path; no parallel crypto stack.

---

## 3. Threat model and guarantees (honest)

Assumptions: less than two-thirds of active stake is controlled by an equivocating
adversary; hybrid signatures and SHA3-512 are unforgeable; ≥ 1 honest node keeps the
finalized certificate history.

| Adversary | v1 (5-of-7) | v2 (2/3 stake + slashing) |
|---|---|---|
| 3 of 7 authority keys stolen | Finality falls | Irrelevant (committee removed) |
| 51% hashrate, < 2/3 stake | Censor, reorg ≤ 6; cannot pass checkpoints | Censor, reorg ≤ 6 of unfinalized tail; **cannot finalize** a conflicting checkpoint |
| ≥ 2/3 stake, equivocates | — | Can sign a conflicting certificate, but proven double-sign **burns the bond** of every equivocating validator; evidence is public and verifiable |
| ≥ 2/3 stake acquired honestly | — | Can finalize what it signs; security is then economic (cost of acquiring 2/3 of supply, stake concentration, liquidity) — not absolute |
| Long-range / history rewrite | Cannot contradict a known checkpoint | Nodes reject any chain contradicting a known finalized certificate; fast-sync clients rely on **weak subjectivity** (trusted recent finalized checkpoint), documented as a limitation |
| Liveness failure (offline validators) | 5/7 offline stalls checkpoints | Chain keeps producing blocks by PoW; finality pauses until ≥ 2/3 stake votes again. No inactivity slashing in v2.0 (deliberate: no penalty for downtime) |

Limits stated explicitly: PoS security is economic, not a formal proof; stake
concentration and exchange custody are real risks; long-range attacks are handled by
bonding/unbonding delays plus weak subjectivity, not eliminated; finality
certificates are one-time per 100 blocks and not a replacement for full validation.

---

## 4. Staking on the UTXO model (soft-fork compatible)

v2 keeps the UTXO model and does not reset the chain: genesis hash, premine, supply
and existing outputs are unchanged.

- **Bond output** *(v2 tx version, soft-fork rule)*: an output committing
  `validator_id = SHA3-512("NQ-VALIDATOR-v2" ‖ hybrid_pk)` and value ≥ `MIN_STAKE`.
  In v1 terms the commit is a 64-byte address, so v1 nodes see an ordinary output;
  v2 nodes additionally enforce the bond rules below. Activation (§7) guarantees a
  supermajority of hashrate enforces v2 before bonds become effective.
- **Registration**: the bond becomes an active validator at the next epoch boundary
  after the block that created it is buried by `BOND_DELAY` blocks (proposed: 6).
- **Voting power** = bond value (optionally capped per validator, see §10).
- **Unbonding**: spending a bond requires an unbond request; the output stays
  slashable during `UNBONDING_DELAY` blocks (proposed: 2,016 ≈ 2 weeks at 10 min
  blocks). Withdrawal is allowed only after the delay and only if no pending slash
  applies. During unbonding the validator has no voting power.
- **Slash burn**: slashed value is permanently removed from the UTXO set (provably
  unspendable); total supply decreases by the burned amount, the `MAX_MONEY` bound
  and conservation invariants (`sum_in = sum_out + fee`) are preserved. A validator
  can be slashed at most once per proven offense (no double burn of the same bond).
- **Validator rewards**: none in v2.0 by default. If added later, rewards can only
  redistribute the existing subsidy/fees (total issuance 21,999,999.9769 BQT and
  monetary invariants must stay identical and pass CBMC).

---

## 5. Epochs, votes, certificates

- **Epoch = 100 blocks**, aligned with the v1 checkpoint interval. A checkpoint for
  height `h` (multiple of 100) is a finalized block hash at `h`.
- **Active set** for an epoch: the top `MAX_VALIDATORS` bonded validators (proposed:
  128) by stake descending, tie-break by `validator_id` ascending, snapshot at the
  first block of the epoch (deterministic, no randomness beacon needed; no leader
  selection because every active validator may vote).
  Rationale for the cap: each vote carries a ~34.4 KB hybrid signature and the chain
  has no signature aggregation; bounding the set bounds certificate size.
- **Vote**: `CheckpointVote { height, block_hash, validator_pk, signature }` where
  `signature = hybrid_sign(SHA3-512("NQ-VOTE-v2" ‖ genesis_hash ‖ height_be64 ‖ block_hash))`.
  `genesis_hash` binds the vote to this chain (no cross-chain replay). Both hybrid
  components are verified. An invalid vote is ignored and penalized at the P2P layer
  (ban), never stored.
- **Certificate**: a set of votes for the same `(height, block_hash)`, deduplicated by
  `validator_id`, each validator in the active set at `height`, weight = bond value.
  Certificate is valid iff
  `3 × quorum_stake ≥ 2 × active_stake` (at least two-thirds) and `active_stake > 0`.
  Arithmetic is overflow-checked (`rules.cpp` helpers, CBMC-proven).
- **Finality rule**: once a valid certificate for `(h, hash)` is known and `hash` is
  on the active chain, height `h` is final. Any block extending a chain that does not
  contain `(h, hash)` is rejected, regardless of chainwork.
- **P2P** *(proposed message types, strict bounded codecs)*: `CheckpointVote` (13),
  `CheckpointCertificate` (14), `SlashEvidence` (15). Size bounds: vote ≤ 40 KB,
  certificate ≤ `MAX_VALIDATORS × 40 KB` (+ framing), evidence ≤ 80 KB; codes are
  rejected on header size before allocation. Votes are rate-limited per peer;
  invalid signatures are a ban offense.
- **Certificates in blocks**: every epoch boundary block carries the certificate for
  the previous boundary? No — a certificate for height `h` is included in the first
  block after `h` that has it (bounded storage), and is also gossiped. Block
  validation accepts at most one certificate per height and enforces the size and
  sigop budget. Mempool is not used for votes.

---

## 6. Slashing

- **Offense (v2.0)**: equivocation — two valid votes by the same validator for the
  same `(genesis_hash, height)` with **different** `block_hash`. (Surround-vote
  slashing and inactivity leaks are deferred to v2.1.)
- **Evidence**: both votes (they contain the validator pk and hybrid signature).
  Anyone can submit `SlashEvidence` as a v2 tx/block payload. Verification:
  signatures valid (both components), same validator_id, same height, different
  hashes, bond active and still slashable (not withdrawn, not already slashed).
- **Penalty** *(proposed)*: `SLASH_BPS = 10,000` (100% of the bond burned) and the
  validator is ejected. A reporter reward is optional and only paid out of the burned
  bond (proposed 1%, to confirm); it never creates new supply.
- **No frame**: a vote binds genesis hash, height, block hash and the validator pk;
  signatures are unforgeable. Replaying old evidence against a new bond is prevented
  by binding the evidence to the bond outpoint/epoch and by the unbonding window.
- **Fork interaction**: evidence is valid on any branch containing the bond; nodes
  propagate it. A branch that fails to burn a proven equivocation is invalid once
  the evidence is known (deterministic rule from the evidence's inclusion height).

---

## 7. Fork choice, finality and activation

- **Fork choice (v2)**: among candidates that do not contradict a known finalized
  certificate, the greatest chainwork wins, as in v1 (reorg ≤ 6 below the tip).
  Finality overrides chainwork: a longer chain contradicting a finalized checkpoint
  is rejected.
- **Hybrid roles**: PoW = block production + Sybil resistance; PoS = finality +
  economic security. Neither replaces the other in v2.
- **Activation (soft fork)** *(proposed)*: block `version` signaling in a 2,016-block
  window; lock-in at ≥ 90% of blocks signaling v2; activation at the next epoch
  boundary. Before activation, v1 5/7 checkpoints remain the only finality. From
  activation, 5/7 checkpoints are historical and no longer finalize; only v2
  certificates do. No chain reset, no re-genesis, no re-signature of genesis.
- **Activation height**: to be set only after code completion, testnet rehearsal,
  fuzzing and external audit; not set in this draft.
- **Sync**: full nodes validate from genesis; certificates are verified from the
  activation height onward; a node may bootstrap from a recent finalized checkpoint
  (weak subjectivity) only under an explicit user-supplied trust anchor.

---

## 8. Size and resource budget

PQ signatures are large; v2 bounds the cost instead of hiding it:

| Item | Size |
|---|---|
| One hybrid signature | 34,419 B (+ 2,656 B pk per vote) |
| Vote | ~37.1 KB |
| Certificate (128 validators) | ~4.4 MB (worst case, one per 100 blocks) |
| Slash evidence | ~74 KB |
| Verification budget | ≤ `MAX_VALIDATORS` hybrid verifications per checkpoint, counted in the block sigop budget |
| P2P limits | bounded codecs, per-peer rate limits, ban on invalid signature |

Certificate inclusion is rare (every 100 blocks), fits in the 32 MiB block, and is
paid for by the block size and sigop budgets. The validator cap is a direct
consequence of the absence of PQ signature aggregation and is listed as a tuning
parameter.

---

## 9. Verification and rollout plan (no code before Phase 0 review)

1. **Phase 0 (this draft)**: spec review, parameter decisions, threat-model review.
2. **Phase 1**: pure rules helpers (`stake_sum`, `quorum_ok`, `slashing_amount`,
   `unbond_ok`, overflow-safe) + CBMC proofs (quorum arithmetic, no overflow, burn
   conservation, no double slash, monotonic checkpoints).
3. **Phase 2**: bond/unbond outputs, validator registry, evidence tx, replay/undo.
4. **Phase 3**: vote/certificate codecs, P2P messages 13–15, rate limits, bans.
5. **Phase 4**: chainstate fork choice with finality override, activation signaling.
6. **Phase 5**: storage version bump, CLI (`stake`, `unbond`, `vote`, `status`),
   observability; wallet bond support.
7. **Phase 6**: regtest/testnet rehearsal (equivocation → slash; offline validators →
   liveness pause; 51% reorg of unfinalized tail; conflicting cert rejection),
   fuzzing of vote/cert/evidence decoders, ASan/UBSan, cppcheck, full external audit.
8. **Activation**: only after audit + explicit GO; height published in advance.

v1 builds and v1 chain remain valid; v2 is an opt-in soft fork. No v2 code is
committed until Phase 0 is approved.

---

## 10. Parameters and open decisions

| Parameter | Proposed | Status |
|---|---|---|
| Epoch / checkpoint interval | 100 blocks | fixed (matches v1) |
| Quorum | ≥ 2/3 of active stake | fixed |
| `MIN_STAKE` | 10,000 BQT | to confirm |
| `MAX_VALIDATORS` | 128 | to confirm (size trade-off) |
| Per-validator stake cap | none (cap voting power?) | to decide (concentration) |
| `BOND_DELAY` | 6 blocks | to confirm |
| `UNBONDING_DELAY` | 2,016 blocks | to confirm |
| `SLASH_BPS` | 10,000 (100% burn) | to confirm |
| Reporter reward | 1% of burned bond, 0% default | to decide |
| Validator rewards | none in v2.0 | to decide |
| Inactivity leak | none in v2.0 (v2.1) | deferred |
| Activation threshold | 90% of 2,016-block window | to confirm |
| Activation height | not set | after audit |
| Weak subjectivity | explicit user-supplied anchor | to document |

---

## 11. Off-consensus guardrail: mining economics agent

v2 keeps consensus purely deterministic. The second guardrail — deciding **when** to
mine from the BQT price — is deliberately **outside consensus**:

- It is a local operator policy, not a consensus rule: an external price is
  manipulable and must never influence block validity.
- Implementation: `tools/mining_guard/` (Python 3 standard library only). Modes:
  `simulation` (deterministic walk), `manual` (price file edited by hand), `feed`
  (configurable JSON URL with allowlist, no redirects, bounded response).
- Behavior: `mining_allowed` iff price ≥ `max(min_price, cost_per_bqt × (1 + margin))`,
  hysteresis to resume, cooldown on resume only (pause is immediate), **fail-closed**
  on missing/stale/bad price, kill-switch file, atomic decision file, JSONL logs with
  no secrets and no raw URL query. It never holds keys, never signs, never spends.
- No BQT market exists before a public network: `manual` and `simulation` are the
  only usable modes today; `feed` is prepared for later.
- A companion node/CLI wrapper may read the decision file to start/stop `nq_node
  mine`; it is operator tooling, not part of the node binary.

See `tools/mining_guard/README.md`.
