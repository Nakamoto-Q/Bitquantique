#pragma once

#include <cstdint>
#include <vector>

#include "pqc/bytes.hpp"

namespace nq {

// Finality checkpoints: every kCheckpointInterval blocks, a quorum of the
// authority set signs (height, block_hash). Nodes reject any chain that
// contradicts a finalized checkpoint, regardless of its cumulative work.
struct CheckpointSig {
    uint32_t signer_index = 0;
    Bytes signature;  // hybrid ML-DSA-87 || SLH-DSA-SHAKE-256s over checkpoint_message
};

struct SignedCheckpoint {
    uint64_t height = 0;
    Bytes block_hash;  // 64-byte SHA3-512 block hash
    std::vector<CheckpointSig> signatures;
};

struct AuthoritySet {
    std::vector<Bytes> public_keys;  // hybrid public keys (kHybridPublicKeySize each)
    size_t quorum = 0;
};

// SHA3-512("NQ-CHECKPOINT-v1" || height_be64 || block_hash)
Bytes checkpoint_message(uint64_t height, const Bytes& block_hash);

// Verifies quorum distinct signers with valid hybrid signatures.
bool verify_checkpoint(const AuthoritySet& authorities, const SignedCheckpoint& checkpoint);

// A reorg may fork at most kMaxReorgDepth blocks below the current tip.
// Extending the chain (fork_height >= tip_height) is always allowed.
bool reorg_allowed(uint64_t current_tip_height, uint64_t fork_height);

// Finality monotonicity: a new checkpoint must be higher than the last
// finalized one (idempotent same-height/same-hash is accepted; any conflict
// or rollback is rejected). `last_finalized` may be null for the first one.
bool checkpoint_transition_allowed(const SignedCheckpoint* last_finalized,
                                   const SignedCheckpoint& candidate);

}  // namespace nq
