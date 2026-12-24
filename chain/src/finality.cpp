#include "finality.hpp"

#include "chainparams.hpp"
#include "pqc/hash.hpp"
#include "pqc/sig.hpp"
#include "rules.hpp"

namespace nq {
namespace {

void append_u64_be(Bytes& out, uint64_t v) {
    for (int i = 7; i >= 0; --i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}

}  // namespace

Bytes checkpoint_message(uint64_t height, const Bytes& block_hash) {
    static const char kDomain[] = "NQ-CHECKPOINT-v1";
    Bytes buf;
    buf.reserve(sizeof(kDomain) - 1 + 8 + block_hash.size());
    buf.insert(buf.end(), kDomain, kDomain + sizeof(kDomain) - 1);
    append_u64_be(buf, height);
    buf.insert(buf.end(), block_hash.begin(), block_hash.end());
    return sha3_512(buf);
}

bool verify_checkpoint(const AuthoritySet& authorities, const SignedCheckpoint& checkpoint) {
    if (authorities.public_keys.empty()) return false;
    if (!authority_params_ok(authorities.public_keys.size(), authorities.quorum)) return false;
    if (checkpoint.block_hash.size() != 64) return false;
    if (checkpoint.signatures.size() > authorities.public_keys.size()) return false;

    std::vector<uint32_t> indices;
    indices.reserve(checkpoint.signatures.size());
    for (const auto& cs : checkpoint.signatures) indices.push_back(cs.signer_index);
    if (!signer_indices_unique(indices.data(), indices.size(), authorities.public_keys.size())) {
        return false;
    }

    const Bytes msg = checkpoint_message(checkpoint.height, checkpoint.block_hash);
    size_t valid = 0;
    for (const auto& cs : checkpoint.signatures) {
        if (hybrid_verify(authorities.public_keys[cs.signer_index], msg, cs.signature)) ++valid;
    }
    return quorum_reached(valid, authorities.quorum);
}

bool reorg_allowed(uint64_t current_tip_height, uint64_t fork_height) {
    return reorg_depth_ok(current_tip_height, fork_height, kMaxReorgDepth);
}

bool checkpoint_transition_allowed(const SignedCheckpoint* last_finalized,
                                   const SignedCheckpoint& candidate) {
    if (candidate.block_hash.size() != 64) return false;
    if (last_finalized == nullptr) return true;
    return checkpoint_order_ok(true, last_finalized->height, candidate.height,
                               candidate.block_hash == last_finalized->block_hash);
}

}  // namespace nq
