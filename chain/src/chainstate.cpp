#include "chainstate.hpp"

#include <openssl/bn.h>

#include <algorithm>
#include <stdexcept>
#include <ctime>
#include <exception>
#include <utility>

#include "monetary.hpp"
#include "pow.hpp"
#include "pqc/sig.hpp"
#include "rules.hpp"

namespace nq {
namespace {

void set_error(std::string* error, const std::string& msg) {
    if (error != nullptr) *error = msg;
}

int compare_be32(const Bytes& a, const Bytes& b) {
    for (size_t i = 0; i < 32; ++i) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

}  // namespace

Bytes block_work(uint32_t bits) {
    Bytes target;
    if (!bits_to_target(bits, target)) return Bytes(32, 0);
    BIGNUM* t = BN_bin2bn(target.data(), static_cast<int>(target.size()), nullptr);
    if (t == nullptr) return Bytes(32, 0);
    BN_add_word(t, 1);
    BIGNUM* num = BN_new();
    BIGNUM* q = BN_new();
    BN_CTX* ctx = BN_CTX_new();
    Bytes out(32, 0);
    if (num != nullptr && q != nullptr && ctx != nullptr) {
        BN_one(num);
        BN_lshift(num, num, 256);
        if (BN_div(q, nullptr, num, t, ctx) == 1) {
            if (BN_num_bytes(q) > 32) {
                std::fill(out.begin(), out.end(), 0xff);
            } else {
                BN_bn2binpad(q, out.data(), 32);
            }
        }
    }
    if (ctx != nullptr) BN_CTX_free(ctx);
    if (q != nullptr) BN_free(q);
    if (num != nullptr) BN_free(num);
    BN_free(t);
    return out;
}

Bytes add_chainwork(const Bytes& a, const Bytes& b) {
    if (a.size() != 32 || b.size() != 32) {
        throw std::invalid_argument("chainwork values must be 32 bytes");
    }
    Bytes out(32, 0);
    add_u256_be(a.data(), b.data(), out.data());
    return out;
}

bool ChainState::init(const GenesisBlock& genesis, const AuthoritySet& authorities,
                      const SignedCheckpoint& genesis_checkpoint, ChainState& out,
                      std::string* error, const ChainStateParams& params) {
    if (!verify_genesis(genesis)) {
        set_error(error, "invalid genesis");
        return false;
    }
    if (authorities.public_keys.size() != kCheckpointCommitteeSize ||
        authorities.quorum != kCheckpointQuorum) {
        set_error(error, "authority set must be 7 keys with quorum 5");
        return false;
    }
    for (const auto& pk : authorities.public_keys) {
        if (pk.size() != kHybridPublicKeySize) {
            set_error(error, "bad authority public key size");
            return false;
        }
    }
    if (params.difficulty_interval == 0 || params.checkpoint_interval == 0 ||
        params.max_reorg_depth == 0) {
        set_error(error, "invalid chain parameters");
        return false;
    }
    if (genesis_checkpoint.height != kGenesisHeight) {
        set_error(error, "genesis checkpoint must be at height 0");
        return false;
    }
    if (genesis_checkpoint.block_hash != genesis.hash) {
        set_error(error, "genesis checkpoint hash mismatch");
        return false;
    }
    if (!verify_checkpoint(authorities, genesis_checkpoint)) {
        set_error(error, "invalid genesis checkpoint signatures");
        return false;
    }

    ChainState st;
    st.params_ = params;
    try {
        st.genesis_ = make_genesis_state(genesis);
    } catch (const std::exception&) {
        set_error(error, "genesis state error");
        return false;
    }
    st.authorities_ = authorities;
    st.utxo_ = st.genesis_.utxo;
    st.active_.push_back(st.genesis_.block_id);
    st.tip_hash_ = st.genesis_.block_id;
    st.tip_height_ = kGenesisHeight;
    st.tip_chainwork_.assign(32, 0);

    BlockIndexEntry ge;
    ge.block = st.genesis_.block;
    ge.hash = st.genesis_.block_id;
    ge.height = kGenesisHeight;
    ge.chainwork = st.tip_chainwork_;
    ge.serialized_size = serialize_block(ge.block).size();
    st.index_.emplace(ge.hash, std::move(ge));

    st.checkpoints_[kGenesisHeight] = genesis_checkpoint;
    st.last_checkpoint_ = genesis_checkpoint;
    st.initialized_ = true;
    out = std::move(st);
    return true;
}

bool ChainState::has_block(const Bytes& hash) const {
    return index_.find(hash) != index_.end();
}

const BlockIndexEntry* ChainState::get_block(const Bytes& hash) const {
    auto it = index_.find(hash);
    return it == index_.end() ? nullptr : &it->second;
}

bool ChainState::is_active(const Bytes& hash) const {
    auto it = index_.find(hash);
    if (it == index_.end()) return false;
    const BlockIndexEntry& e = it->second;
    return e.height < active_.size() && active_[e.height] == hash;
}

bool ChainState::active_hash(uint64_t height, Bytes& out) const {
    if (height >= active_.size()) return false;
    out = active_[height];
    return true;
}

bool ChainState::ancestor_timestamp(const Bytes& hash, uint64_t height,
                                    uint64_t target_height, uint64_t& out) const {
    if (target_height > height) return false;
    const Bytes* cur_hash = &hash;
    uint64_t cur_height = height;
    while (cur_height > target_height) {
        auto it = index_.find(*cur_hash);
        if (it == index_.end()) return false;
        cur_hash = &it->second.block.header.prev_hash;
        --cur_height;
    }
    auto it = index_.find(*cur_hash);
    if (it == index_.end()) return false;
    if (it->second.height != target_height) return false;
    out = it->second.block.header.timestamp;
    return true;
}

bool ChainState::median_time_past(const Bytes& block_hash, uint64_t& out) const {
    auto it = index_.find(block_hash);
    if (it == index_.end()) return false;
    return past_median_time(it->second.hash, it->second.height, out);
}

bool ChainState::past_median_time(const Bytes& hash, uint64_t height, uint64_t& out) const {
    std::vector<uint64_t> times;
    const Bytes* cur = &hash;
    uint64_t cur_h = height;
    while (times.size() < kMedianTimePastWindow) {
        auto it = index_.find(*cur);
        if (it == index_.end()) return false;
        if (it->second.height != cur_h) return false;
        times.push_back(it->second.block.header.timestamp);
        if (cur_h == 0) break;
        cur = &it->second.block.header.prev_hash;
        --cur_h;
    }
    if (times.empty()) return false;
    std::sort(times.begin(), times.end());
    out = times[times.size() / 2];
    return true;
}

bool ChainState::next_block_bits(const Bytes& parent_hash, uint32_t& out) const {
    if (!initialized_) return false;
    auto it = index_.find(parent_hash);
    if (it == index_.end()) return false;
    const BlockIndexEntry& parent = it->second;
    const uint64_t expected_height = parent.height + 1;
    if (expected_height % params_.difficulty_interval == 0) {
        const uint64_t first_height = expected_height - params_.difficulty_interval;
        uint64_t first_ts = 0;
        if (!ancestor_timestamp(parent.hash, parent.height, first_height, first_ts)) return false;
        out = calculate_next_bits(parent.block.header.bits, first_ts,
                                  parent.block.header.timestamp);
    } else {
        out = parent.block.header.bits;
    }
    return true;
}

bool ChainState::accept_block(const Block& block, std::string* error) {
    if (!initialized_) {
        set_error(error, "chain state not initialized");
        return false;
    }
    const BlockHeader& h = block.header;
    if (h.prev_hash.size() != 64 || h.merkle_root.size() != 64) {
        set_error(error, "bad block header hash size");
        return false;
    }
    if (h.height == kGenesisHeight) {
        set_error(error, "genesis block cannot be accepted as a new block");
        return false;
    }
    Bytes hash;
    try {
        hash = block_hash(h);
    } catch (const std::exception&) {
        set_error(error, "bad block header");
        return false;
    }
    if (index_.find(hash) != index_.end()) {
        set_error(error, "duplicate block");
        return false;
    }
    auto parent_it = index_.find(h.prev_hash);
    if (parent_it == index_.end()) {
        set_error(error, "unknown parent");
        return false;
    }
    const BlockIndexEntry& parent = parent_it->second;
    const uint64_t expected_height = parent.height + 1;
    if (h.height != expected_height) {
        set_error(error, "bad block height");
        return false;
    }

    // Timestamp rules: strictly after median-time-past (protects retarget from
    // time-warp) and bounded future drift relative to local wall clock.
    const uint64_t now = static_cast<uint64_t>(std::time(nullptr));
    if (h.timestamp > now + params_.max_future_drift_seconds) {
        set_error(error, "block timestamp too far in future");
        return false;
    }
    uint64_t mtp = 0;
    if (!past_median_time(parent.hash, parent.height, mtp)) {
        set_error(error, "missing ancestor timestamp");
        return false;
    }
    if (h.timestamp <= mtp) {
        set_error(error, "timestamp not greater than median time past");
        return false;
    }

    // Expected difficulty bits: same as parent inside an epoch, retarget at
    // multiples of difficulty_interval from the first/last timestamps.
    uint32_t expected_bits = parent.block.header.bits;
    if (expected_height % params_.difficulty_interval == 0) {
        const uint64_t first_height = expected_height - params_.difficulty_interval;
        uint64_t first_ts = 0;
        if (!ancestor_timestamp(parent.hash, parent.height, first_height, first_ts)) {
            set_error(error, "missing epoch start block");
            return false;
        }
        expected_bits = calculate_next_bits(parent.block.header.bits, first_ts,
                                            parent.block.header.timestamp);
    }
    if (h.bits != expected_bits) {
        set_error(error, "bad block bits");
        return false;
    }
    if (!validate_block_structure(block, expected_height, parent.hash, error)) return false;

    // Branch from the fork point (common ancestor on the active chain) to this block.
    struct BranchItem {
        Bytes hash;
        const Block* block = nullptr;
    };
    std::vector<BranchItem> branch;
    uint64_t fork_height = 0;
    if (is_active(parent.hash)) {
        fork_height = parent.height;
        branch.push_back({hash, &block});
    } else {
        std::vector<const BlockIndexEntry*> rev;
        const BlockIndexEntry* e = &parent;
        while (!is_active(e->hash)) {
            rev.push_back(e);
            auto pit = index_.find(e->block.header.prev_hash);
            if (pit == index_.end()) {
                set_error(error, "broken parent chain");
                return false;
            }
            e = &pit->second;
        }
        fork_height = e->height;
        for (size_t i = rev.size(); i > 0; --i) {
            const BlockIndexEntry* entry = rev[i - 1];
            branch.push_back({entry->hash, &entry->block});
        }
        branch.push_back({hash, &block});
    }

    if (fork_height < tip_height_ &&
        (tip_height_ - fork_height) > params_.max_reorg_depth) {
        set_error(error, "reorg deeper than limit");
        return false;
    }

    // A known checkpoint at any height of the branch must match the branch block.
    for (const auto& item : branch) {
        auto cp = checkpoints_.find(item.block->header.height);
        if (cp != checkpoints_.end() && cp->second.block_hash != item.hash) {
            set_error(error, "block contradicts checkpoint");
            return false;
        }
    }

    const Bytes cw = add_chainwork(parent.chainwork, block_work(h.bits));
    const bool switch_chain =
        (fork_height == tip_height_) || compare_be32(cw, tip_chainwork_) > 0;

    // Finality: a switch (especially a reorg to a shorter branch with more
    // chainwork) must never drop a known checkpoint of height <= max(old tip,
    // new tip). Side candidates below a checkpoint may be stored, but they can
    // never become active without containing that checkpoint.
    if (switch_chain) {
        const uint64_t required_height = std::max(tip_height_, expected_height);
        for (const auto& [cp_height, cp] : checkpoints_) {
            if (cp_height > required_height) continue;
            if (cp_height > expected_height) {
                set_error(error, "block contradicts checkpoint");
                return false;
            }
            if (cp_height <= fork_height) {
                Bytes active_at;
                if (!active_hash(cp_height, active_at) || active_at != cp.block_hash) {
                    set_error(error, "block contradicts checkpoint");
                    return false;
                }
            } else {
                bool found = false;
                for (const auto& item : branch) {
                    if (item.block->header.height == cp_height) {
                        found = true;
                        if (item.hash != cp.block_hash) {
                            set_error(error, "block contradicts checkpoint");
                            return false;
                        }
                        break;
                    }
                }
                if (!found) {
                    set_error(error, "block contradicts checkpoint");
                    return false;
                }
            }
        }
    }

    // UTXO context: rollback the active chain to the fork, then replay the branch.
    UtxoSet work = utxo_;
    std::string err;
    for (uint64_t hh = tip_height_; hh > fork_height; --hh) {
        auto ait = index_.find(active_[hh]);
        if (ait == index_.end() || !disconnect_block(work, ait->second.undo)) {
            set_error(error, "utxo rollback failed");
            return false;
        }
    }
    std::vector<BlockUndo> undos;
    undos.reserve(branch.size());
    for (const auto& item : branch) {
        BlockUndo u;
        if (!connect_block_with_undo(*item.block, work, u, &err)) {
            set_error(error, err);
            return false;
        }
        undos.push_back(std::move(u));
    }

    BlockIndexEntry entry;
    entry.block = block;
    entry.hash = hash;
    entry.height = expected_height;
    entry.chainwork = cw;
    entry.undo = std::move(undos.back());
    entry.serialized_size = serialize_block(block).size();
    index_.emplace(hash, std::move(entry));

    if (switch_chain) {
        utxo_ = std::move(work);
        active_.resize(static_cast<size_t>(fork_height + 1));
        for (const auto& item : branch) active_.push_back(item.hash);
        tip_hash_ = hash;
        tip_height_ = expected_height;
        tip_chainwork_ = cw;
    }
    return true;
}

bool ChainState::add_checkpoint(const SignedCheckpoint& checkpoint, std::string* error) {
    const CheckpointStatus status = try_add_checkpoint(checkpoint, error);
    return status == CheckpointStatus::Added || status == CheckpointStatus::Unchanged;
}

ChainState::CheckpointStatus ChainState::try_add_checkpoint(const SignedCheckpoint& checkpoint,
                                                            std::string* error) {
    if (!initialized_) {
        set_error(error, "chain state not initialized");
        return CheckpointStatus::Rejected;
    }
    if (checkpoint.height % params_.checkpoint_interval != 0) {
        set_error(error, "checkpoint height must be a multiple of the checkpoint interval");
        return CheckpointStatus::Rejected;
    }
    auto existing = checkpoints_.find(checkpoint.height);
    if (existing != checkpoints_.end() &&
        existing->second.block_hash == checkpoint.block_hash) {
        const SignedCheckpoint& known = existing->second;
        bool identical = known.signatures.size() == checkpoint.signatures.size();
        if (identical) {
            for (size_t i = 0; i < known.signatures.size(); ++i) {
                const CheckpointSig& a = known.signatures[i];
                const CheckpointSig& b = checkpoint.signatures[i];
                if (a.signer_index != b.signer_index || a.signature != b.signature) {
                    identical = false;
                    break;
                }
            }
        }
        if (identical) return CheckpointStatus::Unchanged;
        // Same height/hash but different signature bytes: only reject tampered
        // signatures; a valid alternative signature set is still unchanged.
        if (!verify_checkpoint(authorities_, checkpoint)) {
            set_error(error, "invalid checkpoint signatures");
            return CheckpointStatus::InvalidSignature;
        }
        return CheckpointStatus::Unchanged;
    }
    if (!checkpoint_transition_allowed(&last_checkpoint_, checkpoint)) {
        set_error(error, "checkpoint conflicts with last finalized");
        return CheckpointStatus::Rejected;
    }
    if (!verify_checkpoint(authorities_, checkpoint)) {
        set_error(error, "invalid checkpoint signatures");
        return CheckpointStatus::InvalidSignature;
    }
    if (checkpoint.height <= tip_height_) {
        Bytes active_at;
        if (!active_hash(checkpoint.height, active_at) ||
            active_at != checkpoint.block_hash) {
            set_error(error, "checkpoint contradicts active chain");
            return CheckpointStatus::Rejected;
        }
    }
    checkpoints_[checkpoint.height] = checkpoint;
    last_checkpoint_ = checkpoint;
    return CheckpointStatus::Added;
}

}  // namespace nq
