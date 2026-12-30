#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "block.hpp"
#include "chainparams.hpp"
#include "finality.hpp"
#include "genesis.hpp"
#include "utxo.hpp"

namespace nq {

// Chain parameters used by ChainState. Defaults are the mainnet constants;
// shorter intervals are only meant for tests/regtest.
struct ChainStateParams {
    uint64_t difficulty_interval = kDifficultyAdjustmentInterval;  // 2016
    uint64_t checkpoint_interval = kCheckpointInterval;            // 100
    uint64_t max_reorg_depth = kMaxReorgDepth;                     // 6
    uint64_t max_future_drift_seconds = kMaxFutureBlockDrift;      // 7200
};

// 256-bit big-endian chainwork: work(bits) = floor(2^256 / (target + 1)).
Bytes block_work(uint32_t bits);
Bytes add_chainwork(const Bytes& a, const Bytes& b);

struct BlockIndexEntry {
    Block block;
    Bytes hash;       // block id: genesis.hash for block 0, SHA3-512 block hash otherwise
    uint64_t height = 0;
    Bytes chainwork;  // 32-byte big-endian cumulative work
    BlockUndo undo;   // journal to disconnect this block from its branch UTXO
    size_t serialized_size = 0;  // cached serialize_block(block).size() for relay bounds
};

// In-memory chain state anchored on the signed genesis checkpoint (Exode):
// block index (active chain + side branches), tip, cumulative work, UTXO set
// and known quorum-signed checkpoints.
class ChainState {
  public:
    ChainState() = default;

    // Verifies the genesis, the 7-key/5-quorum authority set and the signed
    // genesis checkpoint (height 0, genesis.hash) before building the state.
    static bool init(const GenesisBlock& genesis, const AuthoritySet& authorities,
                     const SignedCheckpoint& genesis_checkpoint, ChainState& out,
                     std::string* error = nullptr,
                     const ChainStateParams& params = ChainStateParams{});

    uint64_t height() const { return tip_height_; }
    const Bytes& tip_hash() const { return tip_hash_; }
    const Bytes& tip_chainwork() const { return tip_chainwork_; }
    const UtxoSet& utxo() const { return utxo_; }
    const std::map<Bytes, BlockIndexEntry>& index() const { return index_; }
    const std::vector<Bytes>& active_chain() const { return active_; }
    const SignedCheckpoint& last_checkpoint() const { return last_checkpoint_; }
    const std::map<uint64_t, SignedCheckpoint>& checkpoints() const { return checkpoints_; }
    const ChainStateParams& params() const { return params_; }
    const AuthoritySet& authorities() const { return authorities_; }

    bool has_block(const Bytes& hash) const;
    const BlockIndexEntry* get_block(const Bytes& hash) const;
    bool is_active(const Bytes& hash) const;
    bool active_hash(uint64_t height, Bytes& out) const;

    // Expected compact bits for the child of `parent_hash` (same as parent
    // inside an epoch, retarget at multiples of difficulty_interval).
    bool next_block_bits(const Bytes& parent_hash, uint32_t& out) const;
    bool median_time_past(const Bytes& block_hash, uint64_t& out) const;

    // Accepts a block against its parent: tip extension, side branch (stored
    // as candidate, active only if strictly more chainwork) or reorg (fork at
    // most max_reorg_depth below the tip). Validates parent link, expected
    // difficulty bits (retarget at difficulty_interval), structure, RandomX
    // PoW, checkpoints and UTXO rules.
    bool accept_block(const Block& block, std::string* error = nullptr);

    // Adds a quorum-signed checkpoint (height multiple of checkpoint_interval).
    // Rejected if it conflicts with the last finalized checkpoint or with the
    // active chain; future checkpoints are stored and enforced block by block.
    bool add_checkpoint(const SignedCheckpoint& checkpoint, std::string* error = nullptr);

    // Same, reporting whether the checkpoint was actually added, already known
    // (unchanged) or invalid/rejected, so callers can avoid redundant
    // verification, dirty flags and disk writes on replays.
    enum class CheckpointStatus { Added, Unchanged, InvalidSignature, Rejected };
    CheckpointStatus try_add_checkpoint(const SignedCheckpoint& checkpoint,
                                        std::string* error = nullptr);

  private:
    bool ancestor_timestamp(const Bytes& hash, uint64_t height, uint64_t target_height,
                            uint64_t& out) const;
    bool past_median_time(const Bytes& hash, uint64_t height, uint64_t& out) const;

    bool initialized_ = false;
    ChainStateParams params_;
    GenesisState genesis_;
    AuthoritySet authorities_;
    UtxoSet utxo_;
    std::map<Bytes, BlockIndexEntry> index_;
    std::vector<Bytes> active_;  // active_[height] = block hash (active_[0] = genesis id)
    Bytes tip_hash_;
    uint64_t tip_height_ = 0;
    Bytes tip_chainwork_;
    std::map<uint64_t, SignedCheckpoint> checkpoints_;
    SignedCheckpoint last_checkpoint_;
};

}  // namespace nq
