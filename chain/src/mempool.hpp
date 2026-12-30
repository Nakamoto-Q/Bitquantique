#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "block.hpp"
#include "monetary.hpp"
#include "utxo.hpp"

namespace nq {

// Mempool policy defaults (anti-DoS, relay).
inline constexpr size_t kMaxMempoolTxs = 1024;
inline constexpr size_t kMaxMempoolBytes = 8ULL * 1024ULL * 1024ULL;  // 8 MiB
inline constexpr size_t kMaxMempoolTxBytes = 1024ULL * 1024ULL;       // 1 MiB
inline constexpr size_t kMaxMempoolSigops = 4096;                     // hybrid verifications
inline constexpr uint64_t kMinRelayFeePerKb = 1000;  // base units per 1000 bytes

// Policy parameters; defaults are the mainnet mempool values, shorter limits
// are only meant for tests.
struct MempoolParams {
    size_t max_txs = kMaxMempoolTxs;
    size_t max_bytes = kMaxMempoolBytes;
    size_t max_tx_bytes = kMaxMempoolTxBytes;
    size_t max_sigops = kMaxMempoolSigops;
    uint64_t min_relay_fee_per_kb = kMinRelayFeePerKb;
};

struct MempoolEntry {
    Transaction tx;
    Bytes txid;
    int64_t fee = 0;
    size_t size = 0;        // serialized full transaction size (witness included)
    uint64_t fee_rate = 0;  // fee per 1000 bytes
    std::set<Bytes> depends;  // unconfirmed parent txids (still in the mempool)
};

struct BlockTemplate {
    std::vector<Transaction> txs;  // non-coinbase, parents before children
    int64_t total_fees = 0;
    size_t total_size = 0;
};

// In-memory mempool of unconfirmed transactions.
// Policy:
// - non-coinbase only, valid structure, no dust output (< kDust),
// - inputs must exist in the UTXO set (coinbase maturity enforced) or be
//   created by a mempool transaction; no conflict/double-spend in the mempool,
// - fee = sum(inputs) - sum(outputs) >= ceil(size * min_relay_fee_per_kb / 1000),
// - hybrid signatures verified against each prevout address,
// - size/count caps; when full, lowest fee-rate transactions (and descendants)
//   are evicted if strictly below the incoming fee rate, never ancestors of it.
class Mempool {
  public:
    explicit Mempool(const MempoolParams& params = MempoolParams{});

    bool add(const Transaction& tx, const UtxoSet& utxo, uint64_t tip_height,
             std::string* error = nullptr);

    // Removes transactions confirmed by `block` and any conflicting ones
    // (same input outpoint spent by the block), plus their descendants.
    // Returns the number of removed entries. Call after the block is connected.
    size_t remove_for_block(const Block& block);

    // Revalidates entries against `utxo`/`tip_height` after a reorg (or when
    // loading untrusted policy state): removes entries with missing inputs,
    // immature coinbase inputs or zero-value parent outputs, plus descendants.
    // Returns the number of removed entries.
    size_t purge_invalid(const UtxoSet& utxo, uint64_t tip_height);

    // Greedy selection by fee rate with parent-before-child ordering, skipping
    // transactions whose inputs are not in `utxo` (or selected outputs) or that
    // do not fit in `max_bytes` (budget for transactions only).
    bool select_for_block(const UtxoSet& utxo, uint64_t tip_height, uint64_t max_bytes,
                          BlockTemplate& out, std::string* error = nullptr) const;

    bool contains(const Bytes& txid) const;
    const MempoolEntry* get(const Bytes& txid) const;
    size_t size() const { return entries_.size(); }
    size_t bytes() const { return bytes_; }
    size_t sigops() const { return sigops_; }
    void clear();
    const std::map<Bytes, MempoolEntry>& entries() const { return entries_; }
    const MempoolParams& params() const { return params_; }

  private:
    void evict_with_descendants(const Bytes& txid);
    void rebuild_indexes();

    MempoolParams params_;
    std::map<Bytes, MempoolEntry> entries_;
    std::map<OutPoint, Bytes> spent_;  // outpoint -> spending mempool txid
    size_t bytes_ = 0;
    size_t sigops_ = 0;
};

}  // namespace nq
