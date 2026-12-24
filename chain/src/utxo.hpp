#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "block.hpp"
#include "pqc/bytes.hpp"
#include "tx.hpp"

namespace nq {

struct OutPoint {
    Bytes txid;  // 64 bytes
    uint32_t vout = 0;

    bool operator<(const OutPoint& other) const {
        if (txid != other.txid) return txid < other.txid;
        return vout < other.vout;
    }
    bool operator==(const OutPoint& other) const {
        return vout == other.vout && txid == other.txid;
    }
};

struct Utxo {
    int64_t value = 0;
    Bytes address;
    uint64_t height = 0;  // block height that created it
    bool coinbase = false;
};

class UtxoSet {
  public:
    bool add(const OutPoint& op, const Utxo& utxo);
    const Utxo* get(const OutPoint& op) const;
    bool spend(const OutPoint& op);
    size_t size() const { return map_.size(); }
    const std::map<OutPoint, Utxo>& entries() const { return map_; }

  private:
    std::map<OutPoint, Utxo> map_;
};

// Chronological undo journal of one connected block, used to disconnect it
// during a reorg: outputs created are removed and spent prevouts restored,
// in reverse order (handles intra-block chains correctly).
struct UndoOp {
    bool is_spend = false;  // true: prevout spent (restore); false: output created (remove)
    OutPoint op;
    Utxo utxo;              // previous UTXO (only meaningful when is_spend)
};

struct BlockUndo {
    std::vector<UndoOp> ops;
};

// Validates block structure + UTXO rules and atomically applies the block:
// - inputs exist, are unspent, mature if coinbase (kCoinbaseMaturity),
// - witness signature checks against the prevout address,
// - no overflow, exact value conservation plus fees,
// - coinbase outputs <= block subsidy + collected fees,
// - new outputs added to the UTXO set at `block.header.height`.
// On failure the UTXO set is left unchanged.
bool connect_block(const Block& block, UtxoSet& utxo, std::string* error = nullptr);

// Same as connect_block, also recording the undo journal of the block.
bool connect_block_with_undo(const Block& block, UtxoSet& utxo, BlockUndo& undo,
                             std::string* error = nullptr);

// Reverts a connected block using its undo journal (caller keeps a copy of the
// UTXO set if it needs atomicity on failure).
bool disconnect_block(UtxoSet& utxo, const BlockUndo& undo);

}  // namespace nq
