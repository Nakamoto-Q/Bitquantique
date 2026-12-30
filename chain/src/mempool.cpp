#include "mempool.hpp"

#include <queue>
#include <utility>

#include "pqc/hash.hpp"
#include "rules.hpp"

namespace nq {
namespace {

void set_error(std::string* error, const std::string& msg) {
    if (error != nullptr) *error = msg;
}

}  // namespace

Mempool::Mempool(const MempoolParams& params) : params_(params) {}

bool Mempool::contains(const Bytes& txid) const {
    return entries_.find(txid) != entries_.end();
}

const MempoolEntry* Mempool::get(const Bytes& txid) const {
    auto it = entries_.find(txid);
    return it == entries_.end() ? nullptr : &it->second;
}

void Mempool::clear() {
    entries_.clear();
    spent_.clear();
    bytes_ = 0;
    sigops_ = 0;
}

void Mempool::evict_with_descendants(const Bytes& txid) {
    std::set<Bytes> to_remove;
    to_remove.insert(txid);
    bool changed = true;
    while (changed) {
        changed = false;
        for (const auto& [id, e] : entries_) {
            if (to_remove.find(id) != to_remove.end()) continue;
            for (const auto& dep : e.depends) {
                if (to_remove.find(dep) != to_remove.end()) {
                    to_remove.insert(id);
                    changed = true;
                    break;
                }
            }
        }
    }
    for (const auto& id : to_remove) {
        auto it = entries_.find(id);
        if (it == entries_.end()) continue;
        bytes_ -= it->second.size;
        sigops_ -= it->second.tx.inputs.size();
        for (const auto& in : it->second.tx.inputs) {
            OutPoint op{in.prev_txid, in.prev_vout};
            auto sit = spent_.find(op);
            if (sit != spent_.end() && sit->second == id) spent_.erase(sit);
        }
        entries_.erase(it);
    }
}

void Mempool::rebuild_indexes() {
    spent_.clear();
    for (auto& [id, e] : entries_) {
        std::set<Bytes> deps;
        for (const auto& in : e.tx.inputs) {
            OutPoint op{in.prev_txid, in.prev_vout};
            spent_[op] = id;
            if (entries_.find(in.prev_txid) != entries_.end()) deps.insert(in.prev_txid);
        }
        e.depends = std::move(deps);
    }
}

bool Mempool::add(const Transaction& tx, const UtxoSet& utxo, uint64_t tip_height,
                  std::string* error) {
    if (tx.is_coinbase()) {
        set_error(error, "coinbase transaction not allowed in mempool");
        return false;
    }
    if (!validate_tx_structure(tx)) {
        set_error(error, "invalid transaction structure");
        return false;
    }
    const Bytes id = txid(tx);
    if (entries_.find(id) != entries_.end()) {
        set_error(error, "already in mempool");
        return false;
    }
    const size_t tx_size = serialize_tx_full(tx).size();
    const size_t tx_sigops = tx.inputs.size();
    if (tx_size > params_.max_tx_bytes) {
        set_error(error, "transaction too large");
        return false;
    }
    if (!tx_sigops_ok(tx_sigops, params_.max_sigops)) {
        set_error(error, "transaction exceeds sigop limit");
        return false;
    }
    for (const auto& o : tx.outputs) {
        if (!dust_output_ok(o.value)) {
            set_error(error, "dust output");
            return false;
        }
    }

    int64_t sum_in = 0;
    int64_t sum_out = 0;
    for (const auto& o : tx.outputs) {
        if (!add_money_checked(sum_out, o.value, sum_out)) {
            set_error(error, "output sum overflow");
            return false;
        }
    }

    std::vector<Bytes> prev_addrs;
    prev_addrs.reserve(tx.inputs.size());
    std::set<OutPoint> seen_inputs;
    std::set<Bytes> depends;
    std::vector<OutPoint> input_outpoints;
    input_outpoints.reserve(tx.inputs.size());

    for (const auto& in : tx.inputs) {
        OutPoint op{in.prev_txid, in.prev_vout};
        if (!seen_inputs.insert(op).second) {
            set_error(error, "duplicate input");
            return false;
        }
        if (spent_.find(op) != spent_.end()) {
            set_error(error, "conflict: double spend in mempool");
            return false;
        }
        const Utxo* prev = utxo.get(op);
        if (prev != nullptr) {
            if (prev->coinbase &&
                tip_height < prev->height + static_cast<uint64_t>(kCoinbaseMaturity)) {
                set_error(error, "coinbase input not mature");
                return false;
            }
            if (!add_money_checked(sum_in, prev->value, sum_in)) {
                set_error(error, "input sum overflow");
                return false;
            }
            prev_addrs.push_back(prev->address);
        } else {
            auto pit = entries_.find(in.prev_txid);
            if (pit == entries_.end() || in.prev_vout >= pit->second.tx.outputs.size()) {
                set_error(error, "missing input");
                return false;
            }
            const TxOut& po = pit->second.tx.outputs[in.prev_vout];
            if (po.value <= 0) {
                set_error(error, "missing input");
                return false;
            }
            if (!add_money_checked(sum_in, po.value, sum_in)) {
                set_error(error, "input sum overflow");
                return false;
            }
            prev_addrs.push_back(po.address);
            depends.insert(in.prev_txid);
        }
        input_outpoints.push_back(op);
    }

    int64_t fee = 0;
    if (!tx_fee_ok(sum_in, sum_out, fee)) {
        set_error(error, sum_out > sum_in ? "outputs exceed inputs" : "fee overflow");
        return false;
    }
    if (!relay_fee_ok(fee, tx_size, params_.min_relay_fee_per_kb)) {
        set_error(error, "fee too low");
        return false;
    }

    const Bytes wid = wtxid(tx);
    for (size_t j = 0; j < tx.inputs.size(); ++j) {
        if (!verify_input_cached(tx, j, prev_addrs[j], &wid)) {
            set_error(error, "invalid input signature");
            return false;
        }
    }

    // Ancestors of the incoming transaction: never evicted to make room for it.
    std::set<Bytes> ancestors;
    {
        std::vector<Bytes> stack(depends.begin(), depends.end());
        while (!stack.empty()) {
            Bytes cur = stack.back();
            stack.pop_back();
            if (!ancestors.insert(cur).second) continue;
            auto it = entries_.find(cur);
            if (it == entries_.end()) continue;
            for (const auto& d : it->second.depends) stack.push_back(d);
        }
    }

    uint64_t new_rate = 0;
    if (!fee_rate_ok(fee, tx_size, new_rate)) {
        set_error(error, "fee rate overflow");
        return false;
    }
    while (!capacity_add_ok(entries_.size(), 1, params_.max_txs) ||
           !capacity_add_ok(bytes_, tx_size, params_.max_bytes) ||
           !capacity_add_ok(sigops_, tx_sigops, params_.max_sigops)) {
        const MempoolEntry* victim = nullptr;
        for (const auto& [eid, e] : entries_) {
            if (ancestors.find(eid) != ancestors.end()) continue;
            if (victim == nullptr || e.fee_rate < victim->fee_rate ||
                (e.fee_rate == victim->fee_rate && eid < victim->txid)) {
                victim = &e;
            }
        }
        if (victim == nullptr || victim->fee_rate >= new_rate) {
            set_error(error, "mempool full");
            return false;
        }
        const Bytes victim_id = victim->txid;
        evict_with_descendants(victim_id);
    }

    MempoolEntry entry;
    entry.tx = tx;
    entry.txid = id;
    entry.fee = fee;
    entry.size = tx_size;
    entry.fee_rate = new_rate;
    entry.depends = std::move(depends);
    for (const auto& op : input_outpoints) spent_[op] = id;
    entries_.emplace(id, std::move(entry));
    bytes_ += tx_size;
    sigops_ += tx_sigops;
    return true;
}

size_t Mempool::remove_for_block(const Block& block) {
    std::set<Bytes> block_txids;
    std::set<OutPoint> block_spent;
    for (size_t i = 0; i < block.txs.size(); ++i) {
        block_txids.insert(txid(block.txs[i]));
        if (i == 0) continue;
        for (const auto& in : block.txs[i].inputs) {
            block_spent.insert(OutPoint{in.prev_txid, in.prev_vout});
        }
    }

    // Direct conflicts: mempool transactions spending an outpoint spent by the block.
    std::set<Bytes> conflicted;
    for (const auto& [id, e] : entries_) {
        if (block_txids.find(id) != block_txids.end()) continue;
        for (const auto& in : e.tx.inputs) {
            if (block_spent.find(OutPoint{in.prev_txid, in.prev_vout}) != block_spent.end()) {
                conflicted.insert(id);
                break;
            }
        }
    }
    // Descendants of conflicting transactions are no longer valid.
    bool changed = true;
    while (changed) {
        changed = false;
        for (const auto& [id, e] : entries_) {
            if (block_txids.find(id) != block_txids.end() ||
                conflicted.find(id) != conflicted.end()) {
                continue;
            }
            for (const auto& dep : e.depends) {
                if (conflicted.find(dep) != conflicted.end()) {
                    conflicted.insert(id);
                    changed = true;
                    break;
                }
            }
        }
    }

    std::set<Bytes> removed;
    for (const auto& [id, e] : entries_) {
        if (block_txids.find(id) != block_txids.end() ||
            conflicted.find(id) != conflicted.end()) {
            removed.insert(id);
        }
    }
    for (const auto& id : removed) {
        auto it = entries_.find(id);
        if (it == entries_.end()) continue;
        bytes_ -= it->second.size;
        sigops_ -= it->second.tx.inputs.size();
        entries_.erase(it);
    }
    rebuild_indexes();
    return removed.size();
}

size_t Mempool::purge_invalid(const UtxoSet& utxo, uint64_t tip_height) {
    size_t removed = 0;
    bool changed = true;
    while (changed) {
        changed = false;
        std::vector<Bytes> invalid;
        for (const auto& [id, entry] : entries_) {
            bool valid = true;
            for (const auto& in : entry.tx.inputs) {
                OutPoint op{in.prev_txid, in.prev_vout};
                const Utxo* prev = utxo.get(op);
                if (prev != nullptr) {
                    if (prev->coinbase &&
                        tip_height <
                            prev->height + static_cast<uint64_t>(kCoinbaseMaturity)) {
                        valid = false;
                        break;
                    }
                    continue;
                }
                auto pit = entries_.find(in.prev_txid);
                if (pit == entries_.end() ||
                    in.prev_vout >= pit->second.tx.outputs.size() ||
                    pit->second.tx.outputs[in.prev_vout].value <= 0) {
                    valid = false;
                    break;
                }
            }
            if (!valid) invalid.push_back(id);
        }
        for (const auto& id : invalid) {
            if (entries_.find(id) == entries_.end()) continue;
            const size_t before = entries_.size();
            evict_with_descendants(id);
            if (entries_.size() < before) {
                removed += before - entries_.size();
                changed = true;
            }
        }
        if (changed) rebuild_indexes();
    }
    return removed;
}

bool Mempool::select_for_block(const UtxoSet& utxo, uint64_t tip_height, uint64_t max_bytes,
                               BlockTemplate& out, std::string* error) const {
    (void)error;
    out = BlockTemplate{};
    std::map<Bytes, std::set<Bytes>> children;
    std::map<Bytes, int> pending;
    for (const auto& [id, e] : entries_) {
        int n = 0;
        for (const auto& dep : e.depends) {
            if (entries_.find(dep) != entries_.end()) {
                children[dep].insert(id);
                ++n;
            }
        }
        pending[id] = n;
    }
    auto cmp = [this](const Bytes& a, const Bytes& b) {
        const MempoolEntry& ea = entries_.at(a);
        const MempoolEntry& eb = entries_.at(b);
        if (ea.fee_rate != eb.fee_rate) return ea.fee_rate < eb.fee_rate;
        return a > b;
    };
    std::priority_queue<Bytes, std::vector<Bytes>, decltype(cmp)> ready(cmp);
    for (const auto& [id, n] : pending) {
        if (n == 0) ready.push(id);
    }

    std::set<OutPoint> spent_selected;
    std::set<OutPoint> created_selected;
    uint64_t used = 0;
    while (!ready.empty()) {
        const Bytes id = ready.top();
        ready.pop();
        auto it = entries_.find(id);
        if (it == entries_.end()) continue;
        const MempoolEntry& e = it->second;

        bool inputs_ok = true;
        for (const auto& in : e.tx.inputs) {
            OutPoint op{in.prev_txid, in.prev_vout};
            if (spent_selected.find(op) != spent_selected.end()) {
                inputs_ok = false;
                break;
            }
            if (created_selected.find(op) != created_selected.end()) continue;
            const Utxo* u = utxo.get(op);
            if (u == nullptr) {
                inputs_ok = false;
                break;
            }
            if (u->coinbase &&
                tip_height < u->height + static_cast<uint64_t>(kCoinbaseMaturity)) {
                inputs_ok = false;
                break;
            }
        }
        if (!inputs_ok) continue;  // skip; descendants stay blocked
        if (used + e.size > max_bytes) continue;  // does not fit; descendants stay blocked

        for (const auto& in : e.tx.inputs) {
            spent_selected.insert(OutPoint{in.prev_txid, in.prev_vout});
        }
        for (uint32_t v = 0; v < e.tx.outputs.size(); ++v) {
            if (e.tx.outputs[v].value == 0) continue;
            created_selected.insert(OutPoint{id, v});
        }
        out.txs.push_back(e.tx);
        out.total_fees += e.fee;
        out.total_size += e.size;
        used += e.size;

        auto cit = children.find(id);
        if (cit != children.end()) {
            for (const auto& child : cit->second) {
                auto pit = pending.find(child);
                if (pit != pending.end() && --pit->second == 0) ready.push(child);
            }
        }
    }
    return true;
}

}  // namespace nq
