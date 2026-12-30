#include "utxo.hpp"

#include <algorithm>
#include <atomic>
#include <thread>
#include <utility>
#include <vector>

#include "monetary.hpp"
#include "rules.hpp"

namespace nq {
namespace {

void set_error(std::string* error, const std::string& msg) {
    if (error != nullptr) *error = msg;
}

bool sum_outputs(const Transaction& tx, int64_t& total) {
    total = 0;
    for (const auto& o : tx.outputs) {
        if (!add_money_checked(total, o.value, total)) return false;
    }
    return true;
}

struct VerifyTask {
    const Transaction* tx = nullptr;
    size_t input_index = 0;
    Bytes prevout_address;
    Bytes wtxid;
};

bool verify_tasks(std::vector<VerifyTask>& tasks) {
    if (tasks.empty()) return true;
    const auto verify_one = [](const VerifyTask& t) -> bool {
        try {
            return verify_input_cached(*t.tx, t.input_index, t.prevout_address, &t.wtxid);
        } catch (const std::exception&) {
            return false;
        }
    };
    unsigned hw = std::thread::hardware_concurrency();
    size_t threads = hw == 0 ? 1 : static_cast<size_t>(hw);
    threads = std::min(threads, tasks.size());
    threads = std::min<size_t>(threads, 32);
    if (threads <= 1) {
        for (const auto& t : tasks) {
            if (!verify_one(t)) return false;
        }
        return true;
    }
    std::atomic<size_t> next{0};
    std::atomic<bool> ok{true};
    auto worker = [&]() {
        while (ok.load(std::memory_order_relaxed)) {
            const size_t idx = next.fetch_add(1, std::memory_order_relaxed);
            if (idx >= tasks.size()) return;
            if (!verify_one(tasks[idx])) {
                ok.store(false, std::memory_order_relaxed);
                return;
            }
        }
    };
    std::vector<std::thread> pool;
    pool.reserve(threads);
    for (size_t i = 0; i < threads; ++i) {
        try {
            pool.emplace_back(worker);
        } catch (const std::exception&) {
            break;
        }
    }
    if (pool.empty()) {
        for (const auto& t : tasks) {
            if (!verify_one(t)) return false;
        }
        return true;
    }
    for (auto& th : pool) th.join();
    return ok.load();
}

bool connect_block_impl(const Block& block, UtxoSet& utxo, BlockUndo* undo,
                        std::string* error) {
    if (!validate_block_structure(block, block.header.height, block.header.prev_hash, error)) {
        return false;
    }
    const uint64_t height = block.header.height;
    UtxoSet work = utxo;
    BlockUndo local_undo;
    BlockUndo* journal = undo == nullptr ? nullptr : &local_undo;
    int64_t total_fees = 0;
    std::vector<VerifyTask> tasks;

    // Non-coinbase transactions (index 0 is the coinbase).
    for (size_t i = 1; i < block.txs.size(); ++i) {
        const Transaction& tx = block.txs[i];
        const Bytes id = txid(tx);
        const Bytes wid = wtxid(tx);
        int64_t sum_in = 0;

        for (size_t j = 0; j < tx.inputs.size(); ++j) {
            const TxIn& in = tx.inputs[j];
            OutPoint op{in.prev_txid, in.prev_vout};
            const Utxo* prev = work.get(op);
            if (prev == nullptr) {
                set_error(error, "missing or already spent input");
                return false;
            }
            if (!coinbase_input_mature(prev->coinbase, prev->height, height)) {
                set_error(error, "coinbase input not mature");
                return false;
            }
            const Utxo spent = *prev;
            work.spend(op);
            VerifyTask task;
            task.tx = &tx;
            task.input_index = j;
            task.prevout_address = spent.address;
            task.wtxid = wid;
            tasks.push_back(std::move(task));
            if (!add_money_checked(sum_in, spent.value, sum_in)) {
                set_error(error, "input sum overflow");
                return false;
            }
            if (journal != nullptr) journal->ops.push_back(UndoOp{true, op, spent});
        }

        int64_t sum_out = 0;
        if (!sum_outputs(tx, sum_out)) {
            set_error(error, "output sum overflow");
            return false;
        }
        int64_t fee = 0;
        if (!tx_fee_ok(sum_in, sum_out, fee)) {
            set_error(error, sum_out > sum_in ? "outputs exceed inputs" : "fee overflow");
            return false;
        }
        if (!add_money_checked(total_fees, fee, total_fees)) {
            set_error(error, "fees overflow");
            return false;
        }
        for (uint32_t v = 0; v < tx.outputs.size(); ++v) {
            const auto& o = tx.outputs[v];
            if (o.value == 0) continue;  // zero-value outputs are unspendable
            Utxo u;
            u.value = o.value;
            u.address = o.address;
            u.height = height;
            u.coinbase = false;
            OutPoint outpoint{id, v};
            if (!work.add(outpoint, u)) {
                set_error(error, "duplicate output outpoint");
                return false;
            }
            if (journal != nullptr) journal->ops.push_back(UndoOp{false, outpoint, Utxo{}});
        }
    }

    // Coinbase.
    const Transaction& cb = block.txs[0];
    int64_t cb_sum = 0;
    if (!sum_outputs(cb, cb_sum)) {
        set_error(error, "coinbase exceeds subsidy + fees");
        return false;
    }
    if (!coinbase_reward_ok(block_subsidy(height), total_fees, cb_sum)) {
        set_error(error, "coinbase exceeds subsidy + fees");
        return false;
    }
    const Bytes cb_id = txid(cb);
    for (uint32_t v = 0; v < cb.outputs.size(); ++v) {
        const auto& o = cb.outputs[v];
        if (o.value == 0) continue;
        Utxo u;
        u.value = o.value;
        u.address = o.address;
        u.height = height;
        u.coinbase = true;
        OutPoint outpoint{cb_id, v};
        if (!work.add(outpoint, u)) {
            set_error(error, "duplicate coinbase outpoint");
            return false;
        }
        if (journal != nullptr) journal->ops.push_back(UndoOp{false, outpoint, Utxo{}});
    }

    if (!verify_tasks(tasks)) {
        set_error(error, "invalid input signature");
        return false;
    }
    utxo = std::move(work);
    if (undo != nullptr) *undo = std::move(local_undo);
    return true;
}

}  // namespace

bool UtxoSet::add(const OutPoint& op, const Utxo& utxo) {
    if (op.txid.size() != kTxidSize) return false;
    if (!money_range(utxo.value) || utxo.value <= 0) return false;
    return map_.emplace(op, utxo).second;
}

const Utxo* UtxoSet::get(const OutPoint& op) const {
    auto it = map_.find(op);
    return it == map_.end() ? nullptr : &it->second;
}

bool UtxoSet::spend(const OutPoint& op) { return map_.erase(op) == 1; }

bool connect_block(const Block& block, UtxoSet& utxo, std::string* error) {
    return connect_block_impl(block, utxo, nullptr, error);
}

bool connect_block_with_undo(const Block& block, UtxoSet& utxo, BlockUndo& undo,
                             std::string* error) {
    BlockUndo local;
    if (!connect_block_impl(block, utxo, &local, error)) return false;
    undo = std::move(local);
    return true;
}

bool disconnect_block(UtxoSet& utxo, const BlockUndo& undo) {
    for (auto it = undo.ops.rbegin(); it != undo.ops.rend(); ++it) {
        if (it->is_spend) {
            if (!utxo.add(it->op, it->utxo)) return false;
        } else {
            if (!utxo.spend(it->op)) return false;
        }
    }
    return true;
}

}  // namespace nq
