#include "genesis.hpp"

#include <stdexcept>

#include "chainparams.hpp"
#include "keyfile.hpp"
#include "merkle.hpp"
#include "monetary.hpp"
#include "pqc/address.hpp"
#include "pqc/hash.hpp"
#include "pqc/bytes.hpp"
#include "tx.hpp"

namespace nq {
namespace {

void append_u64_be(Bytes& out, uint64_t v) {
    for (int i = 7; i >= 0; --i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}

void append_u32_be(Bytes& out, uint32_t v) {
    for (int i = 3; i >= 0; --i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}

Bytes genesis_commitment(const std::string& name, const std::vector<PremineOutput>& premine) {
    static const char kDomain[] = "NQ-GENESIS-v1";
    Bytes buf;
    buf.insert(buf.end(), kDomain, kDomain + sizeof(kDomain) - 1);
    append_u32_be(buf, static_cast<uint32_t>(name.size()));
    buf.insert(buf.end(), name.begin(), name.end());
    append_u32_be(buf, static_cast<uint32_t>(premine.size()));
    for (const auto& out : premine) {
        buf.insert(buf.end(), out.address.begin(), out.address.end());
        append_u64_be(buf, static_cast<uint64_t>(out.amount));
    }
    return sha3_512(buf);
}

}  // namespace

GenesisBlock build_genesis(const std::string& name, const std::vector<PremineOutput>& premine) {
    if (name != kGenesisName) throw std::invalid_argument("genesis name must be Exode");
    if (premine.size() != kPremineAllocations) {
        throw std::invalid_argument("genesis premine must have 4 allocations");
    }
    int64_t total = 0;
    for (const auto& out : premine) {
        if (!is_valid_address(out.address)) throw std::invalid_argument("bad premine address");
        if (out.amount != kPreminePerAllocation) {
            throw std::invalid_argument("each premine allocation must be 250 000");
        }
        total += out.amount;
    }
    if (total != kPremine) throw std::invalid_argument("premine total must be 1 000 000");

    GenesisBlock g;
    g.name = name;
    g.premine = premine;
    g.total_amount = total;
    g.hash = genesis_commitment(name, premine);
    return g;
}

bool verify_genesis(const GenesisBlock& genesis) {
    try {
        if (genesis.name != kGenesisName) return false;
        if (genesis.premine.size() != kPremineAllocations) return false;
        if (genesis.total_amount != kPremine) return false;
        __int128 total = 0;
        for (const auto& out : genesis.premine) {
            if (!is_valid_address(out.address)) return false;
            if (out.amount != kPreminePerAllocation) return false;
            total += out.amount;
        }
        if (total != genesis.total_amount) return false;
        return genesis_commitment(genesis.name, genesis.premine) == genesis.hash;
    } catch (const std::exception&) {
        return false;
    }
}

GenesisState make_genesis_state(const GenesisBlock& genesis) {
    if (!verify_genesis(genesis)) throw std::invalid_argument("invalid genesis block");

    Transaction cb;
    cb.version = 1;
    TxIn in;
    in.prev_txid.assign(kTxidSize, 0);
    in.prev_vout = kCoinbaseVout;
    in.sequence = 0xffffffffu;
    cb.inputs.push_back(in);
    for (const auto& out : genesis.premine) {
        TxOut o;
        o.value = out.amount;
        o.address = out.address;
        cb.outputs.push_back(o);
    }

    Block block;
    block.header.version = 1;
    block.header.height = kGenesisHeight;
    block.header.prev_hash.assign(64, 0);
    block.header.timestamp = kGenesisTimestamp;
    block.header.bits = pow_limit_bits();
    block.header.nonce = 0;
    block.txs.push_back(cb);
    block.header.merkle_root = compute_merkle_root(block.txs);

    GenesisState state;
    state.block = block;
    state.block_id = genesis.hash;

    const Bytes cb_id = txid(cb);
    for (uint32_t v = 0; v < cb.outputs.size(); ++v) {
        const auto& o = cb.outputs[v];
        Utxo u;
        u.value = o.value;
        u.address = o.address;
        u.height = kGenesisHeight;
        u.coinbase = true;
        if (!state.utxo.add(OutPoint{cb_id, v}, u)) {
            throw std::runtime_error("genesis utxo insertion failed");
        }
    }
    return state;
}

bool parse_genesis_allocation_json(const std::string& json, GenesisBlock& out,
                                   std::string* error) {
    auto set_error = [&](const std::string& msg) {
        if (error != nullptr) *error = msg;
    };
    std::string chain, ticker, name, hash_hex;
    uint64_t total = 0;
    if (keyfile::json_get_string(json, "chain", chain) && chain != kChainName) {
        set_error("wrong chain name");
        return false;
    }
    if (keyfile::json_get_string(json, "ticker", ticker) && ticker != kCurrencyTicker) {
        set_error("wrong ticker");
        return false;
    }
    if (!keyfile::json_get_string(json, "genesis_name", name) ||
        !keyfile::json_get_string(json, "genesis_hash", hash_hex) ||
        !keyfile::json_get_uint(json, "total_amount", total)) {
        set_error("missing genesis allocation fields");
        return false;
    }
    std::vector<std::string> objs;
    if (!keyfile::json_object_array(json, "outputs", objs) || objs.empty()) {
        set_error("missing outputs");
        return false;
    }
    std::vector<PremineOutput> outs;
    outs.reserve(objs.size());
    for (const auto& obj : objs) {
        std::string addr_hex;
        uint64_t amount = 0;
        if (!keyfile::json_get_string(obj, "address", addr_hex) ||
            !keyfile::json_get_uint(obj, "amount", amount)) {
            set_error("invalid output entry");
            return false;
        }
        Bytes addr;
        try {
            addr = from_hex(addr_hex);
        } catch (const std::exception&) {
            set_error("invalid address hex");
            return false;
        }
        if (amount > static_cast<uint64_t>(kMaxMoney)) {
            set_error("amount out of range");
            return false;
        }
        outs.push_back(PremineOutput{std::move(addr), static_cast<int64_t>(amount)});
    }
    try {
        GenesisBlock g = build_genesis(name, outs);
        if (static_cast<uint64_t>(g.total_amount) != total) {
            set_error("total_amount mismatch");
            return false;
        }
        Bytes expected_hash;
        try {
            expected_hash = from_hex(hash_hex);
        } catch (const std::exception&) {
            set_error("invalid genesis_hash hex");
            return false;
        }
        if (expected_hash != g.hash) {
            set_error("genesis hash mismatch");
            return false;
        }
        out = std::move(g);
        return true;
    } catch (const std::exception&) {
        set_error("invalid genesis allocation");
        return false;
    }
}

}  // namespace nq
