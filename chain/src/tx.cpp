#include "tx.hpp"

#include <limits>
#include <stdexcept>

#include "chainparams.hpp"
#include "monetary.hpp"
#include "pqc/address.hpp"
#include "pqc/hash.hpp"
#include "primitives.hpp"
#include "verified_cache.hpp"

namespace nq {
namespace {

void set_error(std::string* error, const std::string& msg) {
    if (error != nullptr) *error = msg;
}

bool all_zero(const Bytes& b) {
    for (uint8_t v : b) {
        if (v != 0) return false;
    }
    return true;
}

void put_bytes(Bytes& out, const Bytes& b) {
    put_u32_le(out, static_cast<uint32_t>(b.size()));
    out.insert(out.end(), b.begin(), b.end());
}

void serialize_input_body(const TxIn& in, Bytes& out) {
    out.insert(out.end(), in.prev_txid.begin(), in.prev_txid.end());
    put_u32_le(out, in.prev_vout);
    put_u32_le(out, in.sequence);
}

void serialize_output(const TxOut& o, Bytes& out) {
    put_u64_le(out, static_cast<uint64_t>(o.value));
    put_u32_le(out, static_cast<uint32_t>(o.address.size()));
    out.insert(out.end(), o.address.begin(), o.address.end());
}

}  // namespace

bool TxIn::is_coinbase_input() const {
    return prev_vout == kCoinbaseVout && prev_txid.size() == kTxidSize && all_zero(prev_txid);
}

bool Transaction::is_coinbase() const {
    return inputs.size() == 1 && inputs[0].is_coinbase_input();
}

Bytes serialize_tx_body(const Transaction& tx) {
    Bytes out;
    put_u32_le(out, tx.version);
    put_u32_le(out, static_cast<uint32_t>(tx.inputs.size()));
    for (const auto& in : tx.inputs) serialize_input_body(in, out);
    put_u32_le(out, static_cast<uint32_t>(tx.outputs.size()));
    for (const auto& o : tx.outputs) serialize_output(o, out);
    put_u32_le(out, tx.locktime);
    return out;
}

Bytes serialize_tx_full(const Transaction& tx) {
    Bytes out;
    put_u32_le(out, tx.version);
    put_u32_le(out, static_cast<uint32_t>(tx.inputs.size()));
    for (const auto& in : tx.inputs) {
        serialize_input_body(in, out);
        put_bytes(out, in.public_key);
        put_bytes(out, in.signature);
    }
    put_u32_le(out, static_cast<uint32_t>(tx.outputs.size()));
    for (const auto& o : tx.outputs) serialize_output(o, out);
    put_u32_le(out, tx.locktime);
    return out;
}

Bytes txid(const Transaction& tx) {
    static const char kDom[] = "NQ-TXID-v1";
    Bytes buf(kDom, kDom + sizeof(kDom) - 1);
    Bytes body = serialize_tx_body(tx);
    buf.insert(buf.end(), body.begin(), body.end());
    return sha3_512(buf);
}

Bytes wtxid(const Transaction& tx) {
    static const char kDom[] = "NQ-WTXID-v1";
    Bytes buf(kDom, kDom + sizeof(kDom) - 1);
    Bytes full = serialize_tx_full(tx);
    buf.insert(buf.end(), full.begin(), full.end());
    return sha3_512(buf);
}

Bytes sighash(const Transaction& tx, size_t input_index) {
    if (input_index >= tx.inputs.size()) throw std::out_of_range("sighash input index");
    static const char kDom[] = "NQ-SIGHASH-v1";
    Bytes buf(kDom, kDom + sizeof(kDom) - 1);
    Bytes id = txid(tx);
    buf.insert(buf.end(), id.begin(), id.end());
    put_u32_le(buf, static_cast<uint32_t>(input_index));
    return sha3_512(buf);
}

Bytes sign_input(const HybridSigningKey& key, const Transaction& tx, size_t input_index) {
    return hybrid_sign(key, sighash(tx, input_index));
}

bool verify_input(const Transaction& tx, size_t input_index, const Bytes& prevout_address) {
    if (input_index >= tx.inputs.size()) return false;
    if (!is_valid_address(prevout_address)) return false;
    const TxIn& in = tx.inputs[input_index];
    if (in.public_key.size() != kHybridPublicKeySize) return false;
    if (in.signature.size() != kHybridSignatureSize) return false;
    try {
        if (address_from_public_key(in.public_key) != prevout_address) return false;
        return hybrid_verify(in.public_key, sighash(tx, input_index), in.signature);
    } catch (const std::exception&) {
        return false;
    }
}

bool verify_input_cached(const Transaction& tx, size_t input_index,
                         const Bytes& prevout_address, const Bytes* wtxid_hint) {
    if (input_index >= tx.inputs.size()) return false;
    const Bytes wid = wtxid_hint != nullptr ? *wtxid_hint : wtxid(tx);
    const uint32_t index = static_cast<uint32_t>(input_index);
    VerifiedInputCache& cache = verified_input_cache();
    if (cache.contains(wid, index, prevout_address)) return true;
    if (!verify_input(tx, input_index, prevout_address)) return false;
    cache.remember(wid, index, prevout_address);
    return true;
}

bool validate_tx_structure(const Transaction& tx) {
    if (tx.version != 1) return false;
    if (tx.inputs.empty() || tx.outputs.empty()) return false;

    const bool coinbase = tx.is_coinbase();
    if (coinbase) {
        // A coinbase must not carry a witness.
        if (!tx.inputs[0].public_key.empty() || !tx.inputs[0].signature.empty()) return false;
    }
    for (const auto& in : tx.inputs) {
        if (in.prev_txid.size() != kTxidSize) return false;
        if (coinbase) continue;
        if (in.is_coinbase_input()) return false;
        if (in.public_key.size() != kHybridPublicKeySize) return false;
        if (in.signature.size() != kHybridSignatureSize) return false;
    }

    std::vector<int64_t> values;
    values.reserve(tx.outputs.size());
    for (const auto& o : tx.outputs) {
        if (!is_valid_address(o.address)) return false;
        if (!money_range(o.value)) return false;
        values.push_back(o.value);
    }
    if (!check_outputs(values.data(), values.size())) return false;

    // Total serialized size is bounded by the block weight limit.
    if (serialize_tx_full(tx).size() > kBlockWeightLimit) return false;
    return true;
}

bool read_tx_full(ByteReader& r, Transaction& out, std::string* error) {
    Transaction tx;
    uint32_t version = 0, nin = 0, nout = 0, lock = 0;
    if (!r.u32_le(version)) {
        set_error(error, "truncated tx version");
        return false;
    }
    tx.version = version;
    if (!r.u32_le(nin) || nin == 0 || nin > 100000) {
        set_error(error, "bad tx input count");
        return false;
    }
    if (nin > r.left() / 80) {
        set_error(error, "tx input count exceeds payload");
        return false;
    }
    tx.inputs.reserve(nin);
    for (uint32_t i = 0; i < nin; ++i) {
        TxIn in;
        if (!r.fixed(64, in.prev_txid)) {
            set_error(error, "truncated tx input");
            return false;
        }
        if (!r.u32_le(in.prev_vout) || !r.u32_le(in.sequence)) {
            set_error(error, "truncated tx input");
            return false;
        }
        uint32_t pk_len = 0, sig_len = 0;
        if (!r.u32_le(pk_len) || pk_len > r.left()) {
            set_error(error, "bad tx witness pk length");
            return false;
        }
        if (!r.fixed(pk_len, in.public_key)) {
            set_error(error, "truncated tx witness pk");
            return false;
        }
        if (!r.u32_le(sig_len) || sig_len > r.left()) {
            set_error(error, "bad tx witness signature length");
            return false;
        }
        if (!r.fixed(sig_len, in.signature)) {
            set_error(error, "truncated tx witness signature");
            return false;
        }
        tx.inputs.push_back(std::move(in));
    }
    if (!r.u32_le(nout) || nout == 0 || nout > 100000) {
        set_error(error, "bad tx output count");
        return false;
    }
    if (nout > r.left() / 12) {
        set_error(error, "tx output count exceeds payload");
        return false;
    }
    tx.outputs.reserve(nout);
    for (uint32_t i = 0; i < nout; ++i) {
        uint64_t value = 0;
        uint32_t addr_len = 0;
        if (!r.u64_le(value)) {
            set_error(error, "truncated tx output");
            return false;
        }
        if (value > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
            set_error(error, "tx output value overflow");
            return false;
        }
        if (!r.u32_le(addr_len) || addr_len > 4096 || addr_len > r.left()) {
            set_error(error, "bad tx output address length");
            return false;
        }
        TxOut o;
        o.value = static_cast<int64_t>(value);
        if (!r.fixed(addr_len, o.address)) {
            set_error(error, "truncated tx output");
            return false;
        }
        tx.outputs.push_back(std::move(o));
    }
    if (!r.u32_le(lock)) {
        set_error(error, "truncated tx locktime");
        return false;
    }
    tx.locktime = lock;
    out = std::move(tx);
    return true;
}

bool deserialize_tx_full(const Bytes& data, Transaction& out, std::string* error) {
    if (data.size() > kBlockWeightLimit) {
        set_error(error, "transaction too large");
        return false;
    }
    ByteReader r(data);
    if (!read_tx_full(r, out, error)) return false;
    if (!r.done()) {
        set_error(error, "trailing bytes in transaction");
        return false;
    }
    return true;
}

}  // namespace nq
