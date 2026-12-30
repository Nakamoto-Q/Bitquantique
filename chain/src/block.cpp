#include "block.hpp"

#include <set>
#include <stdexcept>

#include "chainparams.hpp"
#include "merkle.hpp"
#include "monetary.hpp"
#include "pow.hpp"
#include "pqc/hash.hpp"
#include "primitives.hpp"
#include "rules.hpp"

namespace nq {
namespace {

void set_error(std::string* error, const std::string& msg) {
    if (error != nullptr) *error = msg;
}

}  // namespace

Bytes serialize_header(const BlockHeader& h) {
    Bytes out;
    put_u32_le(out, h.version);
    put_u64_le(out, h.height);
    out.insert(out.end(), h.prev_hash.begin(), h.prev_hash.end());
    out.insert(out.end(), h.merkle_root.begin(), h.merkle_root.end());
    put_u64_le(out, h.timestamp);
    put_u32_le(out, h.bits);
    put_u64_le(out, h.nonce);
    return out;
}

Bytes block_hash(const BlockHeader& header) {
    if (header.prev_hash.size() != 64 || header.merkle_root.size() != 64) {
        throw std::invalid_argument("block header hashes must be 64 bytes");
    }
    static const char kDom[] = "NQ-BLOCK-v1";
    Bytes buf(kDom, kDom + sizeof(kDom) - 1);
    Bytes body = serialize_header(header);
    buf.insert(buf.end(), body.begin(), body.end());
    return sha3_512(buf);
}

Bytes compute_merkle_root(const std::vector<Transaction>& txs) {
    std::vector<Bytes> ids;
    ids.reserve(txs.size());
    for (const auto& tx : txs) ids.push_back(txid(tx));
    return merkle_root(ids);
}

Bytes serialize_block(const Block& block) {
    Bytes out = serialize_header(block.header);
    put_u32_le(out, static_cast<uint32_t>(block.txs.size()));
    for (const auto& tx : block.txs) {
        Bytes ftx = serialize_tx_full(tx);
        out.insert(out.end(), ftx.begin(), ftx.end());
    }
    return out;
}

bool bits_to_target(uint32_t bits, Bytes& target_be_32) {
    uint8_t out[32];
    if (!bits_to_target_bytes(bits, out)) return false;
    target_be_32.assign(out, out + 32);
    return true;
}

bool hash_meets_bits(const Bytes& hash, uint32_t bits) {
    if (hash.size() != 32 && hash.size() != 64) return false;
    Bytes target32;
    if (!bits_to_target(bits, target32)) return false;
    // PoW value = the 256 most significant bits of the hash (32-byte RandomX
    // digest directly, or the leading half of a 64-byte SHA3 block hash).
    for (size_t i = 0; i < 32; ++i) {
        if (hash[i] < target32[i]) return true;
        if (hash[i] > target32[i]) return false;
    }
    return true;  // equal
}

bool validate_block_structure(const Block& block, uint64_t expected_height,
                              const Bytes& expected_prev_hash, std::string* error) {
    const BlockHeader& h = block.header;
    if (h.version != 1) {
        set_error(error, "bad block version");
        return false;
    }
    if (h.height != expected_height) {
        set_error(error, "bad block height");
        return false;
    }
    if (h.prev_hash.size() != 64 || h.prev_hash != expected_prev_hash) {
        set_error(error, "bad prev hash");
        return false;
    }
    if (h.merkle_root.size() != 64) {
        set_error(error, "bad merkle root size");
        return false;
    }
    if (block.txs.empty()) {
        set_error(error, "empty block");
        return false;
    }
    if (!block.txs[0].is_coinbase()) {
        set_error(error, "first tx must be coinbase");
        return false;
    }
    if (expected_height > 0xffffffffULL) {
        set_error(error, "block height too large");
        return false;
    }
    // BIP34-style commitment: the coinbase sequence encodes the block height,
    // so every coinbase has a unique txid (no duplicate coinbase txid across blocks).
    if (block.txs[0].inputs[0].sequence != static_cast<uint32_t>(expected_height)) {
        set_error(error, "bad coinbase height commitment");
        return false;
    }
    size_t sigops = 0;
    std::set<Bytes> seen;
    for (size_t i = 0; i < block.txs.size(); ++i) {
        const Transaction& tx = block.txs[i];
        if (i > 0 && tx.is_coinbase()) {
            set_error(error, "multiple coinbase transactions");
            return false;
        }
        if (!validate_tx_structure(tx)) {
            set_error(error, "invalid transaction structure");
            return false;
        }
        if (i > 0) {
            sigops += tx.inputs.size();
            if (sigops > kMaxBlockSigops) {
                set_error(error, "block exceeds sigop limit");
                return false;
            }
        }
        Bytes id = txid(tx);
        if (!seen.insert(id).second) {
            set_error(error, "duplicate transaction id");
            return false;
        }
    }
    try {
        if (compute_merkle_root(block.txs) != h.merkle_root) {
            set_error(error, "merkle root mismatch");
            return false;
        }
    } catch (const std::exception&) {
        set_error(error, "merkle computation error");
        return false;
    }
    if (serialize_block(block).size() > kBlockWeightLimit) {
        set_error(error, "block too large");
        return false;
    }
    if (!check_pow(h)) {
        set_error(error, "invalid proof of work");
        return false;
    }
    return true;
}

bool deserialize_block(const Bytes& data, Block& out, std::string* error) {
    if (data.size() > kBlockWeightLimit) {
        set_error(error, "block too large");
        return false;
    }
    ByteReader r(data);
    Block b;
    uint32_t version = 0, bits = 0, ntx = 0;
    if (!r.u32_le(version) || !r.u64_le(b.header.height) ||
        !r.fixed(64, b.header.prev_hash) || !r.fixed(64, b.header.merkle_root) ||
        !r.u64_le(b.header.timestamp) || !r.u32_le(bits) || !r.u64_le(b.header.nonce)) {
        set_error(error, "truncated block header");
        return false;
    }
    b.header.version = version;
    b.header.bits = bits;
    if (!r.u32_le(ntx) || ntx == 0 || ntx > 100000) {
        set_error(error, "bad block tx count");
        return false;
    }
    if (ntx > r.left() / 100) {
        set_error(error, "block tx count exceeds payload");
        return false;
    }
    b.txs.reserve(ntx);
    for (uint32_t i = 0; i < ntx; ++i) {
        Transaction tx;
        if (!read_tx_full(r, tx, error)) return false;
        b.txs.push_back(std::move(tx));
    }
    if (!r.done()) {
        set_error(error, "trailing bytes in block");
        return false;
    }
    out = std::move(b);
    return true;
}

}  // namespace nq
