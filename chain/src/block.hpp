#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "pqc/bytes.hpp"
#include "tx.hpp"

namespace nq {

struct BlockHeader {
    uint32_t version = 1;
    uint64_t height = 0;
    Bytes prev_hash;    // 64 bytes (all zero for genesis)
    Bytes merkle_root;  // 64 bytes
    uint64_t timestamp = 0;
    uint32_t bits = 0;  // compact target (Bitcoin-style nBits)
    uint64_t nonce = 0;
};

Bytes serialize_header(const BlockHeader& header);
Bytes block_hash(const BlockHeader& header);  // SHA3-512("NQ-BLOCK-v1" || header)
Bytes compute_merkle_root(const std::vector<Transaction>& txs);

struct Block {
    BlockHeader header;
    std::vector<Transaction> txs;
};

Bytes serialize_block(const Block& block);

// Strict deserialization of a serialized block (header + transactions),
// bounded and without trailing bytes.
bool deserialize_block(const Bytes& data, Block& out, std::string* error = nullptr);

// Compact target helpers: the PoW value is the 256 most significant bits of
// the 512-bit digest, compared as an integer against the 256-bit target.
bool bits_to_target(uint32_t bits, Bytes& target_be_32);
bool hash_meets_bits(const Bytes& hash, uint32_t bits);

// Structure only (no RandomX PoW yet, no UTXO lookup):
// version, height/prev link, merkle root, tx validation, first tx is coinbase,
// no second coinbase, no duplicate txid, block size <= kBlockWeightLimit,
// coinbase outputs <= block subsidy(height).
bool validate_block_structure(const Block& block, uint64_t expected_height,
                              const Bytes& expected_prev_hash, std::string* error = nullptr);

}  // namespace nq
