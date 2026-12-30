#pragma once

#include <cstdint>
#include <vector>

#include "pqc/bytes.hpp"
#include "pqc/sig.hpp"
#include "primitives.hpp"

namespace nq {

constexpr size_t kTxidSize = 64;
constexpr uint32_t kCoinbaseVout = 0xffffffffu;

struct TxIn {
    Bytes prev_txid;         // 64 bytes, all zero for a coinbase input
    uint32_t prev_vout = 0;  // kCoinbaseVout for a coinbase input
    uint32_t sequence = 0xffffffffu;
    Bytes public_key;        // witness: hybrid public key (empty for coinbase)
    Bytes signature;         // witness: hybrid signature (empty for coinbase)

    bool is_coinbase_input() const;
};

struct TxOut {
    int64_t value = 0;  // base units
    Bytes address;      // 64-byte NAKAMOTO-Q address
};

struct Transaction {
    uint32_t version = 1;
    std::vector<TxIn> inputs;
    std::vector<TxOut> outputs;
    uint32_t locktime = 0;

    bool is_coinbase() const;
};

// Canonical body without witness (used for txid and signing).
Bytes serialize_tx_body(const Transaction& tx);
// Canonical full transaction including witnesses.
Bytes serialize_tx_full(const Transaction& tx);

Bytes txid(const Transaction& tx);   // SHA3-512 over body (witness excluded)
Bytes wtxid(const Transaction& tx);  // SHA3-512 over full tx (witness included)

// Message signed by every input: SHA3-512("NQ-SIGHASH-v1" || txid || input_index_le32).
Bytes sighash(const Transaction& tx, size_t input_index);

// Signature for input `input_index` with the hybrid key.
Bytes sign_input(const HybridSigningKey& key, const Transaction& tx, size_t input_index);

// Verifies witness signature against the expected previous-output address.
// Also requires address_from_public_key(witness.pk) == prevout_address.
bool verify_input(const Transaction& tx, size_t input_index, const Bytes& prevout_address);

// Same, with a bounded process-wide success cache keyed by
// (wtxid, input_index, prevout_address) so a transaction verified in the
// mempool is not verified again inside its block.
bool verify_input_cached(const Transaction& tx, size_t input_index,
                         const Bytes& prevout_address, const Bytes* wtxid_hint = nullptr);

// Structural rules (no UTXO lookup): version, inputs/outputs, witness sizes,
// coinbase shape, address sizes, value ranges, output sum.
bool validate_tx_structure(const Transaction& tx);

// Strict deserialization of a full transaction (witness included) from
// untrusted bytes: bounded counts and lengths, no trailing bytes.
bool read_tx_full(ByteReader& r, Transaction& out, std::string* error = nullptr);
bool deserialize_tx_full(const Bytes& data, Transaction& out, std::string* error = nullptr);

}  // namespace nq
