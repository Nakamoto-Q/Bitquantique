#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "pqc/bytes.hpp"
#include "pqc/sig.hpp"
#include "tx.hpp"
#include "utxo.hpp"

namespace nq {

struct Wallet {
    uint32_t index = 0;
    Bytes address;
    HybridSigningKey key;

    Wallet() = default;
    Wallet(const Wallet&) = delete;
    Wallet& operator=(const Wallet&) = delete;
    Wallet(Wallet&&) noexcept = default;
    Wallet& operator=(Wallet&&) noexcept = default;
};

// Decrypts an NQ-WALLET-ENC-v1 envelope (scrypt + AES-256-GCM, AAD
// "Nakamoto-Q wallet v1") and loads the key. No secret is logged.
bool load_encrypted_wallet(const std::string& envelope_json, const std::string& passphrase,
                           Wallet& out, std::string* error = nullptr);
bool load_encrypted_wallet_file(const std::string& path, const std::string& passphrase,
                                Wallet& out, std::string* error = nullptr);
bool load_plain_wallet(const std::string& text, Wallet& out, std::string* error = nullptr);

// Creates a new wallet (hybrid keypair + address), encrypts it with the given
// passphrase (scrypt + AES-256-GCM, NQ-WALLET-ENC-v1) and returns the envelope.
bool create_encrypted_wallet(const std::string& passphrase, Wallet& out,
                             std::string& envelope_json, std::string* error = nullptr);
// Same, writing the envelope to `path` (temp file + mode 0600 + rename).
bool create_wallet_file(const std::string& path, const std::string& passphrase, Wallet& out,
                        std::string* error = nullptr);

// Full consistency check: address = SHA3-512("NQ-ADDR-v1" || pk), key sizes,
// and a hybrid sign/verify round-trip with the loaded private keys
// (slow: SLH-DSA signing).
bool verify_wallet_key(const Wallet& wallet, std::string* error = nullptr);

struct UtxoInput {
    OutPoint outpoint;
    int64_t value = 0;
    uint64_t height = 0;
    bool coinbase = false;
    Bytes address;  // must match wallet.address
};

struct TxPlan {
    Transaction tx;
    int64_t fee = 0;
    int64_t change = 0;
    size_t size = 0;
    std::vector<UtxoInput> spent;
};

struct Payment {
    Bytes address;
    int64_t amount = 0;
};

// Exact transaction size in bytes for `inputs` inputs and `outputs` outputs
// (witness included: fixed hybrid pk 2 656 o + signature 34 419 o per input).
size_t tx_size_for(size_t inputs, size_t outputs);

// Deterministic coin selection (largest value first, minimal number of inputs)
// + fee estimation (ceil(size * fee_rate_per_kb / 1000)) + hybrid signatures +
// self-check. Inputs must belong to wallet.address; immature coinbase outputs
// are excluded. Change goes to change_address (defaults to wallet.address);
// change below kDust is added to the fee. fee_rate_per_kb must be >=
// kMinRelayFeePerKb. The final size must fit in one mempool transaction.
bool build_transaction(const Wallet& wallet, const std::vector<UtxoInput>& available,
                       const Bytes& recipient, int64_t amount, uint64_t fee_rate_per_kb,
                       uint64_t tip_height, const Bytes& change_address, TxPlan& out,
                       std::string* error = nullptr);

// Batched version: one input witness pays for N outputs (1 -> N). Same fee
// and selection rules; outputs follow `payments` order, change (if any) last.
bool build_transaction_batch(const Wallet& wallet, const std::vector<UtxoInput>& available,
                             const std::vector<Payment>& payments, uint64_t fee_rate_per_kb,
                             uint64_t tip_height, const Bytes& change_address, TxPlan& out,
                             std::string* error = nullptr);

// UTXO consolidation sweep: spends every eligible input into a single output
// (default destination = wallet.address) minus the exact fee.
bool build_sweep_transaction(const Wallet& wallet, const std::vector<UtxoInput>& available,
                             const Bytes& destination, uint64_t fee_rate_per_kb,
                             uint64_t tip_height, TxPlan& out, std::string* error = nullptr);

}  // namespace nq
