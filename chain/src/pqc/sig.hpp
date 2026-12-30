#pragma once

#include "bytes.hpp"

namespace nq {

// Hybrid signature = ML-DSA-87 (lattice, FIPS 204) AND SLH-DSA-SHAKE-256s (hash, FIPS 205).
// Both signatures are always produced and both are always verified (never OR).
constexpr size_t kMlDsaPublicKeySize = 2592;
constexpr size_t kMlDsaSecretKeySize = 4896;
constexpr size_t kMlDsaSignatureSize = 4627;
constexpr size_t kSlhDsaPublicKeySize = 64;
constexpr size_t kSlhDsaSecretKeySize = 128;
constexpr size_t kSlhDsaSignatureSize = 29792;
constexpr size_t kHybridPublicKeySize = kMlDsaPublicKeySize + kSlhDsaPublicKeySize;
constexpr size_t kHybridSignatureSize = kMlDsaSignatureSize + kSlhDsaSignatureSize;

struct HybridSigningKey {
    Bytes pk;     // ML-DSA-87 pk || SLH-DSA-SHAKE-256s pk
    Bytes ml_sk;  // ML-DSA-87 private key (raw)
    Bytes slh_sk; // SLH-DSA-SHAKE-256s private key (raw)

    HybridSigningKey() = default;
    HybridSigningKey(const HybridSigningKey&) = delete;
    HybridSigningKey& operator=(const HybridSigningKey&) = delete;
    HybridSigningKey(HybridSigningKey&& other) noexcept;
    HybridSigningKey& operator=(HybridSigningKey&& other) noexcept;
    ~HybridSigningKey();
};

HybridSigningKey hybrid_keygen();

// Returns ML-DSA-87 signature || SLH-DSA-SHAKE-256s signature over `message`.
Bytes hybrid_sign(const HybridSigningKey& key, const Bytes& message);

// Returns true only if BOTH signatures verify against the matching public keys.
bool hybrid_verify(const Bytes& pk, const Bytes& message, const Bytes& signature);

}  // namespace nq
