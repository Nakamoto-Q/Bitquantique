#pragma once

#include "bytes.hpp"

namespace nq {

// Hybrid KEM = ML-KEM-1024 (lattice, FIPS 203) AND HQC-5 (code-based, NIST 2025).
// Sizes are queried at runtime from liboqs and asserted by the tests.
struct HybridKemKeyPair {
    Bytes pk;  // ML-KEM-1024 pk || HQC-5 pk
    Bytes sk;  // ML-KEM-1024 sk || HQC-5 sk
};

struct HybridKemEncap {
    Bytes ct;  // ML-KEM-1024 ct || HQC-5 ct
    Bytes ss;  // SHA3-512(domain || ss_ml || ss_hqc), truncated to 32 bytes
};

constexpr size_t kHybridKemSharedSecretSize = 32;

HybridKemKeyPair hybrid_kem_keygen();
HybridKemEncap hybrid_kem_encaps(const Bytes& pk);
bool hybrid_kem_decaps(const Bytes& sk, const Bytes& ct, Bytes& ss_out);

// Exposed for callers that need exact lengths (queried from liboqs).
size_t hybrid_kem_public_key_size();
size_t hybrid_kem_secret_key_size();
size_t hybrid_kem_ciphertext_size();

}  // namespace nq
