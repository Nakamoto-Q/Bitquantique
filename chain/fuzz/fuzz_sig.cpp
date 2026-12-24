#include <cstddef>
#include <cstdint>
#include <string>

#include "pqc/sig.hpp"

using namespace nq;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;
    try {
        // Derive well-sized pk/sig buffers from the fuzzer input so the
        // hybrid ML-DSA-87 + SLH-DSA-SHAKE-256s verifier is exercised.
        Bytes pk(kHybridPublicKeySize);
        Bytes sig(kHybridSignatureSize);
        for (size_t i = 0; i < pk.size(); ++i) pk[i] = data[i % size];
        for (size_t i = 0; i < sig.size(); ++i) {
            sig[i] = data[(i * 131 + 7) % size];
        }
        const size_t msg_len = size < 128 ? size : 128;
        const Bytes msg(data, data + msg_len);
        (void)hybrid_verify(pk, msg, sig);
    } catch (const std::exception&) {
    }
    return 0;
}
