#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>

#include "pqc/sig.hpp"

using namespace nq;

// Writes one seed file for fuzz_sig2: signature || public key || message.
// Contains no secret material (signature + public key only).
int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s <output-seed-file>\n", argv[0]);
        return 2;
    }
    try {
        const HybridSigningKey key = hybrid_keygen();
        const std::string msg_text = "NQ-BQT sig2 seed message";
        const Bytes msg(msg_text.begin(), msg_text.end());
        const Bytes sig = hybrid_sign(key, msg);
        const Bytes seed = concat(sig, concat(key.pk, msg));
        FILE* out = std::fopen(argv[1], "wb");
        if (out == nullptr) {
            std::perror("fopen");
            return 1;
        }
        const size_t written = std::fwrite(seed.data(), 1, seed.size(), out);
        if (std::fclose(out) != 0 || written != seed.size()) {
            std::perror("write");
            return 1;
        }
        std::printf("seed written (%zu bytes: sig %zu + pk %zu + msg %zu)\n", seed.size(),
                    sig.size(), key.pk.size(), msg.size());
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "seed generation failed: %s\n", e.what());
        return 1;
    }
}
