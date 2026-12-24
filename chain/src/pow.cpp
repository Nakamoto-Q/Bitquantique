#include "pow.hpp"

#include <openssl/bn.h>
#include <randomx.h>

#include <algorithm>
#include <mutex>
#include <stdexcept>

#include "chainparams.hpp"
#include "pqc/hash.hpp"
#include "rules.hpp"

namespace nq {
namespace {

struct Engine {
    randomx_flags flags = RANDOMX_FLAG_DEFAULT;
    randomx_cache* cache = nullptr;
    randomx_vm* vm = nullptr;
    std::mutex mutex;

    Engine() : flags(randomx_get_flags()) {
        cache = randomx_alloc_cache(flags);
        if (cache == nullptr) throw std::runtime_error("randomx_alloc_cache failed");
        static const char kKeyDomain[] = "NQ-RANDOMX-KEY-v1";
        Bytes key(kKeyDomain, kKeyDomain + sizeof(kKeyDomain) - 1);
        key = sha3_512(key);
        key.resize(32);
        randomx_init_cache(cache, key.data(), key.size());
        vm = randomx_create_vm(flags, cache, nullptr);
        if (vm == nullptr) {
            randomx_release_cache(cache);
            cache = nullptr;
            throw std::runtime_error("randomx_create_vm failed");
        }
    }

    ~Engine() {
        if (vm != nullptr) randomx_destroy_vm(vm);
        if (cache != nullptr) randomx_release_cache(cache);
    }

    Bytes hash(const Bytes& input) {
        std::lock_guard<std::mutex> lock(mutex);
        Bytes out(RANDOMX_HASH_SIZE);
        randomx_calculate_hash(vm, input.data(), input.size(), out.data());
        return out;
    }
};

Engine& engine() {
    static Engine e;
    return e;
}

int compare_be(const Bytes& a, const Bytes& b) {
    for (size_t i = 0; i < a.size(); ++i) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

}  // namespace

Bytes pow_hash(const BlockHeader& header) { return engine().hash(serialize_header(header)); }

bool check_pow(const BlockHeader& header) {
    if (!pow_target_valid(header.bits)) return false;
    return hash_meets_bits(pow_hash(header), header.bits);
}

uint32_t compact_from_target(const Bytes& target_be_32) {
    if (target_be_32.size() != 32) throw std::invalid_argument("target must be 32 bytes");
    return target_bytes_to_compact(target_be_32.data());
}

bool pow_target_valid(uint32_t bits) { return pow_target_ok(bits, pow_limit_bits()); }

uint32_t calculate_next_bits(uint32_t prev_bits, uint64_t first_timestamp,
                             uint64_t last_timestamp) {
    Bytes prev_target, limit_target;
    if (!bits_to_target(prev_bits, prev_target)) return pow_limit_bits();
    if (!bits_to_target(pow_limit_bits(), limit_target)) return pow_limit_bits();

    const int64_t target_timespan =
        kTargetSpacingSeconds * static_cast<int64_t>(kDifficultyAdjustmentInterval);
    int64_t actual = target_timespan;
    if (!retarget_span_ok(target_timespan, first_timestamp, last_timestamp, actual)) {
        return pow_limit_bits();
    }

    BIGNUM* t = BN_bin2bn(prev_target.data(), static_cast<int>(prev_target.size()), nullptr);
    if (t == nullptr) return pow_limit_bits();
    BN_mul_word(t, static_cast<BN_ULONG>(actual));
    BN_div_word(t, static_cast<BN_ULONG>(target_timespan));

    Bytes next_target(32, 0);
    if (BN_num_bytes(t) > 32) {
        next_target = limit_target;
    } else {
        BN_bn2binpad(t, next_target.data(), 32);
        if (compare_be(next_target, limit_target) > 0) next_target = limit_target;
    }
    BN_free(t);

    const uint32_t bits = compact_from_target(next_target);
    return bits == 0 ? pow_limit_bits() : bits;
}

}  // namespace nq
