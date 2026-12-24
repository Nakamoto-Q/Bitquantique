#include "rules.hpp"

#include "monetary.hpp"

namespace nq {

bool add_money_checked(int64_t a, int64_t b, int64_t& out) {
    if (!money_range(a) || !money_range(b)) return false;
    if (a > kMaxMoney - b) return false;
    out = a + b;
    return true;
}

bool tx_fee_ok(int64_t sum_in, int64_t sum_out, int64_t& fee_out) {
    if (!money_range(sum_in) || !money_range(sum_out)) return false;
    if (sum_out > sum_in) return false;
    fee_out = sum_in - sum_out;
    return true;
}

bool coinbase_input_mature(bool coinbase, uint64_t created_height, uint64_t spend_height) {
    if (!coinbase) return true;
    if (created_height > 18446744073709551615ULL - static_cast<uint64_t>(kCoinbaseMaturity)) return false;
    return spend_height >= created_height + static_cast<uint64_t>(kCoinbaseMaturity);
}

bool coinbase_reward_ok(int64_t subsidy, int64_t fees, int64_t coinbase_sum) {
    if (subsidy < 0) return false;
    if (!money_range(fees) || !money_range(coinbase_sum)) return false;
    // If subsidy + fees exceeds MAX_MONEY every in-range coinbase sum is allowed.
    if (subsidy > kMaxMoney - fees) return true;
    return coinbase_sum <= subsidy + fees;
}

bool reorg_depth_ok(uint64_t tip_height, uint64_t fork_height, uint64_t max_depth) {
    if (fork_height >= tip_height) return true;
    return (tip_height - fork_height) <= max_depth;
}

bool checkpoint_order_ok(bool has_last, uint64_t last_height, uint64_t cand_height,
                         bool same_hash) {
    if (!has_last) return true;
    if (cand_height < last_height) return false;
    if (cand_height == last_height) return same_hash;
    return true;
}

bool authority_params_ok(size_t committee_size, size_t quorum) {
    return committee_size > 0 && quorum > 0 && quorum <= committee_size;
}

bool signer_index_ok(uint32_t index, size_t committee_size) {
    return static_cast<size_t>(index) < committee_size;
}

bool signer_indices_unique(const uint32_t* indices, size_t count, size_t committee_size) {
    if (indices == nullptr && count != 0) return false;
    for (size_t i = 0; i < count; ++i) {
        if (!signer_index_ok(indices[i], committee_size)) return false;
        for (size_t j = 0; j < i; ++j) {
            if (indices[j] == indices[i]) return false;
        }
    }
    return true;
}

bool quorum_reached(size_t valid, size_t quorum) {
    return quorum > 0 && valid >= quorum;
}

bool dust_output_ok(int64_t value) {
    return money_range(value) && value >= kDust;
}

bool mul_u64_overflow(uint64_t a, uint64_t b, uint64_t& out) {
    const uint64_t a_lo = a & 0xffffffffULL;
    const uint64_t a_hi = a >> 32;
    const uint64_t b_lo = b & 0xffffffffULL;
    const uint64_t b_hi = b >> 32;
    if (a_hi != 0 && b_hi != 0) return true;
    const uint64_t p0 = a_lo * b_lo;
    const uint64_t p1 = a_lo * b_hi;
    const uint64_t p2 = a_hi * b_lo;
    if (p1 > 0xffffffffULL || p2 > 0xffffffffULL) return true;
    const uint64_t mid = p1 + p2;
    if (mid > 0xffffffffULL) return true;
    const uint64_t shifted = mid << 32;
    if (p0 > 18446744073709551615ULL - shifted) return true;
    out = p0 + shifted;
    return false;
}

bool relay_fee_ok(int64_t fee, uint64_t tx_size, uint64_t rate_per_kb) {
    if (!money_range(fee)) return false;
    if (rate_per_kb == 0 || tx_size == 0) return true;
    const uint64_t fee_u = static_cast<uint64_t>(fee);
    if (fee_u > 18446744073709551615ULL / 1000ULL) return false;
    const uint64_t scaled = fee_u * 1000ULL;
    uint64_t product = 0;
    if (mul_u64_overflow(tx_size, rate_per_kb, product)) return false;
    return scaled >= product;
}

bool fee_rate_ok(int64_t fee, uint64_t tx_size, uint64_t& out_rate) {
    if (!money_range(fee)) return false;
    if (tx_size == 0) return false;
    if (static_cast<uint64_t>(fee) > 18446744073709551615ULL / 1000ULL) return false;
    out_rate = (static_cast<uint64_t>(fee) * 1000ULL) / tx_size;
    return true;
}

bool capacity_add_ok(size_t current, size_t add, size_t limit) {
    if (current > limit) return false;
    return add <= limit - current;
}

bool tx_sigops_ok(size_t tx_sigops, size_t max_sigops) {
    return tx_sigops <= max_sigops;
}

bool bits_to_target_bytes(uint32_t bits, uint8_t out[32]) {
    if (out == nullptr) return false;
    for (size_t i = 0; i < 32; ++i) out[i] = 0;
    const uint32_t exponent = bits >> 24;
    const uint32_t mantissa = bits & 0x007fffffu;
    const bool negative = (bits & 0x00800000u) != 0;
    if (negative) return false;
    if (mantissa == 0) return true;
    if (exponent > 32) return false;
    if (exponent <= 3) {
        const uint32_t v = mantissa >> (8u * (3u - exponent));
        out[29] = static_cast<uint8_t>((v >> 16) & 0xffu);
        out[30] = static_cast<uint8_t>((v >> 8) & 0xffu);
        out[31] = static_cast<uint8_t>(v & 0xffu);
        return true;
    }
    const size_t start = 32 - static_cast<size_t>(exponent);
    for (uint32_t i = 0; i < 3; ++i) {
        const uint32_t shift = 8u * (2u - i);
        out[start + static_cast<size_t>(i)] =
            static_cast<uint8_t>((mantissa >> shift) & 0xffu);
    }
    return true;
}

uint32_t target_bytes_to_compact(const uint8_t target[32]) {
    if (target == nullptr) return 0;
    size_t first = 0;
    while (first < 32 && target[first] == 0) ++first;
    if (first == 32) return 0;
    size_t size = 32 - first;
    uint32_t mantissa = 0;
    if (size == 1) {
        mantissa = static_cast<uint32_t>(target[first]);
    } else if (size == 2) {
        mantissa = (static_cast<uint32_t>(target[first]) << 8) |
                   static_cast<uint32_t>(target[first + 1]);
    } else {
        mantissa = (static_cast<uint32_t>(target[first]) << 16) |
                   (static_cast<uint32_t>(target[first + 1]) << 8) |
                   static_cast<uint32_t>(target[first + 2]);
    }
    if (size < 3) {
        mantissa <<= 8u * static_cast<uint32_t>(3 - size);
    }
    if ((mantissa & 0x00800000u) != 0) {
        mantissa >>= 8;
        ++size;
    }
    if (size > 32) return 0;
    return (static_cast<uint32_t>(size) << 24) | (mantissa & 0x007fffffu);
}

int compare_u256_be(const uint8_t a[32], const uint8_t b[32]) {
    for (size_t i = 0; i < 32; ++i) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

bool pow_target_ok(uint32_t bits, uint32_t pow_limit_bits) {
    uint8_t target[32];
    uint8_t limit[32];
    if (!bits_to_target_bytes(bits, target)) return false;
    if (!bits_to_target_bytes(pow_limit_bits, limit)) return false;
    bool nonzero = false;
    for (size_t i = 0; i < 32; ++i) {
        if (target[i] != 0) nonzero = true;
    }
    if (!nonzero) return false;
    return compare_u256_be(target, limit) <= 0;
}

bool retarget_span_ok(int64_t target_timespan, uint64_t first_ts, uint64_t last_ts,
                      int64_t& out) {
    if (target_timespan <= 0) return false;
    if (target_timespan > 9223372036854775807LL / 4) return false;
    const int64_t max_span = target_timespan * 4;
    const int64_t min_span = target_timespan / 4;
    int64_t actual = target_timespan;
    if (last_ts > first_ts) {
        const uint64_t diff = last_ts - first_ts;
        if (diff > static_cast<uint64_t>(max_span)) {
            actual = max_span;
        } else {
            actual = static_cast<int64_t>(diff);
        }
    }
    if (actual < min_span) actual = min_span;
    if (actual > max_span) actual = max_span;
    out = actual;
    return true;
}

bool add_u256_be(const uint8_t a[32], const uint8_t b[32], uint8_t out[32]) {
    uint32_t carry = 0;
    for (size_t k = 0; k < 32; ++k) {
        const size_t i = 31 - k;
        const uint32_t sum =
            static_cast<uint32_t>(a[i]) + static_cast<uint32_t>(b[i]) + carry;
        out[i] = static_cast<uint8_t>(sum & 0xffu);
        carry = sum >> 8;
    }
    if (carry != 0) {
        for (size_t i = 0; i < 32; ++i) out[i] = 0xff;
        return true;
    }
    return false;
}

}  // namespace nq
