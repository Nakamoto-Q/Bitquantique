// CBMC proof harness for src/rules.cpp (critical consensus rules:
// UTXO/fees, finality/quorum, mempool policy, compact target/retarget/chainwork).
// Built together with the real src/rules.cpp and src/monetary.cpp via
// formal/cbmc/run_cbmc.sh.
#include "monetary.hpp"
#include "rules.hpp"

using namespace nq;

bool money_ok(int64_t v) { return v >= 0 && v <= 2200000000000000LL; }

// --- UTXO / fees ---

void prove_add_money() {
    int64_t a;
    int64_t b;
    int64_t out = 0;
    bool ok = add_money_checked(a, b, out);
    bool expected = false;
    if (money_ok(a) && money_ok(b)) {
        expected = a <= 2200000000000000LL - b;
    }
    __CPROVER_assert(ok == expected, "add_money_checked exact acceptance");
    if (ok) {
        __CPROVER_assert(money_ok(out), "sum stays in money range");
        __CPROVER_assert(out >= a && out >= b, "sum >= operands");
        __CPROVER_assert(out == a + b, "sum is exact");
    }
}

void prove_tx_fee() {
    int64_t sum_in;
    int64_t sum_out;
    int64_t fee = -1;
    bool ok = tx_fee_ok(sum_in, sum_out, fee);
    bool expected = false;
    if (money_ok(sum_in) && money_ok(sum_out) && sum_out <= sum_in) expected = true;
    __CPROVER_assert(ok == expected, "tx_fee_ok exact acceptance");
    if (ok) {
        __CPROVER_assert(money_ok(fee), "fee in money range");
        __CPROVER_assert(fee >= 0 && fee <= sum_in, "fee non-negative and <= inputs");
        __CPROVER_assert(fee == sum_in - sum_out, "fee == inputs - outputs");
    }
}

void prove_coinbase_maturity() {
    uint8_t coinbase_raw;
    __CPROVER_assume(coinbase_raw <= 1);
    const bool coinbase = coinbase_raw != 0;
    uint64_t created;
    uint64_t spend;
    bool ok = coinbase_input_mature(coinbase, created, spend);
    if (!coinbase) {
        __CPROVER_assert(ok, "non-coinbase always mature");
    } else if (created > 18446744073709551615ULL - 100ULL) {
        __CPROVER_assert(!ok, "overflowing maturity height is never mature");
    } else {
        __CPROVER_assert(ok == (spend >= created + 100ULL), "maturity uses 100 blocks");
        if (ok) __CPROVER_assert(spend >= created, "mature spend not below creation");
    }
}

void prove_coinbase_reward() {
    int64_t subsidy;
    int64_t fees;
    int64_t cb_sum;
    bool ok = coinbase_reward_ok(subsidy, fees, cb_sum);
    bool expected = false;
    if (subsidy >= 0 && money_ok(fees) && money_ok(cb_sum)) {
        if (subsidy > 2200000000000000LL - fees) {
            expected = true;
        } else if (cb_sum <= subsidy + fees) {
            expected = true;
        }
    }
    __CPROVER_assert(ok == expected, "coinbase_reward_ok exact acceptance");
    if (ok) {
        __CPROVER_assert(subsidy >= 0, "subsidy non-negative");
        __CPROVER_assert(money_ok(fees) && money_ok(cb_sum), "fees and coinbase in range");
        __CPROVER_assert(cb_sum <= 2200000000000000LL, "coinbase <= MAX_MONEY");
    }
}

// --- Finality / quorum ---

void prove_reorg_depth() {
    uint64_t tip;
    uint64_t fork;
    uint64_t depth;
    bool ok = reorg_depth_ok(tip, fork, depth);
    bool expected = true;
    if (fork < tip) expected = (tip - fork) <= depth;
    __CPROVER_assert(ok == expected, "reorg_depth_ok exact acceptance");
    if (ok && fork < tip) __CPROVER_assert(tip - fork <= depth, "allowed depth bound");

    bool ok6 = reorg_depth_ok(tip, fork, 6ULL);
    bool expected6 = true;
    if (fork < tip) expected6 = (tip - fork) <= 6ULL;
    __CPROVER_assert(ok6 == expected6, "default max reorg depth is 6");
}

void prove_checkpoint_order() {
    uint8_t has_last_raw;
    uint8_t same_hash_raw;
    __CPROVER_assume(has_last_raw <= 1);
    __CPROVER_assume(same_hash_raw <= 1);
    const bool has_last = has_last_raw != 0;
    const bool same_hash = same_hash_raw != 0;
    uint64_t last_height;
    uint64_t cand_height;
    bool ok = checkpoint_order_ok(has_last, last_height, cand_height, same_hash);
    bool expected =
        !has_last || (cand_height > last_height) ||
        (cand_height == last_height && same_hash);
    __CPROVER_assert(ok == expected, "checkpoint_order_ok exact acceptance");
    if (!has_last) __CPROVER_assert(ok, "first checkpoint accepted");
    if (has_last && cand_height < last_height) __CPROVER_assert(!ok, "rollback rejected");
    if (has_last && cand_height == last_height) {
        __CPROVER_assert(ok == same_hash, "same height requires same hash");
    }
    if (has_last && cand_height > last_height) __CPROVER_assert(ok, "higher accepted");
}

void prove_authority_params() {
    size_t committee;
    size_t quorum;
    bool ok = authority_params_ok(committee, quorum);
    __CPROVER_assert(ok == (committee > 0 && quorum > 0 && quorum <= committee),
                     "authority params exact acceptance");
    if (ok) __CPROVER_assert(quorum > 0 && quorum <= committee, "valid quorum");
}

void prove_signer_index() {
    uint32_t index;
    size_t committee;
    bool ok = signer_index_ok(index, committee);
    __CPROVER_assert(ok == (static_cast<size_t>(index) < committee && committee > 0),
                     "signer index bounded");
    if (ok) __CPROVER_assert(static_cast<size_t>(index) < committee, "index in committee");
}

void prove_signer_indices_unique() {
    uint32_t indices[3];
    size_t count;
    size_t committee;
    __CPROVER_assume(count <= 3);
    const bool ok = signer_indices_unique(indices, count, committee);
    bool expected = true;
    for (size_t i = 0; i < count; ++i) {
        if (!signer_index_ok(indices[i], committee)) expected = false;
        for (size_t j = 0; j < i; ++j) {
            if (indices[j] == indices[i]) expected = false;
        }
    }
    __CPROVER_assert(ok == expected, "unique signer indices exact acceptance");
    const uint32_t good[3] = {0, 1, 2};
    __CPROVER_assert(signer_indices_unique(good, 3, 7), "distinct signers accepted");
    const uint32_t dup[3] = {0, 1, 1};
    __CPROVER_assert(!signer_indices_unique(dup, 3, 7), "duplicate signer rejected");
    const uint32_t out_of_range[2] = {0, 7};
    __CPROVER_assert(!signer_indices_unique(out_of_range, 2, 7), "index 7 rejected");
    __CPROVER_assert(signer_indices_unique((const uint32_t*)0, 0, committee),
                     "empty signer list accepted");
    __CPROVER_assert(!signer_indices_unique((const uint32_t*)0, 1, committee),
                     "null signer list with count > 0 rejected");
}

void prove_quorum_reached() {
    size_t valid;
    size_t quorum;
    bool ok = quorum_reached(valid, quorum);
    __CPROVER_assert(ok == (quorum > 0 && valid >= quorum), "quorum exact acceptance");
    if (ok) __CPROVER_assert(valid >= quorum && quorum > 0, "quorum reached");
}

// --- Mempool policy ---

void prove_dust_output() {
    int64_t value;
    bool ok = dust_output_ok(value);
    __CPROVER_assert(ok == (value >= 546 && value <= 2200000000000000LL),
                     "dust threshold exact acceptance");
    if (ok) __CPROVER_assert(value >= 546 && money_ok(value), "accepted output >= dust");
}

void prove_relay_fee() {
    int64_t fee;
    uint64_t tx_size;
    uint64_t rate;
    const bool ok = relay_fee_ok(fee, tx_size, rate);
    if (!money_ok(fee)) __CPROVER_assert(!ok, "fee outside range rejected");
    if (ok) __CPROVER_assert(money_ok(fee), "accepted fee in range");
    if (money_ok(fee)) {
        if (rate == 0 || tx_size == 0) {
            __CPROVER_assert(ok, "zero rate or zero size accepts valid fee");
        }
        __CPROVER_assert(relay_fee_ok(fee, tx_size, 0),
                         "zero relay rate accepts any valid fee");
    }
    __CPROVER_assert(!relay_fee_ok(0, 1000, 1), "zero fee rejected");
    __CPROVER_assert(relay_fee_ok(1, 1000, 1), "exact relay fee accepted");
    __CPROVER_assert(!relay_fee_ok(1, 1001, 1), "one unit short rejected");
    __CPROVER_assert(relay_fee_ok(2, 1001, 1), "ceil relay fee accepted");
    __CPROVER_assert(relay_fee_ok(100000, 1000, 100000), "high rate accepted");
    __CPROVER_assert(!relay_fee_ok(99999, 1000, 100000), "high rate short rejected");
    __CPROVER_assert(!relay_fee_ok(2200000000000000LL, 18446744073709551615ULL, 2),
                     "overflowing size*rate rejected");
    __CPROVER_assert(
        !relay_fee_ok(2200000000000000LL, 1, 18446744073709551615ULL),
        "huge rate rejected");
}

void prove_mul_u64_overflow() {
    uint64_t a;
    uint64_t b;
    uint64_t out = 0;
    uint64_t z = 0;
    __CPROVER_assert(!mul_u64_overflow(a, 0, z) && z == 0, "multiply by zero");
    z = 0;
    __CPROVER_assert(!mul_u64_overflow(0, b, z) && z == 0, "zero times value");
    z = 0;
    __CPROVER_assert(!mul_u64_overflow(a, 1, z) && z == a, "multiply by one");
    z = 0;
    __CPROVER_assert(!mul_u64_overflow(1, b, z) && z == b, "one times value");
    z = 0;
    __CPROVER_assert(mul_u64_overflow(18446744073709551615ULL, 2, z),
                     "max * 2 overflows");
    z = 0;
    __CPROVER_assert(mul_u64_overflow(4294967296ULL, 4294967296ULL, z),
                     "2^32 * 2^32 overflows");
    z = 0;
    __CPROVER_assert(!mul_u64_overflow(4294967295ULL, 4294967295ULL, z) &&
                         z == 4294967295ULL * 4294967295ULL,
                     "32-bit max square fits");
    z = 0;
    __CPROVER_assert(!mul_u64_overflow(123456789ULL, 987654321ULL, z) &&
                         z == 123456789ULL * 987654321ULL,
                     "sample 32-bit product exact");
    if (a >= 4294967296ULL && b >= 4294967296ULL) {
        z = 0;
        __CPROVER_assert(mul_u64_overflow(a, b, z), "two high halves overflow");
    }
    if (a <= 4294967295ULL && b <= 4294967295ULL) {
        z = 0;
        __CPROVER_assert(!mul_u64_overflow(a, b, z), "32-bit operands never overflow");
    }
}

void prove_fee_rate() {
    int64_t fee;
    uint64_t tx_size;
    uint64_t rate_out = 0;
    const bool ok = fee_rate_ok(fee, tx_size, rate_out);
    if (!money_ok(fee) || tx_size == 0) __CPROVER_assert(!ok, "invalid fee rate rejected");
    if (ok) {
        __CPROVER_assert(money_ok(fee), "accepted fee in range");
        __CPROVER_assert(tx_size > 0, "accepted size > 0");
    }
    if (money_ok(fee)) {
        __CPROVER_assert(ok == (tx_size > 0), "fee rate acceptance");
    }
    uint64_t fixed = 0;
    __CPROVER_assert(fee_rate_ok(1000, 1000, fixed) && fixed == 1000,
                     "fee rate exact value 1000/1000");
    __CPROVER_assert(fee_rate_ok(1, 3, fixed) && fixed == 333,
                     "fee rate integer division 1/3");
    __CPROVER_assert(fee_rate_ok(0, 1000, fixed) && fixed == 0,
                     "zero fee rate is zero");
}

void prove_capacity_add() {
    size_t current;
    size_t add;
    size_t limit;
    const bool ok = capacity_add_ok(current, add, limit);
    bool expected = false;
    if (current <= limit && add <= limit - current) expected = true;
    __CPROVER_assert(ok == expected, "capacity_add_ok exact acceptance");
    if (ok) {
        __CPROVER_assert(current <= limit, "current within limit");
        __CPROVER_assert(add <= limit - current, "remaining capacity sufficient");
    }
}

void prove_tx_sigops() {
    size_t tx_sigops;
    size_t max_sigops;
    const bool ok = tx_sigops_ok(tx_sigops, max_sigops);
    __CPROVER_assert(ok == (tx_sigops <= max_sigops), "sigops limit exact acceptance");
}

void prove_bits_to_target() {
    uint32_t bits;
    uint8_t out[32];
    const bool ok = bits_to_target_bytes(bits, out);
    const uint32_t exponent = bits >> 24;
    const uint32_t mantissa = bits & 0x007fffffu;
    const bool negative = (bits & 0x00800000u) != 0;
    if (negative) __CPROVER_assert(!ok, "negative compact rejected");
    if (!negative && mantissa == 0) {
        __CPROVER_assert(ok, "zero mantissa accepted");
        for (size_t i = 0; i < 32; ++i) __CPROVER_assert(out[i] == 0, "zero target bytes");
    }
    if (!negative && mantissa != 0 && exponent > 32) {
        __CPROVER_assert(!ok, "target larger than 256 bits rejected");
    }
    if (ok && mantissa != 0) {
        if (exponent >= 4) {
            const size_t start = 32 - static_cast<size_t>(exponent);
            for (size_t i = 0; i < start; ++i) {
                __CPROVER_assert(out[i] == 0, "leading zero bytes");
            }
            for (size_t i = start + 3; i < 32; ++i) {
                __CPROVER_assert(out[i] == 0, "trailing zero bytes");
            }
        } else {
            for (size_t i = 0; i < 29; ++i) {
                __CPROVER_assert(out[i] == 0, "small exponent leading zeros");
            }
        }
    }
    __CPROVER_assert(!bits_to_target_bytes(bits, (uint8_t*)0), "null target rejected");
}

void prove_target_to_compact() {
    uint8_t target[32];
    const uint32_t bits = target_bytes_to_compact(target);
    const uint32_t exponent = bits >> 24;
    const uint32_t mantissa = bits & 0x007fffffu;
    if (bits != 0) {
        __CPROVER_assert((bits & 0x00800000u) == 0, "compact never negative");
        __CPROVER_assert(exponent >= 1 && exponent <= 32, "compact exponent in 1..32");
        __CPROVER_assert(mantissa != 0, "compact mantissa nonzero");
    }
    uint8_t zeros[32];
    for (size_t i = 0; i < 32; ++i) zeros[i] = 0;
    __CPROVER_assert(target_bytes_to_compact(zeros) == 0, "zero target encodes to 0");
    uint8_t decoded[32];
    __CPROVER_assert(bits_to_target_bytes(bits, decoded), "compact encoding is decodable");
    if (bits != 0) {
        bool nonzero = false;
        for (size_t i = 0; i < 32; ++i) {
            if (decoded[i] != 0) nonzero = true;
        }
        __CPROVER_assert(nonzero, "nonzero compact decodes to nonzero target");
    }
    __CPROVER_assert(target_bytes_to_compact((const uint8_t*)0) == 0,
                     "null target encodes to 0");
}

void prove_compare_u256() {
    uint8_t a[32];
    uint8_t b[32];
    const int c = compare_u256_be(a, b);
    const int rc = compare_u256_be(b, a);
    __CPROVER_assert(c == -1 || c == 0 || c == 1, "compare returns -1/0/1");
    __CPROVER_assert(rc == -c, "compare antisymmetric");
    bool equal = true;
    for (size_t i = 0; i < 32; ++i) {
        if (a[i] != b[i]) equal = false;
    }
    __CPROVER_assert((c == 0) == equal, "compare zero iff equal");
    __CPROVER_assert(compare_u256_be(a, a) == 0, "compare reflexive");
}

void prove_pow_target_ok() {
    uint32_t bits;
    const uint32_t limit_bits = 0x207fffffu;
    uint8_t target[32];
    uint8_t limit[32];
    const bool ok = pow_target_ok(bits, limit_bits);
    const bool td = bits_to_target_bytes(bits, target);
    const bool ld = bits_to_target_bytes(limit_bits, limit);
    __CPROVER_assert(ld, "pow limit decodes");
    bool nonzero = false;
    for (size_t i = 0; i < 32; ++i) {
        if (target[i] != 0) nonzero = true;
    }
    const bool expected = td && nonzero && compare_u256_be(target, limit) <= 0;
    __CPROVER_assert(ok == expected, "pow_target_ok exact acceptance");
    if (ok) {
        __CPROVER_assert(td, "accepted target decodes");
        __CPROVER_assert(nonzero, "accepted target nonzero");
        __CPROVER_assert(compare_u256_be(target, limit) <= 0, "target <= pow limit");
        __CPROVER_assert((bits & 0x00800000u) == 0, "accepted target not negative");
    }
    __CPROVER_assert(pow_target_ok(0x207fffffu, limit_bits), "pow limit accepted");
    __CPROVER_assert(pow_target_ok(0x1d00ffffu, limit_bits), "hard target accepted");
    __CPROVER_assert(!pow_target_ok(0u, limit_bits), "zero target rejected");
    __CPROVER_assert(!pow_target_ok(0x2100ffffu, limit_bits), "oversized target rejected");
}

void prove_retarget_span() {
    int64_t target_timespan;
    uint64_t first_ts;
    uint64_t last_ts;
    int64_t out = 0;
    const bool ok = retarget_span_ok(target_timespan, first_ts, last_ts, out);
    const bool expected = target_timespan > 0 && target_timespan <= 9223372036854775807LL / 4;
    __CPROVER_assert(ok == expected, "retarget_span_ok exact acceptance");
    if (ok) {
        const int64_t max_span = target_timespan * 4;
        const int64_t min_span = target_timespan / 4;
        __CPROVER_assert(out >= min_span, "retarget clamped >= target/4");
        __CPROVER_assert(out <= max_span, "retarget clamped <= target*4");
        if (last_ts <= first_ts) {
            __CPROVER_assert(out == target_timespan, "no elapsed time keeps target span");
        } else {
            const uint64_t diff = last_ts - first_ts;
            if (diff > static_cast<uint64_t>(max_span)) {
                __CPROVER_assert(out == max_span, "large gap clamps to x4");
            } else if (diff < static_cast<uint64_t>(min_span)) {
                __CPROVER_assert(out == min_span, "small gap clamps to /4");
            } else {
                __CPROVER_assert(out == static_cast<int64_t>(diff), "gap within clamp used");
            }
        }
    }
    int64_t o1 = 0;
    __CPROVER_assert(retarget_span_ok(1209600, 0, 1209600, o1) && o1 == 1209600,
                     "mainnet exact timespan");
    int64_t o2 = 0;
    __CPROVER_assert(retarget_span_ok(1209600, 0, 18446744073709551615ULL, o2) &&
                         o2 == 1209600LL * 4,
                     "mainnet huge gap clamps x4");
    int64_t o3 = 0;
    __CPROVER_assert(retarget_span_ok(1209600, 100, 101, o3) && o3 == 1209600LL / 4,
                     "mainnet tiny gap clamps /4");
}

void prove_add_u256() {
    uint8_t a[32];
    uint8_t b[32];
    uint8_t out[32];
    uint8_t out2[32];
    const bool overflow = add_u256_be(a, b, out);
    const bool overflow2 = add_u256_be(b, a, out2);
    __CPROVER_assert(overflow == overflow2, "carry commutative");
    for (size_t i = 0; i < 32; ++i) {
        __CPROVER_assert(out[i] == out2[i], "addition commutative");
    }
    if (overflow) {
        for (size_t i = 0; i < 32; ++i) {
            __CPROVER_assert(out[i] == 0xff, "saturates to 0xff on overflow");
        }
    }
    if (!overflow) {
        const uint32_t lsb = static_cast<uint32_t>(a[31]) + static_cast<uint32_t>(b[31]);
        __CPROVER_assert(out[31] == static_cast<uint8_t>(lsb & 0xffu), "lsb byte exact");
    }

    uint8_t zero[32];
    for (size_t i = 0; i < 32; ++i) zero[i] = 0;
    uint8_t out_zero[32];
    const bool ov_zero = add_u256_be(zero, b, out_zero);
    __CPROVER_assert(!ov_zero, "zero add never overflows");
    for (size_t i = 0; i < 32; ++i) {
        __CPROVER_assert(out_zero[i] == b[i], "zero is additive identity");
    }

    uint8_t ff[32];
    for (size_t i = 0; i < 32; ++i) ff[i] = 0xff;
    uint8_t out_ff[32];
    const bool ov_ff = add_u256_be(ff, ff, out_ff);
    __CPROVER_assert(ov_ff, "max + max overflows");
    for (size_t i = 0; i < 32; ++i) {
        __CPROVER_assert(out_ff[i] == 0xff, "max + max saturates");
    }
}

int main() {
    prove_add_money();
    prove_tx_fee();
    prove_coinbase_maturity();
    prove_coinbase_reward();
    prove_reorg_depth();
    prove_checkpoint_order();
    prove_authority_params();
    prove_signer_index();
    prove_signer_indices_unique();
    prove_quorum_reached();
    prove_dust_output();
    prove_relay_fee();
    prove_mul_u64_overflow();
    prove_fee_rate();
    prove_capacity_add();
    prove_tx_sigops();
    prove_bits_to_target();
    prove_target_to_compact();
    prove_compare_u256();
    prove_pow_target_ok();
    prove_retarget_span();
    prove_add_u256();
    return 0;
}
