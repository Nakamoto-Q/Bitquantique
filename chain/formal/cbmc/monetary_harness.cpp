// CBMC proof harness for src/monetary.* (critical monetary arithmetic).
// Built together with the real src/monetary.cpp via formal/cbmc/run_cbmc.sh.
#include "monetary.hpp"

using namespace nq;

static constexpr int64_t kTotalReal = 2199999997690000LL;
static constexpr int64_t kTotalSubsidyReal = 2099999997690000LL;

void prove_money_range() {
    int64_t x;
    bool r = money_range(x);
    if (r) {
        __CPROVER_assert(x >= 0, "money_range true implies x >= 0");
        __CPROVER_assert(x <= kMaxMoney, "money_range true implies x <= MAX_MONEY");
    } else {
        __CPROVER_assert(x < 0 || x > kMaxMoney, "money_range false implies out of range");
    }
}

void prove_block_subsidy() {
    uint64_t h;
    int64_t s = block_subsidy(h);
    __CPROVER_assert(s >= 0, "subsidy non-negative");
    __CPROVER_assert(s <= kInitialSubsidy, "subsidy <= initial subsidy");
    if (h == 0) __CPROVER_assert(s == 0, "height 0 subsidy is 0");
    if (h >= 1 && h <= static_cast<uint64_t>(kHalvingInterval)) {
        __CPROVER_assert(s == kInitialSubsidy, "first era subsidy is 50 BQT");
    }
    if (h > static_cast<uint64_t>(kSubsidyHalvings) * static_cast<uint64_t>(kHalvingInterval)) {
        __CPROVER_assert(s == 0, "no subsidy past the last era");
    }
}

void prove_total_subsidy() {
    uint64_t h;
    int64_t s = total_subsidy(h);
    __CPROVER_assert(s >= 0, "total_subsidy non-negative");
    __CPROVER_assert(s <= kTotalSubsidyReal, "total_subsidy bounded by real emission");
    __CPROVER_assert(total_subsidy(0) == 0, "zero height has zero subsidy");
    __CPROVER_assert(total_subsidy(1) == kInitialSubsidy, "first block subsidy");
    __CPROVER_assert(total_subsidy(210000) == 210000LL * kInitialSubsidy,
                     "first era total subsidy");
    __CPROVER_assert(total_subsidy(18446744073709551615ULL) == kTotalSubsidyReal,
                     "all eras total subsidy exact");
}

void prove_total_supply() {
    uint64_t h;
    int64_t t = total_supply(h);
    __CPROVER_assert(t >= kPremine, "supply includes premine");
    __CPROVER_assert(t <= kTotalReal, "supply bounded by real total");
    __CPROVER_assert(t <= kMaxMoney, "supply <= MAX_MONEY");
    __CPROVER_assert(total_supply(0) == kPremine, "height 0 supply is premine");
    __CPROVER_assert(total_supply(18446744073709551615ULL) == kTotalReal,
                     "all eras total supply exact");
    __CPROVER_assert(total_supply(1) == kPremine + kInitialSubsidy, "first subsidy added");
}

void prove_check_outputs() {
    int64_t values[8];
    size_t count;
    __CPROVER_assume(count <= 8);
    bool ok = check_outputs(values, count);

    int64_t sum = 0;
    bool all_valid = true;
    for (size_t i = 0; i < count; ++i) {
        if (!money_range(values[i])) all_valid = false;
        if (all_valid && sum <= kMaxMoney - values[i]) {
            sum += values[i];
        } else if (all_valid) {
            sum = kMaxMoney + 1;
        }
    }
    if (ok) {
        __CPROVER_assert(all_valid, "accepted outputs all in money range");
        __CPROVER_assert(sum <= kMaxMoney, "accepted outputs sum <= MAX_MONEY");
    }
    if (!all_valid) {
        __CPROVER_assert(!ok, "invalid output rejected");
    }
    __CPROVER_assert(check_outputs((const int64_t*)0, 0), "null buffer with count 0 accepted");
    __CPROVER_assert(!check_outputs((const int64_t*)0, 1), "null buffer with count > 0 rejected");
}

void prove_check_tx() {
    int64_t values[4];
    size_t count;
    int64_t sum_in;
    int64_t fee_out;
    __CPROVER_assume(count <= 4);
    bool ok = check_tx(sum_in, values, count, fee_out);

    bool all_valid = true;
    int64_t sum_out = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!money_range(values[i])) all_valid = false;
    }
    if (ok) {
        __CPROVER_assert(money_range(sum_in), "accepted tx input sum in range");
        __CPROVER_assert(money_range(fee_out), "accepted tx fee in range");
        __CPROVER_assert(all_valid, "accepted tx outputs in range");
        for (size_t i = 0; i < count; ++i) {
            __CPROVER_assert(values[i] >= 0 && values[i] <= kMaxMoney,
                             "accepted output element in range");
        }
    }
    if (all_valid) {
        for (size_t i = 0; i < count; ++i) sum_out += values[i];
        if (sum_out <= kMaxMoney && money_range(sum_in) && money_range(fee_out)) {
            __CPROVER_assert(
                ok == (sum_in == sum_out + fee_out),
                "exact conservation: accepted iff sum_in == sum_out + fee");
        }
    }
}

int main() {
    prove_money_range();
    prove_block_subsidy();
    prove_total_subsidy();
    prove_total_supply();
    prove_check_outputs();
    prove_check_tx();
    return 0;
}
