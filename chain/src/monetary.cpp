#include "monetary.hpp"

namespace nq {

bool money_range(int64_t amount) { return amount >= 0 && amount <= kMaxMoney; }

int64_t block_subsidy(uint64_t height) {
    if (height == 0) return 0;
    const uint64_t epoch = (height - 1) / static_cast<uint64_t>(kHalvingInterval);
    if (epoch >= static_cast<uint64_t>(kSubsidyHalvings)) return 0;
    return kInitialSubsidy >> epoch;
}

int64_t premine_at(uint64_t height) { return height == 0 ? kPremine : 0; }

int64_t total_subsidy(uint64_t max_height) {
    int64_t sum = 0;
    // Full eras first, then the tail of the last partial era. All products
    // are bounded (take <= kHalvingInterval, subsidy <= kInitialSubsidy) and
    // every addition is guarded against overflow and clamped to MAX_MONEY.
    uint64_t remaining = max_height;
    const uint64_t halvings = static_cast<uint64_t>(kSubsidyHalvings);
    const uint64_t interval = static_cast<uint64_t>(kHalvingInterval);
    for (uint64_t epoch = 0; epoch < halvings && remaining > 0; ++epoch) {
        const uint64_t take = remaining < interval ? remaining : interval;
        const int64_t subsidy = kInitialSubsidy >> epoch;
        const int64_t era = static_cast<int64_t>(take) * subsidy;
        if (era < 0 || era > kMaxMoney || sum > kMaxMoney - era) return kMaxMoney;
        sum += era;
        remaining -= take;
    }
    return sum;
}

int64_t total_supply(uint64_t max_height) {
    const int64_t sub = total_subsidy(max_height);
    if (sub > kMaxMoney - kPremine) return kMaxMoney;
    return kPremine + sub;
}

bool check_outputs(const int64_t* values, size_t count) {
    if (values == nullptr && count != 0) return false;
    int64_t sum = 0;
    for (size_t i = 0; i < count; ++i) {
        const int64_t v = values[i];
        if (!money_range(v)) return false;
        if (sum > kMaxMoney - v) return false;
        sum += v;
    }
    return true;
}

bool check_tx(int64_t sum_in, const int64_t* values, size_t count, int64_t fee_out) {
    if (!money_range(sum_in)) return false;
    if (!money_range(fee_out)) return false;
    if (!check_outputs(values, count)) return false;
    int64_t sum_out = 0;
    for (size_t i = 0; i < count; ++i) {
        const int64_t v = values[i];
        if (sum_out > kMaxMoney - v) return false;  // cannot overflow
        sum_out += v;
    }
    // Exact accounting: no hidden burn or creation of value.
    if (sum_out > sum_in) return false;
    return (sum_in - sum_out) == fee_out;
}

}  // namespace nq
