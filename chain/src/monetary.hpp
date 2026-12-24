#pragma once

#include <cstddef>
#include <cstdint>

namespace nq {

constexpr int64_t kCoin = 100000000LL;                          // 10^8 base units
constexpr int64_t kMaxMoney = 22000000LL * kCoin;               // 2.2e15, fits int64
constexpr int64_t kPremine = 1000000LL * kCoin;                 // block 0 allocation
constexpr size_t kPremineAllocations = 4;                       // 4 wallets
constexpr int64_t kPreminePerAllocation = 250000LL * kCoin;     // 250 000 each
constexpr int64_t kInitialSubsidy = 50LL * kCoin;               // 50 units per block
constexpr int64_t kHalvingInterval = 210000;                    // blocks per era
constexpr int64_t kSubsidyHalvings = 64;
constexpr int64_t kCoinbaseMaturity = 100;
constexpr int64_t kDust = 546;

// A valid amount is in [0, kMaxMoney].
bool money_range(int64_t amount);

// Block subsidy for `height`. Height 0 carries no subsidy (premine only).
// Epochs are anchored on height 1: heights 1..210000 -> 50, 210001..420000 -> 25, ...
int64_t block_subsidy(uint64_t height);

// Premine granted to the genesis output (block 0 only).
int64_t premine_at(uint64_t height);

// Sum of block subsidies for heights 1..max_height inclusive.
int64_t total_subsidy(uint64_t max_height);

// Total supply after `max_height` blocks (premine + subsidies), clamped to kMaxMoney.
int64_t total_supply(uint64_t max_height);

// All outputs must be in range and their sum must fit within kMaxMoney.
bool check_outputs(const int64_t* values, size_t count);

// Exact tx accounting: sum_in must equal sum_out + fee_out, with all amounts
// in [0, kMaxMoney]. Rejects any overflow, negative fee or hidden value burn.
bool check_tx(int64_t sum_in, const int64_t* values, size_t count, int64_t fee_out);

}  // namespace nq
