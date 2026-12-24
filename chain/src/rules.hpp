#pragma once

#include <cstddef>
#include <cstdint>

namespace nq {

// Pure consensus policy helpers. They contain no STL and no __int128 so the
// real implementations can be compiled and proven directly with CBMC
// (formal/cbmc/rules_harness.cpp). Production modules call these functions.

// --- UTXO / fees ---
bool add_money_checked(int64_t a, int64_t b, int64_t& out);
bool tx_fee_ok(int64_t sum_in, int64_t sum_out, int64_t& fee_out);
bool coinbase_input_mature(bool coinbase, uint64_t created_height, uint64_t spend_height);
bool coinbase_reward_ok(int64_t subsidy, int64_t fees, int64_t coinbase_sum);

// --- Finality / checkpoint quorum ---
bool reorg_depth_ok(uint64_t tip_height, uint64_t fork_height, uint64_t max_depth);
bool checkpoint_order_ok(bool has_last, uint64_t last_height, uint64_t cand_height,
                         bool same_hash);
bool authority_params_ok(size_t committee_size, size_t quorum);
bool signer_index_ok(uint32_t index, size_t committee_size);
bool signer_indices_unique(const uint32_t* indices, size_t count, size_t committee_size);
bool quorum_reached(size_t valid, size_t quorum);

// --- Mempool policy ---
bool dust_output_ok(int64_t value);
bool relay_fee_ok(int64_t fee, uint64_t tx_size, uint64_t rate_per_kb);
// Multiplies two uint64 values; returns true on overflow (out untouched).
bool mul_u64_overflow(uint64_t a, uint64_t b, uint64_t& out);
bool fee_rate_ok(int64_t fee, uint64_t tx_size, uint64_t& out_rate);
bool capacity_add_ok(size_t current, size_t add, size_t limit);
bool tx_sigops_ok(size_t tx_sigops, size_t max_sigops);

// --- Difficulty / chainwork ---
bool bits_to_target_bytes(uint32_t bits, uint8_t out[32]);
uint32_t target_bytes_to_compact(const uint8_t target[32]);
int compare_u256_be(const uint8_t a[32], const uint8_t b[32]);
bool pow_target_ok(uint32_t bits, uint32_t pow_limit_bits);
bool retarget_span_ok(int64_t target_timespan, uint64_t first_ts, uint64_t last_ts,
                      int64_t& out);
// Adds two 32-byte big-endian numbers. Returns true and saturates to 0xff..ff
// on carry out (matching the saturating chainwork rule).
bool add_u256_be(const uint8_t a[32], const uint8_t b[32], uint8_t out[32]);

}  // namespace nq
