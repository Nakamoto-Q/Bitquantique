#pragma once

#include <cstdint>

#include "block.hpp"

namespace nq {

// RandomX proof-of-work (32-byte digest of the serialized header).
Bytes pow_hash(const BlockHeader& header);
bool check_pow(const BlockHeader& header);

// Compact target encoding (Bitcoin-style nBits) and difficulty retargeting.
uint32_t compact_from_target(const Bytes& target_be_32);
bool pow_target_valid(uint32_t bits);  // valid encoding and not easier than pow_limit_bits()
uint32_t calculate_next_bits(uint32_t prev_bits, uint64_t first_timestamp,
                             uint64_t last_timestamp);

}  // namespace nq
