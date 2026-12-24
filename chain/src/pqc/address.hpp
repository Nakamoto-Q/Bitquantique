#pragma once

#include "bytes.hpp"

namespace nq {

constexpr size_t kAddressSize = 64;

// Address = SHA3-512("NQ-ADDR-v1" || hybrid_public_key).
Bytes address_from_public_key(const Bytes& hybrid_pk);
bool is_valid_address(const Bytes& address);

}  // namespace nq
