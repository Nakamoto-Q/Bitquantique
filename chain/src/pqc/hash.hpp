#pragma once

#include "bytes.hpp"

namespace nq {

Bytes sha3_512(const uint8_t* data, size_t size);
Bytes sha3_512(const Bytes& data);
Bytes shake256(const uint8_t* data, size_t size, size_t out_size);
Bytes shake256(const Bytes& data, size_t out_size);

}  // namespace nq
