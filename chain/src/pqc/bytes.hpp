#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace nq {

using Bytes = std::vector<uint8_t>;

std::string to_hex(const uint8_t* data, size_t size);
std::string to_hex(const Bytes& data);
Bytes from_hex(const std::string& hex);

Bytes concat(const Bytes& a, const Bytes& b);

}  // namespace nq
