#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#include "pqc/bytes.hpp"

namespace nq {

// Bech32m address encoding for 64-byte NAKAMOTO-Q addresses:
// HRP "bqt", payload = 64 bytes converted 8->5 bits, Bech32m checksum (BIP-350).
// Example: bqt1qqq... (113 characters). 128-char hex is also accepted by decode.

uint32_t bech32_polymod(const std::vector<uint8_t>& values);
std::vector<uint8_t> bech32m_create_checksum(const std::string& hrp,
                                             const std::vector<uint8_t>& data);
bool bech32m_verify_checksum(const std::string& hrp, const std::vector<uint8_t>& data);

std::string encode_address(const Bytes& address);  // throws std::invalid_argument if size != 64
bool decode_address(const std::string& text, Bytes& out);  // bech32m bqt1... or 128-hex

}  // namespace nq
