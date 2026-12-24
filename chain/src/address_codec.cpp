#include "address_codec.hpp"

#include <stdexcept>

#include "pqc/address.hpp"

namespace nq {
namespace {

constexpr const char kCharset[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
constexpr uint32_t kBech32mConst = 0x2bc830a3u;

std::vector<uint8_t> hrp_expand(const std::string& hrp) {
    std::vector<uint8_t> out;
    out.reserve(hrp.size() * 2 + 1);
    for (char c : hrp) out.push_back(static_cast<uint8_t>(c) >> 5);
    out.push_back(0);
    for (char c : hrp) out.push_back(static_cast<uint8_t>(c) & 31);
    return out;
}

int charset_rev(char c) {
    for (int i = 0; i < 32; ++i) {
        if (kCharset[i] == c) return i;
    }
    return -1;
}

bool convert_bits(const std::vector<uint8_t>& in, int from, int to, bool pad,
                  std::vector<uint8_t>& out) {
    uint32_t acc = 0;
    int bits = 0;
    const uint32_t maxv = (1u << to) - 1u;
    out.clear();
    for (uint8_t v : in) {
        if ((v >> from) != 0) return false;
        acc = (acc << from) | v;
        bits += from;
        while (bits >= to) {
            bits -= to;
            out.push_back(static_cast<uint8_t>((acc >> bits) & maxv));
        }
    }
    if (pad) {
        if (bits > 0) out.push_back(static_cast<uint8_t>((acc << (to - bits)) & maxv));
    } else if (bits >= from || ((acc << (to - bits)) & maxv) != 0) {
        return false;
    }
    return true;
}

}  // namespace

uint32_t bech32_polymod(const std::vector<uint8_t>& values) {
    static const uint32_t kGen[5] = {0x3b6a57b2u, 0x26508e6du, 0x1ea119fau, 0x3d4233ddu,
                                     0x2a1462b3u};
    uint32_t chk = 1;
    for (uint8_t x : values) {
        const uint32_t b = chk >> 25;
        chk = ((chk & 0x1ffffffu) << 5) ^ x;
        for (int i = 0; i < 5; ++i) {
            if ((b >> i) & 1u) chk ^= kGen[i];
        }
    }
    return chk;
}

std::vector<uint8_t> bech32m_create_checksum(const std::string& hrp,
                                             const std::vector<uint8_t>& data) {
    std::vector<uint8_t> values = hrp_expand(hrp);
    values.insert(values.end(), data.begin(), data.end());
    values.insert(values.end(), 6, 0);
    const uint32_t pm = bech32_polymod(values) ^ kBech32mConst;
    std::vector<uint8_t> out(6);
    for (int i = 0; i < 6; ++i) out[i] = static_cast<uint8_t>((pm >> (5 * (5 - i))) & 31);
    return out;
}

bool bech32m_verify_checksum(const std::string& hrp, const std::vector<uint8_t>& data) {
    std::vector<uint8_t> values = hrp_expand(hrp);
    values.insert(values.end(), data.begin(), data.end());
    return bech32_polymod(values) == kBech32mConst;
}

std::string encode_address(const Bytes& address) {
    if (address.size() != kAddressSize) {
        throw std::invalid_argument("address must be 64 bytes");
    }
    std::vector<uint8_t> data;
    if (!convert_bits(address, 8, 5, true, data)) {
        throw std::invalid_argument("address conversion failed");
    }
    const std::vector<uint8_t> chk = bech32m_create_checksum("bqt", data);
    std::string out = "bqt1";
    for (uint8_t v : data) out.push_back(kCharset[v]);
    for (uint8_t v : chk) out.push_back(kCharset[v]);
    return out;
}

bool decode_address(const std::string& text, Bytes& out) {
    if (text.size() == 128) {
        try {
            Bytes b = from_hex(text);
            if (b.size() == kAddressSize) {
                out = std::move(b);
                return true;
            }
        } catch (const std::exception&) {
            return false;
        }
        return false;
    }
    if (text.empty()) return false;
    bool has_lower = false;
    bool has_upper = false;
    for (char c : text) {
        if (c >= 'a' && c <= 'z') has_lower = true;
        else if (c >= 'A' && c <= 'Z') has_upper = true;
    }
    if (has_lower && has_upper) return false;
    std::string s = text;
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    const size_t sep = s.rfind('1');
    if (sep == std::string::npos || sep == 0 || sep + 7 > s.size()) return false;
    const std::string hrp = s.substr(0, sep);
    if (hrp != "bqt") return false;
    std::vector<uint8_t> data;
    for (size_t i = sep + 1; i < s.size(); ++i) {
        const int v = charset_rev(s[i]);
        if (v < 0) return false;
        data.push_back(static_cast<uint8_t>(v));
    }
    if (data.size() < 6) return false;
    if (!bech32m_verify_checksum(hrp, data)) return false;
    std::vector<uint8_t> payload(data.begin(), data.end() - 6);
    std::vector<uint8_t> bytes;
    if (!convert_bits(payload, 5, 8, false, bytes)) return false;
    if (bytes.size() != kAddressSize) return false;
    out = std::move(bytes);
    return true;
}

}  // namespace nq
