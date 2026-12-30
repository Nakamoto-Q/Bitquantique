#include "address.hpp"

#include <stdexcept>

#include "hash.hpp"
#include "sig.hpp"

namespace nq {

Bytes address_from_public_key(const Bytes& hybrid_pk) {
    if (hybrid_pk.size() != kHybridPublicKeySize) {
        throw std::invalid_argument("address: bad hybrid public key size");
    }
    static const char kDomain[] = "NQ-ADDR-v1";
    Bytes input;
    input.reserve(sizeof(kDomain) - 1 + hybrid_pk.size());
    input.insert(input.end(), kDomain, kDomain + sizeof(kDomain) - 1);
    input.insert(input.end(), hybrid_pk.begin(), hybrid_pk.end());
    Bytes out = sha3_512(input);
    out.resize(kAddressSize);
    return out;
}

bool is_valid_address(const Bytes& address) { return address.size() == kAddressSize; }

}  // namespace nq
