#include "merkle.hpp"

#include <stdexcept>

#include "pqc/hash.hpp"

namespace nq {

Bytes merkle_leaf(const Bytes& txid) {
    if (txid.size() != 64) throw std::invalid_argument("merkle leaf must be 64 bytes");
    static const char kDom[] = "NQ-MERKLE-LEAF-v1";
    Bytes buf(kDom, kDom + sizeof(kDom) - 1);
    buf.insert(buf.end(), txid.begin(), txid.end());
    return sha3_512(buf);
}

Bytes merkle_node(const Bytes& left, const Bytes& right) {
    if (left.size() != 64 || right.size() != 64) {
        throw std::invalid_argument("merkle node inputs must be 64 bytes");
    }
    static const char kDom[] = "NQ-MERKLE-NODE-v1";
    Bytes buf(kDom, kDom + sizeof(kDom) - 1);
    buf.insert(buf.end(), left.begin(), left.end());
    buf.insert(buf.end(), right.begin(), right.end());
    return sha3_512(buf);
}

Bytes merkle_root(const std::vector<Bytes>& txids) {
    if (txids.empty()) throw std::invalid_argument("merkle root of empty set");
    std::vector<Bytes> level;
    level.reserve(txids.size());
    for (const auto& t : txids) level.push_back(merkle_leaf(t));
    while (level.size() > 1) {
        std::vector<Bytes> next;
        next.reserve((level.size() + 1) / 2);
        for (size_t i = 0; i < level.size(); i += 2) {
            const Bytes& left = level[i];
            const Bytes& right = (i + 1 < level.size()) ? level[i + 1] : level[i];
            next.push_back(merkle_node(left, right));
        }
        level = std::move(next);
    }
    return level[0];
}

}  // namespace nq
