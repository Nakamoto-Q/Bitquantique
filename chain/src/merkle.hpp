#pragma once

#include <vector>

#include "pqc/bytes.hpp"

namespace nq {

// Merkle tree over 64-byte txids, domain-separated with SHA3-512.
// Odd levels duplicate the last node (Bitcoin-style); duplicate txids are
// rejected at block validation, not by the tree itself.
Bytes merkle_leaf(const Bytes& txid);
Bytes merkle_node(const Bytes& left, const Bytes& right);
Bytes merkle_root(const std::vector<Bytes>& txids);

}  // namespace nq
