#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_set>

#include "pqc/bytes.hpp"

namespace nq {

struct VerifiedCacheStats {
    uint64_t hits = 0;
    uint64_t misses = 0;
    uint64_t inserts = 0;
    size_t size = 0;
};

class VerifiedInputCache {
  public:
    explicit VerifiedInputCache(size_t capacity = 200000);

    bool contains(const Bytes& wtxid, uint32_t input_index,
                  const Bytes& prevout_address) const;
    void remember(const Bytes& wtxid, uint32_t input_index, const Bytes& prevout_address);
    void clear();
    VerifiedCacheStats stats() const;

  private:
    static std::string make_key(const Bytes& wtxid, uint32_t input_index,
                                const Bytes& prevout_address);

    mutable std::mutex mu_;
    std::unordered_set<std::string> entries_;
    size_t capacity_;
    mutable VerifiedCacheStats stats_;
};

VerifiedInputCache& verified_input_cache();
void clear_verified_input_cache();
VerifiedCacheStats verified_input_cache_stats();

}  // namespace nq
