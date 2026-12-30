#include "verified_cache.hpp"

#include <cstring>

namespace nq {

VerifiedInputCache::VerifiedInputCache(size_t capacity)
    : capacity_(capacity == 0 ? 1 : capacity) {}

std::string VerifiedInputCache::make_key(const Bytes& wtxid, uint32_t input_index,
                                         const Bytes& prevout_address) {
    std::string key;
    key.resize(wtxid.size() + 4 + prevout_address.size());
    size_t pos = 0;
    if (!wtxid.empty()) {
        std::memcpy(key.data(), wtxid.data(), wtxid.size());
        pos += wtxid.size();
    }
    key[pos++] = static_cast<char>(input_index & 0xffu);
    key[pos++] = static_cast<char>((input_index >> 8) & 0xffu);
    key[pos++] = static_cast<char>((input_index >> 16) & 0xffu);
    key[pos++] = static_cast<char>((input_index >> 24) & 0xffu);
    if (!prevout_address.empty()) {
        std::memcpy(key.data() + pos, prevout_address.data(), prevout_address.size());
    }
    return key;
}

bool VerifiedInputCache::contains(const Bytes& wtxid, uint32_t input_index,
                                  const Bytes& prevout_address) const {
    const std::string key = make_key(wtxid, input_index, prevout_address);
    std::lock_guard<std::mutex> lock(mu_);
    if (entries_.find(key) != entries_.end()) {
        ++stats_.hits;
        return true;
    }
    ++stats_.misses;
    return false;
}

void VerifiedInputCache::remember(const Bytes& wtxid, uint32_t input_index,
                                  const Bytes& prevout_address) {
    const std::string key = make_key(wtxid, input_index, prevout_address);
    std::lock_guard<std::mutex> lock(mu_);
    if (entries_.size() >= capacity_) entries_.clear();
    if (entries_.insert(key).second) ++stats_.inserts;
}

void VerifiedInputCache::clear() {
    std::lock_guard<std::mutex> lock(mu_);
    entries_.clear();
    stats_ = VerifiedCacheStats{};
}

VerifiedCacheStats VerifiedInputCache::stats() const {
    std::lock_guard<std::mutex> lock(mu_);
    VerifiedCacheStats out = stats_;
    out.size = entries_.size();
    return out;
}

VerifiedInputCache& verified_input_cache() {
    static VerifiedInputCache cache;
    return cache;
}

void clear_verified_input_cache() { verified_input_cache().clear(); }

VerifiedCacheStats verified_input_cache_stats() { return verified_input_cache().stats(); }

}  // namespace nq
