#pragma once

#include <cstddef>
#include <cstdint>

#include "monetary.hpp"

namespace nq {

// Chain parameters of NAKAMOTO-Q, an independent post-quantum electronic cash experiment.
inline constexpr const char* kChainName = "Bitquantique";
inline constexpr const char* kCurrencyName = "Bitquantique";
inline constexpr const char* kCurrencyTicker = "BQT";
inline constexpr const char* kGenesisName = "Exode";

// Genesis block (block 0) is named "Exode": it carries the 1 000 000 premine.
inline constexpr uint64_t kGenesisHeight = 0;
inline constexpr const char* kGenesisMessage =
    "Exode - Bitquantique genesis - 21/12/2026 - quantum-resistant hybrid chain";

inline constexpr int64_t kTargetSpacingSeconds = 600;  // 10 minutes
inline constexpr uint32_t kMainnetPowLimitBits = 0x1e0fffffu;  // mainnet maximum target (easiest allowed)
inline constexpr uint32_t kDevPowLimitBits = 0x207fffffu;      // dev/test only (trivial difficulty)
inline uint32_t& pow_limit_bits_ref() {
    static uint32_t v = kMainnetPowLimitBits;
    return v;
}
inline uint32_t pow_limit_bits() { return pow_limit_bits_ref(); }
inline void set_pow_limit_bits_for_tests(uint32_t v) { pow_limit_bits_ref() = v; }
inline constexpr uint32_t kPowLimitBits = kDevPowLimitBits;  // legacy dev name used by tests
inline constexpr uint64_t kGenesisTimestamp = 1797811200ULL;  // 2026-12-21 00:00:00 UTC
inline constexpr uint64_t kDifficultyAdjustmentInterval = 2016;
inline constexpr uint64_t kCheckpointInterval = 100;
inline constexpr uint64_t kCheckpointQuorum = 5;
inline constexpr uint64_t kCheckpointCommitteeSize = 7;
inline constexpr uint64_t kMaxReorgDepth = 6;
inline constexpr uint64_t kBlockWeightLimit = 32ULL * 1024ULL * 1024ULL;  // 32 MB

// Anti-DoS / consensus bounds.
inline constexpr size_t kMaxBlockSigops = 2048;  // hybrid signature verifications per block
inline constexpr uint64_t kMaxFutureBlockDrift = 7200;  // 2 hours max clock drift
inline constexpr uint64_t kMedianTimePastWindow = 11;  // blocks in median-time-past

inline constexpr int64_t kGenesisPremine = kPremine;

}  // namespace nq
