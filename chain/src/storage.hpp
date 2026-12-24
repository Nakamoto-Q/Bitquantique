#pragma once

#include <string>

#include "chainstate.hpp"
#include "genesis.hpp"
#include "mempool.hpp"

namespace nq {

// Persists the active chain (blocks 1..tip), known checkpoints and mempool
// transactions in a single binary state file (atomic write via temp + rename).
bool save_state(const std::string& path, const ChainState& chain, const Mempool& mempool,
                std::string* error = nullptr);

// Rebuilds the state from disk: verifies genesis/authorities/genesis checkpoint,
// replays the stored blocks through accept_block (full validation), re-adds
// checkpoints and mempool transactions. `mempool` should be empty on entry.
bool load_state(const std::string& path, const GenesisBlock& genesis,
                const AuthoritySet& authorities, const SignedCheckpoint& genesis_cp,
                ChainState& chain, Mempool& mempool,
                const ChainStateParams& params = ChainStateParams{},
                std::string* error = nullptr);

}  // namespace nq
