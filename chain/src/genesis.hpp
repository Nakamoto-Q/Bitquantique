#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#include "block.hpp"
#include "pqc/bytes.hpp"
#include "utxo.hpp"

namespace nq {

struct PremineOutput {
    Bytes address;   // 64-byte NAKAMOTO-Q address
    int64_t amount = 0;  // base units (1 unit = 10^8)
};

struct GenesisBlock {
    std::string name;                    // "Exode"
    std::vector<PremineOutput> premine;  // 4 allocations of 250 000 units
    int64_t total_amount = 0;            // must equal kPremine (1 000 000 units)
    Bytes hash;                          // SHA3-512 commitment to the genesis
};

// Validates name, allocations (4 x 250 000), addresses and total; computes the hash.
// Throws std::invalid_argument on any inconsistency.
GenesisBlock build_genesis(const std::string& name, const std::vector<PremineOutput>& premine);

// Recomputes the commitment and checks it matches genesis.hash.
bool verify_genesis(const GenesisBlock& genesis);

struct GenesisState {
    Block block;        // Exode block (height 0): coinbase with the 4 premine outputs
    UtxoSet utxo;       // 4 premine UTXOs, coinbase=true, height=0
    Bytes block_id;     // canonical genesis id = genesis.hash (anchor for block 1 prev_hash)
};

// Builds the Exode block + premine UTXO set from a verified GenesisBlock.
GenesisState make_genesis_state(const GenesisBlock& genesis);

// Parses genesis_allocation.json (chain, ticker, genesis_name, genesis_hash,
// total_amount, outputs[{wallet,address,amount}]) and validates the commitment.
bool parse_genesis_allocation_json(const std::string& json, GenesisBlock& out,
                                   std::string* error = nullptr);

}  // namespace nq
