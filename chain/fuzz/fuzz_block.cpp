#include <cstddef>
#include <cstdint>
#include <string>

#include "block.hpp"
#include "primitives.hpp"

using namespace nq;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    try {
        const Bytes input(data, data + size);
        std::string err;
        Block block;
        if (!deserialize_block(input, block, &err)) return 0;
        const Bytes roundtrip = serialize_block(block);
        Block block2;
        if (deserialize_block(roundtrip, block2, &err)) {
            (void)compute_merkle_root(block2.txs);
        }
        if (block.header.height <= 0xffffffffULL) {
            (void)validate_block_structure(block, block.header.height, block.header.prev_hash,
                                           &err);
        }
    } catch (...) {
    }
    return 0;
}
