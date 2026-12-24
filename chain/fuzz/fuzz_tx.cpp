#include <cstddef>
#include <cstdint>
#include <string>

#include "pqc/address.hpp"
#include "pqc/sig.hpp"
#include "primitives.hpp"
#include "tx.hpp"

using namespace nq;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    try {
        const Bytes input(data, data + size);
        std::string err;
        Transaction tx;
        if (!deserialize_tx_full(input, tx, &err)) return 0;
        (void)validate_tx_structure(tx);
        (void)txid(tx);
        (void)wtxid(tx);
        const Bytes roundtrip = serialize_tx_full(tx);
        Transaction tx2;
        if (deserialize_tx_full(roundtrip, tx2, &err)) {
            (void)(txid(tx2) == txid(tx));
        }
        for (size_t i = 0; i < tx.inputs.size() && i < 2; ++i) {
            (void)sighash(tx, i);
            const TxIn& in = tx.inputs[i];
            if (in.public_key.size() != kHybridPublicKeySize ||
                in.signature.size() != kHybridSignatureSize) {
                continue;
            }
            try {
                const Bytes addr = address_from_public_key(in.public_key);
                (void)verify_input(tx, i, addr);
            } catch (...) {
            }
        }
    } catch (...) {
    }
    return 0;
}
