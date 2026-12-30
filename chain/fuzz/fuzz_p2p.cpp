#include <cstddef>
#include <cstdint>
#include <string>

#include "p2p.hpp"
#include "primitives.hpp"
#include "transport.hpp"

using namespace nq;

namespace {

void fuzz_payload(MsgType type, const Bytes& payload) {
    std::string err;
    if (type == MsgType::Version) {
        VersionMsg v;
        (void)decode_version(payload, v, &err);
    } else if (type == MsgType::Inv || type == MsgType::GetData) {
        InvMsg inv;
        (void)decode_inv(payload, 100000, inv, &err);
    } else if (type == MsgType::Checkpoint) {
        SignedCheckpoint cp;
        (void)decode_checkpoint(payload, cp, &err);
    } else if (type == MsgType::Tx) {
        Transaction tx;
        (void)deserialize_tx_full(payload, tx, &err);
    } else if (type == MsgType::Block) {
        Block block;
        (void)deserialize_block(payload, block, &err);
    } else if (type == MsgType::GetBlocks || type == MsgType::GetHeaders) {
        LocatorMsg loc;
        (void)decode_locator(payload, 64, loc, &err);
    } else if (type == MsgType::Headers) {
        HeadersMsg hm;
        (void)decode_headers(payload, 2000, hm, &err);
    } else if (type == MsgType::SendCmpct) {
        SendCmpctMsg sc;
        (void)decode_sendcmpct(payload, sc, &err);
    } else if (type == MsgType::GetCompactBlock) {
        CompactBlockRequest req;
        (void)decode_compact_block_request(payload, req, &err);
    } else if (type == MsgType::CompactBlock) {
        CompactBlockMsg cb;
        (void)decode_compact_block(payload, 100000, cb, &err);
    } else if (type == MsgType::GetBlockTxn) {
        GetBlockTxnMsg req;
        (void)decode_get_block_txn(payload, 10000, req, &err);
    } else if (type == MsgType::BlockTxn) {
        BlockTxnMsg bt;
        (void)decode_block_txn(payload, 10000, bt, &err);
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    try {
        constexpr size_t kMaxPayload = 34ULL * 1024ULL * 1024ULL;
        const Bytes input(data, data + size);
        std::string err;

        // Direct decoder fuzzing (no valid frame needed): reaches compact block
        // relay codecs and all other payload decoders immediately.
        {
            SendCmpctMsg sc;
            (void)decode_sendcmpct(input, sc, &err);
            CompactBlockRequest req;
            (void)decode_compact_block_request(input, req, &err);
            CompactBlockMsg cb;
            (void)decode_compact_block(input, 100000, cb, &err);
            GetBlockTxnMsg gt;
            (void)decode_get_block_txn(input, 10000, gt, &err);
            BlockTxnMsg bt;
            (void)decode_block_txn(input, 10000, bt, &err);
        }

        MsgType type;
        Bytes payload;
        if (decode_message(input, kMaxPayload, type, payload, &err)) {
            fuzz_payload(type, payload);
        }

        FrameReader reader(kMaxPayload);
        if (reader.feed(data, size, &err)) {
            Bytes raw;
            size_t frames = 0;
            while (frames < 64) {
                const FrameReader::Status st = reader.next(raw, &err);
                if (st != FrameReader::Status::Message) break;
                ++frames;
                MsgType ftype;
                Bytes fpayload;
                if (!decode_message(raw, kMaxPayload, ftype, fpayload, &err)) continue;
                fuzz_payload(ftype, fpayload);
            }
        }
    } catch (...) {
    }
    return 0;
}
