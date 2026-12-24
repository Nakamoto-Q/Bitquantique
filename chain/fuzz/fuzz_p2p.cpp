#include <cstddef>
#include <cstdint>
#include <string>

#include "p2p.hpp"
#include "primitives.hpp"
#include "transport.hpp"

using namespace nq;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    try {
        const Bytes input(data, data + size);
        std::string err;
        MsgType type;
        Bytes payload;
        if (decode_message(input, 1024ULL * 1024ULL, type, payload, &err)) {
            if (type == MsgType::Version) {
                VersionMsg v;
                (void)decode_version(payload, v, &err);
            } else if (type == MsgType::Inv || type == MsgType::GetData) {
                InvMsg inv;
                (void)decode_inv(payload, 100000, inv, &err);
            } else if (type == MsgType::Checkpoint) {
                SignedCheckpoint cp;
                (void)decode_checkpoint(payload, cp, &err);
            } else if (type == MsgType::GetBlocks || type == MsgType::GetHeaders) {
                LocatorMsg loc;
                (void)decode_locator(payload, 64, loc, &err);
            } else if (type == MsgType::Headers) {
                HeadersMsg hm;
                (void)decode_headers(payload, 2000, hm, &err);
            }
        }

        FrameReader reader(1024ULL * 1024ULL);
        if (reader.feed(data, size, &err)) {
            Bytes raw;
            size_t frames = 0;
            while (frames < 64) {
                const FrameReader::Status st = reader.next(raw, &err);
                if (st != FrameReader::Status::Message) break;
                ++frames;
                MsgType ftype;
                Bytes fpayload;
                if (!decode_message(raw, 1024ULL * 1024ULL, ftype, fpayload, &err)) continue;
                if (ftype == MsgType::Version) {
                    VersionMsg v;
                    (void)decode_version(fpayload, v, &err);
                } else if (ftype == MsgType::Inv || ftype == MsgType::GetData) {
                    InvMsg inv;
                    (void)decode_inv(fpayload, 100000, inv, &err);
                } else if (ftype == MsgType::Checkpoint) {
                    SignedCheckpoint cp;
                    (void)decode_checkpoint(fpayload, cp, &err);
                } else if (ftype == MsgType::Tx) {
                    Transaction tx;
                    (void)deserialize_tx_full(fpayload, tx, &err);
                } else if (ftype == MsgType::Block) {
                    Block block;
                    (void)deserialize_block(fpayload, block, &err);
                } else if (ftype == MsgType::GetBlocks || ftype == MsgType::GetHeaders) {
                    LocatorMsg loc;
                    (void)decode_locator(fpayload, 64, loc, &err);
                } else if (ftype == MsgType::Headers) {
                    HeadersMsg hm;
                    (void)decode_headers(fpayload, 2000, hm, &err);
                }
            }
        }
    } catch (...) {
    }
    return 0;
}
