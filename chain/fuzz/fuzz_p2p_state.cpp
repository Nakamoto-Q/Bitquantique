#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>

#include "authority.hpp"
#include "chainstate.hpp"
#include "finality.hpp"
#include "genesis.hpp"
#include "keyfile.hpp"
#include "p2p.hpp"
#include "primitives.hpp"

using namespace nq;

namespace {

struct StateFixture {
    bool ok = false;
    ChainState chain;

    StateFixture() {
        namespace fs = std::filesystem;
        const fs::path root(NQ_CHAIN_SOURCE_DIR);
        std::string auth_json;
        std::string cp_json;
        std::string gen_json;
        std::string err;
        if (!keyfile::read_file((root / ".." / "public" / "authorities_public.json").string(),
                                auth_json)) {
            return;
        }
        if (!keyfile::read_file((root / ".." / "genesis_checkpoint.json").string(), cp_json)) {
            return;
        }
        if (!keyfile::read_file((root / ".." / "genesis_allocation.json").string(), gen_json)) {
            return;
        }
        AuthoritySet auth;
        SignedCheckpoint cp;
        GenesisBlock gen;
        if (!parse_authorities_json(auth_json, auth, &err)) return;
        if (!parse_checkpoint_json(cp_json, cp, &err)) return;
        if (!parse_genesis_allocation_json(gen_json, gen, &err)) return;
        if (!ChainState::init(gen, auth, cp, chain, &err)) return;
        ok = true;
    }
};

StateFixture& state_fixture() {
    static StateFixture fixture;
    return fixture;
}

void safe_handshake(P2PNode& node, uint64_t pid, const P2PParams& params) {
    node.add_peer(pid);
    (void)node.take_outbox();
    VersionMsg v;
    v.version = params.protocol_version;
    v.network = params.network;
    v.start_height = 0;
    v.tip_hash.assign(64, 0);
    v.nonce = pid;
    node.on_message(pid, encode_message(MsgType::Version, encode_version(v)));
    (void)node.take_outbox();
}

void feed_frame_safely(P2PNode& node, uint64_t peer_id, const Bytes& raw,
                       const P2PParams& params) {
    MsgType type;
    Bytes payload;
    std::string err;
    if (!decode_message(raw, params.max_message_bytes, type, payload, &err)) return;
    // Skip consensus/crypto-heavy message paths (covered by fuzz_sig2/fuzz_tx/
    // fuzz_block and the dedicated unit tests); keep state-machine messages.
    if (type == MsgType::Checkpoint || type == MsgType::Tx || type == MsgType::Block) return;
    node.on_message(peer_id, raw);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    try {
        StateFixture& fx = state_fixture();
        if (!fx.ok) return 0;
        const Bytes input(data, data + size);

        P2PParams params;
        params.max_message_bytes = 1024ULL * 1024ULL;
        params.max_headers = 8;
        params.max_inv_items = 1000;
        params.max_getdata_items = 64;
        params.max_compact_txs = 256;
        params.max_inv_process_items = 64;
        params.max_pending_compact = 4;
        params.max_pending_compact_bytes = 256ULL * 1024ULL;
        params.max_outbox_messages = 64;
        params.max_outbox_bytes = 512ULL * 1024ULL;
        params.request_timeout_ms = 30000;

        P2PNode node(fx.chain, Mempool{}, params, 1);

        // 1) Arbitrary complete BQT1 frame through the state machine.
        safe_handshake(node, 1, params);
        feed_frame_safely(node, 1, input, params);
        (void)node.take_outbox();

        // 2) Raw input as payloads for key state-machine message handlers on
        // separate peers (each peer is banned independently on malformed data).
        safe_handshake(node, 2, params);
        SendCmpctMsg sc;
        sc.version = 1;
        sc.enabled = true;
        node.on_message(2, encode_message(MsgType::SendCmpct, encode_sendcmpct(sc)));
        node.on_message(2, encode_message(MsgType::Inv, input));
        (void)node.take_outbox();

        safe_handshake(node, 3, params);
        node.on_message(3, encode_message(MsgType::GetData, input));
        (void)node.take_outbox();

        safe_handshake(node, 4, params);
        node.on_message(4, encode_message(MsgType::Headers, input));
        (void)node.take_outbox();

        safe_handshake(node, 5, params);
        node.on_message(5, encode_message(MsgType::GetHeaders, input));
        node.on_message(5, encode_message(MsgType::GetBlocks, input));
        (void)node.take_outbox();

        safe_handshake(node, 6, params);
        node.on_message(6, encode_message(MsgType::GetBlockTxn, input));
        node.on_message(6, encode_message(MsgType::BlockTxn, input));
        (void)node.take_outbox();

        // 3) Stateful compact-block round: request the block whose header hash
        // matches the decoded compact payload, then feed the compact block.
        CompactBlockMsg cb;
        std::string cerr;
        if (decode_compact_block(input, params.max_compact_txs, cb, &cerr,
                                 params.max_compact_coinbase_bytes)) {
            const Bytes bh = block_hash(cb.header);
            safe_handshake(node, 7, params);
            node.on_message(7, encode_message(MsgType::SendCmpct, encode_sendcmpct(sc)));
            InvMsg inv;
            inv.items.push_back(InvItem{static_cast<uint8_t>(InvType::Block), bh});
            node.on_message(7, encode_message(MsgType::Inv, encode_inv(inv)));
            (void)node.take_outbox();
            node.on_message(7, encode_message(MsgType::CompactBlock, input));
            (void)node.take_outbox();
        }
    } catch (...) {
    }
    return 0;
}
