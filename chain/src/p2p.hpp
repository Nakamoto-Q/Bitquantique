#pragma once

#include <cstdint>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "chainstate.hpp"
#include "finality.hpp"
#include "mempool.hpp"
#include "tx.hpp"

namespace nq {

enum class MsgType : uint32_t {
    Version = 1,
    VerAck = 2,
    Inv = 3,
    GetData = 4,
    Tx = 5,
    Block = 6,
    Checkpoint = 7,
    Ping = 8,
    Pong = 9,
    GetBlocks = 10,
    GetHeaders = 11,
    Headers = 12,
    SendCmpct = 13,
    GetCompactBlock = 14,
    CompactBlock = 15,
    GetBlockTxn = 16,
    BlockTxn = 17,
};

inline constexpr size_t kCompactShortIdSize = 6;
inline constexpr size_t kMaxCompactCoinbaseBytes = 4096;

enum class InvType : uint8_t { Tx = 1, Block = 2 };

struct InvItem {
    uint8_t type = 0;  // InvType
    Bytes hash;        // 64 bytes
};

struct InvMsg {
    std::vector<InvItem> items;
};

struct VersionMsg {
    uint32_t version = 1;
    std::string network;
    uint64_t start_height = 0;
    Bytes tip_hash;
    uint64_t nonce = 0;
};

// Initial block download: locator hashes (newest first) and optional stop hash.
struct LocatorMsg {
    uint32_t version = 1;
    std::vector<Bytes> locator_hashes;
    Bytes stop_hash;
};

struct HeadersMsg {
    std::vector<BlockHeader> headers;
};

struct SendCmpctMsg {
    uint32_t version = 1;
    bool enabled = true;
};

struct CompactBlockRequest {
    Bytes block_hash;
};

struct CompactBlockMsg {
    BlockHeader header;
    Transaction coinbase;
    std::vector<Bytes> short_ids;  // one per non-coinbase tx, in block order
};

struct GetBlockTxnMsg {
    Bytes block_hash;
    std::vector<uint32_t> indexes;  // tx positions in the block (>= 1)
};

struct BlockTxnMsg {
    Bytes block_hash;
    std::vector<std::pair<uint32_t, Transaction>> txs;
};

struct P2PParams {
    std::string network = "Bitquantique-regtest";
    uint32_t protocol_version = 1;
    size_t max_message_bytes = 34ULL * 1024ULL * 1024ULL;  // > 32 MiB block
    size_t max_inv_items = 50000;
    size_t max_getdata_items = 1000;
    size_t max_locator_hashes = 64;
    size_t max_headers = 2000;
    size_t max_blocks_per_getblocks = 500;
    size_t max_blocks_in_flight = 16;
    size_t max_pending_headers = 10000;
    size_t max_compact_txs = 100000;
    size_t max_blocktxn_indexes = 10000;
    size_t max_pending_compact = 16;
    size_t max_compact_coinbase_bytes = kMaxCompactCoinbaseBytes;
    size_t max_pending_compact_bytes = 8ULL * 1024ULL * 1024ULL;
    size_t max_requested_tx = 4096;
    size_t max_requested_tx_per_peer = 1024;
    size_t max_requested_blocks = 256;
    size_t max_requested_blocks_per_peer = 64;
    size_t max_compact_requests = 64;
    size_t max_compact_requests_per_peer = 16;
    size_t max_inv_process_items = 1000;
    size_t max_outbox_messages = 1024;
    size_t max_outbox_bytes = 64ULL * 1024ULL * 1024ULL;
    uint64_t request_timeout_ms = 60000;
    uint64_t ban_score = 100;
    uint64_t malformed_score = 100;
    uint64_t invalid_block_score = 100;
    uint64_t invalid_tx_score = 100;
    uint64_t invalid_checkpoint_score = 100;
};

struct PeerInfo {
    bool connected = false;
    bool handshake_done = false;
    bool banned = false;
    bool verack_sent = false;
    bool compact_enabled = false;
    bool cmpct_sent = false;
    uint64_t misbehavior = 0;
};

// Wire codecs (strict, bounded, no trailing bytes).
Bytes encode_message(MsgType type, const Bytes& payload);
bool decode_message(const Bytes& raw, size_t max_payload, MsgType& type, Bytes& payload,
                    std::string* error = nullptr);
Bytes encode_version(const VersionMsg& msg);
bool decode_version(const Bytes& payload, VersionMsg& out, std::string* error = nullptr);
Bytes encode_inv(const InvMsg& msg);
bool decode_inv(const Bytes& payload, size_t max_items, InvMsg& out,
                std::string* error = nullptr);
Bytes encode_checkpoint(const SignedCheckpoint& cp);
bool decode_checkpoint(const Bytes& payload, SignedCheckpoint& out,
                       std::string* error = nullptr);
Bytes encode_locator(const LocatorMsg& msg);
bool decode_locator(const Bytes& payload, size_t max_locator_hashes, LocatorMsg& out,
                    std::string* error = nullptr);
Bytes encode_headers(const HeadersMsg& msg);
bool decode_headers(const Bytes& payload, size_t max_headers, HeadersMsg& out,
                    std::string* error = nullptr);
Bytes encode_sendcmpct(const SendCmpctMsg& msg);
bool decode_sendcmpct(const Bytes& payload, SendCmpctMsg& out,
                      std::string* error = nullptr);
Bytes encode_compact_block_request(const CompactBlockRequest& msg);
bool decode_compact_block_request(const Bytes& payload, CompactBlockRequest& out,
                                  std::string* error = nullptr);
Bytes encode_compact_block(const CompactBlockMsg& msg);
bool decode_compact_block(const Bytes& payload, size_t max_txs, CompactBlockMsg& out,
                          std::string* error = nullptr,
                          size_t max_coinbase_bytes = kMaxCompactCoinbaseBytes);
Bytes encode_get_block_txn(const GetBlockTxnMsg& msg);
bool decode_get_block_txn(const Bytes& payload, size_t max_indexes, GetBlockTxnMsg& out,
                          std::string* error = nullptr);
Bytes encode_block_txn(const BlockTxnMsg& msg);
bool decode_block_txn(const Bytes& payload, size_t max_txs, BlockTxnMsg& out,
                      std::string* error = nullptr);

// Local regtest P2P node: handshake (Version/VerAck), Inv/GetData for tx and
// blocks, Tx/Block relay, Checkpoint gossip, Ping/Pong, misbehavior scoring
// and banning of invalid peers. Transport-agnostic: messages are exchanged
// through take_outbox() / on_message().
class P2PNode {
  public:
    P2PNode(ChainState chain, Mempool mempool, P2PParams params = P2PParams{},
            uint64_t nonce = 0);

    const ChainState& chain() const { return chain_; }
    ChainState& chain() { return chain_; }
    const Mempool& mempool() const { return mempool_; }
    Mempool& mempool() { return mempool_; }
    const P2PParams& params() const { return params_; }
    uint64_t nonce() const { return nonce_; }

    void add_peer(uint64_t peer_id);
    void remove_peer(uint64_t peer_id);
    void on_message(uint64_t peer_id, const Bytes& raw);
    const PeerInfo* peer(uint64_t peer_id) const;
    bool is_banned(uint64_t peer_id) const;
    const std::map<uint64_t, PeerInfo>& peers() const { return peers_; }
    void report_misbehavior(uint64_t peer_id, uint64_t score = 0);
    bool dirty() const { return dirty_; }
    bool take_dirty();

    // Local submission: validates, applies, then announces to peers.
    bool submit_transaction(const Transaction& tx, std::string* error = nullptr);
    bool submit_block(const Block& block, std::string* error = nullptr);
    bool submit_checkpoint(const SignedCheckpoint& checkpoint, std::string* error = nullptr);

    VersionMsg local_version() const;
    std::vector<std::pair<uint64_t, Bytes>> take_outbox();

    // Initial sync (getblocks/getheaders/headers).
    std::vector<Bytes> build_locator() const;
    void request_sync(uint64_t peer_id);
    size_t pending_headers() const { return headers_.size(); }
    size_t queued_header_blocks() const { return header_queue_.size(); }
    size_t requested_block_count() const {
        return requested_blocks_.size() + sync_blocks_.size();
    }
    size_t requested_tx_count() const { return requested_tx_.size(); }
    size_t compact_request_count() const { return compact_requests_.size(); }
    size_t pending_compact_count() const { return pending_compact_.size(); }
    size_t pending_compact_bytes() const;
    uint64_t compact_blocks_accepted() const { return compact_accepted_; }

  private:
    struct HeaderSyncItem {
        Bytes hash;
        uint64_t height = 0;
        uint64_t preferred_peer = 0;
    };

    struct RequestRecord {
        uint64_t peer_id = 0;
        uint64_t issued_ms = 0;
        bool sync = false;
    };

    struct PendingCompact {
        BlockHeader header;
        Bytes block_hash;
        uint64_t peer_id = 0;
        std::vector<Transaction> txs;
        std::vector<bool> have;
        std::vector<Bytes> short_ids;
        uint64_t attempts = 0;
        uint64_t created_ms = 0;
        uint64_t last_ms = 0;
        size_t mem_bytes = 0;
    };

    bool can_queue(uint64_t peer_id, size_t raw_size) const;
    bool queue(uint64_t peer_id, const Bytes& raw);
    void broadcast(const Bytes& raw, uint64_t exclude_peer);
    void penalize(uint64_t peer_id, uint64_t score);
    void send_getheaders(uint64_t peer_id);
    bool start_height_after_locator(const LocatorMsg& req, uint64_t& out) const;
    void handle_getblocks(uint64_t peer_id, const LocatorMsg& req);
    void handle_getheaders(uint64_t peer_id, const LocatorMsg& req);
    void handle_headers(uint64_t peer_id, HeadersMsg& msg);
    void request_more_blocks();
    void maybe_request_more_headers();
    void requeue_requests_for_peer(uint64_t peer_id);
    void purge_stale_requests(uint64_t now);
    size_t count_peer_requests(const std::map<Bytes, RequestRecord>& requests,
                               uint64_t peer_id) const;
    void send_sendcmpct(uint64_t peer_id);
    bool request_compact_block(uint64_t peer_id, const Bytes& hash, uint64_t now);
    void handle_get_compact_block(uint64_t peer_id, const CompactBlockRequest& req);
    void handle_compact_block(uint64_t peer_id, const CompactBlockMsg& msg);
    void handle_get_block_txn(uint64_t peer_id, const GetBlockTxnMsg& req);
    void handle_block_txn(uint64_t peer_id, const BlockTxnMsg& msg);
    void request_missing_txns(uint64_t peer_id, const Bytes& hash, PendingCompact& pc,
                              const std::vector<uint32_t>& missing);
    void finalize_compact_block(uint64_t peer_id, PendingCompact& pc);
    bool process_received_block(uint64_t peer_id, const Block& block);

    ChainState chain_;
    Mempool mempool_;
    P2PParams params_;
    uint64_t nonce_ = 0;
    std::map<uint64_t, PeerInfo> peers_;
    std::vector<std::pair<uint64_t, Bytes>> outbox_;
    size_t outbox_bytes_ = 0;
    std::set<Bytes> announced_tx_;
    std::set<Bytes> announced_blocks_;
    std::map<Bytes, RequestRecord> requested_tx_;
    std::map<Bytes, RequestRecord> requested_blocks_;
    std::map<Bytes, RequestRecord> sync_blocks_;
    std::map<Bytes, BlockHeader> headers_;
    std::deque<HeaderSyncItem> header_queue_;
    uint64_t last_sync_peer_ = 0;
    bool want_more_headers_ = false;
    std::set<Bytes> announced_cp_;
    std::map<Bytes, RequestRecord> compact_requests_;
    std::map<Bytes, PendingCompact> pending_compact_;
    uint64_t compact_accepted_ = 0;
    bool dirty_ = false;
};

}  // namespace nq
