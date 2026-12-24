#include "p2p.hpp"

#include <algorithm>
#include <exception>
#include <utility>

#include "pow.hpp"
#include "pqc/bytes.hpp"
#include "primitives.hpp"

namespace nq {
namespace {

constexpr uint32_t kMagic = 0x31545142u;  // "BQT1" (little-endian bytes 42 51 54 31)

void set_error(std::string* error, const std::string& msg) {
    if (error != nullptr) *error = msg;
}

bool valid_msg_type(uint32_t t) { return t >= 1 && t <= 12; }

constexpr size_t kHeaderWireSize = 4 + 8 + 64 + 64 + 8 + 4 + 8;  // 160 bytes

bool read_header(ByteReader& r, BlockHeader& out) {
    uint32_t version = 0, bits = 0;
    uint64_t height = 0, timestamp = 0, nonce = 0;
    BlockHeader h;
    if (!r.u32_le(version) || !r.u64_le(height) || !r.fixed(64, h.prev_hash) ||
        !r.fixed(64, h.merkle_root) || !r.u64_le(timestamp) || !r.u32_le(bits) ||
        !r.u64_le(nonce)) {
        return false;
    }
    h.version = version;
    h.height = height;
    h.timestamp = timestamp;
    h.bits = bits;
    h.nonce = nonce;
    out = std::move(h);
    return true;
}

}  // namespace

Bytes encode_message(MsgType type, const Bytes& payload) {
    Bytes out;
    out.reserve(12 + payload.size());
    put_u32_le(out, kMagic);
    put_u32_le(out, static_cast<uint32_t>(type));
    put_u32_le(out, static_cast<uint32_t>(payload.size()));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

bool decode_message(const Bytes& raw, size_t max_payload, MsgType& type, Bytes& payload,
                    std::string* error) {
    if (raw.size() < 12) {
        set_error(error, "message too short");
        return false;
    }
    const uint32_t magic = get_u32_le(raw.data());
    const uint32_t t = get_u32_le(raw.data() + 4);
    const uint32_t len = get_u32_le(raw.data() + 8);
    if (magic != kMagic) {
        set_error(error, "bad message magic");
        return false;
    }
    if (!valid_msg_type(t)) {
        set_error(error, "unknown message type");
        return false;
    }
    if (len != raw.size() - 12) {
        set_error(error, "message length mismatch");
        return false;
    }
    if (len > max_payload) {
        set_error(error, "message too large");
        return false;
    }
    type = static_cast<MsgType>(t);
    payload.assign(raw.begin() + 12, raw.end());
    return true;
}

Bytes encode_version(const VersionMsg& msg) {
    Bytes out;
    put_u32_le(out, msg.version);
    put_u32_le(out, static_cast<uint32_t>(msg.network.size()));
    out.insert(out.end(), msg.network.begin(), msg.network.end());
    put_u64_le(out, msg.start_height);
    put_u32_le(out, static_cast<uint32_t>(msg.tip_hash.size()));
    out.insert(out.end(), msg.tip_hash.begin(), msg.tip_hash.end());
    put_u64_le(out, msg.nonce);
    return out;
}

bool decode_version(const Bytes& payload, VersionMsg& out, std::string* error) {
    ByteReader r(payload);
    VersionMsg v;
    uint32_t nlen = 0, hlen = 0;
    if (!r.u32_le(v.version) || !r.u32_le(nlen) || nlen > 64) {
        set_error(error, "bad version message");
        return false;
    }
    Bytes net;
    if (!r.fixed(nlen, net)) {
        set_error(error, "truncated network");
        return false;
    }
    v.network.assign(net.begin(), net.end());
    if (!r.u64_le(v.start_height) || !r.u32_le(hlen) || hlen != 64) {
        set_error(error, "bad version message");
        return false;
    }
    if (!r.fixed(64, v.tip_hash) || !r.u64_le(v.nonce)) {
        set_error(error, "truncated version message");
        return false;
    }
    if (!r.done()) {
        set_error(error, "trailing bytes in version");
        return false;
    }
    out = std::move(v);
    return true;
}

Bytes encode_inv(const InvMsg& msg) {
    Bytes out;
    put_u32_le(out, static_cast<uint32_t>(msg.items.size()));
    for (const auto& it : msg.items) {
        put_u32_le(out, static_cast<uint32_t>(it.type));
        out.insert(out.end(), it.hash.begin(), it.hash.end());
    }
    return out;
}

bool decode_inv(const Bytes& payload, size_t max_items, InvMsg& out, std::string* error) {
    ByteReader r(payload);
    uint32_t count = 0;
    if (!r.u32_le(count) || count > max_items || count > r.left() / 68) {
        set_error(error, "bad inv count");
        return false;
    }
    InvMsg m;
    m.items.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t t = 0;
        if (!r.u32_le(t) || (t != 1 && t != 2)) {
            set_error(error, "bad inv type");
            return false;
        }
        InvItem it;
        it.type = static_cast<uint8_t>(t);
        if (!r.fixed(64, it.hash)) {
            set_error(error, "truncated inv hash");
            return false;
        }
        m.items.push_back(std::move(it));
    }
    if (!r.done()) {
        set_error(error, "trailing bytes in inv");
        return false;
    }
    out = std::move(m);
    return true;
}

Bytes encode_checkpoint(const SignedCheckpoint& cp) {
    Bytes out;
    put_u64_le(out, cp.height);
    out.insert(out.end(), cp.block_hash.begin(), cp.block_hash.end());
    put_u32_le(out, static_cast<uint32_t>(cp.signatures.size()));
    for (const auto& s : cp.signatures) {
        put_u32_le(out, s.signer_index);
        out.insert(out.end(), s.signature.begin(), s.signature.end());
    }
    return out;
}

bool decode_checkpoint(const Bytes& payload, SignedCheckpoint& out, std::string* error) {
    ByteReader r(payload);
    SignedCheckpoint cp;
    uint32_t count = 0;
    if (!r.u64_le(cp.height) || !r.fixed(64, cp.block_hash) || !r.u32_le(count) ||
        count > 16) {
        set_error(error, "bad checkpoint payload");
        return false;
    }
    if (count > r.left() / (4 + kHybridSignatureSize)) {
        set_error(error, "checkpoint count exceeds payload");
        return false;
    }
    for (uint32_t i = 0; i < count; ++i) {
        CheckpointSig s;
        if (!r.u32_le(s.signer_index) || !r.fixed(kHybridSignatureSize, s.signature)) {
            set_error(error, "truncated checkpoint signature");
            return false;
        }
        cp.signatures.push_back(std::move(s));
    }
    if (!r.done()) {
        set_error(error, "trailing bytes in checkpoint");
        return false;
    }
    out = std::move(cp);
    return true;
}

Bytes encode_locator(const LocatorMsg& msg) {
    Bytes out;
    put_u32_le(out, msg.version);
    put_u32_le(out, static_cast<uint32_t>(msg.locator_hashes.size()));
    for (const auto& h : msg.locator_hashes) {
        out.insert(out.end(), h.begin(), h.end());
    }
    out.insert(out.end(), msg.stop_hash.begin(), msg.stop_hash.end());
    return out;
}

bool decode_locator(const Bytes& payload, size_t max_locator_hashes, LocatorMsg& out,
                    std::string* error) {
    ByteReader r(payload);
    LocatorMsg m;
    uint32_t count = 0;
    if (!r.u32_le(m.version) || !r.u32_le(count) || count > max_locator_hashes) {
        set_error(error, "bad locator message");
        return false;
    }
    if (count > r.left() / 64) {
        set_error(error, "locator count exceeds payload");
        return false;
    }
    m.locator_hashes.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        Bytes h;
        if (!r.fixed(64, h)) {
            set_error(error, "truncated locator hash");
            return false;
        }
        m.locator_hashes.push_back(std::move(h));
    }
    if (!r.fixed(64, m.stop_hash)) {
        set_error(error, "truncated locator stop hash");
        return false;
    }
    if (!r.done()) {
        set_error(error, "trailing bytes in locator message");
        return false;
    }
    out = std::move(m);
    return true;
}

Bytes encode_headers(const HeadersMsg& msg) {
    Bytes out;
    put_u32_le(out, static_cast<uint32_t>(msg.headers.size()));
    for (const auto& h : msg.headers) {
        Bytes body = serialize_header(h);
        out.insert(out.end(), body.begin(), body.end());
    }
    return out;
}

bool decode_headers(const Bytes& payload, size_t max_headers, HeadersMsg& out,
                    std::string* error) {
    ByteReader r(payload);
    HeadersMsg m;
    uint32_t count = 0;
    if (!r.u32_le(count) || count > max_headers) {
        set_error(error, "bad headers count");
        return false;
    }
    if (count > r.left() / kHeaderWireSize) {
        set_error(error, "headers count exceeds payload");
        return false;
    }
    m.headers.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        BlockHeader h;
        if (!read_header(r, h)) {
            set_error(error, "truncated header");
            return false;
        }
        m.headers.push_back(std::move(h));
    }
    if (!r.done()) {
        set_error(error, "trailing bytes in headers");
        return false;
    }
    out = std::move(m);
    return true;
}

P2PNode::P2PNode(ChainState chain, Mempool mempool, P2PParams params, uint64_t nonce)
    : chain_(std::move(chain)),
      mempool_(std::move(mempool)),
      params_(std::move(params)),
      nonce_(nonce) {}

VersionMsg P2PNode::local_version() const {
    VersionMsg v;
    v.version = params_.protocol_version;
    v.network = params_.network;
    v.start_height = chain_.height();
    v.tip_hash = chain_.tip_hash();
    v.nonce = nonce_;
    return v;
}

void P2PNode::queue(uint64_t peer_id, const Bytes& raw) {
    auto it = peers_.find(peer_id);
    if (it == peers_.end() || !it->second.connected || it->second.banned) return;
    outbox_.emplace_back(peer_id, raw);
}

void P2PNode::broadcast(const Bytes& raw, uint64_t exclude_peer) {
    for (const auto& [id, info] : peers_) {
        if (id == exclude_peer) continue;
        if (!info.connected || info.banned || !info.handshake_done) continue;
        outbox_.emplace_back(id, raw);
    }
}

void P2PNode::penalize(uint64_t peer_id, uint64_t score) {
    auto it = peers_.find(peer_id);
    if (it == peers_.end()) return;
    it->second.misbehavior += score;
    if (it->second.misbehavior >= params_.ban_score) {
        it->second.banned = true;
        it->second.connected = false;
    }
}

void P2PNode::report_misbehavior(uint64_t peer_id, uint64_t score) {
    penalize(peer_id, score == 0 ? params_.malformed_score : score);
}

bool P2PNode::take_dirty() {
    const bool d = dirty_;
    dirty_ = false;
    return d;
}

void P2PNode::add_peer(uint64_t peer_id) {
    auto it = peers_.find(peer_id);
    if (it != peers_.end() && it->second.connected) return;
    peers_[peer_id] = PeerInfo{};
    peers_[peer_id].connected = true;
    queue(peer_id, encode_message(MsgType::Version, encode_version(local_version())));
}

void P2PNode::remove_peer(uint64_t peer_id) {
    auto it = peers_.find(peer_id);
    if (it != peers_.end()) {
        it->second.connected = false;
        requeue_requests_for_peer(peer_id);
    }
}

std::vector<Bytes> P2PNode::build_locator() const {
    std::vector<Bytes> out;
    uint64_t h = chain_.height();
    uint64_t step = 1;
    size_t since_last = 0;
    while (true) {
        Bytes hash;
        if (!chain_.active_hash(h, hash)) break;
        out.push_back(hash);
        if (h == 0) break;
        if (out.size() >= params_.max_locator_hashes) {
            Bytes genesis;
            if (chain_.active_hash(0, genesis) && !out.empty()) out.back() = genesis;
            break;
        }
        if (h <= step) {
            h = 0;
        } else {
            h -= step;
        }
        if (++since_last >= 2) {
            since_last = 0;
            if (step < (1ULL << 40)) step *= 2;
        }
    }
    return out;
}

void P2PNode::send_getheaders(uint64_t peer_id) {
    LocatorMsg loc;
    loc.version = params_.protocol_version;
    loc.locator_hashes = build_locator();
    loc.stop_hash.assign(64, 0);
    queue(peer_id, encode_message(MsgType::GetHeaders, encode_locator(loc)));
}

void P2PNode::request_sync(uint64_t peer_id) {
    auto it = peers_.find(peer_id);
    if (it == peers_.end() || !it->second.connected || it->second.banned) return;
    last_sync_peer_ = peer_id;
    send_getheaders(peer_id);
}

bool P2PNode::start_height_after_locator(const LocatorMsg& req, uint64_t& out) const {
    for (const auto& h : req.locator_hashes) {
        const BlockIndexEntry* e = chain_.get_block(h);
        if (e != nullptr) {
            out = e->height + 1;
            if (out < 1) out = 1;
            return true;
        }
    }
    out = 1;
    return true;
}

void P2PNode::handle_getblocks(uint64_t peer_id, const LocatorMsg& req) {
    uint64_t start = 1;
    start_height_after_locator(req, start);
    bool has_stop = false;
    for (uint8_t b : req.stop_hash) {
        if (b != 0) has_stop = true;
    }
    InvMsg inv;
    const auto& active = chain_.active_chain();
    const size_t limit = std::min(params_.max_blocks_per_getblocks, params_.max_inv_items);
    for (uint64_t h = start; h < active.size() && inv.items.size() < limit; ++h) {
        const Bytes& hash = active[h];
        if (chain_.get_block(hash) == nullptr) break;
        inv.items.push_back(InvItem{static_cast<uint8_t>(InvType::Block), hash});
        if (has_stop && hash == req.stop_hash) break;
    }
    queue(peer_id, encode_message(MsgType::Inv, encode_inv(inv)));
}

void P2PNode::handle_getheaders(uint64_t peer_id, const LocatorMsg& req) {
    uint64_t start = 1;
    start_height_after_locator(req, start);
    bool has_stop = false;
    for (uint8_t b : req.stop_hash) {
        if (b != 0) has_stop = true;
    }
    HeadersMsg msg;
    const auto& active = chain_.active_chain();
    for (uint64_t h = start; h < active.size() && msg.headers.size() < params_.max_headers; ++h) {
        const Bytes& hash = active[h];
        const BlockIndexEntry* e = chain_.get_block(hash);
        if (e == nullptr) break;
        msg.headers.push_back(e->block.header);
        if (has_stop && hash == req.stop_hash) break;
    }
    queue(peer_id, encode_message(MsgType::Headers, encode_headers(msg)));
}

void P2PNode::handle_headers(uint64_t peer_id, HeadersMsg& msg) {
    if (msg.headers.empty()) {
        want_more_headers_ = false;
        return;
    }
    std::vector<std::pair<Bytes, BlockHeader>> to_add;
    to_add.reserve(msg.headers.size());
    Bytes prev_hash;
    uint64_t prev_height = 0;
    bool have_prev = false;
    for (size_t i = 0; i < msg.headers.size(); ++i) {
        const BlockHeader& h = msg.headers[i];
        if (h.version != 1 || h.height == 0 || h.prev_hash.size() != 64 ||
            h.merkle_root.size() != 64) {
            penalize(peer_id, params_.invalid_block_score);
            return;
        }
        Bytes hash;
        try {
            hash = block_hash(h);
        } catch (const std::exception&) {
            penalize(peer_id, params_.invalid_block_score);
            return;
        }
        const Bytes& parent_hash = h.prev_hash;
        uint64_t parent_height = 0;
        bool parent_known = false;
        if (have_prev && parent_hash == prev_hash) {
            parent_known = true;
            parent_height = prev_height;
        } else {
            const BlockIndexEntry* pe = chain_.get_block(parent_hash);
            if (pe != nullptr) {
                parent_known = true;
                parent_height = pe->height;
            } else {
                auto hit = headers_.find(parent_hash);
                if (hit != headers_.end()) {
                    parent_known = true;
                    parent_height = hit->second.height;
                }
            }
        }
        if (!parent_known) {
            if (i == 0) return;  // orphan headers from an unsynced peer: ignore
            penalize(peer_id, params_.invalid_block_score);
            return;
        }
        if (h.height != parent_height + 1) {
            penalize(peer_id, params_.invalid_block_score);
            return;
        }
        const BlockIndexEntry* pe = chain_.get_block(parent_hash);
        if (pe != nullptr) {
            uint32_t expected = 0;
            if (!chain_.next_block_bits(parent_hash, expected) || h.bits != expected) {
                penalize(peer_id, params_.invalid_block_score);
                return;
            }
        } else {
            auto ph = headers_.find(parent_hash);
            if (ph != headers_.end() &&
                (h.height % chain_.params().difficulty_interval) != 0 &&
                h.bits != ph->second.bits) {
                penalize(peer_id, params_.invalid_block_score);
                return;
            }
        }
        if (!check_pow(h)) {
            penalize(peer_id, params_.invalid_block_score);
            return;
        }
        if (!chain_.has_block(hash) && headers_.find(hash) == headers_.end()) {
            to_add.emplace_back(hash, h);
        }
        prev_hash = hash;
        prev_height = h.height;
        have_prev = true;
    }

    last_sync_peer_ = peer_id;
    for (auto& [hash, h] : to_add) {
        if (headers_.size() >= params_.max_pending_headers) break;
        headers_.emplace(hash, h);
        if (!requested_blocks_.count(hash)) {
            header_queue_.push_back(HeaderSyncItem{hash, h.height, peer_id});
        }
    }
    want_more_headers_ = msg.headers.size() >= params_.max_headers;
    request_more_blocks();
    maybe_request_more_headers();
}

void P2PNode::request_more_blocks() {
    auto peer_usable = [&](uint64_t id) -> bool {
        const PeerInfo* p = peer(id);
        return p != nullptr && p->connected && p->handshake_done && !p->banned;
    };
    auto pick_peer = [&](uint64_t preferred) -> uint64_t {
        if (preferred != 0 && peer_usable(preferred)) return preferred;
        if (last_sync_peer_ != 0 && peer_usable(last_sync_peer_)) return last_sync_peer_;
        for (const auto& [id, info] : peers_) {
            if (info.connected && info.handshake_done && !info.banned) return id;
        }
        return 0;
    };
    std::map<uint64_t, std::vector<Bytes>> requests;
    while (!header_queue_.empty() && requested_blocks_.size() < params_.max_blocks_in_flight) {
        HeaderSyncItem item = std::move(header_queue_.front());
        header_queue_.pop_front();
        if (chain_.has_block(item.hash) || requested_blocks_.count(item.hash)) {
            headers_.erase(item.hash);
            continue;
        }
        if (headers_.find(item.hash) == headers_.end()) continue;
        const uint64_t owner = pick_peer(item.preferred_peer);
        if (owner == 0) {
            header_queue_.push_front(std::move(item));
            break;
        }
        requested_blocks_.insert(item.hash);
        requested_block_owner_[item.hash] = owner;
        requests[owner].push_back(item.hash);
    }
    for (auto& [owner, hashes] : requests) {
        size_t pos = 0;
        while (pos < hashes.size()) {
            const size_t n = std::min(params_.max_getdata_items, hashes.size() - pos);
            if (n == 0) break;
            InvMsg chunk;
            chunk.items.reserve(n);
            for (size_t i = 0; i < n; ++i) {
                chunk.items.push_back(
                    InvItem{static_cast<uint8_t>(InvType::Block), hashes[pos + i]});
            }
            queue(owner, encode_message(MsgType::GetData, encode_inv(chunk)));
            pos += n;
        }
    }
}

void P2PNode::maybe_request_more_headers() {
    if (!want_more_headers_) return;
    if (!header_queue_.empty() || !requested_blocks_.empty()) return;
    uint64_t target = last_sync_peer_;
    const PeerInfo* p = peer(target);
    if (target == 0 || p == nullptr || !p->connected || !p->handshake_done || p->banned) {
        target = 0;
        for (const auto& [id, info] : peers_) {
            if (info.connected && info.handshake_done && !info.banned) {
                target = id;
                break;
            }
        }
    }
    if (target == 0) return;
    want_more_headers_ = false;
    last_sync_peer_ = target;
    send_getheaders(target);
}

void P2PNode::requeue_requests_for_peer(uint64_t peer_id) {
    std::vector<HeaderSyncItem> requeue;
    for (auto it = requested_block_owner_.begin(); it != requested_block_owner_.end();) {
        if (it->second == peer_id) {
            const Bytes h = it->first;
            requested_blocks_.erase(h);
            auto hit = headers_.find(h);
            if (hit != headers_.end() && !chain_.has_block(h)) {
                requeue.push_back(HeaderSyncItem{h, hit->second.height, 0});
            }
            it = requested_block_owner_.erase(it);
        } else {
            ++it;
        }
    }
    std::sort(requeue.begin(), requeue.end(),
              [](const HeaderSyncItem& a, const HeaderSyncItem& b) {
                  return a.height < b.height;
              });
    for (auto it = requeue.rbegin(); it != requeue.rend(); ++it) {
        header_queue_.push_front(std::move(*it));
    }
}

const PeerInfo* P2PNode::peer(uint64_t peer_id) const {
    auto it = peers_.find(peer_id);
    return it == peers_.end() ? nullptr : &it->second;
}

bool P2PNode::is_banned(uint64_t peer_id) const {
    auto it = peers_.find(peer_id);
    return it != peers_.end() && it->second.banned;
}

std::vector<std::pair<uint64_t, Bytes>> P2PNode::take_outbox() {
    auto out = std::move(outbox_);
    outbox_.clear();
    return out;
}

void P2PNode::on_message(uint64_t peer_id, const Bytes& raw) {
    auto pit = peers_.find(peer_id);
    if (pit == peers_.end() || !pit->second.connected || pit->second.banned) return;

    MsgType type;
    Bytes payload;
    std::string err;
    if (!decode_message(raw, params_.max_message_bytes, type, payload, &err)) {
        penalize(peer_id, params_.malformed_score);
        return;
    }
    const bool handshaked = pit->second.handshake_done;

    if (type == MsgType::Version) {
        VersionMsg v;
        if (!decode_version(payload, v, &err)) {
            penalize(peer_id, params_.malformed_score);
            return;
        }
        if (v.version != params_.protocol_version || v.network != params_.network) {
            penalize(peer_id, params_.malformed_score);
            return;
        }
        auto& p = peers_[peer_id];
        const bool was_done = p.handshake_done;
        p.handshake_done = true;
        if (!p.verack_sent) {
            p.verack_sent = true;
            queue(peer_id, encode_message(MsgType::VerAck, Bytes{}));
        }
        if (!was_done) {
            last_sync_peer_ = peer_id;
            send_getheaders(peer_id);
        }
        return;
    }
    if (type == MsgType::VerAck) {
        if (!payload.empty()) {
            penalize(peer_id, params_.malformed_score);
            return;
        }
        const bool was_done = peers_[peer_id].handshake_done;
        peers_[peer_id].handshake_done = true;
        if (!was_done) {
            last_sync_peer_ = peer_id;
            send_getheaders(peer_id);
        }
        return;
    }
    if (type == MsgType::Ping) {
        if (payload.size() != 8 || !handshaked) {
            penalize(peer_id, params_.malformed_score);
            return;
        }
        queue(peer_id, encode_message(MsgType::Pong, payload));
        return;
    }
    if (type == MsgType::Pong) {
        if (payload.size() != 8) penalize(peer_id, params_.malformed_score);
        return;
    }
    if (!handshaked) {
        penalize(peer_id, params_.malformed_score);
        return;
    }

    if (type == MsgType::GetBlocks) {
        LocatorMsg req;
        if (!decode_locator(payload, params_.max_locator_hashes, req, &err)) {
            penalize(peer_id, params_.malformed_score);
            return;
        }
        handle_getblocks(peer_id, req);
        return;
    }

    if (type == MsgType::GetHeaders) {
        LocatorMsg req;
        if (!decode_locator(payload, params_.max_locator_hashes, req, &err)) {
            penalize(peer_id, params_.malformed_score);
            return;
        }
        handle_getheaders(peer_id, req);
        return;
    }

    if (type == MsgType::Headers) {
        HeadersMsg msg;
        if (!decode_headers(payload, params_.max_headers, msg, &err)) {
            penalize(peer_id, params_.malformed_score);
            return;
        }
        handle_headers(peer_id, msg);
        return;
    }

    if (type == MsgType::Inv) {
        InvMsg inv;
        if (!decode_inv(payload, params_.max_inv_items, inv, &err)) {
            penalize(peer_id, params_.malformed_score);
            return;
        }
        InvMsg want;
        for (const auto& it : inv.items) {
            if (it.type == static_cast<uint8_t>(InvType::Tx)) {
                if (mempool_.contains(it.hash) || requested_tx_.count(it.hash)) continue;
                requested_tx_.insert(it.hash);
                want.items.push_back(it);
            } else {
                if (chain_.has_block(it.hash) || requested_blocks_.count(it.hash)) continue;
                requested_blocks_.insert(it.hash);
                requested_block_owner_[it.hash] = peer_id;
                want.items.push_back(it);
            }
            if (want.items.size() >= params_.max_getdata_items) break;
        }
        if (!want.items.empty()) {
            queue(peer_id, encode_message(MsgType::GetData, encode_inv(want)));
        }
        return;
    }

    if (type == MsgType::GetData) {
        InvMsg req;
        if (!decode_inv(payload, params_.max_getdata_items, req, &err)) {
            penalize(peer_id, params_.malformed_score);
            return;
        }
        for (const auto& it : req.items) {
            if (it.type == static_cast<uint8_t>(InvType::Tx)) {
                const MempoolEntry* e = mempool_.get(it.hash);
                if (e != nullptr) {
                    queue(peer_id, encode_message(MsgType::Tx, serialize_tx_full(e->tx)));
                }
            } else {
                const BlockIndexEntry* b = chain_.get_block(it.hash);
                if (b != nullptr) {
                    queue(peer_id, encode_message(MsgType::Block, serialize_block(b->block)));
                }
            }
        }
        return;
    }

    if (type == MsgType::Tx) {
        Transaction tx;
        if (!deserialize_tx_full(payload, tx, &err)) {
            penalize(peer_id, params_.malformed_score);
            return;
        }
        const Bytes id = txid(tx);
        requested_tx_.erase(id);
        std::string merr;
        if (!mempool_.add(tx, chain_.utxo(), chain_.height(), &merr)) {
            if (merr.find("invalid input signature") != std::string::npos ||
                merr.find("invalid transaction structure") != std::string::npos) {
                penalize(peer_id, params_.invalid_tx_score);
            }
            return;
        }
        dirty_ = true;
        if (announced_tx_.insert(id).second) {
            InvMsg inv;
            inv.items.push_back(InvItem{static_cast<uint8_t>(InvType::Tx), id});
            broadcast(encode_message(MsgType::Inv, encode_inv(inv)), peer_id);
        }
        return;
    }

    if (type == MsgType::Block) {
        Block block;
        if (!deserialize_block(payload, block, &err)) {
            penalize(peer_id, params_.malformed_score);
            return;
        }
        Bytes bh;
        try {
            bh = block_hash(block.header);
        } catch (const std::exception&) {
            penalize(peer_id, params_.malformed_score);
            return;
        }
        std::string berr;
        const bool accepted = chain_.accept_block(block, &berr);
        requested_blocks_.erase(bh);
        requested_block_owner_.erase(bh);
        headers_.erase(bh);
        if (!accepted) {
            if (berr.find("duplicate block") == std::string::npos &&
                berr.find("unknown parent") == std::string::npos) {
                penalize(peer_id, params_.invalid_block_score);
            }
            request_more_blocks();
            maybe_request_more_headers();
            return;
        }
        mempool_.remove_for_block(block);
        dirty_ = true;
        if (announced_blocks_.insert(bh).second) {
            InvMsg inv;
            inv.items.push_back(InvItem{static_cast<uint8_t>(InvType::Block), bh});
            broadcast(encode_message(MsgType::Inv, encode_inv(inv)), peer_id);
        }
        request_more_blocks();
        maybe_request_more_headers();
        return;
    }

    if (type == MsgType::Checkpoint) {
        SignedCheckpoint cp;
        if (!decode_checkpoint(payload, cp, &err)) {
            penalize(peer_id, params_.malformed_score);
            return;
        }
        if (!verify_checkpoint(chain_.authorities(), cp)) {
            penalize(peer_id, params_.invalid_checkpoint_score);
            return;
        }
        if (!chain_.add_checkpoint(cp, &err)) return;  // conflict/contradiction: ignore
        dirty_ = true;
        const Bytes key = checkpoint_message(cp.height, cp.block_hash);
        if (announced_cp_.insert(key).second) {
            broadcast(encode_message(MsgType::Checkpoint, encode_checkpoint(cp)), peer_id);
        }
        return;
    }

    penalize(peer_id, params_.malformed_score);
}

bool P2PNode::submit_transaction(const Transaction& tx, std::string* error) {
    if (!mempool_.add(tx, chain_.utxo(), chain_.height(), error)) return false;
    dirty_ = true;
    const Bytes id = txid(tx);
    if (announced_tx_.insert(id).second) {
        InvMsg inv;
        inv.items.push_back(InvItem{static_cast<uint8_t>(InvType::Tx), id});
        broadcast(encode_message(MsgType::Inv, encode_inv(inv)), 0);
    }
    return true;
}

bool P2PNode::submit_block(const Block& block, std::string* error) {
    if (!chain_.accept_block(block, error)) return false;
    mempool_.remove_for_block(block);
    dirty_ = true;
    const Bytes bh = block_hash(block.header);
    if (announced_blocks_.insert(bh).second) {
        InvMsg inv;
        inv.items.push_back(InvItem{static_cast<uint8_t>(InvType::Block), bh});
        broadcast(encode_message(MsgType::Inv, encode_inv(inv)), 0);
    }
    return true;
}

bool P2PNode::submit_checkpoint(const SignedCheckpoint& checkpoint, std::string* error) {
    if (!verify_checkpoint(chain_.authorities(), checkpoint)) {
        set_error(error, "invalid checkpoint signatures");
        return false;
    }
    if (!chain_.add_checkpoint(checkpoint, error)) return false;
    dirty_ = true;
    const Bytes key = checkpoint_message(checkpoint.height, checkpoint.block_hash);
    if (announced_cp_.insert(key).second) {
        broadcast(encode_message(MsgType::Checkpoint, encode_checkpoint(checkpoint)), 0);
    }
    return true;
}

}  // namespace nq
