#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "p2p.hpp"

namespace nq {

// Incremental BQT1 stream framing on top of a byte stream. Strict and bounded:
// magic/type/length are validated as soon as the 12-byte header is available,
// length is checked against max_payload before any payload allocation, and
// trailing bytes inside one frame are rejected by decode_message.
class FrameReader {
  public:
    enum class Status { NeedMore, Message, Error };

    explicit FrameReader(size_t max_payload = 34ULL * 1024ULL * 1024ULL);

    bool feed(const uint8_t* data, size_t n, std::string* error = nullptr);
    Status next(Bytes& raw, std::string* error = nullptr);
    size_t buffered_bytes() const { return buf_.size() - pos_; }
    bool failed() const { return failed_; }
    void reset();

  private:
    Status check_header(std::string* error);
    void compact();

    size_t max_payload_;
    Bytes buf_;
    size_t pos_ = 0;
    bool failed_ = false;
};

// Integer token bucket (per-peer rate limiting).
class TokenBucket {
  public:
    TokenBucket(uint64_t rate_per_sec = 0, uint64_t burst = 0, uint64_t now_ms = 0);
    bool consume(uint64_t amount, uint64_t now_ms);
    uint64_t available(uint64_t now_ms);

  private:
    void refill(uint64_t now_ms);

    uint64_t rate_ = 0;
    uint64_t burst_ = 0;
    uint64_t tokens_ = 0;
    uint64_t last_ms_ = 0;
};

// Socket / endpoint helpers (POSIX).
bool parse_endpoint(const std::string& text, std::string& host, uint16_t& port,
                    std::string* error = nullptr);
bool is_loopback_host(const std::string& host);
uint64_t monotonic_ms();
int tcp_connect(const std::string& host, uint16_t port, int timeout_ms,
                std::string* error = nullptr);
// Connects through a SOCKS5 proxy (no-auth, CONNECT) to target_host:target_port.
// Supports domain names (e.g. .onion) and IPv4/IPv6 literals. Timeout bounds
// the whole proxy handshake. Returns a non-blocking connected fd or -1.
int socks5_connect(const std::string& proxy_host, uint16_t proxy_port,
                   const std::string& target_host, uint16_t target_port,
                   int timeout_ms, std::string* error = nullptr);
// I2P SAM v3 client: HELLO VERSION, transient STREAM session, STREAM CONNECT.
// The destination must be a single safe token (no whitespace/control chars).
bool i2p_sam_valid_destination(const std::string& destination);
int i2p_sam_connect(const std::string& sam_host, uint16_t sam_port,
                    const std::string& destination, int timeout_ms,
                    std::string* error = nullptr);
int tcp_listen(const std::string& host, uint16_t port, uint16_t& bound_port, int backlog = 64,
               std::string* error = nullptr);
int tcp_accept(int listen_fd, std::string& peer, bool& would_block,
               std::string* error = nullptr);
void tcp_close(int& fd);
bool socket_write_all(int fd, const Bytes& data, int timeout_ms, std::string* error = nullptr);

struct TransportParams {
    size_t max_peers = 64;
    size_t max_outbox_bytes = 64ULL * 1024ULL * 1024ULL;
    size_t max_outbox_messages = 256;
    size_t max_read_per_poll = 256ULL * 1024ULL;
    uint64_t handshake_timeout_ms = 10000;
    uint64_t idle_timeout_ms = 600000;
    int connect_timeout_ms = 5000;
    uint64_t max_msgs_per_sec = 200;
    uint64_t max_msgs_burst = 400;
    uint64_t max_bytes_per_sec = 16ULL * 1024ULL * 1024ULL;
    uint64_t max_bytes_burst = 64ULL * 1024ULL * 1024ULL;
    P2PParams p2p;
};

// TCP transport for P2PNode on loopback/local networks: BQT1 framing over
// sockets, non-blocking poll loop, per-peer timeouts and rate limits, bounded
// inbound/outbound buffers, peer beaching on malformed frames or misbehavior.
class TcpNode {
  public:
    using LogFn = std::function<void(const std::string&)>;

    explicit TcpNode(P2PNode p2p, TransportParams params = TransportParams{});
    ~TcpNode();
    TcpNode(const TcpNode&) = delete;
    TcpNode& operator=(const TcpNode&) = delete;

    void set_log(LogFn log) { log_ = std::move(log); }

    bool listen(const std::string& host, uint16_t port, std::string* error = nullptr);
    uint16_t listening_port() const { return listening_port_; }
    bool connect_peer(const std::string& host, uint16_t port, uint64_t& peer_id,
                      std::string* error = nullptr);
    bool connect_peer_via_socks5(const std::string& proxy_host, uint16_t proxy_port,
                                 const std::string& host, uint16_t port, uint64_t& peer_id,
                                 std::string* error = nullptr);
    bool connect_peer_via_i2p(const std::string& sam_host, uint16_t sam_port,
                              const std::string& destination, uint64_t& peer_id,
                              std::string* error = nullptr);

    void poll_once(int timeout_ms);
    void stop() { stop_ = true; }
    bool stop_requested() const { return stop_; }

    P2PNode& p2p() { return p2p_; }
    const P2PNode& p2p() const { return p2p_; }

    size_t active_peers() const { return peers_.size(); }
    size_t accepted_peers() const { return accepted_peers_; }
    size_t dropped_peers() const { return dropped_peers_; }
    size_t dropped_invalid_peers() const { return dropped_invalid_peers_; }
    size_t messages_in() const { return messages_in_; }
    size_t messages_out() const { return messages_out_; }
    size_t bytes_in() const { return bytes_in_; }
    size_t bytes_out() const { return bytes_out_; }
    bool has_peer(uint64_t peer_id) const { return peers_.find(peer_id) != peers_.end(); }

  private:
    struct PeerChannel {
        int fd = -1;
        uint64_t peer_id = 0;
        FrameReader reader;
        std::deque<Bytes> out;
        size_t out_offset = 0;
        size_t out_bytes = 0;
        uint64_t connected_at_ms = 0;
        uint64_t last_activity_ms = 0;
        bool handshake_logged = false;
        bool handshake_done = false;
        TokenBucket msg_rate;
        TokenBucket byte_rate;
    };

    void log(const std::string& msg) const;
    void accept_new();
    void handle_readable(uint64_t peer_id);
    void flush_peer_writes(uint64_t peer_id);
    void flush_all_writes();
    void flush_p2p_outbox();
    void check_timeouts();
    void drop_peer(uint64_t peer_id, const std::string& reason, bool invalid);
    bool register_connected_peer(int fd, const std::string& label, uint64_t& peer_id);
    PeerChannel* find_peer(uint64_t peer_id);
    void push_outbox_to_channel(PeerChannel& ch, Bytes raw);

    P2PNode p2p_;
    TransportParams params_;
    LogFn log_;
    int listen_fd_ = -1;
    uint16_t listening_port_ = 0;
    uint64_t next_peer_id_ = 1;
    std::map<uint64_t, PeerChannel> peers_;
    bool stop_ = false;
    size_t accepted_peers_ = 0;
    size_t dropped_peers_ = 0;
    size_t dropped_invalid_peers_ = 0;
    size_t messages_in_ = 0;
    size_t messages_out_ = 0;
    size_t bytes_in_ = 0;
    size_t bytes_out_ = 0;
};

}  // namespace nq
