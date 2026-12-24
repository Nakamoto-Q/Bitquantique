#include "transport.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <utility>

#include "pqc/bytes.hpp"
#include "primitives.hpp"

namespace nq {
namespace {

constexpr uint32_t kMagic = 0x31545142u;  // "BQT1"

#ifdef MSG_NOSIGNAL
constexpr int kSendFlags = MSG_NOSIGNAL;
#else
constexpr int kSendFlags = 0;
#endif

void set_error(std::string* error, const std::string& msg) {
    if (error != nullptr) *error = msg;
}

bool set_nonblocking_fd(int fd) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) return false;
    if (::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return false;
    const int fdflags = ::fcntl(fd, F_GETFD, 0);
    if (fdflags >= 0) (void)::fcntl(fd, F_SETFD, fdflags | FD_CLOEXEC);
    return true;
}

void tune_socket(int fd) {
    int one = 1;
#ifdef SO_NOSIGPIPE
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

std::string errno_text(int e) { return std::string(std::strerror(e)); }

}  // namespace

FrameReader::FrameReader(size_t max_payload) : max_payload_(max_payload) {}

void FrameReader::reset() {
    buf_.clear();
    pos_ = 0;
    failed_ = false;
}

void FrameReader::compact() {
    if (pos_ == buf_.size()) {
        buf_.clear();
        pos_ = 0;
    } else if (pos_ > 65536) {
        buf_.erase(buf_.begin(), buf_.begin() + static_cast<std::ptrdiff_t>(pos_));
        pos_ = 0;
    }
}

FrameReader::Status FrameReader::check_header(std::string* error) {
    if (failed_) {
        set_error(error, "frame reader failed");
        return Status::Error;
    }
    if (buffered_bytes() < 12) return Status::NeedMore;
    const uint32_t magic = get_u32_le(buf_.data() + pos_);
    const uint32_t type = get_u32_le(buf_.data() + pos_ + 4);
    const uint32_t len = get_u32_le(buf_.data() + pos_ + 8);
    if (magic != kMagic) {
        failed_ = true;
        set_error(error, "bad message magic");
        return Status::Error;
    }
    if (type < 1 || type > 12) {
        failed_ = true;
        set_error(error, "unknown message type");
        return Status::Error;
    }
    if (len > max_payload_) {
        failed_ = true;
        set_error(error, "message too large");
        return Status::Error;
    }
    return Status::NeedMore;
}

bool FrameReader::feed(const uint8_t* data, size_t n, std::string* error) {
    if (failed_) {
        set_error(error, "frame reader failed");
        return false;
    }
    const size_t max_buf = max_payload_ + 12;
    const size_t buffered = buffered_bytes();
    if (buffered > max_buf || n > max_buf - buffered) {
        failed_ = true;
        set_error(error, "frame buffer limit exceeded");
        return false;
    }
    if (pos_ > 0) compact();
    buf_.insert(buf_.end(), data, data + n);
    return check_header(error) != Status::Error;
}

FrameReader::Status FrameReader::next(Bytes& raw, std::string* error) {
    const Status st = check_header(error);
    if (st == Status::Error) return st;
    const size_t buffered = buffered_bytes();
    if (buffered < 12) return Status::NeedMore;
    const uint32_t len = get_u32_le(buf_.data() + pos_ + 8);
    const size_t total = 12 + static_cast<size_t>(len);
    if (buffered < total) return Status::NeedMore;
    raw.assign(buf_.begin() + static_cast<std::ptrdiff_t>(pos_),
               buf_.begin() + static_cast<std::ptrdiff_t>(pos_ + total));
    pos_ += total;
    compact();
    return Status::Message;
}

TokenBucket::TokenBucket(uint64_t rate_per_sec, uint64_t burst, uint64_t now_ms)
    : rate_(rate_per_sec), burst_(burst), tokens_(burst), last_ms_(now_ms) {}

void TokenBucket::refill(uint64_t now_ms) {
    if (now_ms <= last_ms_) return;
    const uint64_t elapsed = now_ms - last_ms_;
    last_ms_ = now_ms;
    if (rate_ == 0 || tokens_ >= burst_) {
        tokens_ = std::min(tokens_, burst_);
        return;
    }
    const unsigned __int128 add =
        static_cast<unsigned __int128>(rate_) * static_cast<unsigned __int128>(elapsed) / 1000;
    const uint64_t room = burst_ - tokens_;
    if (add >= room) {
        tokens_ = burst_;
    } else {
        tokens_ += static_cast<uint64_t>(add);
    }
}

bool TokenBucket::consume(uint64_t amount, uint64_t now_ms) {
    refill(now_ms);
    if (amount > tokens_) return false;
    tokens_ -= amount;
    return true;
}

uint64_t TokenBucket::available(uint64_t now_ms) {
    refill(now_ms);
    return tokens_;
}

bool parse_endpoint(const std::string& text, std::string& host, uint16_t& port,
                    std::string* error) {
    std::string h;
    std::string p;
    if (!text.empty() && text.front() == '[') {
        const size_t close = text.find(']');
        if (close == std::string::npos || close + 1 >= text.size() || text[close + 1] != ':') {
            set_error(error, "bad endpoint");
            return false;
        }
        h = text.substr(1, close - 1);
        p = text.substr(close + 2);
    } else {
        const size_t colon = text.rfind(':');
        if (colon == std::string::npos) {
            set_error(error, "bad endpoint");
            return false;
        }
        h = text.substr(0, colon);
        p = text.substr(colon + 1);
    }
    if (h.empty() || p.empty() || p.size() > 5) {
        set_error(error, "bad endpoint");
        return false;
    }
    uint32_t value = 0;
    for (char c : p) {
        if (c < '0' || c > '9') {
            set_error(error, "bad endpoint port");
            return false;
        }
        value = value * 10 + static_cast<uint32_t>(c - '0');
        if (value > 65535) {
            set_error(error, "bad endpoint port");
            return false;
        }
    }
    if (value == 0) {
        set_error(error, "bad endpoint port");
        return false;
    }
    host = h;
    port = static_cast<uint16_t>(value);
    return true;
}

bool is_loopback_host(const std::string& host) {
    return host == "127.0.0.1" || host == "localhost" || host == "::1";
}

uint64_t monotonic_ms() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
}

int tcp_connect(const std::string& host, uint16_t port, int timeout_ms, std::string* error) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    const std::string port_str = std::to_string(port);
    addrinfo* res = nullptr;
    const int gai = ::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
    if (gai != 0) {
        set_error(error, "resolve failed: " + std::string(gai_strerror(gai)));
        return -1;
    }
    const uint64_t deadline = monotonic_ms() + static_cast<uint64_t>(std::max(timeout_ms, 0));
    int out_fd = -1;
    std::string last_error = "connect failed";
    for (addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
        int fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        if (!set_nonblocking_fd(fd)) {
            ::close(fd);
            continue;
        }
        tune_socket(fd);
        int rc = ::connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno != EINPROGRESS) {
            last_error = errno_text(errno);
            ::close(fd);
            continue;
        }
        if (rc != 0) {
            bool ready = false;
            while (monotonic_ms() < deadline) {
                const uint64_t left = deadline - monotonic_ms();
                pollfd pfd{};
                pfd.fd = fd;
                pfd.events = POLLOUT;
                const int prc = ::poll(&pfd, 1, static_cast<int>(std::min<uint64_t>(left, 1000)));
                if (prc < 0) {
                    if (errno == EINTR) continue;
                    last_error = errno_text(errno);
                    break;
                }
                if (prc == 0) continue;
                int so_error = 0;
                socklen_t slen = sizeof(so_error);
                if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &slen) != 0) {
                    last_error = errno_text(errno);
                    break;
                }
                if (so_error != 0) {
                    last_error = errno_text(so_error);
                    break;
                }
                ready = true;
                break;
            }
            if (!ready) {
                ::close(fd);
                continue;
            }
        }
        tune_socket(fd);
        out_fd = fd;
        break;
    }
    ::freeaddrinfo(res);
    if (out_fd < 0) set_error(error, last_error);
    return out_fd;
}

namespace {

bool recv_exact_until(int fd, uint8_t* buf, size_t n, uint64_t deadline,
                      std::string* error) {
    size_t off = 0;
    while (off < n) {
        if (monotonic_ms() >= deadline) {
            set_error(error, "socks5 timeout");
            return false;
        }
        const ssize_t r = ::recv(fd, buf + off, n - off, 0);
        if (r > 0) {
            off += static_cast<size_t>(r);
            continue;
        }
        if (r == 0) {
            set_error(error, "socks5 proxy closed");
            return false;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            const uint64_t now = monotonic_ms();
            const uint64_t left = deadline > now ? deadline - now : 1;
            pollfd p{};
            p.fd = fd;
            p.events = POLLIN;
            const int prc = ::poll(&p, 1, static_cast<int>(std::min<uint64_t>(left, 1000)));
            if (prc < 0 && errno != EINTR) {
                set_error(error, "socks5 poll failed: " + errno_text(errno));
                return false;
            }
            continue;
        }
        set_error(error, "socks5 recv failed: " + errno_text(errno));
        return false;
    }
    return true;
}

}  // namespace

int socks5_connect(const std::string& proxy_host, uint16_t proxy_port,
                   const std::string& target_host, uint16_t target_port,
                   int timeout_ms, std::string* error) {
    const int total_ms = timeout_ms > 0 ? timeout_ms : 5000;
    const uint64_t deadline = monotonic_ms() + static_cast<uint64_t>(total_ms);
    int fd = tcp_connect(proxy_host, proxy_port, total_ms, error);
    if (fd < 0) return -1;
    auto fail = [&](const std::string& msg) {
        if (error != nullptr && error->empty()) *error = msg;
        tcp_close(fd);
        return -1;
    };
    auto send_all = [&](const Bytes& b) {
        const uint64_t now = monotonic_ms();
        const int left =
            deadline > now ? static_cast<int>(std::min<uint64_t>(deadline - now, 600000)) : 1;
        return socket_write_all(fd, b, left, error);
    };

    // Greeting: version 5, one method, no authentication.
    if (!send_all(Bytes{0x05, 0x01, 0x00})) return fail("socks5 greeting failed");
    uint8_t auth_reply[2];
    if (!recv_exact_until(fd, auth_reply, 2, deadline, error)) {
        return fail("socks5 greeting reply failed");
    }
    if (auth_reply[0] != 0x05 || auth_reply[1] != 0x00) {
        return fail("socks5 authentication rejected");
    }

    // CONNECT request: support IPv4, IPv6 and domain names (e.g. .onion).
    Bytes req{0x05, 0x01, 0x00};
    in_addr v4{};
    in6_addr v6{};
    if (::inet_pton(AF_INET, target_host.c_str(), &v4) == 1) {
        req.push_back(0x01);
        const uint8_t* p = reinterpret_cast<const uint8_t*>(&v4.s_addr);
        req.insert(req.end(), p, p + 4);
    } else if (::inet_pton(AF_INET6, target_host.c_str(), &v6) == 1) {
        req.push_back(0x04);
        const uint8_t* p = v6.s6_addr;
        req.insert(req.end(), p, p + 16);
    } else {
        if (target_host.empty() || target_host.size() > 255) {
            return fail("socks5 bad target host");
        }
        req.push_back(0x03);
        req.push_back(static_cast<uint8_t>(target_host.size()));
        req.insert(req.end(), target_host.begin(), target_host.end());
    }
    req.push_back(static_cast<uint8_t>((target_port >> 8) & 0xff));
    req.push_back(static_cast<uint8_t>(target_port & 0xff));
    if (!send_all(req)) return fail("socks5 connect request failed");

    uint8_t rep[4];
    if (!recv_exact_until(fd, rep, 4, deadline, error)) return fail("socks5 reply failed");
    if (rep[0] != 0x05) return fail("socks5 bad reply version");
    if (rep[1] != 0x00) {
        return fail("socks5 connect rejected code " + std::to_string(rep[1]));
    }
    size_t addr_len = 0;
    if (rep[3] == 0x01) {
        addr_len = 4;
    } else if (rep[3] == 0x04) {
        addr_len = 16;
    } else if (rep[3] == 0x03) {
        uint8_t len = 0;
        if (!recv_exact_until(fd, &len, 1, deadline, error)) {
            return fail("socks5 reply length failed");
        }
        addr_len = len;
    } else {
        return fail("socks5 bad reply address type");
    }
    uint8_t drain[2 + 255];
    if (!recv_exact_until(fd, drain, addr_len + 2, deadline, error)) {
        return fail("socks5 reply address failed");
    }
    return fd;
}

namespace {

bool sam_read_byte(int fd, uint8_t& out, uint64_t deadline, std::string* error) {
    while (true) {
        if (monotonic_ms() >= deadline) {
            set_error(error, "i2p sam timeout");
            return false;
        }
        const ssize_t r = ::recv(fd, &out, 1, 0);
        if (r == 1) return true;
        if (r == 0) {
            set_error(error, "i2p sam bridge closed");
            return false;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            const uint64_t now = monotonic_ms();
            const uint64_t left = deadline > now ? deadline - now : 1;
            pollfd p{};
            p.fd = fd;
            p.events = POLLIN;
            const int prc = ::poll(&p, 1, static_cast<int>(std::min<uint64_t>(left, 1000)));
            if (prc < 0 && errno != EINTR) {
                set_error(error, "i2p sam poll failed: " + errno_text(errno));
                return false;
            }
            continue;
        }
        set_error(error, "i2p sam recv failed: " + errno_text(errno));
        return false;
    }
}

bool sam_read_line(int fd, std::string& line, uint64_t deadline, std::string* error) {
    line.clear();
    while (true) {
        uint8_t b = 0;
        if (!sam_read_byte(fd, b, deadline, error)) return false;
        if (b == '\n') return true;
        if (b == '\r') continue;
        if (line.size() >= 4096) {
            set_error(error, "i2p sam reply line too long");
            return false;
        }
        line.push_back(static_cast<char>(b));
    }
}

bool sam_has_result_ok(const std::string& line) {
    size_t pos = 0;
    while (pos < line.size()) {
        while (pos < line.size() && line[pos] == ' ') ++pos;
        size_t end = line.find(' ', pos);
        if (end == std::string::npos) end = line.size();
        if (end - pos == 9 && line.compare(pos, 9, "RESULT=OK") == 0) return true;
        pos = end + 1;
    }
    return false;
}

bool sam_status_ok(const std::string& line, const char* prefix) {
    const size_t n = std::strlen(prefix);
    if (line.size() < n || line.compare(0, n, prefix) != 0) return false;
    if (line.size() > n && line[n] != ' ') return false;
    return sam_has_result_ok(line);
}

}  // namespace

bool i2p_sam_valid_destination(const std::string& destination) {
    if (destination.empty() || destination.size() > 8192) return false;
    for (const unsigned char c : destination) {
        const bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                           (c >= '0' && c <= '9');
        const bool extra = c == '+' || c == '/' || c == '=' || c == '.' || c == '-' || c == '_';
        if (!alpha && !extra) return false;
    }
    return true;
}

int i2p_sam_connect(const std::string& sam_host, uint16_t sam_port,
                    const std::string& destination, int timeout_ms, std::string* error) {
    if (!i2p_sam_valid_destination(destination)) {
        set_error(error, "i2p sam bad destination");
        return -1;
    }
    const int total_ms = timeout_ms > 0 ? timeout_ms : 5000;
    const uint64_t deadline = monotonic_ms() + static_cast<uint64_t>(total_ms);
    int fd = tcp_connect(sam_host, sam_port, total_ms, error);
    if (fd < 0) return -1;
    auto fail = [&](const std::string& msg) {
        if (error != nullptr && error->empty()) *error = msg;
        tcp_close(fd);
        return -1;
    };
    auto send_line = [&](const std::string& line) {
        Bytes b(line.begin(), line.end());
        b.push_back('\n');
        const uint64_t now = monotonic_ms();
        const int left =
            deadline > now ? static_cast<int>(std::min<uint64_t>(deadline - now, 600000)) : 1;
        return socket_write_all(fd, b, left, error);
    };
    auto expect = [&](const char* prefix, const char* stage) {
        std::string line;
        if (!sam_read_line(fd, line, deadline, error)) return false;
        if (!sam_status_ok(line, prefix)) {
            set_error(error, std::string("i2p sam ") + stage + " failed: " + line);
            return false;
        }
        return true;
    };

    if (!send_line("HELLO VERSION MIN=3.0 MAX=3.3")) return fail("i2p sam hello send failed");
    if (!expect("HELLO REPLY", "hello")) return fail("i2p sam hello failed");

    const std::string id = "nq" + std::to_string(monotonic_ms());
    if (!send_line("SESSION CREATE STYLE=STREAM ID=" + id + " DESTINATION=TRANSIENT")) {
        return fail("i2p sam session create send failed");
    }
    if (!expect("SESSION STATUS", "session create")) return fail("i2p sam session create failed");

    if (!send_line("STREAM CONNECT ID=" + id + " DESTINATION=" + destination)) {
        return fail("i2p sam stream connect send failed");
    }
    if (!expect("STREAM STATUS", "stream connect")) return fail("i2p sam stream connect failed");
    return fd;
}

int tcp_listen(const std::string& host, uint16_t port, uint16_t& bound_port, int backlog,
               std::string* error) {
    bound_port = 0;
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_PASSIVE;
    const std::string port_str = std::to_string(port);
    addrinfo* res = nullptr;
    const int gai = ::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
    if (gai != 0) {
        set_error(error, "resolve failed: " + std::string(gai_strerror(gai)));
        return -1;
    }
    int out_fd = -1;
    std::string last_error = "listen failed";
    for (addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
        int fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int one = 1;
        (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        tune_socket(fd);
        if (::bind(fd, ai->ai_addr, ai->ai_addrlen) != 0) {
            last_error = errno_text(errno);
            ::close(fd);
            continue;
        }
        if (::listen(fd, backlog) != 0) {
            last_error = errno_text(errno);
            ::close(fd);
            continue;
        }
        if (!set_nonblocking_fd(fd)) {
            last_error = "cannot set nonblocking";
            ::close(fd);
            continue;
        }
        sockaddr_storage ss{};
        socklen_t slen = sizeof(ss);
        uint16_t actual_port = 0;
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &slen) == 0) {
            if (ss.ss_family == AF_INET) {
                actual_port = ntohs(reinterpret_cast<const sockaddr_in*>(&ss)->sin_port);
            } else if (ss.ss_family == AF_INET6) {
                actual_port = ntohs(reinterpret_cast<const sockaddr_in6*>(&ss)->sin6_port);
            }
        }
        out_fd = fd;
        bound_port = actual_port;
        break;
    }
    ::freeaddrinfo(res);
    if (out_fd < 0) {
        set_error(error, last_error);
        return -1;
    }
    return out_fd;
}

int tcp_accept(int listen_fd, std::string& peer, bool& would_block, std::string* error) {
    would_block = false;
    sockaddr_storage ss{};
    socklen_t slen = sizeof(ss);
    int fd = -1;
    do {
        fd = ::accept(listen_fd, reinterpret_cast<sockaddr*>(&ss), &slen);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            would_block = true;
            return -1;
        }
        set_error(error, "accept failed: " + errno_text(errno));
        return -1;
    }
    if (!set_nonblocking_fd(fd)) {
        ::close(fd);
        set_error(error, "cannot set nonblocking");
        return -1;
    }
    tune_socket(fd);
    char hostbuf[NI_MAXHOST];
    char servbuf[NI_MAXSERV];
    if (::getnameinfo(reinterpret_cast<const sockaddr*>(&ss), slen, hostbuf, sizeof(hostbuf),
                      servbuf, sizeof(servbuf), NI_NUMERICHOST | NI_NUMERICSERV) == 0) {
        peer = std::string(hostbuf) + ":" + servbuf;
    } else {
        peer = "unknown";
    }
    return fd;
}

void tcp_close(int& fd) {
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

bool socket_write_all(int fd, const Bytes& data, int timeout_ms, std::string* error) {
    size_t offset = 0;
    const uint64_t deadline = monotonic_ms() + static_cast<uint64_t>(std::max(timeout_ms, 0));
    while (offset < data.size()) {
        const ssize_t n =
            ::send(fd, data.data() + offset, data.size() - offset, kSendFlags);
        if (n > 0) {
            offset += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            const uint64_t now = monotonic_ms();
            if (now >= deadline) {
                set_error(error, "write timeout");
                return false;
            }
            pollfd pfd{};
            pfd.fd = fd;
            pfd.events = POLLOUT;
            const int prc = ::poll(&pfd, 1,
                                   static_cast<int>(std::min<uint64_t>(deadline - now, 1000)));
            if (prc < 0 && errno != EINTR) {
                set_error(error, "poll failed: " + errno_text(errno));
                return false;
            }
            continue;
        }
        set_error(error, "send failed: " + errno_text(errno));
        return false;
    }
    return true;
}

TcpNode::TcpNode(P2PNode p2p, TransportParams params)
    : p2p_(std::move(p2p)), params_(std::move(params)) {}

TcpNode::~TcpNode() {
    for (auto& [id, ch] : peers_) {
        (void)id;
        tcp_close(ch.fd);
    }
    peers_.clear();
    tcp_close(listen_fd_);
}

void TcpNode::log(const std::string& msg) const {
    if (log_) log_(msg);
}

TcpNode::PeerChannel* TcpNode::find_peer(uint64_t peer_id) {
    auto it = peers_.find(peer_id);
    return it == peers_.end() ? nullptr : &it->second;
}

bool TcpNode::listen(const std::string& host, uint16_t port, std::string* error) {
    if (listen_fd_ >= 0) {
        set_error(error, "already listening");
        return false;
    }
    uint16_t bound = 0;
    int fd = tcp_listen(host, port, bound, 64, error);
    if (fd < 0) return false;
    listen_fd_ = fd;
    listening_port_ = bound;
    log("listening on " + host + ":" + std::to_string(bound));
    return true;
}

bool TcpNode::register_connected_peer(int fd, const std::string& label, uint64_t& peer_id) {
    if (peers_.size() >= params_.max_peers) {
        tcp_close(fd);
        return false;
    }
    const uint64_t now = monotonic_ms();
    const uint64_t id = next_peer_id_++;
    PeerChannel ch(params_.p2p.max_message_bytes);
    ch.fd = fd;
    ch.peer_id = id;
    ch.connected_at_ms = now;
    ch.last_activity_ms = now;
    ch.msg_rate = TokenBucket(params_.max_msgs_per_sec, params_.max_msgs_burst, now);
    ch.byte_rate = TokenBucket(params_.max_bytes_per_sec, params_.max_bytes_burst, now);
    peers_.emplace(id, std::move(ch));
    p2p_.add_peer(id);
    peer_id = id;
    log("connected peer=" + std::to_string(id) + " " + label);
    flush_p2p_outbox();
    flush_peer_writes(id);
    return true;
}

bool TcpNode::connect_peer(const std::string& host, uint16_t port, uint64_t& peer_id,
                           std::string* error) {
    if (peers_.size() >= params_.max_peers) {
        set_error(error, "too many peers");
        return false;
    }
    int fd = tcp_connect(host, port, params_.connect_timeout_ms, error);
    if (fd < 0) return false;
    if (!register_connected_peer(fd, host + ":" + std::to_string(port), peer_id)) {
        set_error(error, "too many peers");
        return false;
    }
    return true;
}

bool TcpNode::connect_peer_via_socks5(const std::string& proxy_host, uint16_t proxy_port,
                                      const std::string& host, uint16_t port, uint64_t& peer_id,
                                      std::string* error) {
    if (peers_.size() >= params_.max_peers) {
        set_error(error, "too many peers");
        return false;
    }
    int fd = socks5_connect(proxy_host, proxy_port, host, port, params_.connect_timeout_ms,
                            error);
    if (fd < 0) return false;
    const std::string label = host + ":" + std::to_string(port) + " via socks5 " + proxy_host +
                              ":" + std::to_string(proxy_port);
    if (!register_connected_peer(fd, label, peer_id)) {
        set_error(error, "too many peers");
        return false;
    }
    return true;
}

bool TcpNode::connect_peer_via_i2p(const std::string& sam_host, uint16_t sam_port,
                                   const std::string& destination, uint64_t& peer_id,
                                   std::string* error) {
    if (peers_.size() >= params_.max_peers) {
        set_error(error, "too many peers");
        return false;
    }
    int fd = i2p_sam_connect(sam_host, sam_port, destination, params_.connect_timeout_ms, error);
    if (fd < 0) return false;
    const std::string label = "i2p " + destination.substr(0, 16) + "... via sam " + sam_host +
                              ":" + std::to_string(sam_port);
    if (!register_connected_peer(fd, label, peer_id)) {
        set_error(error, "too many peers");
        return false;
    }
    return true;
}

void TcpNode::accept_new() {
    if (listen_fd_ < 0) return;
    while (true) {
        std::string peer_addr;
        bool would_block = false;
        std::string err;
        int fd = tcp_accept(listen_fd_, peer_addr, would_block, &err);
        if (fd < 0) {
            if (would_block) break;
            log("accept error: " + err);
            break;
        }
        if (peers_.size() >= params_.max_peers) {
            tcp_close(fd);
            ++dropped_peers_;
            log("rejected peer (max peers): " + peer_addr);
            continue;
        }
        const uint64_t now = monotonic_ms();
        const uint64_t id = next_peer_id_++;
        PeerChannel ch(params_.p2p.max_message_bytes);
        ch.fd = fd;
        ch.peer_id = id;
        ch.connected_at_ms = now;
        ch.last_activity_ms = now;
        ch.msg_rate = TokenBucket(params_.max_msgs_per_sec, params_.max_msgs_burst, now);
        ch.byte_rate = TokenBucket(params_.max_bytes_per_sec, params_.max_bytes_burst, now);
        peers_.emplace(id, std::move(ch));
        p2p_.add_peer(id);
        ++accepted_peers_;
        log("accepted peer=" + std::to_string(id) + " " + peer_addr);
    }
    flush_p2p_outbox();
    flush_all_writes();
}

void TcpNode::push_outbox_to_channel(PeerChannel& ch, Bytes raw) {
    if (ch.out.size() >= params_.max_outbox_messages ||
        ch.out_bytes > params_.max_outbox_bytes ||
        raw.size() > params_.max_outbox_bytes - ch.out_bytes) {
        p2p_.report_misbehavior(ch.peer_id);
        drop_peer(ch.peer_id, "outbox limit", true);
        return;
    }
    ch.out_bytes += raw.size();
    ch.out.push_back(std::move(raw));
}

void TcpNode::flush_p2p_outbox() {
    auto out = p2p_.take_outbox();
    for (auto& item : out) {
        auto it = peers_.find(item.first);
        if (it == peers_.end()) continue;
        if (p2p_.is_banned(item.first)) {
            drop_peer(item.first, "banned", true);
            continue;
        }
        push_outbox_to_channel(it->second, std::move(item.second));
    }
}

void TcpNode::flush_peer_writes(uint64_t peer_id) {
    auto it = peers_.find(peer_id);
    if (it == peers_.end()) return;
    PeerChannel& ch = it->second;
    while (!ch.out.empty()) {
        Bytes& front = ch.out.front();
        const size_t remaining = front.size() - ch.out_offset;
        const ssize_t n = ::send(ch.fd, front.data() + ch.out_offset, remaining, kSendFlags);
        if (n > 0) {
            ch.out_offset += static_cast<size_t>(n);
            bytes_out_ += static_cast<size_t>(n);
            if (ch.out_offset >= front.size()) {
                ch.out_bytes -= front.size();
                ch.out.pop_front();
                ch.out_offset = 0;
                ++messages_out_;
            }
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        drop_peer(peer_id, "send error", false);
        return;
    }
}

void TcpNode::flush_all_writes() {
    std::vector<uint64_t> ids;
    ids.reserve(peers_.size());
    for (const auto& [id, ch] : peers_) {
        (void)ch;
        ids.push_back(id);
    }
    for (uint64_t id : ids) flush_peer_writes(id);
}

void TcpNode::handle_readable(uint64_t peer_id) {
    auto it = peers_.find(peer_id);
    if (it == peers_.end()) return;
    PeerChannel& ch = it->second;
    const uint64_t now = monotonic_ms();
    uint8_t tmp[65536];
    size_t budget = params_.max_read_per_poll;
    bool drop = false;
    std::string reason;
    bool invalid = false;
    while (budget > 0) {
        const size_t want = std::min<size_t>(sizeof(tmp), budget);
        const ssize_t n = ::recv(ch.fd, tmp, want, 0);
        if (n > 0) {
            const size_t got = static_cast<size_t>(n);
            budget -= got;
            bytes_in_ += got;
            if (!ch.byte_rate.consume(got, now)) {
                drop = true;
                reason = "rate limit";
                break;
            }
            std::string err;
            if (!ch.reader.feed(tmp, got, &err)) {
                p2p_.report_misbehavior(peer_id, 0);
                drop = true;
                reason = "bad frame: " + err;
                invalid = true;
                break;
            }
            Bytes raw;
            while (true) {
                const FrameReader::Status st = ch.reader.next(raw, &err);
                if (st == FrameReader::Status::NeedMore) break;
                if (st == FrameReader::Status::Error) {
                    p2p_.report_misbehavior(peer_id, 0);
                    drop = true;
                    reason = "bad frame: " + err;
                    invalid = true;
                    break;
                }
                if (!ch.msg_rate.consume(1, now)) {
                    drop = true;
                    reason = "message rate limit";
                    break;
                }
                ++messages_in_;
                p2p_.on_message(peer_id, raw);
                ch.last_activity_ms = now;
                if (p2p_.is_banned(peer_id)) {
                    drop = true;
                    reason = "banned";
                    invalid = true;
                    break;
                }
            }
            if (drop) break;
            continue;
        }
        if (n == 0) {
            drop = true;
            reason = "eof";
            break;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        drop = true;
        reason = "recv error";
        break;
    }
    if (drop) drop_peer(peer_id, reason, invalid);
}

void TcpNode::check_timeouts() {
    const uint64_t now = monotonic_ms();
    std::vector<std::pair<uint64_t, std::string>> to_drop;
    for (auto& [id, ch] : peers_) {
        const PeerInfo* info = p2p_.peer(id);
        if (info == nullptr) continue;
        if (info->banned) {
            to_drop.emplace_back(id, "banned");
            continue;
        }
        ch.handshake_done = info->handshake_done;
        if (!ch.handshake_done &&
            now - ch.connected_at_ms > params_.handshake_timeout_ms) {
            to_drop.emplace_back(id, "handshake timeout");
            continue;
        }
        if (now - ch.last_activity_ms > params_.idle_timeout_ms) {
            to_drop.emplace_back(id, "idle timeout");
            continue;
        }
        if (ch.handshake_done && !ch.handshake_logged) {
            ch.handshake_logged = true;
            log("handshake peer=" + std::to_string(id));
        }
    }
    for (const auto& [id, reason] : to_drop) drop_peer(id, reason, false);
}

void TcpNode::drop_peer(uint64_t peer_id, const std::string& reason, bool invalid) {
    auto it = peers_.find(peer_id);
    if (it == peers_.end()) return;
    tcp_close(it->second.fd);
    peers_.erase(it);
    p2p_.remove_peer(peer_id);
    ++dropped_peers_;
    if (invalid) ++dropped_invalid_peers_;
    log("dropped peer=" + std::to_string(peer_id) + " (" + reason + ")");
}

void TcpNode::poll_once(int timeout_ms) {
    flush_p2p_outbox();
    flush_all_writes();

    std::vector<pollfd> pfds;
    std::vector<uint64_t> owners;
    pfds.reserve(peers_.size() + 1);
    owners.reserve(peers_.size() + 1);
    if (listen_fd_ >= 0) {
        pollfd p{};
        p.fd = listen_fd_;
        p.events = POLLIN;
        pfds.push_back(p);
        owners.push_back(0);
    }
    for (const auto& [id, ch] : peers_) {
        pollfd p{};
        p.fd = ch.fd;
        p.events = POLLIN;
        if (!ch.out.empty()) p.events |= POLLOUT;
        pfds.push_back(p);
        owners.push_back(id);
    }

    int rc = 0;
    if (!pfds.empty()) {
        rc = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()),
                    timeout_ms < 0 ? 0 : timeout_ms);
    } else if (timeout_ms > 0) {
        ::poll(nullptr, 0, timeout_ms);
    }
    if (rc > 0) {
        for (size_t i = 0; i < pfds.size(); ++i) {
            const short rev = pfds[i].revents;
            if (rev == 0) continue;
            const uint64_t owner = owners[i];
            if (owner == 0) {
                if (rev & POLLIN) accept_new();
                continue;
            }
            if (peers_.find(owner) == peers_.end()) continue;
            if (rev & (POLLERR | POLLNVAL)) {
                drop_peer(owner, "socket error", false);
                continue;
            }
            if (rev & POLLIN) handle_readable(owner);
            if (peers_.find(owner) == peers_.end()) continue;
            if (rev & POLLOUT) flush_peer_writes(owner);
            if (peers_.find(owner) == peers_.end()) continue;
            if (rev & POLLHUP) {
                handle_readable(owner);
                if (peers_.find(owner) != peers_.end()) drop_peer(owner, "peer closed", false);
            }
        }
    }
    flush_p2p_outbox();
    flush_all_writes();
    check_timeouts();
}

}  // namespace nq
