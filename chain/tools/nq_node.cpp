#include <algorithm>
#include <csignal>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "address_codec.hpp"
#include "authority.hpp"
#include "chainstate.hpp"
#include "genesis.hpp"
#include "keyfile.hpp"
#include "mempool.hpp"
#include "monetary.hpp"
#include "pow.hpp"
#include "pqc/address.hpp"
#include "pqc/bytes.hpp"
#include "storage.hpp"
#include "transport.hpp"
#include "tx.hpp"

using namespace nq;

namespace {

void usage() {
    std::cerr << "usage:\n"
              << "  nq_node init --datadir <dir>\n"
              << "  nq_node status --datadir <dir>\n"
              << "  nq_node balance --datadir <dir> --address <bqt1...|hex>\n"
              << "  nq_node utxos --datadir <dir> --address <bqt1...|hex>\n"
              << "  nq_node mine --datadir <dir> --address <bqt1...|hex> [--count <n>] [--message <text>]\n"
              << "  nq_node messages --datadir <dir>\n"
              << "  nq_node submit-tx --datadir <dir> --tx <hex>\n"
              << "  nq_node checkpoint --datadir <dir> --file <checkpoint.json>\n"
              << "  nq_node serve --datadir <dir> --port <p> [--bind 127.0.0.1]\n"
              << "                [--peer <host:port> ...] [--socks5 <host:port>]\n"
              << "                [--mine --address <bqt1...|hex>] [--message <text>] [--max-seconds <n>]\n"
              << "  nq_node connect --datadir <dir> --peer <host:port> [--peer ...]\n"
              << "                  [--socks5 <host:port>] [--max-seconds <n>]\n"
              << "  nq_node connect --datadir <dir> --peer <i2p-destination>\n"
              << "                  --i2p-sam <host:port> [--max-seconds <n>]\n"
              << "Files in datadir: genesis_allocation.json, public/authorities_public.json,\n"
              << "genesis_checkpoint.json; state is stored in chainstate.dat.\n"
              << "Transport is local TCP (BQT1 framing); bind is loopback-only for now.\n";
}

volatile std::sig_atomic_t g_stop = 0;

void on_signal(int) { g_stop = 1; }

void install_signal_handlers() {
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    std::signal(SIGPIPE, SIG_IGN);
}

uint64_t random_nonce() {
    Bytes b;
    if (!keyfile::random_bytes(8, b)) return 1;
    return get_u64_le(b.data());
}

bool parse_u64(const std::string& s, uint64_t& out) {
    if (s.empty()) return false;
    uint64_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        const uint64_t d = static_cast<uint64_t>(c - '0');
        if (v > (UINT64_MAX - d) / 10) return false;
        v = v * 10 + d;
    }
    out = v;
    return true;
}

std::string format_bqt(int64_t units) {
    const int64_t whole = units / kCoin;
    const int64_t frac = units % kCoin;
    std::ostringstream oss;
    oss << whole << "." << std::setw(8) << std::setfill('0') << frac;
    return oss.str();
}

struct Project {
    GenesisBlock genesis;
    AuthoritySet authorities;
    SignedCheckpoint genesis_cp;
};

bool load_project(const std::string& datadir, Project& out, std::string* error) {
    auto fail = [&](const std::string& m) {
        if (error != nullptr) *error = m;
        return false;
    };
    std::string alloc_json, auth_json, cp_json;
    if (!keyfile::read_file(datadir + "/genesis_allocation.json", alloc_json)) {
        return fail("cannot read genesis_allocation.json");
    }
    if (!keyfile::read_file(datadir + "/public/authorities_public.json", auth_json)) {
        return fail("cannot read public/authorities_public.json");
    }
    if (!keyfile::read_file(datadir + "/genesis_checkpoint.json", cp_json)) {
        return fail("cannot read genesis_checkpoint.json");
    }
    Project p;
    if (!parse_genesis_allocation_json(alloc_json, p.genesis, error)) return false;
    if (!parse_authorities_json(auth_json, p.authorities, error)) return false;
    if (!parse_checkpoint_json(cp_json, p.genesis_cp, error)) return false;
    if (p.genesis_cp.height != kGenesisHeight || p.genesis_cp.block_hash != p.genesis.hash) {
        return fail("genesis checkpoint does not match genesis");
    }
    if (!verify_checkpoint(p.authorities, p.genesis_cp)) {
        return fail("genesis checkpoint signatures invalid");
    }
    out = std::move(p);
    return true;
}

bool load_chain(const std::string& datadir, const Project& p, ChainState& chain, Mempool& mempool,
                std::string* error) {
    return load_state(datadir + "/chainstate.dat", p.genesis, p.authorities, p.genesis_cp, chain,
                      mempool, ChainStateParams{}, error);
}

bool build_template(ChainState& chain, Mempool& mempool, const Bytes& addr, Block& out,
                    const std::string& message, std::string* error) {
    const uint64_t height = chain.height() + 1;
    uint32_t bits = 0;
    if (!chain.next_block_bits(chain.tip_hash(), bits)) {
        if (error != nullptr) *error = "cannot compute expected bits";
        return false;
    }
    BlockTemplate tpl;
    std::string err;
    const uint64_t budget = kBlockWeightLimit > 2048 ? kBlockWeightLimit - 1024 : kBlockWeightLimit;
    if (!mempool.select_for_block(chain.utxo(), chain.height(), budget, tpl, &err)) {
        if (error != nullptr) *error = err;
        return false;
    }
    Transaction cb;
    cb.version = 1;
    TxIn in;
    in.prev_txid.assign(kTxidSize, 0);
    in.prev_vout = kCoinbaseVout;
    in.sequence = static_cast<uint32_t>(height);
    cb.inputs.push_back(in);
    TxOut o;
    const int64_t total_value = block_subsidy(height) + tpl.total_fees;
    std::vector<TxOut> msg_outputs;
    if (!message.empty()) {
        if (message.size() > 1024) {
            if (error != nullptr) *error = "message too long (max 1024 bytes)";
            return false;
        }
        for (size_t off = 0; off < message.size(); off += kAddressSize) {
            TxOut m;
            m.value = kDust;
            m.address.assign(kAddressSize, 0);
            const size_t n = std::min<size_t>(kAddressSize, message.size() - off);
            for (size_t j = 0; j < n; ++j) {
                m.address[j] = static_cast<uint8_t>(message[off + j]);
            }
            msg_outputs.push_back(std::move(m));
        }
    }
    const int64_t msg_cost = static_cast<int64_t>(msg_outputs.size()) * kDust;
    if (total_value < msg_cost + kDust) {
        if (error != nullptr) *error = "message too long for block reward";
        return false;
    }
    o.value = total_value - msg_cost;
    o.address = addr;
    cb.outputs.push_back(o);
    for (auto& m : msg_outputs) cb.outputs.push_back(std::move(m));

    uint64_t mtp = 0;
    if (!chain.median_time_past(chain.tip_hash(), mtp)) {
        if (error != nullptr) *error = "cannot compute median time past";
        return false;
    }
    const uint64_t now = static_cast<uint64_t>(std::time(nullptr));
    const uint64_t timestamp = std::max(now, mtp + 1);

    Block b;
    b.header.version = 1;
    b.header.height = height;
    b.header.prev_hash = chain.tip_hash();
    b.header.timestamp = timestamp;
    b.header.bits = bits;
    b.header.nonce = 0;
    b.txs.push_back(cb);
    for (const auto& tx : tpl.txs) b.txs.push_back(tx);
    b.header.merkle_root = compute_merkle_root(b.txs);
    out = std::move(b);
    return true;
}

bool mine_one(ChainState& chain, Mempool& mempool, const Bytes& addr, const std::string& message,
              Block& out, std::string* error) {
    Block b;
    if (!build_template(chain, mempool, addr, b, message, error)) return false;
    for (uint64_t nonce = 0; nonce < 100000000ULL; ++nonce) {
        b.header.nonce = nonce;
        if (check_pow(b.header)) {
            out = std::move(b);
            return true;
        }
    }
    if (error != nullptr) *error = "mining failed (nonce exhausted)";
    return false;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        (void)keyfile::disable_core_dumps();
        if (argc < 2) {
            usage();
            return 2;
        }
        const std::string cmd = argv[1];
        std::string datadir = ".";
        std::string address_text, tx_hex, cp_file, message_text;
        std::string bind_addr = "127.0.0.1";
        std::string socks5_endpoint;
        std::string i2p_sam_endpoint;
        std::vector<std::string> peer_endpoints;
        uint64_t count = 1;
        uint64_t port = 0;
        bool port_set = false;
        bool mine_enabled = false;
        uint64_t max_seconds = 0;
        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            auto need = [&](const char* name) -> std::string {
                if (i + 1 >= argc) {
                    throw std::runtime_error(std::string("missing value for ") + name);
                }
                return argv[++i];
            };
            if (a == "--datadir") datadir = need("--datadir");
            else if (a == "--address") address_text = need("--address");
            else if (a == "--tx") tx_hex = need("--tx");
            else if (a == "--file") cp_file = need("--file");
            else if (a == "--count") {
                if (!parse_u64(need("--count"), count) || count == 0) {
                    throw std::runtime_error("bad --count");
                }
            } else if (a == "--bind") bind_addr = need("--bind");
            else if (a == "--port") {
                if (!parse_u64(need("--port"), port) || port > 65535) {
                    throw std::runtime_error("bad --port");
                }
                port_set = true;
            } else if (a == "--mine") mine_enabled = true;
            else if (a == "--message") message_text = need("--message");
            else if (a == "--peer") peer_endpoints.push_back(need("--peer"));
            else if (a == "--socks5") socks5_endpoint = need("--socks5");
            else if (a == "--i2p-sam") i2p_sam_endpoint = need("--i2p-sam");
            else if (a == "--max-seconds") {
                if (!parse_u64(need("--max-seconds"), max_seconds)) {
                    throw std::runtime_error("bad --max-seconds");
                }
            } else if (a == "--help" || a == "-h") {
                usage();
                return 0;
            } else {
                std::cerr << "unknown argument: " << a << "\n";
                usage();
                return 2;
            }
        }

        Project p;
        std::string err;
        if (!load_project(datadir, p, &err)) {
            std::cerr << "error: " << err << "\n";
            return 1;
        }

        if (cmd == "init") {
            ChainState chain;
            if (!ChainState::init(p.genesis, p.authorities, p.genesis_cp, chain, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            Mempool mempool;
            if (!save_state(datadir + "/chainstate.dat", chain, mempool, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            std::cout << "initialized: genesis=" << to_hex(p.genesis.hash) << "\n";
            std::cout << "state=" << datadir << "/chainstate.dat height=0\n";
            return 0;
        }

        if (cmd == "status") {
            ChainState chain;
            Mempool mempool;
            if (!load_chain(datadir, p, chain, mempool, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            std::cout << "height=" << chain.height() << "\n";
            std::cout << "tip=" << to_hex(chain.tip_hash()) << "\n";
            std::cout << "chainwork=" << to_hex(chain.tip_chainwork()) << "\n";
            std::cout << "blocks=" << chain.index().size() << "\n";
            std::cout << "utxos=" << chain.utxo().size() << "\n";
            std::cout << "mempool_txs=" << mempool.size() << "\n";
            std::cout << "mempool_bytes=" << mempool.bytes() << "\n";
            std::cout << "last_checkpoint=" << chain.last_checkpoint().height << "\n";
            return 0;
        }

        if (cmd == "balance") {
            Bytes addr;
            if (!decode_address(address_text, addr)) {
                std::cerr << "error: invalid address\n";
                return 1;
            }
            ChainState chain;
            Mempool mempool;
            if (!load_chain(datadir, p, chain, mempool, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            __int128 total = 0;
            size_t utxos = 0;
            for (const auto& [op, u] : chain.utxo().entries()) {
                if (u.address == addr) {
                    total += u.value;
                    ++utxos;
                }
            }
            const int64_t balance = static_cast<int64_t>(total);
            std::cout << "address=" << encode_address(addr) << "\n";
            std::cout << "utxos=" << utxos << "\n";
            std::cout << "balance_units=" << balance << "\n";
            std::cout << "balance_bqt=" << format_bqt(balance) << "\n";
            return 0;
        }

        if (cmd == "utxos") {
            Bytes addr;
            if (!decode_address(address_text, addr)) {
                std::cerr << "error: invalid address\n";
                return 1;
            }
            ChainState chain;
            Mempool mempool;
            if (!load_chain(datadir, p, chain, mempool, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            for (const auto& [op, u] : chain.utxo().entries()) {
                if (u.address == addr) {
                    std::cout << to_hex(op.txid) << ":" << op.vout << ":" << u.value << ":"
                              << u.height << ":" << (u.coinbase ? 1 : 0) << "\n";
                }
            }
            return 0;
        }

        if (cmd == "messages") {
            ChainState chain;
            Mempool mempool;
            if (!load_chain(datadir, p, chain, mempool, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            for (uint64_t h = 1; h <= chain.height(); ++h) {
                Bytes bh;
                if (!chain.active_hash(h, bh)) continue;
                const BlockIndexEntry* e = chain.get_block(bh);
                if (e == nullptr || e->block.txs.empty()) continue;
                const Transaction& cb = e->block.txs[0];
                if (cb.outputs.size() <= 1) continue;
                Bytes raw;
                for (size_t i = 1; i < cb.outputs.size() && raw.size() < 1024; ++i) {
                    const Bytes& a = cb.outputs[i].address;
                    const size_t take = std::min<size_t>(a.size(), 1024 - raw.size());
                    raw.insert(raw.end(), a.begin(), a.begin() + static_cast<std::ptrdiff_t>(take));
                }
                std::string msg(raw.begin(), raw.end());
                while (!msg.empty() && msg.back() == '\0') msg.pop_back();
                std::cout << "height=" << h << " message=" << msg << "\n";
            }
            return 0;
        }

        if (cmd == "mine") {
            Bytes addr;
            if (!decode_address(address_text, addr)) {
                std::cerr << "error: invalid address\n";
                return 1;
            }
            ChainState chain;
            Mempool mempool;
            if (!load_chain(datadir, p, chain, mempool, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            for (uint64_t i = 0; i < count; ++i) {
                Block b;
                if (!mine_one(chain, mempool, addr, message_text, b, &err)) {
                    std::cerr << "error: " << err << "\n";
                    return 1;
                }
                if (!chain.accept_block(b, &err)) {
                    std::cerr << "error: " << err << "\n";
                    return 1;
                }
                mempool.remove_for_block(b);
                mempool.purge_invalid(chain.utxo(), chain.height());
                if (!save_state(datadir + "/chainstate.dat", chain, mempool, &err)) {
                    std::cerr << "error: " << err << "\n";
                    return 1;
                }
                std::cout << "block height=" << b.header.height
                          << " hash=" << to_hex(block_hash(b.header))
                          << " txs=" << b.txs.size() << " subsidy=" << block_subsidy(b.header.height)
                          << "\n";
            }
            return 0;
        }

        if (cmd == "submit-tx") {
            Bytes raw;
            try {
                raw = from_hex(tx_hex);
            } catch (const std::exception&) {
                std::cerr << "error: invalid tx hex\n";
                return 1;
            }
            Transaction tx;
            if (!deserialize_tx_full(raw, tx, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            ChainState chain;
            Mempool mempool;
            if (!load_chain(datadir, p, chain, mempool, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            if (!mempool.add(tx, chain.utxo(), chain.height(), &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            if (!save_state(datadir + "/chainstate.dat", chain, mempool, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            const MempoolEntry* e = mempool.get(txid(tx));
            std::cout << "accepted txid=" << to_hex(txid(tx)) << "\n";
            if (e != nullptr) {
                std::cout << "fee=" << e->fee << " size=" << e->size
                          << " fee_rate=" << e->fee_rate << "\n";
            }
            return 0;
        }

        if (cmd == "checkpoint") {
            std::string cp_json;
            if (!keyfile::read_file(cp_file, cp_json)) {
                std::cerr << "error: cannot read checkpoint file\n";
                return 1;
            }
            SignedCheckpoint cp;
            if (!parse_checkpoint_json(cp_json, cp, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            ChainState chain;
            Mempool mempool;
            if (!load_chain(datadir, p, chain, mempool, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            if (!verify_checkpoint(p.authorities, cp)) {
                std::cerr << "error: invalid checkpoint signatures\n";
                return 1;
            }
            if (!chain.add_checkpoint(cp, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            if (!save_state(datadir + "/chainstate.dat", chain, mempool, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            std::cout << "checkpoint accepted height=" << cp.height << "\n";
            return 0;
        }

        if (cmd == "serve") {
            if (!port_set) {
                std::cerr << "error: missing --port\n";
                return 2;
            }
            if (!is_loopback_host(bind_addr)) {
                std::cerr << "error: loopback bind only (127.0.0.1, ::1, localhost)\n";
                return 2;
            }
            ChainState chain;
            Mempool mempool;
            if (!load_chain(datadir, p, chain, mempool, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            P2PNode p2p(std::move(chain), std::move(mempool), P2PParams{}, random_nonce());
            TcpNode node(std::move(p2p));
            node.set_log([](const std::string& m) {
                std::cerr << "[serve] " << m << "\n";
            });
            if (!node.listen(bind_addr, static_cast<uint16_t>(port), &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            std::cout << "listening=" << bind_addr << ":" << node.listening_port() << "\n";
            std::cout.flush();
            install_signal_handlers();

            // Outbound peers (Tor via SOCKS5 or direct), re-dialled periodically.
            std::string proxy_host;
            uint16_t proxy_port = 0;
            const bool use_proxy = !socks5_endpoint.empty();
            if (use_proxy && !parse_endpoint(socks5_endpoint, proxy_host, proxy_port, &err)) {
                std::cerr << "error: " << err << ": " << socks5_endpoint << "\n";
                return 1;
            }
            struct PeerSlot {
                std::string ep;
                uint64_t id = 0;
                uint64_t last_try_ms = 0;
            };
            std::vector<PeerSlot> slots;
            for (const auto& ep : peer_endpoints) slots.push_back(PeerSlot{ep, 0, 0});
            auto dial_peers = [&](uint64_t now_ms) {
                for (auto& sl : slots) {
                    if (sl.id != 0 && node.has_peer(sl.id)) continue;
                    if (now_ms - sl.last_try_ms < 15000) continue;
                    sl.last_try_ms = now_ms;
                    sl.id = 0;
                    std::string host;
                    uint16_t peer_port = 0;
                    if (!parse_endpoint(sl.ep, host, peer_port, &err)) {
                        std::cerr << "[serve] peer invalide: " << sl.ep << " (" << err << ")\n";
                        continue;
                    }
                    uint64_t pid = 0;
                    bool ok = use_proxy
                                  ? node.connect_peer_via_socks5(proxy_host, proxy_port, host,
                                                                 peer_port, pid, &err)
                                  : node.connect_peer(host, peer_port, pid, &err);
                    if (ok) {
                        sl.id = pid;
                        std::cerr << "[serve] pair connecte: " << sl.ep << "\n";
                    } else {
                        std::cerr << "[serve] pair indisponible: " << sl.ep << " (" << err
                                  << ")\n";
                    }
                }
            };

            // Unified miner: one writer, sliced nonce search so P2P stays responsive.
            Bytes mine_addr;
            if (mine_enabled) {
                if (address_text.empty() || !decode_address(address_text, mine_addr)) {
                    std::cerr << "error: --mine requires a valid --address\n";
                    return 2;
                }
            }
            Block cur_block;
            bool have_tpl = false;
            Bytes tpl_tip;
            uint64_t next_nonce = 0;
            const uint64_t kNonceSlice = 500;

            const uint64_t deadline =
                max_seconds == 0 ? 0 : monotonic_ms() + max_seconds * 1000;
            bool save_failed = false;
            while (!g_stop) {
                const uint64_t now_ms = monotonic_ms();
                if (deadline != 0 && now_ms >= deadline) break;
                if (!slots.empty()) dial_peers(now_ms);

                if (mine_enabled) {
                    const Bytes tip = node.p2p().chain().tip_hash();
                    if (have_tpl && tpl_tip != tip) {
                        std::cerr << "[serve] nouvelle tete recue, template minage recycle\n";
                        have_tpl = false;
                    }
                    if (!have_tpl) {
                        if (build_template(node.p2p().chain(), node.p2p().mempool(), mine_addr,
                                           cur_block, message_text, &err)) {
                            have_tpl = true;
                            tpl_tip = tip;
                            next_nonce = 0;
                        } else {
                            std::cerr << "[serve] minage: " << err << "\n";
                        }
                    } else {
                        for (uint64_t k = 0; k < kNonceSlice && have_tpl; ++k) {
                            if (next_nonce >= 100000000ULL) {
                                have_tpl = false;
                                break;
                            }
                            cur_block.header.nonce = next_nonce++;
                            if (check_pow(cur_block.header)) {
                                Block found = cur_block;
                                if (node.p2p().submit_block(found, &err)) {
                                    std::cout << "[mine] block height=" << found.header.height
                                              << " hash=" << to_hex(block_hash(found.header))
                                              << " txs=" << found.txs.size() << "\n";
                                    std::cout.flush();
                                } else {
                                    std::cerr << "[mine] bloc rejete: " << err << "\n";
                                }
                                have_tpl = false;
                                break;
                            }
                        }
                    }
                }

                node.poll_once(50);
                if (node.p2p().take_dirty()) {
                    if (!save_state(datadir + "/chainstate.dat", node.p2p().chain(),
                                    node.p2p().mempool(), &err)) {
                        std::cerr << "error: " << err << "\n";
                        save_failed = true;
                        break;
                    }
                }
            }
            if (!save_failed && node.p2p().take_dirty()) {
                if (!save_state(datadir + "/chainstate.dat", node.p2p().chain(),
                                node.p2p().mempool(), &err)) {
                    std::cerr << "error: " << err << "\n";
                    save_failed = true;
                }
            }
            std::cout << "height=" << node.p2p().chain().height() << "\n";
            return save_failed ? 1 : 0;
        }

        if (cmd == "connect") {
            if (peer_endpoints.empty()) {
                std::cerr << "error: missing --peer\n";
                return 2;
            }
            ChainState chain;
            Mempool mempool;
            if (!load_chain(datadir, p, chain, mempool, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            P2PNode p2p(std::move(chain), std::move(mempool), P2PParams{}, random_nonce());
            TcpNode node(std::move(p2p));
            node.set_log([](const std::string& m) {
                std::cerr << "[connect] " << m << "\n";
            });
            install_signal_handlers();
            std::string proxy_host;
            uint16_t proxy_port = 0;
            const bool use_proxy = !socks5_endpoint.empty();
            const bool use_i2p = !i2p_sam_endpoint.empty();
            if (use_proxy && use_i2p) {
                std::cerr << "error: cannot combine --socks5 and --i2p-sam\n";
                return 2;
            }
            if (use_proxy && !parse_endpoint(socks5_endpoint, proxy_host, proxy_port, &err)) {
                std::cerr << "error: " << err << ": " << socks5_endpoint << "\n";
                return 2;
            }
            std::string sam_host;
            uint16_t sam_port = 0;
            if (use_i2p && !parse_endpoint(i2p_sam_endpoint, sam_host, sam_port, &err)) {
                std::cerr << "error: " << err << ": " << i2p_sam_endpoint << "\n";
                return 2;
            }
            for (const auto& ep : peer_endpoints) {
                uint64_t peer_id = 0;
                bool ok = false;
                if (use_i2p) {
                    ok = node.connect_peer_via_i2p(sam_host, sam_port, ep, peer_id, &err);
                } else {
                    std::string host;
                    uint16_t peer_port = 0;
                    if (!parse_endpoint(ep, host, peer_port, &err)) {
                        std::cerr << "error: " << err << ": " << ep << "\n";
                        return 2;
                    }
                    ok = use_proxy
                             ? node.connect_peer_via_socks5(proxy_host, proxy_port, host,
                                                            peer_port, peer_id, &err)
                             : node.connect_peer(host, peer_port, peer_id, &err);
                }
                if (!ok) {
                    std::cerr << "error: " << err << ": " << ep << "\n";
                    return 1;
                }
            }
            const uint64_t deadline =
                max_seconds == 0 ? 0 : monotonic_ms() + max_seconds * 1000;
            bool save_failed = false;
            while (!g_stop) {
                if (deadline != 0 && monotonic_ms() >= deadline) break;
                node.poll_once(50);
                if (node.p2p().take_dirty()) {
                    if (!save_state(datadir + "/chainstate.dat", node.p2p().chain(),
                                    node.p2p().mempool(), &err)) {
                        std::cerr << "error: " << err << "\n";
                        save_failed = true;
                        break;
                    }
                }
            }
            if (!save_failed && node.p2p().take_dirty()) {
                if (!save_state(datadir + "/chainstate.dat", node.p2p().chain(),
                                node.p2p().mempool(), &err)) {
                    std::cerr << "error: " << err << "\n";
                    save_failed = true;
                }
            }
            std::cout << "height=" << node.p2p().chain().height() << "\n";
            return save_failed ? 1 : 0;
        }

        usage();
        return 2;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
}
