#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "address_codec.hpp"
#include "genesis.hpp"
#include "keyfile.hpp"
#include "mempool.hpp"
#include "monetary.hpp"
#include "pqc/address.hpp"
#include "pqc/bytes.hpp"
#include "pqc/sig.hpp"
#include "tx.hpp"
#include "wallet.hpp"

using namespace nq;

namespace {

void usage() {
    std::cerr << "usage:\n"
              << "  nq_wallet create --out <wallet.key.enc>\n"
              << "  nq_wallet address --wallet <wallet.key.enc> [--hex]\n"
              << "  nq_wallet check --wallet <wallet.key.enc> [--keys <keys_public.json>]\n"
              << "  nq_wallet verify-public --keys <keys_public.json> [--genesis <genesis_allocation.json>]\n"
              << "  nq_wallet prove --wallet <wallet.key.enc> --message <text> [--out <proof.json>]\n"
              << "  nq_wallet verify-proof --proof <proof.json> --keys <keys_public.json>\n"
              << "  nq_wallet create-tx --wallet <wallet.key.enc> --to <addr> --amount <base units>\n"
              << "      [--fee-rate <units per 1000 bytes>] [--tip-height <h>] [--change <addr>]\n"
              << "      --utxo <txid:vout:value:height:coinbase> [--utxo ...]\n"
              << "  nq_wallet create-tx --wallet <wallet.key.enc> --pay <addr>:<base units> [--pay ...]\n"
              << "      [--fee-rate <units per 1000 bytes>] [--tip-height <h>] [--change <addr>]\n"
              << "      --utxo <txid:vout:value:height:coinbase> [--utxo ...]\n"
              << "  nq_wallet create-tx --wallet <wallet.key.enc> --sweep [--to <addr>]\n"
              << "      [--fee-rate <units per 1000 bytes>] [--tip-height <h>]\n"
              << "      --utxo <txid:vout:value:height:coinbase> [--utxo ...]\n"
              << "      (--sweep consolidates every eligible --utxo into one output;\n"
              << "       default destination is the wallet address)\n"
              << "Passphrase: environment variable NQ_PASSPHRASE (never on the command line).\n"
              << "create refuses to overwrite an existing file.\n";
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

bool parse_utxo(const std::string& spec, UtxoInput& out) {
    std::vector<std::string> parts;
    std::stringstream ss(spec);
    std::string item;
    while (std::getline(ss, item, ':')) parts.push_back(item);
    if (parts.size() != 5 || parts[0].size() != 128) return false;
    try {
        out.outpoint.txid = from_hex(parts[0]);
    } catch (const std::exception&) {
        return false;
    }
    uint64_t vout = 0, value = 0, height = 0;
    if (!parse_u64(parts[1], vout) || vout > 0xffffffffULL) return false;
    if (!parse_u64(parts[2], value) || value > static_cast<uint64_t>(kMaxMoney)) return false;
    if (!parse_u64(parts[3], height)) return false;
    if (parts[4] != "0" && parts[4] != "1") return false;
    out.outpoint.vout = static_cast<uint32_t>(vout);
    out.value = static_cast<int64_t>(value);
    out.height = height;
    out.coinbase = parts[4] == "1";
    return true;
}
struct PublicWalletInfo {
    uint32_t index = 0;
    Bytes address;
    Bytes pk;
};

bool parse_public_keys_json(const std::string& json,
                            std::map<uint32_t, PublicWalletInfo>& out, std::string* error) {
    out.clear();
    std::vector<std::string> objs;
    if (!keyfile::json_object_array(json, "keys", objs) || objs.empty()) {
        if (error != nullptr) *error = "missing keys array in public keys file";
        return false;
    }
    for (const auto& obj : objs) {
        uint64_t idx = 0;
        std::string addr_hex, pk_hex;
        if (!keyfile::json_get_uint(obj, "wallet", idx) || idx == 0 ||
            idx > 0xffffffffULL || !keyfile::json_get_string(obj, "address", addr_hex) ||
            !keyfile::json_get_string(obj, "public_key", pk_hex)) {
            if (error != nullptr) *error = "invalid public key entry";
            return false;
        }
        Bytes addr, pk;
        try {
            addr = from_hex(addr_hex);
            pk = from_hex(pk_hex);
        } catch (const std::exception&) {
            if (error != nullptr) *error = "invalid hex in public keys file";
            return false;
        }
        if (addr.size() != kAddressSize || pk.size() != kHybridPublicKeySize) {
            if (error != nullptr) *error = "bad address or public key size";
            return false;
        }
        try {
            if (address_from_public_key(pk) != addr) {
                if (error != nullptr) *error = "address does not match public key";
                return false;
            }
        } catch (const std::exception&) {
            if (error != nullptr) *error = "public key check failed";
            return false;
        }
        PublicWalletInfo info;
        info.index = static_cast<uint32_t>(idx);
        info.address = std::move(addr);
        info.pk = std::move(pk);
        if (!out.emplace(info.index, std::move(info)).second) {
            if (error != nullptr) *error = "duplicate wallet index in public keys file";
            return false;
        }
    }
    return true;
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
        std::string wallet_path, to, change, out_path;
        std::string keys_path, genesis_path, message_text, proof_path;
        uint64_t amount = 0;
        uint64_t fee_rate = kMinRelayFeePerKb;
        uint64_t tip_height = 0;
        bool hex_out = false;
        bool sweep = false;
        struct RawPay {
            std::string address;
            uint64_t amount = 0;
        };
        std::vector<RawPay> raw_pays;
        std::vector<UtxoInput> utxos;
        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            auto need = [&](const char* name) -> std::string {
                if (i + 1 >= argc) {
                    throw std::runtime_error(std::string("missing value for ") + name);
                }
                return argv[++i];
            };
            if (a == "--wallet") {
                wallet_path = need("--wallet");
            } else if (a == "--out") {
                out_path = need("--out");
            } else if (a == "--keys") {
                keys_path = need("--keys");
            } else if (a == "--genesis") {
                genesis_path = need("--genesis");
            } else if (a == "--message") {
                message_text = need("--message");
            } else if (a == "--proof") {
                proof_path = need("--proof");
            } else if (a == "--hex") {
                hex_out = true;
            } else if (a == "--to") {
                to = need("--to");
            } else if (a == "--change") {
                change = need("--change");
            } else if (a == "--amount") {
                if (!parse_u64(need("--amount"), amount)) throw std::runtime_error("bad --amount");
            } else if (a == "--pay") {
                const std::string spec = need("--pay");
                const size_t pos = spec.rfind(':');
                if (pos == std::string::npos || pos == 0 || pos + 1 >= spec.size()) {
                    throw std::runtime_error("bad --pay (expected addr:amount)");
                }
                RawPay rp;
                rp.address = spec.substr(0, pos);
                if (!parse_u64(spec.substr(pos + 1), rp.amount)) {
                    throw std::runtime_error("bad --pay amount");
                }
                raw_pays.push_back(std::move(rp));
            } else if (a == "--sweep") {
                sweep = true;
            } else if (a == "--fee-rate") {
                if (!parse_u64(need("--fee-rate"), fee_rate)) {
                    throw std::runtime_error("bad --fee-rate");
                }
            } else if (a == "--tip-height") {
                if (!parse_u64(need("--tip-height"), tip_height)) {
                    throw std::runtime_error("bad --tip-height");
                }
            } else if (a == "--utxo") {
                UtxoInput u;
                if (!parse_utxo(need("--utxo"), u)) throw std::runtime_error("bad --utxo");
                utxos.push_back(u);
            } else if (a == "--help" || a == "-h") {
                usage();
                return 0;
            } else {
                std::cerr << "unknown argument: " << a << "\n";
                usage();
                return 2;
            }
        }
        if (cmd == "verify-public") {
            if (keys_path.empty()) {
                usage();
                return 2;
            }
            std::string keys_json;
            if (!keyfile::read_file(keys_path, keys_json)) {
                std::cerr << "error: cannot read public keys file\n";
                return 1;
            }
            std::map<uint32_t, PublicWalletInfo> keys;
            std::string perr;
            if (!parse_public_keys_json(keys_json, keys, &perr)) {
                std::cerr << "error: " << perr << "\n";
                return 1;
            }
            if (!genesis_path.empty()) {
                std::string gen_json;
                if (!keyfile::read_file(genesis_path, gen_json)) {
                    std::cerr << "error: cannot read genesis allocation file\n";
                    return 1;
                }
                GenesisBlock g;
                if (!parse_genesis_allocation_json(gen_json, g, &perr)) {
                    std::cerr << "error: " << perr << "\n";
                    return 1;
                }
                std::vector<std::string> objs;
                if (!keyfile::json_object_array(gen_json, "outputs", objs) || objs.empty()) {
                    std::cerr << "error: missing genesis outputs\n";
                    return 1;
                }
                std::map<uint32_t, Bytes> out_addr;
                std::map<uint32_t, uint64_t> out_amount;
                for (const auto& obj : objs) {
                    uint64_t widx = 0, amt = 0;
                    std::string ah;
                    if (!keyfile::json_get_uint(obj, "wallet", widx) || widx == 0 ||
                        widx > 0xffffffffULL || !keyfile::json_get_string(obj, "address", ah) ||
                        !keyfile::json_get_uint(obj, "amount", amt)) {
                        std::cerr << "error: invalid genesis output entry\n";
                        return 1;
                    }
                    try {
                        out_addr[static_cast<uint32_t>(widx)] = from_hex(ah);
                    } catch (const std::exception&) {
                        std::cerr << "error: invalid genesis address hex\n";
                        return 1;
                    }
                    out_amount[static_cast<uint32_t>(widx)] = amt;
                }
                for (const auto& [idx, info] : keys) {
                    auto ait = out_addr.find(idx);
                    auto amt = out_amount.find(idx);
                    if (ait == out_addr.end() || amt == out_amount.end() ||
                        ait->second != info.address) {
                        std::cerr << "error: public keys do not match genesis wallet "
                                  << idx << "\n";
                        return 1;
                    }
                    if (amt->second != static_cast<uint64_t>(kPreminePerAllocation)) {
                        std::cerr << "error: genesis amount mismatch wallet " << idx << "\n";
                        return 1;
                    }
                }
            }
            for (const auto& [idx, info] : keys) {
                std::cout << "OK public wallet=" << idx << " address=" << to_hex(info.address)
                          << " bqt=" << encode_address(info.address)
                          << " pk_bytes=" << info.pk.size();
                if (!genesis_path.empty()) std::cout << " genesis=OK";
                std::cout << "\n";
            }
            std::cout << "OK public keys=" << keys.size()
                      << (genesis_path.empty() ? "" : " genesis=OK") << "\n";
            return 0;
        }

        if (cmd == "verify-proof") {
            if (proof_path.empty() || keys_path.empty()) {
                usage();
                return 2;
            }
            std::string proof_json, keys_json;
            if (!keyfile::read_file(proof_path, proof_json)) {
                std::cerr << "error: cannot read proof file\n";
                return 1;
            }
            if (!keyfile::read_file(keys_path, keys_json)) {
                std::cerr << "error: cannot read public keys file\n";
                return 1;
            }
            std::map<uint32_t, PublicWalletInfo> keys;
            std::string perr;
            if (!parse_public_keys_json(keys_json, keys, &perr)) {
                std::cerr << "error: " << perr << "\n";
                return 1;
            }
            std::string format, addr_hex, pk_hex, msg_hex, sig_hex;
            uint64_t widx = 0;
            if (!keyfile::json_get_string(proof_json, "format", format) ||
                format != "NQ-WALLET-PROOF-v1" ||
                !keyfile::json_get_uint(proof_json, "wallet", widx) || widx == 0 ||
                widx > 0xffffffffULL ||
                !keyfile::json_get_string(proof_json, "address", addr_hex) ||
                !keyfile::json_get_string(proof_json, "public_key", pk_hex) ||
                !keyfile::json_get_string(proof_json, "message_hex", msg_hex) ||
                !keyfile::json_get_string(proof_json, "signature", sig_hex)) {
                std::cerr << "error: invalid proof file\n";
                return 1;
            }
            auto kit = keys.find(static_cast<uint32_t>(widx));
            if (kit == keys.end()) {
                std::cerr << "error: wallet not present in public keys file\n";
                return 1;
            }
            Bytes addr, pk, msg, sig;
            try {
                addr = from_hex(addr_hex);
                pk = from_hex(pk_hex);
                msg = from_hex(msg_hex);
                sig = from_hex(sig_hex);
            } catch (const std::exception&) {
                std::cerr << "error: invalid hex in proof file\n";
                return 1;
            }
            if (addr != kit->second.address || pk != kit->second.pk) {
                std::cerr << "error: proof does not match public key for wallet "
                          << widx << "\n";
                return 1;
            }
            if (address_from_public_key(pk) != addr) {
                std::cerr << "error: address does not match public key\n";
                return 1;
            }
            if (!hybrid_verify(pk, msg, sig)) {
                std::cerr << "error: invalid hybrid signature\n";
                return 1;
            }
            std::cout << "OK proof wallet=" << widx << " address=" << to_hex(addr) << "\n";
            return 0;
        }

        const char* env = std::getenv("NQ_PASSPHRASE");
        const std::string passphrase = env != nullptr ? std::string(env) : std::string();
        if (cmd == "create") {
            if (out_path.empty()) {
                usage();
                return 2;
            }
            if (passphrase.empty()) {
                std::cerr << "NQ_PASSPHRASE not set (passphrase is read from the environment)\n";
                return 2;
            }
            {
                std::ifstream exists(out_path);
                if (exists.good()) {
                    std::cerr << "error: refusing to overwrite existing file " << out_path << "\n";
                    return 1;
                }
            }
            Wallet nw;
            std::string cerr;
            if (!create_wallet_file(out_path, passphrase, nw, &cerr)) {
                std::cerr << "error: " << cerr << "\n";
                return 1;
            }
            std::cout << "wallet created: " << out_path << "\n";
            std::cout << encode_address(nw.address) << "\n";
            std::cout << to_hex(nw.address) << "\n";
            return 0;
        }
        if (wallet_path.empty()) {
            usage();
            return 2;
        }
        if (passphrase.empty()) {
            std::cerr << "NQ_PASSPHRASE not set (passphrase is read from the environment)\n";
            return 2;
        }
        Wallet w;
        std::string err;
        if (!load_encrypted_wallet_file(wallet_path, passphrase, w, &err)) {
            std::cerr << "error: " << err << "\n";
            return 1;
        }
        if (cmd == "address") {
            std::cout << encode_address(w.address) << "\n";
            if (hex_out) std::cout << to_hex(w.address) << "\n";
            return 0;
        }
        if (cmd == "check") {
            if (!verify_wallet_key(w, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            if (!keys_path.empty()) {
                std::string keys_json;
                if (!keyfile::read_file(keys_path, keys_json)) {
                    std::cerr << "error: cannot read public keys file\n";
                    return 1;
                }
                std::map<uint32_t, PublicWalletInfo> keys;
                std::string perr;
                if (!parse_public_keys_json(keys_json, keys, &perr)) {
                    std::cerr << "error: " << perr << "\n";
                    return 1;
                }
                auto kit = keys.find(w.index);
                if (kit == keys.end()) {
                    std::cerr << "error: wallet index " << w.index
                              << " absent from public keys file\n";
                    return 1;
                }
                if (kit->second.address != w.address || kit->second.pk != w.key.pk) {
                    std::cerr << "error: private key does not match public key for wallet "
                              << w.index << "\n";
                    return 1;
                }
            }
            std::cout << "OK wallet " << w.index << " address=" << to_hex(w.address) << "\n";
            std::cout << encode_address(w.address) << "\n";
            if (!keys_path.empty()) std::cout << "public_key=OK\n";
            return 0;
        }
        if (cmd == "prove") {
            if (message_text.empty()) {
                std::cerr << "error: missing --message\n";
                return 2;
            }
            if (!verify_wallet_key(w, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            const Bytes msg(message_text.begin(), message_text.end());
            const Bytes sig = hybrid_sign(w.key, msg);
            std::ostringstream js;
            js << "{\n"
               << "  \"format\": \"NQ-WALLET-PROOF-v1\",\n"
               << "  \"wallet\": " << w.index << ",\n"
               << "  \"address\": \"" << to_hex(w.address) << "\",\n"
               << "  \"public_key\": \"" << to_hex(w.key.pk) << "\",\n"
               << "  \"message_hex\": \"" << to_hex(msg) << "\",\n"
               << "  \"signature\": \"" << to_hex(sig) << "\"\n"
               << "}\n";
            if (out_path.empty()) {
                std::cout << js.str();
            } else {
                std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
                if (!out) {
                    std::cerr << "error: cannot write proof file\n";
                    return 1;
                }
                out << js.str();
                if (!out) {
                    std::cerr << "error: proof write failed\n";
                    return 1;
                }
                std::cout << "proof wallet=" << w.index << " address=" << to_hex(w.address)
                          << " file=" << out_path << "\n";
            }
            return 0;
        }
        if (cmd == "create-tx") {
            for (auto& u : utxos) u.address = w.address;
            TxPlan plan;
            if (sweep) {
                if (!raw_pays.empty()) {
                    std::cerr << "error: cannot mix --sweep and --pay\n";
                    return 1;
                }
                if (amount != 0) {
                    std::cerr << "error: --amount is not allowed with --sweep\n";
                    return 2;
                }
                Bytes dest;
                if (!to.empty() && !decode_address(to, dest)) {
                    std::cerr << "error: invalid destination address\n";
                    return 1;
                }
                if (!build_sweep_transaction(w, utxos, dest, fee_rate, tip_height, plan, &err)) {
                    std::cerr << "error: " << err << "\n";
                    return 1;
                }
            } else {
                Bytes change_addr;
                if (!change.empty() && !decode_address(change, change_addr)) {
                    std::cerr << "error: invalid change address\n";
                    return 1;
                }
                if (!raw_pays.empty()) {
                    if (!to.empty() || amount != 0) {
                        std::cerr << "error: cannot mix --pay with --to/--amount\n";
                        return 1;
                    }
                    std::vector<Payment> payments;
                    payments.reserve(raw_pays.size());
                    for (const auto& rp : raw_pays) {
                        if (rp.amount > static_cast<uint64_t>(kMaxMoney)) {
                            std::cerr << "error: invalid amount\n";
                            return 1;
                        }
                        Bytes addr;
                        if (!decode_address(rp.address, addr)) {
                            std::cerr << "error: invalid recipient address\n";
                            return 1;
                        }
                        Payment p;
                        p.address = std::move(addr);
                        p.amount = static_cast<int64_t>(rp.amount);
                        payments.push_back(std::move(p));
                    }
                    if (!build_transaction_batch(w, utxos, payments, fee_rate, tip_height,
                                                 change_addr, plan, &err)) {
                        std::cerr << "error: " << err << "\n";
                        return 1;
                    }
                } else {
                    Bytes recipient;
                    if (!decode_address(to, recipient)) {
                        std::cerr << "error: invalid recipient address\n";
                        return 1;
                    }
                    if (amount > static_cast<uint64_t>(kMaxMoney)) {
                        std::cerr << "error: invalid amount\n";
                        return 1;
                    }
                    if (!build_transaction(w, utxos, recipient, static_cast<int64_t>(amount),
                                           fee_rate, tip_height, change_addr, plan, &err)) {
                        std::cerr << "error: " << err << "\n";
                        return 1;
                    }
                }
            }
            std::cout << "tx=" << to_hex(serialize_tx_full(plan.tx)) << "\n";
            std::cout << "txid=" << to_hex(txid(plan.tx)) << "\n";
            std::cout << "inputs=" << plan.spent.size() << " outputs=" << plan.tx.outputs.size()
                      << "\n";
            std::cout << "fee=" << plan.fee << " change=" << plan.change << " size=" << plan.size
                      << "\n";
            return 0;
        }
        usage();
        return 2;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
}
