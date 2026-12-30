#include "wallet.hpp"

#include <openssl/crypto.h>
#include <sys/stat.h>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <map>
#include <set>
#include <string_view>
#include <utility>

#include "keyfile.hpp"
#include "mempool.hpp"
#include "monetary.hpp"
#include "pqc/address.hpp"
#include "pqc/hash.hpp"
#include "rules.hpp"

namespace nq {

void set_error(std::string* error, const std::string& msg) {
    if (error != nullptr) *error = msg;
}

constexpr const char* kWalletAad = "Nakamoto-Q wallet v1";

namespace {

struct WipeString {
    std::string s;
    ~WipeString() {
        if (!s.empty()) OPENSSL_cleanse(s.data(), s.size());
    }
};

void replace_wiped(Bytes& target, Bytes&& value) {
    if (!target.empty()) OPENSSL_cleanse(target.data(), target.size());
    target = std::move(value);
}

void append_hex(std::string& out, const Bytes& b) {
    static const char kHex[] = "0123456789abcdef";
    const size_t old = out.size();
    out.resize(old + b.size() * 2);
    for (size_t i = 0; i < b.size(); ++i) {
        out[old + 2 * i] = kHex[b[i] >> 4];
        out[old + 2 * i + 1] = kHex[b[i] & 0x0f];
    }
}

std::string_view trim_view(std::string_view v) {
    auto is_ws = [](char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r';
    };
    size_t begin = 0;
    size_t end = v.size();
    while (begin < end && is_ws(v[begin])) ++begin;
    while (end > begin && is_ws(v[end - 1])) --end;
    return v.substr(begin, end - begin);
}

}  // namespace

bool load_plain_wallet(const std::string& text, Wallet& out, std::string* error) {
    Bytes pk, ml, slh, addr;
    struct WipeBytes {
        Bytes& b;
        ~WipeBytes() {
            if (!b.empty()) OPENSSL_cleanse(b.data(), b.size());
        }
    };
    WipeBytes ml_guard{ml};
    WipeBytes slh_guard{slh};
    bool have_pk = false, have_ml = false, have_slh = false, have_addr = false;
    uint32_t index_value = 0;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string::npos) end = text.size();
        std::string_view line(text.data() + pos, end - pos);
        pos = end + 1;
        const std::string_view trimmed = trim_view(line);
        if (trimmed.empty() || trimmed[0] == '#') continue;
        const size_t eq = trimmed.find('=');
        if (eq == std::string_view::npos) continue;
        const std::string_view key = trim_view(trimmed.substr(0, eq));
        const std::string_view val = trim_view(trimmed.substr(eq + 1));
        if (key == "public_key") {
            have_pk = false;
            if (!val.empty()) {
                WipeString tmp;
                tmp.s.assign(val.data(), val.size());
                try {
                    replace_wiped(pk, from_hex(tmp.s));
                } catch (const std::exception&) {
                    set_error(error, "invalid hex in wallet");
                    return false;
                }
                have_pk = true;
            }
        } else if (key == "ml_dsa_sk") {
            have_ml = false;
            if (!val.empty()) {
                WipeString tmp;
                tmp.s.assign(val.data(), val.size());
                try {
                    replace_wiped(ml, from_hex(tmp.s));
                } catch (const std::exception&) {
                    set_error(error, "invalid hex in wallet");
                    return false;
                }
                have_ml = true;
            }
        } else if (key == "slh_dsa_sk") {
            have_slh = false;
            if (!val.empty()) {
                WipeString tmp;
                tmp.s.assign(val.data(), val.size());
                try {
                    replace_wiped(slh, from_hex(tmp.s));
                } catch (const std::exception&) {
                    set_error(error, "invalid hex in wallet");
                    return false;
                }
                have_slh = true;
            }
        } else if (key == "address") {
            have_addr = false;
            if (!val.empty()) {
                WipeString tmp;
                tmp.s.assign(val.data(), val.size());
                try {
                    replace_wiped(addr, from_hex(tmp.s));
                } catch (const std::exception&) {
                    set_error(error, "invalid address");
                    return false;
                }
                have_addr = true;
            }
        } else if (key == "index") {
            if (!val.empty()) {
                WipeString tmp;
                tmp.s.assign(val.data(), val.size());
                try {
                    index_value = static_cast<uint32_t>(std::stoul(tmp.s));
                } catch (const std::exception&) {
                    index_value = 0;
                }
            }
        }
    }
    if (!have_pk) {
        set_error(error, "missing public_key");
        return false;
    }
    if (!have_ml) {
        set_error(error, "missing ml_dsa_sk");
        return false;
    }
    if (!have_slh) {
        set_error(error, "missing slh_dsa_sk");
        return false;
    }
    if (pk.size() != kHybridPublicKeySize || ml.size() != kMlDsaSecretKeySize ||
        slh.size() != kSlhDsaSecretKeySize) {
        set_error(error, "bad key sizes");
        return false;
    }
    Bytes computed;
    try {
        computed = address_from_public_key(pk);
    } catch (const std::exception&) {
        set_error(error, "bad public key");
        return false;
    }
    if (have_addr && addr != computed) {
        set_error(error, "address does not match public key");
        return false;
    }
    Wallet w;
    w.address = std::move(computed);
    w.key.pk = std::move(pk);
    w.key.ml_sk = std::move(ml);
    w.key.slh_sk = std::move(slh);
    w.index = index_value;
    out = std::move(w);
    return true;
}

bool load_encrypted_wallet(const std::string& envelope_json, const std::string& passphrase,
                           Wallet& out, std::string* error) {
    std::string format, cipher, kdf_name, aad, salt_b64, nonce_b64, ct_b64, env_addr_hex;
    uint64_t n = 0, r = 0, p = 0, wallet_idx = 0;
    if (!keyfile::json_get_string(envelope_json, "format", format) || format != "NQ-WALLET-ENC-v1") {
        set_error(error, "unsupported wallet format");
        return false;
    }
    if (!keyfile::json_get_string(envelope_json, "cipher", cipher) || cipher != "AES-256-GCM") {
        set_error(error, "unsupported cipher");
        return false;
    }
    if (!keyfile::json_get_string(envelope_json, "name", kdf_name) || kdf_name != "scrypt") {
        set_error(error, "unsupported kdf");
        return false;
    }
    if (!keyfile::json_get_uint(envelope_json, "n", n) || !keyfile::json_get_uint(envelope_json, "r", r) ||
        !keyfile::json_get_uint(envelope_json, "p", p)) {
        set_error(error, "missing kdf parameters");
        return false;
    }
    if (!keyfile::json_get_uint(envelope_json, "wallet", wallet_idx)) wallet_idx = 0;
    if (!keyfile::json_get_string(envelope_json, "salt", salt_b64) ||
        !keyfile::json_get_string(envelope_json, "aad", aad) ||
        !keyfile::json_get_string(envelope_json, "nonce", nonce_b64) ||
        !keyfile::json_get_string(envelope_json, "ciphertext", ct_b64) ||
        !keyfile::json_get_string(envelope_json, "address", env_addr_hex)) {
        set_error(error, "missing wallet fields");
        return false;
    }
    if (aad != kWalletAad) {
        set_error(error, "unexpected AAD");
        return false;
    }
    Bytes salt, nonce, ct;
    if (!keyfile::b64_decode(salt_b64, salt) || !keyfile::b64_decode(nonce_b64, nonce) ||
        !keyfile::b64_decode(ct_b64, ct)) {
        set_error(error, "invalid base64 in wallet");
        return false;
    }
    if (nonce.size() != 12 || ct.size() < 16) {
        set_error(error, "invalid nonce or ciphertext");
        return false;
    }
    keyfile::SecretBytes key;
    if (!keyfile::derive_key_scrypt(passphrase, salt, n, r, p, key.b, error)) return false;
    keyfile::SecretBytes plain;
    const Bytes aad_bytes(aad.begin(), aad.end());
    if (!keyfile::aes256gcm_decrypt(key.b, nonce, aad_bytes, ct, plain.b, error)) return false;
    keyfile::SecretString text(reinterpret_cast<const char*>(plain.b.data()), plain.b.size());
    Wallet w;
    if (!load_plain_wallet(text.s, w, error)) return false;
    Bytes env_addr;
    try {
        env_addr = from_hex(env_addr_hex);
    } catch (const std::exception&) {
        set_error(error, "invalid envelope address");
        return false;
    }
    if (env_addr != w.address) {
        set_error(error, "envelope address mismatch");
        return false;
    }
    if (w.index != 0 && wallet_idx != 0 && w.index != wallet_idx) {
        set_error(error, "wallet index mismatch");
        return false;
    }
    if (w.index == 0) w.index = static_cast<uint32_t>(wallet_idx);
    out = std::move(w);
    return true;
}

bool load_encrypted_wallet_file(const std::string& path, const std::string& passphrase,
                                Wallet& out, std::string* error) {
    std::string text;
    if (!keyfile::read_file(path, text)) {
        set_error(error, "cannot open wallet file");
        return false;
    }
    return load_encrypted_wallet(text, passphrase, out, error);
}

bool create_encrypted_wallet(const std::string& passphrase, Wallet& out,
                             std::string& envelope_json, std::string* error) {
    if (passphrase.empty()) {
        set_error(error, "empty passphrase");
        return false;
    }
    Wallet w;
    try {
        w.key = hybrid_keygen();
        w.address = address_from_public_key(w.key.pk);
    } catch (const std::exception&) {
        set_error(error, "key generation failed");
        return false;
    }
    w.index = 0;
    keyfile::SecretString plain_guard;
    plain_guard.s.reserve(20000);
    plain_guard.s.append("NAKAMOTO-Q WALLET v1\n");
    plain_guard.s.append("index=0\naddress=");
    append_hex(plain_guard.s, w.address);
    plain_guard.s.append("\npublic_key=");
    append_hex(plain_guard.s, w.key.pk);
    plain_guard.s.append("\nml_dsa_sk=");
    append_hex(plain_guard.s, w.key.ml_sk);
    plain_guard.s.append("\nslh_dsa_sk=");
    append_hex(plain_guard.s, w.key.slh_sk);
    plain_guard.s.append("\n");
    Bytes salt, nonce;
    if (!keyfile::random_bytes(16, salt) || !keyfile::random_bytes(12, nonce)) {
        set_error(error, "random generation failed");
        return false;
    }
    keyfile::SecretBytes key;
    if (!keyfile::derive_key_scrypt(passphrase, salt, 1u << 15, 8, 1, key.b, error)) {
        return false;
    }
    const std::string aad_str(kWalletAad);
    const Bytes aad(aad_str.begin(), aad_str.end());
    keyfile::SecretBytes ct;
    if (!keyfile::aes256gcm_encrypt_raw(key.b, nonce, aad,
                                        reinterpret_cast<const uint8_t*>(plain_guard.s.data()),
                                        plain_guard.s.size(), ct.b, error)) {
        return false;
    }
    std::string json = "{\n";
    json += "  \"format\": \"NQ-WALLET-ENC-v1\",\n";
    json += "  \"wallet\": 0,\n";
    json += "  \"address\": \"" + to_hex(w.address) + "\",\n";
    json += "  \"kdf\": { \"name\": \"scrypt\", \"n\": 32768, \"r\": 8, \"p\": 1, \"salt\": \"" +
            keyfile::b64_encode(salt) + "\" },\n";
    json += "  \"cipher\": \"AES-256-GCM\",\n";
    json += "  \"aad\": \"" + aad_str + "\",\n";
    json += "  \"nonce\": \"" + keyfile::b64_encode(nonce) + "\",\n";
    json += "  \"ciphertext\": \"" + keyfile::b64_encode(ct.b) + "\"\n";
    json += "}\n";
    envelope_json = std::move(json);
    out = std::move(w);
    return true;
}

bool create_wallet_file(const std::string& path, const std::string& passphrase, Wallet& out,
                        std::string* error) {
    std::string json;
    Wallet w;
    if (!create_encrypted_wallet(passphrase, w, json, error)) return false;
    const std::string tmp = path + ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) {
            set_error(error, "cannot write wallet file");
            return false;
        }
        f << json;
        if (!f) {
            set_error(error, "write failed");
            return false;
        }
    }
    if (chmod(tmp.c_str(), 0600) != 0) {
        std::remove(tmp.c_str());
        set_error(error, "chmod failed");
        return false;
    }
    if (std::rename(tmp.c_str(), path.c_str()) != 0) {
        std::remove(tmp.c_str());
        set_error(error, "rename failed");
        return false;
    }
    out = std::move(w);
    return true;
}

bool verify_wallet_key(const Wallet& wallet, std::string* error) {
    if (wallet.address.size() != kAddressSize) {
        set_error(error, "bad wallet address size");
        return false;
    }
    if (wallet.key.pk.size() != kHybridPublicKeySize) {
        set_error(error, "bad public key size");
        return false;
    }
    if (wallet.key.ml_sk.size() != kMlDsaSecretKeySize ||
        wallet.key.slh_sk.size() != kSlhDsaSecretKeySize) {
        set_error(error, "bad secret key sizes");
        return false;
    }
    try {
        if (address_from_public_key(wallet.key.pk) != wallet.address) {
            set_error(error, "address does not match public key");
            return false;
        }
        static const char kMsg[] = "NQ-WALLET-CHECK-v1";
        const Bytes msg(kMsg, kMsg + sizeof(kMsg) - 1);
        const Bytes sig = hybrid_sign(wallet.key, msg);
        if (!hybrid_verify(wallet.key.pk, msg, sig)) {
            set_error(error, "key pair self-check failed");
            return false;
        }
    } catch (const std::exception&) {
        set_error(error, "key pair self-check error");
        return false;
    }
    return true;
}

size_t tx_size_for(size_t inputs, size_t outputs) {
    constexpr size_t kPerInput =
        64 + 4 + 4 + 4 + kHybridPublicKeySize + 4 + kHybridSignatureSize;
    constexpr size_t kPerOutput = 8 + 4 + kAddressSize;
    return 16 + inputs * kPerInput + outputs * kPerOutput;
}

namespace {

bool collect_spendable_candidates(const Wallet& wallet, const std::vector<UtxoInput>& available,
                                  uint64_t tip_height, std::vector<UtxoInput>& candidates,
                                  std::string* error) {
    if (wallet.address.size() != kAddressSize) {
        set_error(error, "invalid wallet address");
        return false;
    }
    std::set<OutPoint> seen;
    candidates.clear();
    candidates.reserve(available.size());
    for (const auto& u : available) {
        if (u.outpoint.txid.size() != kTxidSize) {
            set_error(error, "invalid utxo outpoint");
            return false;
        }
        if (!money_range(u.value) || u.value <= 0) {
            set_error(error, "invalid utxo value");
            return false;
        }
        if (u.address != wallet.address) {
            set_error(error, "utxo does not belong to wallet");
            return false;
        }
        if (!seen.insert(u.outpoint).second) {
            set_error(error, "duplicate utxo");
            return false;
        }
        if (u.coinbase &&
            tip_height < u.height + static_cast<uint64_t>(kCoinbaseMaturity)) {
            continue;
        }
        candidates.push_back(u);
    }
    std::sort(candidates.begin(), candidates.end(), [](const UtxoInput& a, const UtxoInput& b) {
        if (a.value != b.value) return a.value > b.value;
        if (a.outpoint.txid != b.outpoint.txid) return a.outpoint.txid < b.outpoint.txid;
        return a.outpoint.vout < b.outpoint.vout;
    });
    return true;
}

bool finalize_built_tx(const Wallet& wallet, const std::vector<UtxoInput>& chosen,
                       const Transaction& tx, __int128 sum_in, int64_t fee, int64_t change,
                       TxPlan& out, std::string* error) {
    if (!validate_tx_structure(tx)) {
        set_error(error, "built transaction invalid structure");
        return false;
    }
    const size_t actual = serialize_tx_full(tx).size();
    if (actual != tx_size_for(chosen.size(), tx.outputs.size())) {
        set_error(error, "size mismatch");
        return false;
    }
    if (actual > kMaxMempoolTxBytes) {
        set_error(error, "transaction too large");
        return false;
    }
    for (size_t i = 0; i < tx.inputs.size(); ++i) {
        if (!verify_input(tx, i, wallet.address)) {
            set_error(error, "built transaction signature invalid");
            return false;
        }
    }
    __int128 out_sum = 0;
    for (const auto& o : tx.outputs) out_sum += o.value;
    if (sum_in - out_sum != static_cast<__int128>(fee)) {
        set_error(error, "fee mismatch");
        return false;
    }
    out = TxPlan{};
    out.tx = tx;
    out.fee = fee;
    out.change = change;
    out.size = actual;
    out.spent = chosen;
    return true;
}

}  // namespace

bool build_transaction(const Wallet& wallet, const std::vector<UtxoInput>& available,
                       const Bytes& recipient, int64_t amount, uint64_t fee_rate_per_kb,
                       uint64_t tip_height, const Bytes& change_address, TxPlan& out,
                       std::string* error) {
    if (!money_range(amount) || amount <= 0) {
        set_error(error, "invalid amount");
        return false;
    }
    if (!is_valid_address(recipient)) {
        set_error(error, "invalid recipient address");
        return false;
    }
    Payment payment;
    payment.address = recipient;
    payment.amount = amount;
    return build_transaction_batch(wallet, available, {payment}, fee_rate_per_kb, tip_height,
                                   change_address, out, error);
}

bool build_transaction_batch(const Wallet& wallet, const std::vector<UtxoInput>& available,
                             const std::vector<Payment>& payments, uint64_t fee_rate_per_kb,
                             uint64_t tip_height, const Bytes& change_address, TxPlan& out,
                             std::string* error) {
    if (fee_rate_per_kb < kMinRelayFeePerKb) {
        set_error(error, "fee rate below minimum relay");
        return false;
    }
    const Bytes change = change_address.empty() ? wallet.address : change_address;
    if (!is_valid_address(change)) {
        set_error(error, "invalid change address");
        return false;
    }
    if (payments.empty()) {
        set_error(error, "no payments");
        return false;
    }
    if (payments.size() > 100000) {
        set_error(error, "too many outputs");
        return false;
    }
    __int128 total = 0;
    for (const auto& p : payments) {
        if (!money_range(p.amount) || p.amount <= 0) {
            set_error(error, "invalid amount");
            return false;
        }
        if (!is_valid_address(p.address)) {
            set_error(error, "invalid recipient address");
            return false;
        }
        total += p.amount;
        if (total > kMaxMoney) {
            set_error(error, "output sum exceeds max money");
            return false;
        }
    }
    const size_t base_outputs = payments.size();
    if (tx_size_for(1, base_outputs + 1) > kMaxMempoolTxBytes) {
        set_error(error, "transaction too large");
        return false;
    }

    std::vector<UtxoInput> candidates;
    if (!collect_spendable_candidates(wallet, available, tip_height, candidates, error)) {
        return false;
    }

    std::vector<UtxoInput> chosen;
    __int128 sum = 0;
    bool found = false;
    int64_t fee = 0;
    int64_t change_amount = 0;
    bool include_change = false;
    for (const auto& u : candidates) {
        chosen.push_back(u);
        sum += u.value;
        if (sum > kMaxMoney) {
            set_error(error, "input sum exceeds max money");
            return false;
        }
        const size_t n = chosen.size();
        if (tx_size_for(n, base_outputs + 1) > kMaxMempoolTxBytes) {
            set_error(error, "transaction too large");
            return false;
        }
        const size_t size1 = tx_size_for(n, base_outputs);
        const __int128 fee1 = (static_cast<__int128>(size1) * fee_rate_per_kb + 999) / 1000;
        if (sum < total + fee1) continue;
        const size_t size2 = tx_size_for(n, base_outputs + 1);
        const __int128 fee2 = (static_cast<__int128>(size2) * fee_rate_per_kb + 999) / 1000;
        const __int128 ch = sum - total - fee2;
        if (ch >= kDust) {
            fee = static_cast<int64_t>(fee2);
            change_amount = static_cast<int64_t>(ch);
            include_change = true;
        } else {
            fee = static_cast<int64_t>(sum - total);
            change_amount = 0;
            include_change = false;
        }
        found = true;
        break;
    }
    if (!found) {
        set_error(error, "insufficient funds");
        return false;
    }

    Transaction tx;
    tx.version = 1;
    tx.locktime = 0;
    for (const auto& u : chosen) {
        TxIn in;
        in.prev_txid = u.outpoint.txid;
        in.prev_vout = u.outpoint.vout;
        in.sequence = 0xffffffffu;
        in.public_key = wallet.key.pk;
        tx.inputs.push_back(in);
    }
    for (const auto& p : payments) {
        TxOut out_pay;
        out_pay.value = p.amount;
        out_pay.address = p.address;
        tx.outputs.push_back(out_pay);
    }
    if (include_change) {
        TxOut ch;
        ch.value = change_amount;
        ch.address = change;
        tx.outputs.push_back(ch);
    }
    for (size_t i = 0; i < tx.inputs.size(); ++i) {
        tx.inputs[i].signature = sign_input(wallet.key, tx, i);
    }
    return finalize_built_tx(wallet, chosen, tx, sum, fee, change_amount, out, error);
}

bool build_sweep_transaction(const Wallet& wallet, const std::vector<UtxoInput>& available,
                             const Bytes& destination, uint64_t fee_rate_per_kb,
                             uint64_t tip_height, TxPlan& out, std::string* error) {
    if (fee_rate_per_kb < kMinRelayFeePerKb) {
        set_error(error, "fee rate below minimum relay");
        return false;
    }
    const Bytes dest = destination.empty() ? wallet.address : destination;
    if (!is_valid_address(dest)) {
        set_error(error, "invalid destination address");
        return false;
    }
    std::vector<UtxoInput> candidates;
    if (!collect_spendable_candidates(wallet, available, tip_height, candidates, error)) {
        return false;
    }
    if (candidates.empty()) {
        set_error(error, "insufficient funds");
        return false;
    }
    const size_t size = tx_size_for(candidates.size(), 1);
    if (size > kMaxMempoolTxBytes) {
        set_error(error, "transaction too large");
        return false;
    }
    const __int128 fee128 = (static_cast<__int128>(size) * fee_rate_per_kb + 999) / 1000;
    if (fee128 > kMaxMoney) {
        set_error(error, "fee overflow");
        return false;
    }
    int64_t sum_in = 0;
    for (const auto& u : candidates) {
        if (!add_money_checked(sum_in, u.value, sum_in)) {
            set_error(error, "input sum exceeds max money");
            return false;
        }
    }
    if (static_cast<__int128>(sum_in) <= fee128) {
        set_error(error, "insufficient funds");
        return false;
    }
    const __int128 remaining = static_cast<__int128>(sum_in) - fee128;
    if (remaining < kDust) {
        set_error(error, "sweep output below dust");
        return false;
    }
    Transaction tx;
    tx.version = 1;
    tx.locktime = 0;
    for (const auto& u : candidates) {
        TxIn in;
        in.prev_txid = u.outpoint.txid;
        in.prev_vout = u.outpoint.vout;
        in.sequence = 0xffffffffu;
        in.public_key = wallet.key.pk;
        tx.inputs.push_back(in);
    }
    TxOut sweep_out;
    sweep_out.value = static_cast<int64_t>(remaining);
    sweep_out.address = dest;
    tx.outputs.push_back(sweep_out);
    for (size_t i = 0; i < tx.inputs.size(); ++i) {
        tx.inputs[i].signature = sign_input(wallet.key, tx, i);
    }
    return finalize_built_tx(wallet, candidates, tx, sum_in, static_cast<int64_t>(fee128), 0,
                             out, error);
}

}  // namespace nq
