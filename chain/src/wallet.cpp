#include "wallet.hpp"

#include <sys/stat.h>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <map>
#include <set>
#include <utility>

#include "keyfile.hpp"
#include "mempool.hpp"
#include "monetary.hpp"
#include "pqc/address.hpp"
#include "pqc/hash.hpp"

namespace nq {

void set_error(std::string* error, const std::string& msg) {
    if (error != nullptr) *error = msg;
}

constexpr const char* kWalletAad = "Nakamoto-Q wallet v1";

bool load_plain_wallet(const std::string& text, Wallet& out, std::string* error) {
    std::map<std::string, std::string> kv;
    keyfile::parse_kv(text, kv);
    auto get = [&](const char* key, std::string& v) -> bool {
        auto it = kv.find(key);
        if (it == kv.end() || it->second.empty()) {
            set_error(error, std::string("missing ") + key);
            return false;
        }
        v = it->second;
        return true;
    };
    std::string pk_hex, ml_hex, slh_hex;
    if (!get("public_key", pk_hex) || !get("ml_dsa_sk", ml_hex) || !get("slh_dsa_sk", slh_hex)) {
        return false;
    }
    Bytes pk, ml, slh;
    try {
        pk = from_hex(pk_hex);
        ml = from_hex(ml_hex);
        slh = from_hex(slh_hex);
    } catch (const std::exception&) {
        set_error(error, "invalid hex in wallet");
        return false;
    }
    if (pk.size() != kHybridPublicKeySize || ml.size() != kMlDsaSecretKeySize ||
        slh.size() != kSlhDsaSecretKeySize) {
        set_error(error, "bad key sizes");
        return false;
    }
    Bytes addr;
    try {
        addr = address_from_public_key(pk);
    } catch (const std::exception&) {
        set_error(error, "bad public key");
        return false;
    }
    auto ait = kv.find("address");
    if (ait != kv.end() && !ait->second.empty()) {
        Bytes given;
        try {
            given = from_hex(ait->second);
        } catch (const std::exception&) {
            set_error(error, "invalid address");
            return false;
        }
        if (given != addr) {
            set_error(error, "address does not match public key");
            return false;
        }
    }
    Wallet w;
    w.address = addr;
    w.key.pk = std::move(pk);
    w.key.ml_sk = std::move(ml);
    w.key.slh_sk = std::move(slh);
    auto iit = kv.find("index");
    if (iit != kv.end() && !iit->second.empty()) {
        try {
            w.index = static_cast<uint32_t>(std::stoul(iit->second));
        } catch (const std::exception&) {
            w.index = 0;
        }
    }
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
    keyfile::SecretString text(std::string(reinterpret_cast<const char*>(plain.b.data()), plain.b.size()));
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
    std::string plain = "NAKAMOTO-Q WALLET v1\n";
    plain += "index=0\n";
    plain += "address=" + to_hex(w.address) + "\n";
    plain += "public_key=" + to_hex(w.key.pk) + "\n";
    plain += "ml_dsa_sk=" + to_hex(w.key.ml_sk) + "\n";
    plain += "slh_dsa_sk=" + to_hex(w.key.slh_sk) + "\n";
    keyfile::SecretString plain_guard(plain);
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
    const Bytes plain_bytes(plain_guard.s.begin(), plain_guard.s.end());
    keyfile::SecretBytes ct;
    if (!keyfile::aes256gcm_encrypt(key.b, nonce, aad, plain_bytes, ct.b, error)) return false;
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
    if (fee_rate_per_kb < kMinRelayFeePerKb) {
        set_error(error, "fee rate below minimum relay");
        return false;
    }
    const Bytes change = change_address.empty() ? wallet.address : change_address;
    if (!is_valid_address(change)) {
        set_error(error, "invalid change address");
        return false;
    }
    if (wallet.address.size() != kAddressSize) {
        set_error(error, "invalid wallet address");
        return false;
    }

    std::set<OutPoint> seen;
    std::vector<UtxoInput> candidates;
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
            continue;  // immature coinbase excluded
        }
        candidates.push_back(u);
    }
    std::sort(candidates.begin(), candidates.end(), [](const UtxoInput& a, const UtxoInput& b) {
        if (a.value != b.value) return a.value > b.value;
        if (a.outpoint.txid != b.outpoint.txid) return a.outpoint.txid < b.outpoint.txid;
        return a.outpoint.vout < b.outpoint.vout;
    });

    std::vector<UtxoInput> chosen;
    __int128 sum = 0;
    bool found = false;
    int64_t fee = 0;
    int64_t change_amount = 0;
    size_t out_count = 1;
    for (const auto& u : candidates) {
        chosen.push_back(u);
        sum += u.value;
        if (sum > kMaxMoney) {
            set_error(error, "input sum exceeds max money");
            return false;
        }
        const size_t n = chosen.size();
        const size_t size1 = tx_size_for(n, 1);
        const __int128 fee1 =
            (static_cast<__int128>(size1) * fee_rate_per_kb + 999) / 1000;
        if (sum < static_cast<__int128>(amount) + fee1) continue;
        const size_t size2 = tx_size_for(n, 2);
        const __int128 fee2 =
            (static_cast<__int128>(size2) * fee_rate_per_kb + 999) / 1000;
        const __int128 ch = sum - amount - fee2;
        if (ch >= kDust) {
            fee = static_cast<int64_t>(fee2);
            change_amount = static_cast<int64_t>(ch);
            out_count = 2;
        } else {
            fee = static_cast<int64_t>(sum - amount);
            change_amount = 0;
            out_count = 1;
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
    TxOut pay;
    pay.value = amount;
    pay.address = recipient;
    tx.outputs.push_back(pay);
    if (out_count == 2) {
        TxOut ch;
        ch.value = change_amount;
        ch.address = change;
        tx.outputs.push_back(ch);
    }
    for (size_t i = 0; i < tx.inputs.size(); ++i) {
        tx.inputs[i].signature = sign_input(wallet.key, tx, i);
    }
    if (!validate_tx_structure(tx)) {
        set_error(error, "built transaction invalid structure");
        return false;
    }
    const size_t actual = serialize_tx_full(tx).size();
    if (actual != tx_size_for(chosen.size(), out_count)) {
        set_error(error, "size mismatch");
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
    if (sum - out_sum != static_cast<__int128>(fee)) {
        set_error(error, "fee mismatch");
        return false;
    }
    out = TxPlan{};
    out.tx = std::move(tx);
    out.fee = fee;
    out.change = change_amount;
    out.size = actual;
    out.spent = std::move(chosen);
    return true;
}

}  // namespace nq
