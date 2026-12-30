#include "authority.hpp"

#include <openssl/crypto.h>

#include <map>
#include <stdexcept>
#include <set>
#include <sstream>
#include <string_view>
#include <utility>

#include "chainparams.hpp"
#include "keyfile.hpp"
#include "pqc/hash.hpp"

namespace nq {
namespace {

constexpr const char* kAuthorityAad = "Nakamoto-Q authority v1";

void set_error(std::string* error, const std::string& msg) {
    if (error != nullptr) *error = msg;
}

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

Bytes authority_id_from_public_key(const Bytes& pk) {
    if (pk.size() != kHybridPublicKeySize) {
        throw std::invalid_argument("authority: bad public key size");
    }
    static const char kDomain[] = "NQ-AUTH-v1";
    Bytes input(kDomain, kDomain + sizeof(kDomain) - 1);
    input.insert(input.end(), pk.begin(), pk.end());
    return sha3_512(input);
}

bool load_plain_authority(const std::string& text, AuthorityKey& out, std::string* error) {
    Bytes id, pk, ml, slh;
    struct WipeBytes {
        Bytes& b;
        ~WipeBytes() {
            if (!b.empty()) OPENSSL_cleanse(b.data(), b.size());
        }
    };
    WipeBytes ml_guard{ml};
    WipeBytes slh_guard{slh};
    bool have_id = false, have_pk = false, have_ml = false, have_slh = false;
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
        auto decode_into = [&](Bytes& target, bool& have, bool wipe_error) -> bool {
            have = false;
            if (val.empty()) return true;
            WipeString tmp;
            tmp.s.assign(val.data(), val.size());
            try {
                replace_wiped(target, from_hex(tmp.s));
            } catch (const std::exception&) {
                set_error(error, wipe_error ? "invalid hex in authority" : "invalid authority_id");
                return false;
            }
            have = true;
            return true;
        };
        if (key == "authority_id") {
            if (!val.empty()) {
                WipeString tmp;
                tmp.s.assign(val.data(), val.size());
                try {
                    replace_wiped(id, from_hex(tmp.s));
                } catch (const std::exception&) {
                    set_error(error, "invalid hex in authority");
                    return false;
                }
                have_id = true;
            } else {
                have_id = false;
            }
        } else if (key == "public_key") {
            if (!decode_into(pk, have_pk, true)) return false;
        } else if (key == "ml_dsa_sk") {
            if (!decode_into(ml, have_ml, true)) return false;
        } else if (key == "slh_dsa_sk") {
            if (!decode_into(slh, have_slh, true)) return false;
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
    if (!have_id) {
        set_error(error, "missing authority_id");
        return false;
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
    if (id.size() != 64 || pk.size() != kHybridPublicKeySize ||
        ml.size() != kMlDsaSecretKeySize || slh.size() != kSlhDsaSecretKeySize) {
        set_error(error, "bad authority key sizes");
        return false;
    }
    try {
        if (authority_id_from_public_key(pk) != id) {
            set_error(error, "authority id does not match public key");
            return false;
        }
    } catch (const std::exception&) {
        set_error(error, "bad authority public key");
        return false;
    }
    AuthorityKey a;
    a.authority_id = std::move(id);
    a.public_key = pk;
    a.key.pk = pk;
    a.key.ml_sk = std::move(ml);
    a.key.slh_sk = std::move(slh);
    a.index = index_value;
    out = std::move(a);
    return true;
}

bool load_encrypted_authority(const std::string& envelope_json, const std::string& passphrase,
                              AuthorityKey& out, std::string* error) {
    std::string format, cipher, kdf_name, aad, salt_b64, nonce_b64, ct_b64, env_id_hex;
    uint64_t n = 0, r = 0, p = 0, env_index = 0;
    if (!keyfile::json_get_string(envelope_json, "format", format) ||
        format != "NQ-AUTHORITY-ENC-v1") {
        set_error(error, "unsupported authority format");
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
    if (!keyfile::json_get_uint(envelope_json, "n", n) ||
        !keyfile::json_get_uint(envelope_json, "r", r) ||
        !keyfile::json_get_uint(envelope_json, "p", p)) {
        set_error(error, "missing kdf parameters");
        return false;
    }
    if (!keyfile::json_get_uint(envelope_json, "index", env_index)) env_index = 0;
    if (!keyfile::json_get_string(envelope_json, "authority_id", env_id_hex) ||
        !keyfile::json_get_string(envelope_json, "salt", salt_b64) ||
        !keyfile::json_get_string(envelope_json, "aad", aad) ||
        !keyfile::json_get_string(envelope_json, "nonce", nonce_b64) ||
        !keyfile::json_get_string(envelope_json, "ciphertext", ct_b64)) {
        set_error(error, "missing authority fields");
        return false;
    }
    if (aad != kAuthorityAad) {
        set_error(error, "unexpected AAD");
        return false;
    }
    Bytes salt, nonce, ct;
    if (!keyfile::b64_decode(salt_b64, salt) || !keyfile::b64_decode(nonce_b64, nonce) ||
        !keyfile::b64_decode(ct_b64, ct)) {
        set_error(error, "invalid base64 in authority");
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
    AuthorityKey a;
    if (!load_plain_authority(text.s, a, error)) return false;
    Bytes env_id;
    try {
        env_id = from_hex(env_id_hex);
    } catch (const std::exception&) {
        set_error(error, "invalid envelope authority_id");
        return false;
    }
    if (env_id != a.authority_id) {
        set_error(error, "envelope authority_id mismatch");
        return false;
    }
    if (a.index != 0 && env_index != 0 && a.index != env_index) {
        set_error(error, "authority index mismatch");
        return false;
    }
    if (a.index == 0) a.index = static_cast<uint32_t>(env_index);
    out = std::move(a);
    return true;
}

bool load_encrypted_authority_file(const std::string& path, const std::string& passphrase,
                                   AuthorityKey& out, std::string* error) {
    std::string text;
    if (!keyfile::read_file(path, text)) {
        set_error(error, "cannot open authority file");
        return false;
    }
    return load_encrypted_authority(text, passphrase, out, error);
}

bool verify_authority_key(const AuthorityKey& authority, std::string* error) {
    if (authority.public_key.size() != kHybridPublicKeySize) {
        set_error(error, "bad public key size");
        return false;
    }
    if (authority.authority_id.size() != 64) {
        set_error(error, "bad authority_id size");
        return false;
    }
    if (authority.key.ml_sk.size() != kMlDsaSecretKeySize ||
        authority.key.slh_sk.size() != kSlhDsaSecretKeySize) {
        set_error(error, "bad secret key sizes");
        return false;
    }
    try {
        if (authority_id_from_public_key(authority.public_key) != authority.authority_id) {
            set_error(error, "authority_id does not match public key");
            return false;
        }
        static const char kMsg[] = "NQ-AUTHORITY-CHECK-v1";
        const Bytes msg(kMsg, kMsg + sizeof(kMsg) - 1);
        const Bytes sig = hybrid_sign(authority.key, msg);
        if (!hybrid_verify(authority.public_key, msg, sig)) {
            set_error(error, "key pair self-check failed");
            return false;
        }
    } catch (const std::exception&) {
        set_error(error, "key pair self-check error");
        return false;
    }
    return true;
}

bool sign_checkpoint(const AuthorityKey& authority, uint64_t height, const Bytes& block_hash,
                     CheckpointSig& out, std::string* error) {
    if (block_hash.size() != 64) {
        set_error(error, "block hash must be 64 bytes");
        return false;
    }
    if (height % kCheckpointInterval != 0) {
        set_error(error, "checkpoint height must be a multiple of the checkpoint interval");
        return false;
    }
    try {
        CheckpointSig sig;
        sig.signer_index = authority.index;
        sig.signature = hybrid_sign(authority.key, checkpoint_message(height, block_hash));
        out = std::move(sig);
        return true;
    } catch (const std::exception&) {
        set_error(error, "signature failed");
        return false;
    }
}

bool parse_authorities_json(const std::string& json, AuthoritySet& out, std::string* error) {
    std::vector<std::string> objs;
    if (!keyfile::json_object_array(json, "authorities", objs) || objs.empty()) {
        set_error(error, "missing authorities array");
        return false;
    }
    uint64_t quorum = 0, committee = 0;
    if (!keyfile::json_get_uint(json, "quorum", quorum) || quorum == 0 ||
        quorum > objs.size()) {
        set_error(error, "invalid quorum");
        return false;
    }
    if (keyfile::json_get_uint(json, "committee_size", committee) &&
        committee != objs.size()) {
        set_error(error, "committee size mismatch");
        return false;
    }
    std::map<uint64_t, Bytes> by_index;
    for (const auto& obj : objs) {
        uint64_t idx = 0;
        std::string pk_hex, id_hex;
        if (!keyfile::json_get_uint(obj, "index", idx) ||
            !keyfile::json_get_string(obj, "public_key", pk_hex) ||
            !keyfile::json_get_string(obj, "authority_id", id_hex)) {
            set_error(error, "invalid authority entry");
            return false;
        }
        Bytes pk, id;
        try {
            pk = from_hex(pk_hex);
            id = from_hex(id_hex);
        } catch (const std::exception&) {
            set_error(error, "invalid authority hex");
            return false;
        }
        if (pk.size() != kHybridPublicKeySize || id.size() != 64) {
            set_error(error, "bad authority key size");
            return false;
        }
        try {
            if (authority_id_from_public_key(pk) != id) {
                set_error(error, "authority id mismatch");
                return false;
            }
        } catch (const std::exception&) {
            set_error(error, "bad authority public key");
            return false;
        }
        if (!by_index.emplace(idx, std::move(pk)).second) {
            set_error(error, "duplicate authority index");
            return false;
        }
    }
    AuthoritySet set;
    set.quorum = static_cast<size_t>(quorum);
    uint64_t expected = 0;
    for (const auto& [idx, pk] : by_index) {
        if (idx != expected) {
            set_error(error, "authority indices must be 0..N-1");
            return false;
        }
        set.public_keys.push_back(pk);
        ++expected;
    }
    out = std::move(set);
    return true;
}

bool parse_signature_fragment_json(const std::string& json, CheckpointSig& out,
                                   std::string* error) {
    uint64_t idx = 0;
    std::string sig_hex;
    if (!keyfile::json_get_uint(json, "signer_index", idx) ||
        !keyfile::json_get_string(json, "signature", sig_hex)) {
        set_error(error, "invalid signature fragment");
        return false;
    }
    if (idx > 0xffffffffULL) {
        set_error(error, "signer index out of range");
        return false;
    }
    Bytes sig;
    try {
        sig = from_hex(sig_hex);
    } catch (const std::exception&) {
        set_error(error, "invalid signature hex");
        return false;
    }
    if (sig.size() != kHybridSignatureSize) {
        set_error(error, "bad signature size");
        return false;
    }
    out.signer_index = static_cast<uint32_t>(idx);
    out.signature = std::move(sig);
    return true;
}

std::string signature_fragment_to_json(const CheckpointSig& sig) {
    std::string json = "{\n";
    json += "  \"signer_index\": " + std::to_string(sig.signer_index) + ",\n";
    json += "  \"signature\": \"" + to_hex(sig.signature) + "\"\n";
    json += "}\n";
    return json;
}

bool parse_checkpoint_json(const std::string& json, SignedCheckpoint& out,
                           std::string* error) {
    std::string chain, genesis_name, hash_hex;
    uint64_t height = 0;
    if (keyfile::json_get_string(json, "chain", chain) && chain != kChainName) {
        set_error(error, "wrong chain name");
        return false;
    }
    if (keyfile::json_get_string(json, "genesis_name", genesis_name) &&
        genesis_name != kGenesisName) {
        set_error(error, "wrong genesis name");
        return false;
    }
    if (!keyfile::json_get_uint(json, "height", height) ||
        !keyfile::json_get_string(json, "block_hash", hash_hex)) {
        set_error(error, "missing checkpoint fields");
        return false;
    }
    Bytes hash;
    try {
        hash = from_hex(hash_hex);
    } catch (const std::exception&) {
        set_error(error, "invalid block_hash hex");
        return false;
    }
    if (hash.size() != 64) {
        set_error(error, "block_hash must be 64 bytes");
        return false;
    }
    std::vector<std::string> objs;
    if (!keyfile::json_object_array(json, "signatures", objs)) {
        set_error(error, "missing signatures array");
        return false;
    }
    SignedCheckpoint cp;
    cp.height = height;
    cp.block_hash = std::move(hash);
    for (const auto& obj : objs) {
        CheckpointSig sig;
        if (!parse_signature_fragment_json(obj, sig, error)) return false;
        cp.signatures.push_back(std::move(sig));
    }
    out = std::move(cp);
    return true;
}

std::string checkpoint_to_json(const SignedCheckpoint& checkpoint) {
    std::string json = "{\n";
    json += "  \"chain\": \"" + std::string(kChainName) + "\",\n";
    json += "  \"genesis_name\": \"" + std::string(kGenesisName) + "\",\n";
    json += "  \"height\": " + std::to_string(checkpoint.height) + ",\n";
    json += "  \"block_hash\": \"" + to_hex(checkpoint.block_hash) + "\",\n";
    json += "  \"authority_count\": " + std::to_string(kCheckpointCommitteeSize) + ",\n";
    json += "  \"quorum\": " + std::to_string(kCheckpointQuorum) + ",\n";
    json += "  \"signatures\": [\n";
    for (size_t i = 0; i < checkpoint.signatures.size(); ++i) {
        const CheckpointSig& s = checkpoint.signatures[i];
        json += "    { \"signer_index\": " + std::to_string(s.signer_index) +
                ", \"signature\": \"" + to_hex(s.signature) + "\" }";
        json += (i + 1 < checkpoint.signatures.size()) ? ",\n" : "\n";
    }
    json += "  ]\n}\n";
    return json;
}

bool assemble_checkpoint(const AuthoritySet& authorities, uint64_t height,
                         const Bytes& block_hash, const std::vector<CheckpointSig>& signatures,
                         SignedCheckpoint& out, std::string* error) {
    if (block_hash.size() != 64) {
        set_error(error, "block hash must be 64 bytes");
        return false;
    }
    if (height % kCheckpointInterval != 0) {
        set_error(error, "checkpoint height must be a multiple of the checkpoint interval");
        return false;
    }
    if (authorities.public_keys.empty() || authorities.quorum == 0 ||
        authorities.quorum > authorities.public_keys.size()) {
        set_error(error, "invalid authority set");
        return false;
    }
    const Bytes msg = checkpoint_message(height, block_hash);
    std::set<uint32_t> seen;
    SignedCheckpoint cp;
    cp.height = height;
    cp.block_hash = block_hash;
    for (const auto& s : signatures) {
        if (s.signer_index >= authorities.public_keys.size()) {
            set_error(error, "signer index out of range");
            return false;
        }
        if (!seen.insert(s.signer_index).second) {
            set_error(error, "duplicate signer index");
            return false;
        }
        if (s.signature.size() != kHybridSignatureSize ||
            !hybrid_verify(authorities.public_keys[s.signer_index], msg, s.signature)) {
            set_error(error, "invalid signature");
            return false;
        }
        cp.signatures.push_back(s);
    }
    if (cp.signatures.size() < authorities.quorum) {
        set_error(error, "not enough valid signatures (quorum not reached)");
        return false;
    }
    if (!verify_checkpoint(authorities, cp)) {
        set_error(error, "checkpoint verification failed");
        return false;
    }
    out = std::move(cp);
    return true;
}

}  // namespace nq
