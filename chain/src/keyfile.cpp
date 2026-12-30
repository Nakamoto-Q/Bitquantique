#include "keyfile.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <cctype>
#include <fstream>
#include <sstream>
#include <sys/resource.h>

#ifdef __linux__
#include <sys/prctl.h>
#endif

namespace nq {
namespace keyfile {
namespace {

void set_error(std::string* error, const std::string& msg) {
    if (error != nullptr) *error = msg;
}

void skip_ws(const std::string& s, size_t& pos) {
    while (pos < s.size() &&
           (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\n' || s[pos] == '\r')) {
        ++pos;
    }
}

}  // namespace

SecretBytes::~SecretBytes() {
    if (!b.empty()) OPENSSL_cleanse(b.data(), b.size());
}

SecretString::SecretString(std::string v) : s(std::move(v)) {}

SecretString::SecretString(const char* data, size_t size) : s(data, size) {}

SecretString::~SecretString() {
    if (!s.empty()) OPENSSL_cleanse(s.data(), s.size());
}

bool disable_core_dumps() {
    bool ok = true;
    struct rlimit lim;
    lim.rlim_cur = 0;
    lim.rlim_max = 0;
    if (setrlimit(RLIMIT_CORE, &lim) != 0) ok = false;
#ifdef __linux__
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) ok = false;
#endif
    return ok;
}

bool read_file(const std::string& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    return true;
}

bool json_get_string(const std::string& json, const std::string& key, std::string& out) {
    const std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    pos += needle.size();
    skip_ws(json, pos);
    if (pos >= json.size() || json[pos] != ':') return false;
    ++pos;
    skip_ws(json, pos);
    if (pos >= json.size() || json[pos] != '"') return false;
    ++pos;
    std::string s;
    while (pos < json.size()) {
        const char c = json[pos++];
        if (c == '"') {
            out = s;
            return true;
        }
        if (c == '\\') {
            if (pos >= json.size()) return false;
            const char e = json[pos++];
            switch (e) {
                case '"': s.push_back('"'); break;
                case '\\': s.push_back('\\'); break;
                case '/': s.push_back('/'); break;
                case 'n': s.push_back('\n'); break;
                case 't': s.push_back('\t'); break;
                case 'r': s.push_back('\r'); break;
                default: return false;
            }
        } else {
            s.push_back(c);
        }
    }
    return false;
}

bool json_object_array(const std::string& json, const std::string& key,
                       std::vector<std::string>& objects) {
    objects.clear();
    const std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    pos += needle.size();
    skip_ws(json, pos);
    if (pos >= json.size() || json[pos] != ':') return false;
    ++pos;
    skip_ws(json, pos);
    if (pos >= json.size() || json[pos] != '[') return false;
    ++pos;
    while (pos < json.size()) {
        skip_ws(json, pos);
        if (pos >= json.size()) return false;
        if (json[pos] == ']') return true;
        if (json[pos] == ',') {
            ++pos;
            continue;
        }
        if (json[pos] != '{') return false;
        const size_t start = pos;
        const size_t end = json.find('}', pos);
        if (end == std::string::npos) return false;
        objects.push_back(json.substr(start, end - start + 1));
        pos = end + 1;
    }
    return false;
}

std::string b64_encode(const Bytes& in) {
    static const char* t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve((in.size() + 2) / 3 * 4);
    for (size_t i = 0; i < in.size(); i += 3) {
        uint32_t v = static_cast<uint32_t>(in[i]) << 16;
        int n = 1;
        if (i + 1 < in.size()) {
            v |= static_cast<uint32_t>(in[i + 1]) << 8;
            n = 2;
        }
        if (i + 2 < in.size()) {
            v |= in[i + 2];
            n = 3;
        }
        out.push_back(t[(v >> 18) & 63]);
        out.push_back(t[(v >> 12) & 63]);
        out.push_back(n >= 2 ? t[(v >> 6) & 63] : '=');
        out.push_back(n == 3 ? t[v & 63] : '=');
    }
    return out;
}

bool random_bytes(size_t n, Bytes& out) {
    out.assign(n, 0);
    if (n == 0) return true;
    return RAND_bytes(out.data(), static_cast<int>(n)) == 1;
}

bool json_get_uint(const std::string& json, const std::string& key, uint64_t& out) {
    const std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    pos += needle.size();
    skip_ws(json, pos);
    if (pos >= json.size() || json[pos] != ':') return false;
    ++pos;
    skip_ws(json, pos);
    if (pos >= json.size() || !std::isdigit(static_cast<unsigned char>(json[pos]))) return false;
    uint64_t v = 0;
    while (pos < json.size() && std::isdigit(static_cast<unsigned char>(json[pos]))) {
        const uint64_t d = static_cast<uint64_t>(json[pos] - '0');
        if (v > (UINT64_MAX - d) / 10) return false;
        v = v * 10 + d;
        ++pos;
    }
    out = v;
    return true;
}

bool b64_decode(const std::string& in, Bytes& out) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    if (in.size() % 4 != 0) return false;
    out.clear();
    out.reserve(in.size() / 4 * 3);
    for (size_t i = 0; i < in.size(); i += 4) {
        const int a = val(in[i]);
        const int b = val(in[i + 1]);
        const int c = in[i + 2] == '=' ? -2 : val(in[i + 2]);
        const int d = in[i + 3] == '=' ? -2 : val(in[i + 3]);
        if (a < 0 || b < 0 || c == -1 || d == -1) return false;
        if (c == -2 && d != -2) return false;
        if ((c == -2 || d == -2) && i + 4 != in.size()) return false;
        const uint32_t v = (static_cast<uint32_t>(a) << 18) | (static_cast<uint32_t>(b) << 12) |
                           (static_cast<uint32_t>(c < 0 ? 0 : c) << 6) |
                           static_cast<uint32_t>(d < 0 ? 0 : d);
        out.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
        if (c >= 0) out.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
        if (d >= 0) out.push_back(static_cast<uint8_t>(v & 0xff));
    }
    return true;
}

std::string trim(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

bool parse_kv(const std::string& text, std::map<std::string, std::string>& kv) {
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;
        const size_t eq = t.find('=');
        if (eq == std::string::npos) continue;
        kv[trim(t.substr(0, eq))] = trim(t.substr(eq + 1));
    }
    return true;
}

bool derive_key_scrypt(const std::string& passphrase, const Bytes& salt, uint64_t n, uint64_t r,
                       uint64_t p, Bytes& key, std::string* error) {
    if (n < (1ULL << 10) || n > (1ULL << 20) || (n & (n - 1)) != 0) {
        set_error(error, "invalid scrypt n");
        return false;
    }
    if (r < 1 || r > 32 || p < 1 || p > 16) {
        set_error(error, "invalid scrypt r/p");
        return false;
    }
    if (salt.empty() || salt.size() > 64) {
        set_error(error, "invalid scrypt salt");
        return false;
    }
    const unsigned long long mem = 128ULL * r * (n + p + 2);
    const unsigned long long maxmem = mem * 2ULL + (1ULL << 20);
    if (maxmem > (1ULL << 30)) {
        set_error(error, "scrypt parameters too large");
        return false;
    }
    key.assign(32, 0);
    if (EVP_PBE_scrypt(passphrase.data(), passphrase.size(), salt.data(), salt.size(), n, r, p,
                       maxmem, key.data(), key.size()) != 1) {
        set_error(error, "scrypt failed");
        return false;
    }
    return true;
}

bool aes256gcm_decrypt(const Bytes& key, const Bytes& nonce, const Bytes& aad,
                       const Bytes& ct_with_tag, Bytes& plain, std::string* error) {
    if (key.size() != 32 || nonce.size() != 12 || ct_with_tag.size() < 16) {
        set_error(error, "invalid cipher parameters");
        return false;
    }
    const size_t ct_len = ct_with_tag.size() - 16;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        set_error(error, "cipher init failed");
        return false;
    }
    plain.assign(ct_len + 16, 0);
    bool ok = false;
    int len = 0;
    do {
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()),
                                nullptr) != 1) {
            break;
        }
        if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) != 1) break;
        if (!aad.empty() &&
            EVP_DecryptUpdate(ctx, nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1) {
            break;
        }
        int out_len = 0;
        if (ct_len > 0 &&
            EVP_DecryptUpdate(ctx, plain.data(), &out_len, ct_with_tag.data(),
                              static_cast<int>(ct_len)) != 1) {
            break;
        }
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                const_cast<uint8_t*>(ct_with_tag.data() + ct_len)) != 1) {
            break;
        }
        int final_len = 0;
        if (EVP_DecryptFinal_ex(ctx, plain.data() + out_len, &final_len) != 1) break;
        plain.resize(static_cast<size_t>(out_len) + static_cast<size_t>(final_len));
        ok = true;
    } while (false);
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        set_error(error, "decryption failed (wrong passphrase or corrupted wallet)");
        if (!plain.empty()) OPENSSL_cleanse(plain.data(), plain.size());
        plain.clear();
    }
    return ok;
}

bool aes256gcm_encrypt_raw(const Bytes& key, const Bytes& nonce, const Bytes& aad,
                           const uint8_t* plain, size_t plain_size, Bytes& ct_with_tag,
                           std::string* error) {
    if (key.size() != 32 || nonce.size() != 12) {
        set_error(error, "invalid cipher parameters");
        return false;
    }
    if (plain == nullptr && plain_size != 0) {
        set_error(error, "invalid plaintext");
        return false;
    }
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        set_error(error, "cipher init failed");
        return false;
    }
    ct_with_tag.assign(plain_size + 16, 0);
    bool ok = false;
    int len = 0;
    do {
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()),
                                nullptr) != 1) {
            break;
        }
        if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) != 1) break;
        if (!aad.empty() &&
            EVP_EncryptUpdate(ctx, nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1) {
            break;
        }
        int out_len = 0;
        if (plain_size != 0 &&
            EVP_EncryptUpdate(ctx, ct_with_tag.data(), &out_len, plain,
                              static_cast<int>(plain_size)) != 1) {
            break;
        }
        int final_len = 0;
        if (EVP_EncryptFinal_ex(ctx, ct_with_tag.data() + out_len, &final_len) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16,
                                ct_with_tag.data() + plain_size) != 1) {
            break;
        }
        ct_with_tag.resize(plain_size + 16);
        ok = true;
    } while (false);
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        set_error(error, "encryption failed");
        ct_with_tag.clear();
    }
    return ok;
}

bool aes256gcm_encrypt(const Bytes& key, const Bytes& nonce, const Bytes& aad,
                       const Bytes& plain, Bytes& ct_with_tag, std::string* error) {
    return aes256gcm_encrypt_raw(key, nonce, aad, plain.data(), plain.size(), ct_with_tag,
                                 error);
}

}  // namespace keyfile
}  // namespace nq
