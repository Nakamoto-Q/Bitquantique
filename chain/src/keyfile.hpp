#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "pqc/bytes.hpp"

namespace nq {
namespace keyfile {

struct SecretBytes {
    Bytes b;
    SecretBytes() = default;
    SecretBytes(const SecretBytes&) = delete;
    SecretBytes& operator=(const SecretBytes&) = delete;
    ~SecretBytes();
};

struct SecretString {
    std::string s;
    SecretString() = default;
    explicit SecretString(std::string v);
    SecretString(const char* data, size_t size);
    SecretString(const SecretString&) = delete;
    SecretString& operator=(const SecretString&) = delete;
    ~SecretString();
};

bool read_file(const std::string& path, std::string& out);
bool json_get_string(const std::string& json, const std::string& key, std::string& out);
bool json_get_uint(const std::string& json, const std::string& key, uint64_t& out);
bool json_object_array(const std::string& json, const std::string& key,
                       std::vector<std::string>& objects);
bool b64_decode(const std::string& in, Bytes& out);
std::string b64_encode(const Bytes& in);
std::string trim(const std::string& s);
bool parse_kv(const std::string& text, std::map<std::string, std::string>& kv);
bool random_bytes(size_t n, Bytes& out);

bool derive_key_scrypt(const std::string& passphrase, const Bytes& salt, uint64_t n, uint64_t r,
                       uint64_t p, Bytes& key, std::string* error);
bool aes256gcm_decrypt(const Bytes& key, const Bytes& nonce, const Bytes& aad,
                       const Bytes& ct_with_tag, Bytes& plain, std::string* error);
bool aes256gcm_encrypt(const Bytes& key, const Bytes& nonce, const Bytes& aad,
                       const Bytes& plain, Bytes& ct_with_tag, std::string* error);
// Same, reading the plaintext directly from caller memory (avoids making a
// non-wiped plaintext copy).
bool aes256gcm_encrypt_raw(const Bytes& key, const Bytes& nonce, const Bytes& aad,
                           const uint8_t* plain, size_t plain_size, Bytes& ct_with_tag,
                           std::string* error);

// Best-effort process hardening: disable core dumps (secrets must not leak in
// crash reports). Returns true if applied.
bool disable_core_dumps();

}  // namespace keyfile
}  // namespace nq
