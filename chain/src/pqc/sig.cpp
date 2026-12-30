#include "sig.hpp"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include <stdexcept>
#include <string>
#include <type_traits>

namespace nq {

static_assert(!std::is_copy_constructible_v<HybridSigningKey>);
static_assert(!std::is_copy_assignable_v<HybridSigningKey>);
static_assert(std::is_move_constructible_v<HybridSigningKey>);
static_assert(std::is_move_assignable_v<HybridSigningKey>);

namespace {

constexpr const char* kMlDsaAlg = "ML-DSA-87";
constexpr const char* kSlhDsaAlg = "SLH-DSA-SHAKE-256s";

void wipe_secret_bytes(Bytes& b) {
    if (!b.empty()) OPENSSL_cleanse(b.data(), b.size());
    b.clear();
    Bytes().swap(b);
}

struct SecretGuard {
    Bytes& b;
    ~SecretGuard() {
        if (!b.empty()) OPENSSL_cleanse(b.data(), b.size());
    }
};

struct Pkey {
    EVP_PKEY* p = nullptr;
    Pkey() = default;
    explicit Pkey(EVP_PKEY* key) : p(key) {}
    Pkey(const Pkey&) = delete;
    Pkey& operator=(const Pkey&) = delete;
    Pkey(Pkey&& other) noexcept : p(other.p) { other.p = nullptr; }
    Pkey& operator=(Pkey&& other) noexcept {
        if (this != &other) {
            EVP_PKEY_free(p);
            p = other.p;
            other.p = nullptr;
        }
        return *this;
    }
    ~Pkey() { EVP_PKEY_free(p); }
};

struct PkeyCtx {
    EVP_PKEY_CTX* p = nullptr;
    explicit PkeyCtx(EVP_PKEY_CTX* ctx) : p(ctx) {}
    PkeyCtx(const PkeyCtx&) = delete;
    PkeyCtx& operator=(const PkeyCtx&) = delete;
    ~PkeyCtx() { EVP_PKEY_CTX_free(p); }
};

[[noreturn]] void fail(const char* what) {
    unsigned long err = ERR_get_error();
    char buf[256] = {0};
    if (err != 0) ERR_error_string_n(err, buf, sizeof(buf));
    throw std::runtime_error(std::string(what) + ": " + buf);
}

Pkey generate_key(const char* alg) {
    PkeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, alg, nullptr));
    if (ctx.p == nullptr) fail("EVP_PKEY_CTX_new_from_name");
    if (EVP_PKEY_keygen_init(ctx.p) != 1) fail("EVP_PKEY_keygen_init");
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_generate(ctx.p, &raw) != 1) fail("EVP_PKEY_generate");
    return Pkey(raw);
}

Bytes get_raw_public(const EVP_PKEY* pkey) {
    size_t len = 0;
    if (EVP_PKEY_get_raw_public_key(pkey, nullptr, &len) != 1) fail("get_raw_public_key(size)");
    Bytes out(len);
    if (EVP_PKEY_get_raw_public_key(pkey, out.data(), &len) != 1) fail("get_raw_public_key");
    out.resize(len);
    return out;
}

Bytes get_raw_private(const EVP_PKEY* pkey) {
    size_t len = 0;
    if (EVP_PKEY_get_raw_private_key(pkey, nullptr, &len) != 1) fail("get_raw_private_key(size)");
    Bytes out(len);
    if (EVP_PKEY_get_raw_private_key(pkey, out.data(), &len) != 1) {
        if (!out.empty()) OPENSSL_cleanse(out.data(), out.size());
        fail("get_raw_private_key");
    }
    out.resize(len);
    return out;
}

Pkey public_key_from_raw(const char* alg, const uint8_t* data, size_t size) {
    EVP_PKEY* raw = EVP_PKEY_new_raw_public_key_ex(nullptr, alg, nullptr, data, size);
    if (raw == nullptr) fail("EVP_PKEY_new_raw_public_key_ex");
    return Pkey(raw);
}

Pkey private_key_from_raw(const char* alg, const uint8_t* data, size_t size) {
    EVP_PKEY* raw = EVP_PKEY_new_raw_private_key_ex(nullptr, alg, nullptr, data, size);
    if (raw == nullptr) fail("EVP_PKEY_new_raw_private_key_ex");
    return Pkey(raw);
}

Bytes sign_with(const EVP_PKEY* pkey, const Bytes& message) {
    PkeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, const_cast<EVP_PKEY*>(pkey), nullptr));
    if (ctx.p == nullptr) fail("EVP_PKEY_CTX_new_from_pkey");
    if (EVP_PKEY_sign_message_init(ctx.p, nullptr, nullptr) != 1) fail("sign_message_init");
    const int max_size = EVP_PKEY_get_size(const_cast<EVP_PKEY*>(pkey));
    if (max_size <= 0) fail("EVP_PKEY_get_size");
    Bytes sig(static_cast<size_t>(max_size));
    size_t sig_len = sig.size();
    // Pure ML-DSA / SLH-DSA are one-shot only: pass the whole message here.
    if (EVP_PKEY_sign(ctx.p, sig.data(), &sig_len, message.data(), message.size()) != 1) {
        fail("EVP_PKEY_sign");
    }
    sig.resize(sig_len);
    return sig;
}

bool verify_with(const EVP_PKEY* pkey, const Bytes& message, const uint8_t* sig, size_t sig_len) {
    PkeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, const_cast<EVP_PKEY*>(pkey), nullptr));
    if (ctx.p == nullptr) fail("EVP_PKEY_CTX_new_from_pkey");
    if (EVP_PKEY_verify_message_init(ctx.p, nullptr, nullptr) != 1) fail("verify_message_init");
    return EVP_PKEY_verify(ctx.p, sig, sig_len, message.data(), message.size()) == 1;
}

}  // namespace

HybridSigningKey::~HybridSigningKey() {
    wipe_secret_bytes(ml_sk);
    wipe_secret_bytes(slh_sk);
}

HybridSigningKey::HybridSigningKey(HybridSigningKey&& other) noexcept
    : pk(std::move(other.pk)),
      ml_sk(std::move(other.ml_sk)),
      slh_sk(std::move(other.slh_sk)) {
    if (!other.ml_sk.empty()) wipe_secret_bytes(other.ml_sk);
    if (!other.slh_sk.empty()) wipe_secret_bytes(other.slh_sk);
}

HybridSigningKey& HybridSigningKey::operator=(HybridSigningKey&& other) noexcept {
    if (this != &other) {
        wipe_secret_bytes(ml_sk);
        wipe_secret_bytes(slh_sk);
        pk = std::move(other.pk);
        ml_sk = std::move(other.ml_sk);
        slh_sk = std::move(other.slh_sk);
        if (!other.ml_sk.empty()) wipe_secret_bytes(other.ml_sk);
        if (!other.slh_sk.empty()) wipe_secret_bytes(other.slh_sk);
    }
    return *this;
}

HybridSigningKey hybrid_keygen() {
    Pkey ml = generate_key(kMlDsaAlg);
    Pkey slh = generate_key(kSlhDsaAlg);

    Bytes ml_pk = get_raw_public(ml.p);
    Bytes slh_pk = get_raw_public(slh.p);
    Bytes ml_sk = get_raw_private(ml.p);
    SecretGuard ml_guard{ml_sk};
    Bytes slh_sk = get_raw_private(slh.p);
    SecretGuard slh_guard{slh_sk};

    if (ml_pk.size() != kMlDsaPublicKeySize) throw std::runtime_error("unexpected ML-DSA pk size");
    if (slh_pk.size() != kSlhDsaPublicKeySize) throw std::runtime_error("unexpected SLH-DSA pk size");

    HybridSigningKey out;
    out.pk = concat(ml_pk, slh_pk);
    out.ml_sk = std::move(ml_sk);
    out.slh_sk = std::move(slh_sk);
    return out;
}

Bytes hybrid_sign(const HybridSigningKey& key, const Bytes& message) {
    if (key.pk.size() != kHybridPublicKeySize) throw std::invalid_argument("bad hybrid pk size");

    Pkey ml = private_key_from_raw(kMlDsaAlg, key.ml_sk.data(), key.ml_sk.size());
    Pkey slh = private_key_from_raw(kSlhDsaAlg, key.slh_sk.data(), key.slh_sk.size());
    Bytes ml_sig = sign_with(ml.p, message);
    Bytes slh_sig = sign_with(slh.p, message);
    if (ml_sig.size() != kMlDsaSignatureSize) throw std::runtime_error("unexpected ML-DSA sig size");
    if (slh_sig.size() != kSlhDsaSignatureSize) throw std::runtime_error("unexpected SLH-DSA sig size");
    return concat(ml_sig, slh_sig);
}

bool hybrid_verify(const Bytes& pk, const Bytes& message, const Bytes& signature) {
    if (pk.size() != kHybridPublicKeySize) return false;
    if (signature.size() != kHybridSignatureSize) return false;

    const uint8_t* ml_pk = pk.data();
    const uint8_t* slh_pk = pk.data() + kMlDsaPublicKeySize;
    const uint8_t* ml_sig = signature.data();
    const uint8_t* slh_sig = signature.data() + kMlDsaSignatureSize;

    try {
        Pkey ml = public_key_from_raw(kMlDsaAlg, ml_pk, kMlDsaPublicKeySize);
        Pkey slh = public_key_from_raw(kSlhDsaAlg, slh_pk, kSlhDsaPublicKeySize);
        bool ok_ml = verify_with(ml.p, message, ml_sig, kMlDsaSignatureSize);
        bool ok_slh = verify_with(slh.p, message, slh_sig, kSlhDsaSignatureSize);
        return ok_ml && ok_slh;
    } catch (const std::exception&) {
        return false;
    }
}

}  // namespace nq
