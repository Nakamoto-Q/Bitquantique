#include "hash.hpp"

#include <openssl/err.h>
#include <openssl/evp.h>

#include <stdexcept>
#include <string>

namespace nq {
namespace {

[[noreturn]] void fail(const char* what) {
    unsigned long err = ERR_get_error();
    char buf[256] = {0};
    if (err != 0) ERR_error_string_n(err, buf, sizeof(buf));
    throw std::runtime_error(std::string(what) + ": " + buf);
}

}  // namespace

Bytes sha3_512(const uint8_t* data, size_t size) {
    EVP_MD* md = EVP_MD_fetch(nullptr, "SHA3-512", nullptr);
    if (md == nullptr) fail("EVP_MD_fetch(SHA3-512)");
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) {
        EVP_MD_free(md);
        fail("EVP_MD_CTX_new");
    }
    Bytes out(64);
    unsigned int out_len = 0;
    if (EVP_DigestInit_ex2(ctx, md, nullptr) != 1 ||
        (size != 0 && EVP_DigestUpdate(ctx, data, size) != 1) ||
        EVP_DigestFinal_ex(ctx, out.data(), &out_len) != 1) {
        EVP_MD_CTX_free(ctx);
        EVP_MD_free(md);
        fail("SHA3-512");
    }
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
    out.resize(out_len);
    return out;
}

Bytes sha3_512(const Bytes& data) { return sha3_512(data.data(), data.size()); }

Bytes shake256(const uint8_t* data, size_t size, size_t out_size) {
    EVP_MD* md = EVP_MD_fetch(nullptr, "SHAKE256", nullptr);
    if (md == nullptr) fail("EVP_MD_fetch(SHAKE256)");
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) {
        EVP_MD_free(md);
        fail("EVP_MD_CTX_new");
    }
    Bytes out(out_size);
    if (EVP_DigestInit_ex2(ctx, md, nullptr) != 1 ||
        (size != 0 && EVP_DigestUpdate(ctx, data, size) != 1) ||
        EVP_DigestFinalXOF(ctx, out.data(), out_size) != 1) {
        EVP_MD_CTX_free(ctx);
        EVP_MD_free(md);
        fail("SHAKE256");
    }
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
    return out;
}

Bytes shake256(const Bytes& data, size_t out_size) {
    return shake256(data.data(), data.size(), out_size);
}

}  // namespace nq
