#include "kem.hpp"

#include <oqs/oqs.h>

#include <stdexcept>
#include <string>

#include "hash.hpp"

namespace nq {
namespace {

struct Kem {
    OQS_KEM* p = nullptr;
    explicit Kem(const char* name) : p(OQS_KEM_new(name)) {
        if (p == nullptr) throw std::runtime_error(std::string("OQS_KEM_new failed: ") + name);
    }
    Kem(const Kem&) = delete;
    Kem& operator=(const Kem&) = delete;
    ~Kem() { OQS_KEM_free(p); }
};

struct HybridKemObjects {
    Kem ml{OQS_KEM_alg_ml_kem_1024};
    Kem hqc{OQS_KEM_alg_hqc_5};
};

Bytes combine_shared_secrets(const Bytes& ml_ss, const Bytes& hqc_ss) {
    static const char kDomain[] = "NQ-KEM-v1";
    Bytes input;
    input.reserve(sizeof(kDomain) - 1 + ml_ss.size() + hqc_ss.size());
    input.insert(input.end(), kDomain, kDomain + sizeof(kDomain) - 1);
    input.insert(input.end(), ml_ss.begin(), ml_ss.end());
    input.insert(input.end(), hqc_ss.begin(), hqc_ss.end());
    Bytes out = sha3_512(input);
    out.resize(kHybridKemSharedSecretSize);
    return out;
}

}  // namespace

size_t hybrid_kem_public_key_size() {
    HybridKemObjects k;
    return k.ml.p->length_public_key + k.hqc.p->length_public_key;
}

size_t hybrid_kem_secret_key_size() {
    HybridKemObjects k;
    return k.ml.p->length_secret_key + k.hqc.p->length_secret_key;
}

size_t hybrid_kem_ciphertext_size() {
    HybridKemObjects k;
    return k.ml.p->length_ciphertext + k.hqc.p->length_ciphertext;
}

HybridKemKeyPair hybrid_kem_keygen() {
    HybridKemObjects k;
    Bytes ml_pk(k.ml.p->length_public_key);
    Bytes ml_sk(k.ml.p->length_secret_key);
    Bytes hqc_pk(k.hqc.p->length_public_key);
    Bytes hqc_sk(k.hqc.p->length_secret_key);

    if (OQS_KEM_keypair(k.ml.p, ml_pk.data(), ml_sk.data()) != OQS_SUCCESS)
        throw std::runtime_error("ML-KEM-1024 keypair failed");
    if (OQS_KEM_keypair(k.hqc.p, hqc_pk.data(), hqc_sk.data()) != OQS_SUCCESS)
        throw std::runtime_error("HQC-5 keypair failed");

    HybridKemKeyPair out;
    out.pk = concat(ml_pk, hqc_pk);
    out.sk = concat(ml_sk, hqc_sk);
    return out;
}

HybridKemEncap hybrid_kem_encaps(const Bytes& pk) {
    HybridKemObjects k;
    const size_t ml_pk_len = k.ml.p->length_public_key;
    const size_t hqc_pk_len = k.hqc.p->length_public_key;
    if (pk.size() != ml_pk_len + hqc_pk_len) throw std::invalid_argument("bad hybrid KEM pk size");

    Bytes ml_ct(k.ml.p->length_ciphertext);
    Bytes ml_ss(k.ml.p->length_shared_secret);
    Bytes hqc_ct(k.hqc.p->length_ciphertext);
    Bytes hqc_ss(k.hqc.p->length_shared_secret);

    if (OQS_KEM_encaps(k.ml.p, ml_ct.data(), ml_ss.data(), pk.data()) != OQS_SUCCESS)
        throw std::runtime_error("ML-KEM-1024 encaps failed");
    if (OQS_KEM_encaps(k.hqc.p, hqc_ct.data(), hqc_ss.data(), pk.data() + ml_pk_len) != OQS_SUCCESS)
        throw std::runtime_error("HQC-5 encaps failed");

    HybridKemEncap out;
    out.ct = concat(ml_ct, hqc_ct);
    out.ss = combine_shared_secrets(ml_ss, hqc_ss);
    return out;
}

bool hybrid_kem_decaps(const Bytes& sk, const Bytes& ct, Bytes& ss_out) {
    HybridKemObjects k;
    const size_t ml_sk_len = k.ml.p->length_secret_key;
    const size_t hqc_sk_len = k.hqc.p->length_secret_key;
    const size_t ml_ct_len = k.ml.p->length_ciphertext;
    const size_t hqc_ct_len = k.hqc.p->length_ciphertext;
    if (sk.size() != ml_sk_len + hqc_sk_len) return false;
    if (ct.size() != ml_ct_len + hqc_ct_len) return false;

    Bytes ml_ss(k.ml.p->length_shared_secret);
    Bytes hqc_ss(k.hqc.p->length_shared_secret);

    if (OQS_KEM_decaps(k.ml.p, ml_ss.data(), ct.data(), sk.data()) != OQS_SUCCESS) return false;
    if (OQS_KEM_decaps(k.hqc.p, hqc_ss.data(), ct.data() + ml_ct_len, sk.data() + ml_sk_len) !=
        OQS_SUCCESS) {
        return false;
    }

    ss_out = combine_shared_secrets(ml_ss, hqc_ss);
    return true;
}

}  // namespace nq
