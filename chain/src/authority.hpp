#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "finality.hpp"
#include "pqc/bytes.hpp"
#include "pqc/sig.hpp"

namespace nq {

struct AuthorityKey {
    uint32_t index = 0;
    Bytes authority_id;
    Bytes public_key;
    HybridSigningKey key;

    AuthorityKey() = default;
    AuthorityKey(const AuthorityKey&) = delete;
    AuthorityKey& operator=(const AuthorityKey&) = delete;
    AuthorityKey(AuthorityKey&&) noexcept = default;
    AuthorityKey& operator=(AuthorityKey&&) noexcept = default;
};

// authority_id = SHA3-512("NQ-AUTH-v1" || pk)
Bytes authority_id_from_public_key(const Bytes& pk);

// Loads a plaintext authority block (NAKAMOTO-Q AUTHORITY v1).
bool load_plain_authority(const std::string& text, AuthorityKey& out, std::string* error = nullptr);

// Decrypts an NQ-AUTHORITY-ENC-v1 envelope (scrypt + AES-256-GCM, AAD
// "Nakamoto-Q authority v1"). No secret is logged.
bool load_encrypted_authority(const std::string& envelope_json, const std::string& passphrase,
                              AuthorityKey& out, std::string* error = nullptr);
bool load_encrypted_authority_file(const std::string& path, const std::string& passphrase,
                                   AuthorityKey& out, std::string* error = nullptr);

// Verifies authority_id, key sizes, and a hybrid sign/verify round-trip.
bool verify_authority_key(const AuthorityKey& authority, std::string* error = nullptr);

// Signs SHA3-512("NQ-CHECKPOINT-v1" || height_be64 || block_hash).
// Height must be a multiple of kCheckpointInterval (100).
bool sign_checkpoint(const AuthorityKey& authority, uint64_t height, const Bytes& block_hash,
                     CheckpointSig& out, std::string* error = nullptr);

// Parses public/authorities_public.json (ordered indices 0..N-1).
bool parse_authorities_json(const std::string& json, AuthoritySet& out,
                            std::string* error = nullptr);

// Checkpoint JSON (same format as genesis_checkpoint.json).
bool parse_checkpoint_json(const std::string& json, SignedCheckpoint& out,
                           std::string* error = nullptr);
std::string checkpoint_to_json(const SignedCheckpoint& checkpoint);

// One signature fragment: {"signer_index": N, "signature": "hex"}.
bool parse_signature_fragment_json(const std::string& json, CheckpointSig& out,
                                   std::string* error = nullptr);
std::string signature_fragment_to_json(const CheckpointSig& sig);

// Assembles a SignedCheckpoint from fragments: rejects out-of-range or
// duplicate signers and any invalid hybrid signature, requires at least
// `authorities.quorum` valid signatures, then re-verifies the checkpoint.
bool assemble_checkpoint(const AuthoritySet& authorities, uint64_t height,
                         const Bytes& block_hash, const std::vector<CheckpointSig>& signatures,
                         SignedCheckpoint& out, std::string* error = nullptr);

}  // namespace nq
