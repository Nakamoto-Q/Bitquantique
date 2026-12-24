#include <sys/stat.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "chainparams.hpp"
#include "finality.hpp"
#include "pqc/bytes.hpp"
#include "pqc/hash.hpp"
#include "pqc/sig.hpp"

using namespace nq;
namespace fs = std::filesystem;

namespace {

constexpr size_t kAuthorityCount = kCheckpointCommitteeSize;  // 7
constexpr size_t kAuthorityQuorum = kCheckpointQuorum;        // 5

void write_file(const fs::path& path, const std::string& content, mode_t mode) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("cannot write " + path.string());
    out << content;
    out.close();
    if (chmod(path.c_str(), mode) != 0) throw std::runtime_error("chmod failed");
}

}  // namespace

int main(int argc, char** argv) {
    try {
        umask(0077);
        if (argc < 3) {
            std::cerr << "usage: nq_gen_authorities <Exode_SN2_root> <genesis_hash_hex>\n";
            return 2;
        }
        const fs::path root = argv[1];
        const Bytes genesis_hash = from_hex(argv[2]);
        if (genesis_hash.size() != 64) throw std::invalid_argument("genesis hash must be 64 bytes");

        const fs::path auth_dir = root / "authorities";
        if (fs::exists(auth_dir) && !fs::is_empty(auth_dir)) {
            std::cerr << "refusing to overwrite existing authorities in " << auth_dir << "\n";
            return 1;
        }
        fs::create_directories(auth_dir);
        if (chmod(auth_dir.c_str(), 0700) != 0) throw std::runtime_error("chmod 700 failed");

        AuthoritySet auth;
        auth.quorum = kAuthorityQuorum;
        std::vector<HybridSigningKey> keys;
        keys.reserve(kAuthorityCount);

        for (size_t i = 0; i < kAuthorityCount; ++i) {
            keys.push_back(hybrid_keygen());
            auth.public_keys.push_back(keys.back().pk);

            // Preimage of the authority id: SHA3-512("NQ-AUTH-v1" || pk).
            static const char kDomain[] = "NQ-AUTH-v1";
            Bytes idin(kDomain, kDomain + sizeof(kDomain) - 1);
            idin.insert(idin.end(), keys.back().pk.begin(), keys.back().pk.end());
            const Bytes auth_id = sha3_512(idin);

            std::string content;
            content += "NAKAMOTO-Q AUTHORITY v1\n";
            content += "index=" + std::to_string(i) + "\n";
            content += "authority_id=" + to_hex(auth_id) + "\n";
            content += "public_key=" + to_hex(keys.back().pk) + "\n";
            content += "ml_dsa_sk=" + to_hex(keys.back().ml_sk) + "\n";
            content += "slh_dsa_sk=" + to_hex(keys.back().slh_sk) + "\n";
            write_file(auth_dir / ("plain-" + std::to_string(i) + ".tmp"), content, 0600);
        }

        // Genesis anchor: checkpoint at height 0 ("Exode") signed by 5 of 7 authorities.
        const Bytes msg = checkpoint_message(kGenesisHeight, genesis_hash);
        SignedCheckpoint cp;
        cp.height = kGenesisHeight;
        cp.block_hash = genesis_hash;
        for (uint32_t i = 0; i < kAuthorityQuorum; ++i) {
            cp.signatures.push_back(CheckpointSig{i, hybrid_sign(keys[i], msg)});
        }
        if (!verify_checkpoint(auth, cp)) throw std::runtime_error("genesis checkpoint self-check failed");

        std::string json;
        json += "{\n";
        json += "  \"chain\": \"" + std::string(kChainName) + "\",\n";
        json += "  \"genesis_name\": \"" + std::string(kGenesisName) + "\",\n";
        json += "  \"height\": " + std::to_string(cp.height) + ",\n";
        json += "  \"block_hash\": \"" + to_hex(cp.block_hash) + "\",\n";
        json += "  \"authority_count\": " + std::to_string(auth.public_keys.size()) + ",\n";
        json += "  \"quorum\": " + std::to_string(auth.quorum) + ",\n";
        json += "  \"signatures\": [\n";
        for (size_t i = 0; i < cp.signatures.size(); ++i) {
            json += "    { \"signer_index\": " + std::to_string(cp.signatures[i].signer_index) +
                    ", \"signature\": \"" + to_hex(cp.signatures[i].signature) + "\" }";
            json += (i + 1 < cp.signatures.size()) ? ",\n" : "\n";
        }
        json += "  ]\n";
        json += "}\n";
        write_file(root / "genesis_checkpoint.json", json, 0644);

        std::cout << "Authorities generated: " << kAuthorityCount << " (quorum " << kAuthorityQuorum
                  << ")\n";
        std::cout << "Genesis checkpoint (height 0, " << kGenesisName
                  << ") signed by " << cp.signatures.size() << " authorities\n";
        std::cout << "Public checkpoint: " << (root / "genesis_checkpoint.json").string() << "\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
}
