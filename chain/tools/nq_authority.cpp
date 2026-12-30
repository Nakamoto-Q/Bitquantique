#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "authority.hpp"
#include "chainparams.hpp"
#include "keyfile.hpp"
#include "pqc/bytes.hpp"

using namespace nq;

namespace {

void usage() {
    std::cerr << "usage:\n"
              << "  nq_authority check --key <authority-N.key.enc>\n"
              << "  nq_authority sign-checkpoint --key <authority-N.key.enc> --height <h>\n"
              << "      --hash <block_hash_hex> --out <fragment.json>\n"
              << "  nq_authority assemble --authorities <authorities_public.json> --height <h>\n"
              << "      --hash <block_hash_hex> --sig <fragment.json> [--sig ...] --out <checkpoint.json>\n"
              << "  nq_authority verify --checkpoint <checkpoint.json> --authorities <authorities_public.json>\n"
              << "Passphrase (check/sign): environment variable NQ_AUTHORITY_PASSPHRASE.\n";
}

bool read_text(const std::string& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    return true;
}

void write_text(const std::string& path, const std::string& content) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("cannot write " + path);
    out << content;
    if (!out) throw std::runtime_error("write failed " + path);
}

bool parse_u64(const std::string& s, uint64_t& out) {
    if (s.empty()) return false;
    uint64_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        const uint64_t d = static_cast<uint64_t>(c - '0');
        if (v > (UINT64_MAX - d) / 10) return false;
        v = v * 10 + d;
    }
    out = v;
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        (void)keyfile::disable_core_dumps();
        if (argc < 2) {
            usage();
            return 2;
        }
        const std::string cmd = argv[1];
        std::string key_path, authorities_path, checkpoint_path, hash_hex, out_path;
        std::vector<std::string> sig_paths;
        uint64_t height = 0;
        bool has_height = false;
        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            auto need = [&](const char* name) -> std::string {
                if (i + 1 >= argc) {
                    throw std::runtime_error(std::string("missing value for ") + name);
                }
                return argv[++i];
            };
            if (a == "--key") key_path = need("--key");
            else if (a == "--authorities") authorities_path = need("--authorities");
            else if (a == "--checkpoint") checkpoint_path = need("--checkpoint");
            else if (a == "--hash") hash_hex = need("--hash");
            else if (a == "--out") out_path = need("--out");
            else if (a == "--sig") sig_paths.push_back(need("--sig"));
            else if (a == "--height") {
                if (!parse_u64(need("--height"), height)) throw std::runtime_error("bad --height");
                has_height = true;
            } else if (a == "--help" || a == "-h") {
                usage();
                return 0;
            } else {
                std::cerr << "unknown argument: " << a << "\n";
                usage();
                return 2;
            }
        }

        if (cmd == "check") {
            if (key_path.empty()) { usage(); return 2; }
            const char* env = std::getenv("NQ_AUTHORITY_PASSPHRASE");
            const std::string pass = env != nullptr ? std::string(env) : std::string();
            if (pass.empty()) {
                std::cerr << "NQ_AUTHORITY_PASSPHRASE not set\n";
                return 2;
            }
            AuthorityKey ak;
            std::string err;
            if (!load_encrypted_authority_file(key_path, pass, ak, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            if (!verify_authority_key(ak, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            std::cout << "OK authority " << ak.index << " authority_id=" << to_hex(ak.authority_id)
                      << "\n";
            return 0;
        }

        if (cmd == "sign-checkpoint") {
            if (key_path.empty() || hash_hex.empty() || out_path.empty() || !has_height) {
                usage();
                return 2;
            }
            const char* env = std::getenv("NQ_AUTHORITY_PASSPHRASE");
            const std::string pass = env != nullptr ? std::string(env) : std::string();
            if (pass.empty()) {
                std::cerr << "NQ_AUTHORITY_PASSPHRASE not set\n";
                return 2;
            }
            Bytes hash;
            try {
                hash = from_hex(hash_hex);
            } catch (const std::exception&) {
                std::cerr << "error: invalid --hash\n";
                return 2;
            }
            AuthorityKey ak;
            std::string err;
            if (!load_encrypted_authority_file(key_path, pass, ak, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            CheckpointSig sig;
            if (!sign_checkpoint(ak, height, hash, sig, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            write_text(out_path, signature_fragment_to_json(sig));
            std::cout << "signed height=" << height << " signer=" << sig.signer_index
                      << " out=" << out_path << "\n";
            return 0;
        }

        if (cmd == "assemble") {
            if (authorities_path.empty() || hash_hex.empty() || out_path.empty() || !has_height ||
                sig_paths.empty()) {
                usage();
                return 2;
            }
            std::string auth_json;
            if (!read_text(authorities_path, auth_json)) {
                std::cerr << "error: cannot read authorities file\n";
                return 1;
            }
            AuthoritySet auth;
            std::string err;
            if (!parse_authorities_json(auth_json, auth, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            Bytes hash;
            try {
                hash = from_hex(hash_hex);
            } catch (const std::exception&) {
                std::cerr << "error: invalid --hash\n";
                return 2;
            }
            std::vector<CheckpointSig> sigs;
            for (const auto& path : sig_paths) {
                std::string frag_json;
                if (!read_text(path, frag_json)) {
                    std::cerr << "error: cannot read signature fragment " << path << "\n";
                    return 1;
                }
                CheckpointSig s;
                if (!parse_signature_fragment_json(frag_json, s, &err)) {
                    std::cerr << "error: " << path << ": " << err << "\n";
                    return 1;
                }
                sigs.push_back(std::move(s));
            }
            SignedCheckpoint cp;
            if (!assemble_checkpoint(auth, height, hash, sigs, cp, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            write_text(out_path, checkpoint_to_json(cp));
            std::cout << "checkpoint height=" << cp.height << " signatures=" << cp.signatures.size()
                      << " out=" << out_path << "\n";
            return 0;
        }

        if (cmd == "verify") {
            if (checkpoint_path.empty() || authorities_path.empty()) {
                usage();
                return 2;
            }
            std::string auth_json, cp_json;
            if (!read_text(authorities_path, auth_json) || !read_text(checkpoint_path, cp_json)) {
                std::cerr << "error: cannot read files\n";
                return 1;
            }
            AuthoritySet auth;
            SignedCheckpoint cp;
            std::string err;
            if (!parse_authorities_json(auth_json, auth, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            if (!parse_checkpoint_json(cp_json, cp, &err)) {
                std::cerr << "error: " << err << "\n";
                return 1;
            }
            if (!verify_checkpoint(auth, cp)) {
                std::cerr << "error: checkpoint signature verification failed\n";
                return 1;
            }
            std::cout << "OK checkpoint height=" << cp.height
                      << " signatures=" << cp.signatures.size() << "\n";
            return 0;
        }

        usage();
        return 2;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
}
