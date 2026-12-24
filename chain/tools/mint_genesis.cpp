#include <sys/stat.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "chainparams.hpp"
#include "genesis.hpp"
#include "monetary.hpp"
#include "pqc/address.hpp"
#include "pqc/bytes.hpp"
#include "pqc/sig.hpp"

using namespace nq;
namespace fs = std::filesystem;

namespace {

void write_secret_file(const fs::path& path, const std::string& content) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("cannot write " + path.string());
    out << content;
    out.close();
    if (chmod(path.c_str(), 0600) != 0) throw std::runtime_error("chmod 600 failed");
}

}  // namespace

int main(int argc, char** argv) {
    try {
        umask(0077);
        const fs::path root = (argc > 1) ? fs::path(argv[1]) : fs::current_path();
        const fs::path wallets = root / "wallets";

        if (fs::exists(wallets) && !fs::is_empty(wallets)) {
            std::cerr << "refusing to overwrite existing wallets in " << wallets << "\n";
            return 1;
        }
        fs::create_directories(wallets);
        if (chmod(wallets.c_str(), 0700) != 0) throw std::runtime_error("chmod 700 failed");

        std::vector<PremineOutput> premine;
        premine.reserve(kPremineAllocations);

        for (size_t i = 0; i < kPremineAllocations; ++i) {
            HybridSigningKey key = hybrid_keygen();
            Bytes address = address_from_public_key(key.pk);
            premine.push_back(PremineOutput{address, kPreminePerAllocation});

            std::string content;
            content += "NAKAMOTO-Q WALLET v1\n";
            content += "index=" + std::to_string(i + 1) + "\n";
            content += "address=" + to_hex(address) + "\n";
            content += "public_key=" + to_hex(key.pk) + "\n";
            content += "ml_dsa_sk=" + to_hex(key.ml_sk) + "\n";
            content += "slh_dsa_sk=" + to_hex(key.slh_sk) + "\n";
            write_secret_file(wallets / ("wallet-" + std::to_string(i + 1) + ".key"), content);
        }

        GenesisBlock genesis = build_genesis(kGenesisName, premine);
        if (!verify_genesis(genesis)) throw std::runtime_error("genesis self-check failed");

        std::string json;
        json += "{\n";
        json += "  \"chain\": \"" + std::string(kChainName) + "\",\n";
        json += "  \"genesis_name\": \"" + genesis.name + "\",\n";
        json += "  \"genesis_hash\": \"" + to_hex(genesis.hash) + "\",\n";
        json += "  \"total_amount\": " + std::to_string(genesis.total_amount) + ",\n";
        json += "  \"outputs\": [\n";
        for (size_t i = 0; i < genesis.premine.size(); ++i) {
            json += "    { \"wallet\": " + std::to_string(i + 1) +
                    ", \"address\": \"" + to_hex(genesis.premine[i].address) +
                    "\", \"amount\": " + std::to_string(genesis.premine[i].amount) + " }";
            json += (i + 1 < genesis.premine.size()) ? ",\n" : "\n";
        }
        json += "  ]\n";
        json += "}\n";

        std::ofstream alloc(root / "genesis_allocation.json", std::ios::binary | std::ios::trunc);
        alloc << json;
        alloc.close();

        std::cout << "Genesis: " << genesis.name << " (" << kChainName << ")\n";
        std::cout << "Genesis hash: " << to_hex(genesis.hash) << "\n";
        std::cout << "Total minted at genesis: " << genesis.total_amount << " base units ("
                  << (genesis.total_amount / kCoin) << " " << kCurrencyTicker << ")\n";
        for (size_t i = 0; i < genesis.premine.size(); ++i) {
            std::cout << "wallet-" << (i + 1) << "  " << (genesis.premine[i].amount / kCoin)
                      << " " << kCurrencyTicker << "  " << to_hex(genesis.premine[i].address) << "\n";
        }
        std::cout << "Private keys: " << (wallets / "wallet-N.key").string()
                  << " (chmod 600, local only)\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
}
