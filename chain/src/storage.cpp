#include "storage.hpp"

#include <cstdio>
#include <fstream>
#include <utility>
#include <vector>

#include "keyfile.hpp"
#include "p2p.hpp"
#include "pqc/bytes.hpp"
#include "primitives.hpp"

namespace nq {
namespace {

void set_error(std::string* error, const std::string& msg) {
    if (error != nullptr) *error = msg;
}

constexpr uint32_t kStateVersion = 1;

}  // namespace

bool save_state(const std::string& path, const ChainState& chain, const Mempool& mempool,
                std::string* error) {
    const auto& active = chain.active_chain();
    if (active.empty() || active[0].size() != 64) {
        set_error(error, "invalid chain state");
        return false;
    }
    Bytes buf;
    buf.push_back('B');
    buf.push_back('Q');
    buf.push_back('T');
    buf.push_back('S');
    put_u32_le(buf, kStateVersion);
    buf.insert(buf.end(), active[0].begin(), active[0].end());

    if (active.size() - 1 > 0xffffffffULL) {
        set_error(error, "chain too long");
        return false;
    }
    put_u32_le(buf, static_cast<uint32_t>(active.size() - 1));
    for (size_t h = 1; h < active.size(); ++h) {
        const BlockIndexEntry* e = chain.get_block(active[h]);
        if (e == nullptr) {
            set_error(error, "missing active block");
            return false;
        }
        const Bytes raw = serialize_block(e->block);
        put_u32_le(buf, static_cast<uint32_t>(raw.size()));
        buf.insert(buf.end(), raw.begin(), raw.end());
    }

    const auto& cps = chain.checkpoints();
    if (cps.size() > 0xffffffffULL) {
        set_error(error, "too many checkpoints");
        return false;
    }
    put_u32_le(buf, static_cast<uint32_t>(cps.size()));
    for (const auto& [height, cp] : cps) {
        (void)height;
        const Bytes raw = encode_checkpoint(cp);
        put_u32_le(buf, static_cast<uint32_t>(raw.size()));
        buf.insert(buf.end(), raw.begin(), raw.end());
    }

    const auto& entries = mempool.entries();
    if (entries.size() > 0xffffffffULL) {
        set_error(error, "mempool too large");
        return false;
    }
    put_u32_le(buf, static_cast<uint32_t>(entries.size()));
    for (const auto& [id, e] : entries) {
        (void)id;
        const Bytes raw = serialize_tx_full(e.tx);
        put_u32_le(buf, static_cast<uint32_t>(raw.size()));
        buf.insert(buf.end(), raw.begin(), raw.end());
    }

    const std::string tmp = path + ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) {
            set_error(error, "cannot write state file");
            return false;
        }
        f.write(reinterpret_cast<const char*>(buf.data()),
                static_cast<std::streamsize>(buf.size()));
        if (!f) {
            set_error(error, "state write failed");
            return false;
        }
    }
    if (std::rename(tmp.c_str(), path.c_str()) != 0) {
        std::remove(tmp.c_str());
        set_error(error, "state rename failed");
        return false;
    }
    return true;
}

bool load_state(const std::string& path, const GenesisBlock& genesis,
                const AuthoritySet& authorities, const SignedCheckpoint& genesis_cp,
                ChainState& chain, Mempool& mempool, const ChainStateParams& params,
                std::string* error) {
    std::string raw_str;
    if (!keyfile::read_file(path, raw_str)) {
        set_error(error, "cannot read state file");
        return false;
    }
    const Bytes data(raw_str.begin(), raw_str.end());
    ByteReader r(data);
    Bytes magic;
    if (!r.fixed(4, magic) || magic != Bytes{'B', 'Q', 'T', 'S'}) {
        set_error(error, "bad state magic");
        return false;
    }
    uint32_t version = 0;
    if (!r.u32_le(version) || version != kStateVersion) {
        set_error(error, "unsupported state version");
        return false;
    }
    Bytes ghash;
    if (!r.fixed(64, ghash)) {
        set_error(error, "truncated state header");
        return false;
    }
    if (ghash != genesis.hash) {
        set_error(error, "state genesis mismatch");
        return false;
    }

    ChainState cs;
    if (!ChainState::init(genesis, authorities, genesis_cp, cs, error, params)) return false;

    uint32_t nblocks = 0;
    if (!r.u32_le(nblocks) || nblocks > 10000000u) {
        set_error(error, "bad block count");
        return false;
    }
    for (uint32_t i = 0; i < nblocks; ++i) {
        uint32_t len = 0;
        if (!r.u32_le(len) || len > kBlockWeightLimit || len > r.left()) {
            set_error(error, "bad block entry");
            return false;
        }
        Bytes raw;
        if (!r.fixed(len, raw)) {
            set_error(error, "truncated block entry");
            return false;
        }
        Block b;
        std::string berr;
        if (!deserialize_block(raw, b, &berr)) {
            set_error(error, "bad block in state: " + berr);
            return false;
        }
        if (!cs.accept_block(b, &berr)) {
            set_error(error, "state replay failed: " + berr);
            return false;
        }
    }

    uint32_t ncp = 0;
    if (!r.u32_le(ncp) || ncp > 1000000u) {
        set_error(error, "bad checkpoint count");
        return false;
    }
    for (uint32_t i = 0; i < ncp; ++i) {
        uint32_t len = 0;
        if (!r.u32_le(len) || len > 4u * 1024u * 1024u || len > r.left()) {
            set_error(error, "bad checkpoint entry");
            return false;
        }
        Bytes raw;
        if (!r.fixed(len, raw)) {
            set_error(error, "truncated checkpoint entry");
            return false;
        }
        SignedCheckpoint cp;
        std::string cerr;
        if (!decode_checkpoint(raw, cp, &cerr)) {
            set_error(error, "bad checkpoint in state: " + cerr);
            return false;
        }
        if (cp.height == kGenesisHeight && cp.block_hash == genesis.hash) continue;
        if (!cs.add_checkpoint(cp, &cerr)) {
            set_error(error, "checkpoint replay failed: " + cerr);
            return false;
        }
    }

    uint32_t ntx = 0;
    if (!r.u32_le(ntx) || ntx > 1000000u) {
        set_error(error, "bad mempool count");
        return false;
    }
    std::vector<Transaction> pending;
    pending.reserve(ntx);
    for (uint32_t i = 0; i < ntx; ++i) {
        uint32_t len = 0;
        if (!r.u32_le(len) || len > kBlockWeightLimit || len > r.left()) {
            set_error(error, "bad mempool entry");
            return false;
        }
        Bytes raw;
        if (!r.fixed(len, raw)) {
            set_error(error, "truncated mempool entry");
            return false;
        }
        Transaction tx;
        std::string terr;
        if (!deserialize_tx_full(raw, tx, &terr)) {
            set_error(error, "bad tx in state: " + terr);
            return false;
        }
        pending.push_back(std::move(tx));
    }
    if (!r.done()) {
        set_error(error, "trailing bytes in state");
        return false;
    }

    // Mempool entries may depend on each other: add in dependency order.
    bool progress = true;
    while (!pending.empty() && progress) {
        progress = false;
        for (size_t i = 0; i < pending.size();) {
            std::string terr;
            if (mempool.add(pending[i], cs.utxo(), cs.height(), &terr)) {
                pending.erase(pending.begin() + static_cast<std::ptrdiff_t>(i));
                progress = true;
            } else {
                ++i;
            }
        }
    }
    // Invalid or stale mempool entries are policy state, not consensus state:
    // skip them instead of failing the whole chain load (e.g. after a reorg).
    pending.clear();

    chain = std::move(cs);
    return true;
}

}  // namespace nq
