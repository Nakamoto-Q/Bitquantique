#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>

#include <cerrno>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/evp.h>

#include "address_codec.hpp"
#include "authority.hpp"
#include "block.hpp"
#include "chainparams.hpp"
#include "chainstate.hpp"
#include "finality.hpp"
#include "genesis.hpp"
#include "keyfile.hpp"
#include "merkle.hpp"
#include "mempool.hpp"
#include "monetary.hpp"
#include "p2p.hpp"
#include "pow.hpp"
#include "primitives.hpp"
#include "storage.hpp"
#include "transport.hpp"
#include "tx.hpp"
#include "utxo.hpp"
#include "verified_cache.hpp"
#include "wallet.hpp"
#include "pqc/address.hpp"
#include "pqc/bytes.hpp"
#include "pqc/hash.hpp"
#include "pqc/kem.hpp"
#include "pqc/sig.hpp"

using namespace nq;

namespace {

int g_pass = 0;
int g_fail = 0;

#define CHECK(cond)                                                                  \
    do {                                                                             \
        if (cond) {                                                                  \
            ++g_pass;                                                                \
        } else {                                                                     \
            ++g_fail;                                                                \
            std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << "  " #cond "\n"; \
        }                                                                            \
    } while (0)

void test_hashes() {
    CHECK(to_hex(sha3_512(Bytes{})) ==
          "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
          "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26");
    CHECK(to_hex(sha3_512(from_hex("616263"))) ==
          "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
          "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0");
    CHECK(to_hex(shake256(Bytes{}, 32)) ==
          "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
    CHECK(sha3_512(Bytes{1, 2, 3}).size() == 64);
}

void test_signatures() {
    HybridSigningKey key = hybrid_keygen();
    CHECK(key.pk.size() == kHybridPublicKeySize);
    CHECK(key.pk.size() == 2656);
    CHECK(key.ml_sk.size() > 0);
    CHECK(key.slh_sk.size() > 0);

    Bytes msg = from_hex("4e616b616d6f746f2d51");
    Bytes sig = hybrid_sign(key, msg);
    CHECK(sig.size() == kHybridSignatureSize);
    CHECK(sig.size() == 34419);
    CHECK(hybrid_verify(key.pk, msg, sig));

    // Wrong message.
    Bytes bad_msg = msg;
    bad_msg[0] ^= 0x01;
    CHECK(!hybrid_verify(key.pk, bad_msg, sig));

    // Tampered lattice component.
    Bytes bad1 = sig;
    bad1[0] ^= 0x01;
    CHECK(!hybrid_verify(key.pk, msg, bad1));

    // Tampered hash-based component.
    Bytes bad2 = sig;
    bad2[kMlDsaSignatureSize] ^= 0x01;
    CHECK(!hybrid_verify(key.pk, msg, bad2));

    // Both components must be present.
    CHECK(!hybrid_verify(key.pk, msg, Bytes(sig.begin(), sig.begin() + kMlDsaSignatureSize)));
    CHECK(!hybrid_verify(key.pk, msg, Bytes(sig.begin() + kMlDsaSignatureSize, sig.end())));
    CHECK(!hybrid_verify(Bytes(key.pk.begin(), key.pk.begin() + kMlDsaPublicKeySize), msg, sig));

    // Another key must not verify.
    HybridSigningKey other = hybrid_keygen();
    CHECK(!hybrid_verify(other.pk, msg, sig));
    Bytes bad_pk = key.pk;
    bad_pk[0] ^= 0x01;
    CHECK(!hybrid_verify(bad_pk, msg, sig));
}

void test_kem() {
    std::cout << "KEM sizes: pk=" << hybrid_kem_public_key_size()
              << " sk=" << hybrid_kem_secret_key_size()
              << " ct=" << hybrid_kem_ciphertext_size() << "\n";

    HybridKemKeyPair kp = hybrid_kem_keygen();
    CHECK(kp.pk.size() == hybrid_kem_public_key_size());
    CHECK(kp.sk.size() == hybrid_kem_secret_key_size());

    HybridKemEncap enc = hybrid_kem_encaps(kp.pk);
    CHECK(enc.ct.size() == hybrid_kem_ciphertext_size());
    CHECK(enc.ss.size() == kHybridKemSharedSecretSize);

    Bytes ss;
    CHECK(hybrid_kem_decaps(kp.sk, enc.ct, ss));
    CHECK(ss == enc.ss);

    // Tampered ciphertext must fail or derive a different secret.
    Bytes bad_ct = enc.ct;
    bad_ct[bad_ct.size() - 1] ^= 0x01;
    Bytes ss_bad;
    bool ok = hybrid_kem_decaps(kp.sk, bad_ct, ss_bad);
    CHECK(!ok || ss_bad != enc.ss);

    // Wrong key must not reproduce the secret.
    HybridKemKeyPair other = hybrid_kem_keygen();
    Bytes ss_wrong;
    bool ok_wrong = hybrid_kem_decaps(other.sk, enc.ct, ss_wrong);
    CHECK(!ok_wrong || ss_wrong != enc.ss);
}

void test_address() {
    HybridSigningKey key = hybrid_keygen();
    Bytes addr = address_from_public_key(key.pk);
    CHECK(addr.size() == kAddressSize);
    CHECK(is_valid_address(addr));
    CHECK(address_from_public_key(key.pk) == addr);

    HybridSigningKey other = hybrid_keygen();
    CHECK(address_from_public_key(other.pk) != addr);
}

void test_chainparams() {
    CHECK(std::string(kChainName) == "Bitquantique");
    CHECK(std::string(kCurrencyTicker) == "BQT");
    CHECK(std::string(kGenesisName) == "Exode");
    CHECK(kGenesisHeight == 0);
    CHECK(premine_at(kGenesisHeight) == kPremine);
    CHECK(kGenesisPremine == 1000000LL * kCoin);
    CHECK(kPremineAllocations == 4);
    CHECK(kPreminePerAllocation == 250000LL * kCoin);
    CHECK(kMaxReorgDepth == 6);
    CHECK(kCheckpointQuorum * 2 > kCheckpointCommitteeSize);  // strict majority
}

void test_genesis() {
    std::vector<PremineOutput> outs;
    for (int i = 1; i <= 4; ++i) {
        Bytes label = {'W', static_cast<uint8_t>('0' + i)};
        outs.push_back(PremineOutput{sha3_512(label), kPreminePerAllocation});
    }
    GenesisBlock g = build_genesis("Exode", outs);
    CHECK(g.name == "Exode");
    CHECK(g.premine.size() == 4);
    CHECK(g.total_amount == kPremine);
    CHECK(g.hash.size() == 64);
    CHECK(verify_genesis(g));

    // Tampering must be detected.
    GenesisBlock tampered = g;
    tampered.premine[0].amount += 1;
    CHECK(!verify_genesis(tampered));

    GenesisBlock bad_name = g;
    bad_name.name = "NotExode";
    CHECK(!verify_genesis(bad_name));

    // Uneven split with a recomputed hash is still refused by verify_genesis.
    GenesisBlock uneven = g;
    uneven.premine[0].amount = 400000LL * kCoin;
    uneven.premine[1].amount = 100000LL * kCoin;
    uneven.hash = sha3_512(Bytes{'x'});
    CHECK(!verify_genesis(uneven));

    bool threw = false;
    try {
        (void)build_genesis("Genesis", outs);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CHECK(threw);

    std::vector<PremineOutput> wrong_split = outs;
    wrong_split[0].amount = 300000LL * kCoin;
    threw = false;
    try {
        (void)build_genesis("Exode", wrong_split);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CHECK(threw);

    // Real Exode block + premine UTXO state.
    GenesisState st = make_genesis_state(g);
    CHECK(st.block_id == g.hash);
    CHECK(st.block.header.height == 0);
    CHECK(st.block.header.prev_hash == Bytes(64, 0));
    CHECK(st.block.header.timestamp == kGenesisTimestamp);
    CHECK(st.block.header.bits == kPowLimitBits);
    CHECK(st.block.txs.size() == 1);
    CHECK(st.block.txs[0].is_coinbase());
    CHECK(st.block.txs[0].outputs.size() == 4);
    CHECK(st.block.header.merkle_root == compute_merkle_root(st.block.txs));
    CHECK(st.utxo.size() == 4);
    __int128 total = 0;
    for (const auto& entry : st.utxo.entries()) {
        CHECK(entry.second.coinbase);
        CHECK(entry.second.height == 0);
        CHECK(entry.second.value == kPreminePerAllocation);
        total += entry.second.value;
    }
    CHECK(total == kPremine);
}

void test_finality() {
    AuthoritySet auth;
    std::vector<HybridSigningKey> keys;
    for (int i = 0; i < 7; ++i) {
        keys.push_back(hybrid_keygen());
        auth.public_keys.push_back(keys.back().pk);
    }
    auth.quorum = 5;

    const Bytes block_hash = sha3_512(Bytes{'b', '1', '0', '0'});
    const Bytes msg = checkpoint_message(100, block_hash);

    SignedCheckpoint cp;
    cp.height = 100;
    cp.block_hash = block_hash;
    for (uint32_t i = 0; i < 5; ++i) {
        cp.signatures.push_back(CheckpointSig{i, hybrid_sign(keys[i], msg)});
    }
    CHECK(verify_checkpoint(auth, cp));

    // One tampered signature: only 4 valid, below quorum.
    SignedCheckpoint bad = cp;
    bad.signatures[0].signature[0] ^= 0x01;
    CHECK(!verify_checkpoint(auth, bad));

    // Only 4 signers present.
    SignedCheckpoint four = cp;
    four.signatures.resize(4);
    CHECK(!verify_checkpoint(auth, four));

    // Duplicate signer index is rejected (no double counting).
    SignedCheckpoint dup = cp;
    dup.signatures[4].signer_index = 0;
    CHECK(!verify_checkpoint(auth, dup));

    // Wrong block hash invalidates the signatures.
    SignedCheckpoint wrong = cp;
    wrong.block_hash[0] ^= 0x01;
    CHECK(!verify_checkpoint(auth, wrong));

    // 51%-style deep reorg: only kMaxReorgDepth (6) blocks are tolerated.
    CHECK(reorg_allowed(106, 100));
    CHECK(!reorg_allowed(107, 100));
    CHECK(reorg_allowed(100, 100));
    CHECK(reorg_allowed(100, 101));

    // Checkpoint finality is monotonic.
    CHECK(checkpoint_transition_allowed(nullptr, cp));
    CHECK(checkpoint_transition_allowed(&cp, cp));
    SignedCheckpoint conflict = cp;
    conflict.block_hash[0] ^= 0x01;
    CHECK(!checkpoint_transition_allowed(&cp, conflict));
    SignedCheckpoint lower = cp;
    lower.height = 99;
    CHECK(!checkpoint_transition_allowed(&cp, lower));
    SignedCheckpoint higher = cp;
    higher.height = 200;
    CHECK(checkpoint_transition_allowed(&cp, higher));
}

Transaction make_coinbase(int64_t value, const Bytes& address,
                          uint32_t sequence = 0xffffffffu) {
    Transaction cb;
    TxIn in;
    in.prev_txid.assign(kTxidSize, 0);
    in.prev_vout = kCoinbaseVout;
    in.sequence = sequence;
    cb.inputs.push_back(in);
    TxOut o;
    o.value = value;
    o.address = address;
    cb.outputs.push_back(o);
    return cb;
}

bool mine_block(Block& b) {
    b.header.bits = kPowLimitBits;
    for (uint64_t nonce = 0; nonce < 1000000; ++nonce) {
        b.header.nonce = nonce;
        if (check_pow(b.header)) return true;
    }
    return false;
}

Block make_block(uint64_t height, const Bytes& prev_hash, std::vector<Transaction> txs) {
    Block b;
    b.header.version = 1;
    b.header.height = height;
    b.header.prev_hash = prev_hash;
    b.header.timestamp = 1700000000ULL + height;
    b.header.bits = kPowLimitBits;
    b.header.nonce = 0;
    b.txs = std::move(txs);
    if (!b.txs.empty() && b.txs[0].is_coinbase()) {
        b.txs[0].inputs[0].sequence = static_cast<uint32_t>(height);
    }
    b.header.merkle_root = compute_merkle_root(b.txs);
    if (!mine_block(b)) throw std::runtime_error("test block mining failed");
    return b;
}

void test_tx_and_merkle() {
    HybridSigningKey key = hybrid_keygen();
    const Bytes addr = address_from_public_key(key.pk);
    const Bytes dest = sha3_512(Bytes{'d', 'e', 's', 't'});

    Transaction tx;
    TxIn in;
    in.prev_txid = sha3_512(Bytes{'p', 'r', 'e', 'v'});
    in.prev_vout = 0;
    in.sequence = 0xffffffffu;
    tx.inputs.push_back(in);
    TxOut out;
    out.value = 1000;
    out.address = dest;
    tx.outputs.push_back(out);

    // Missing witness -> invalid structure.
    CHECK(!validate_tx_structure(tx));

    tx.inputs[0].public_key = key.pk;
    tx.inputs[0].signature = sign_input(key, tx, 0);
    CHECK(validate_tx_structure(tx));
    CHECK(verify_input(tx, 0, addr));
    CHECK(!verify_input(tx, 0, dest));  // wrong prevout address
    CHECK(!verify_input(tx, 1, addr));  // out of range

    // Tampered signature.
    Transaction bad_sig = tx;
    bad_sig.inputs[0].signature[0] ^= 0x01;
    CHECK(!verify_input(bad_sig, 0, addr));

    // Changing an output invalidates the signature (txid commits to outputs).
    Transaction bad_out = tx;
    bad_out.outputs[0].value = 999;
    CHECK(!verify_input(bad_out, 0, addr));

    // Sigma: witness is excluded from txid but included in wtxid.
    const Bytes id = txid(tx);
    const Bytes wid = wtxid(tx);
    Transaction other_witness = tx;
    other_witness.inputs[0].signature[5] ^= 0x01;
    CHECK(txid(other_witness) == id);
    CHECK(wtxid(other_witness) != wid);
    CHECK(serialize_tx_body(other_witness) == serialize_tx_body(tx));
    CHECK(txid(tx) == txid(tx));

    // Coinbase shape.
    Transaction cb = make_coinbase(100, dest);
    CHECK(cb.is_coinbase());
    CHECK(validate_tx_structure(cb));
    Transaction bad_cb = cb;
    bad_cb.inputs[0].signature = Bytes{1};
    CHECK(!validate_tx_structure(bad_cb));

    // Bad version / empty outputs / bad witness size.
    Transaction bad = tx;
    bad.version = 2;
    CHECK(!validate_tx_structure(bad));
    bad = tx;
    bad.outputs.clear();
    CHECK(!validate_tx_structure(bad));
    bad = tx;
    bad.inputs[0].public_key.pop_back();
    CHECK(!validate_tx_structure(bad));

    // Merkle tree.
    Bytes a = sha3_512(Bytes{'a'});
    Bytes b = sha3_512(Bytes{'b'});
    Bytes c = sha3_512(Bytes{'c'});
    CHECK(merkle_root({a}) == merkle_leaf(a));
    CHECK(merkle_root({a, b}) == merkle_node(merkle_leaf(a), merkle_leaf(b)));
    CHECK(merkle_root({a, b, c}) ==
          merkle_node(merkle_node(merkle_leaf(a), merkle_leaf(b)),
                      merkle_node(merkle_leaf(c), merkle_leaf(c))));
    CHECK(merkle_root({a, b}) != merkle_root({b, a}));
    bool threw = false;
    try {
        (void)merkle_root({});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CHECK(threw);

    // Compact target sanity.
    Bytes target;
    CHECK(bits_to_target(0x1d00ffffu, target));
    CHECK(target.size() == 32);
    CHECK(target[0] == 0x00 && target[1] == 0x00 && target[2] == 0x00 && target[3] == 0x00);
    CHECK(target[4] == 0xff && target[5] == 0xff);
    CHECK(target[6] == 0x00 && target[31] == 0x00);
    CHECK(!bits_to_target(0x01800000u, target));  // negative flag
    Bytes zero_hash(64, 0);
    CHECK(hash_meets_bits(zero_hash, 0x1d00ffffu));
    Bytes high_hash(64, 0xff);
    CHECK(!hash_meets_bits(high_hash, 0x1d00ffffu));
    Bytes mid_hash(64, 0);
    mid_hash[4] = 0xff;
    mid_hash[5] = 0xff;
    CHECK(hash_meets_bits(mid_hash, 0x1d00ffffu));  // equal to target
    mid_hash[5] = 0xfe;
    CHECK(hash_meets_bits(mid_hash, 0x1d00ffffu));
    mid_hash[5] = 0xff;
    mid_hash[6] = 0x01;
    CHECK(!hash_meets_bits(mid_hash, 0x1d00ffffu));
    CHECK(!hash_meets_bits(Bytes(31, 0), 0x1d00ffffu));  // wrong hash size
    CHECK(hash_meets_bits(Bytes(32, 0), 0x1d00ffffu));   // 32-byte PoW digest accepted

    // RandomX PoW + compact target round-trip + pow limit.
    BlockHeader h;
    h.version = 1;
    h.height = 500;
    h.prev_hash = sha3_512(Bytes{'p'});
    h.merkle_root = sha3_512(Bytes{'m'});
    h.timestamp = 1800000000ULL;
    h.bits = kPowLimitBits;
    h.nonce = 0;
    const Bytes ph1 = pow_hash(h);
    CHECK(ph1.size() == 32);
    CHECK(pow_hash(h) == ph1);  // deterministic
    h.nonce = 1;
    CHECK(pow_hash(h) != ph1);
    CHECK(pow_target_valid(kPowLimitBits));
    CHECK(pow_target_valid(0x1d00ffffu));
    CHECK(!pow_target_valid(0u));
    CHECK(!pow_target_valid(0x2100ffffu));
    Bytes t32;
    CHECK(bits_to_target(kPowLimitBits, t32));
    CHECK(compact_from_target(t32) == kPowLimitBits);
    CHECK(pow_target_valid(compact_from_target(t32)));

    // Retargeting: half time -> smaller target, double time -> larger, clamped to pow limit.
    const uint64_t timespan = static_cast<uint64_t>(kTargetSpacingSeconds) * kDifficultyAdjustmentInterval;
    Bytes t_prev, t_half, t_double;
    CHECK(bits_to_target(0x203fffffu, t_prev));
    uint32_t half_bits = calculate_next_bits(0x203fffffu, 0, timespan / 2);
    CHECK(bits_to_target(half_bits, t_half));
    CHECK(t_half < t_prev);  // lexicographic on big-endian bytes
    uint32_t double_bits = calculate_next_bits(0x203fffffu, 0, timespan * 2);
    CHECK(bits_to_target(double_bits, t_double));
    CHECK(t_double > t_prev);
    CHECK(calculate_next_bits(0x203fffffu, 0, timespan) == 0x203fffffu);
    CHECK(calculate_next_bits(0x203fffffu, 0, timespan * 100) == kPowLimitBits);

    // A mined test block validates, and hash_meets_bits agrees with check_pow.
    Block mined = make_block(1, sha3_512(Bytes{'p'}), {make_coinbase(1000, sha3_512(Bytes{'a'}))});
    CHECK(check_pow(mined.header));
    CHECK(hash_meets_bits(pow_hash(mined.header), mined.header.bits));
}

void test_block_and_utxo() {
    HybridSigningKey key = hybrid_keygen();
    const Bytes addr = address_from_public_key(key.pk);
    const Bytes dest = sha3_512(Bytes{'d', 'e', 's', 't'});
    const Bytes genesis_hash = sha3_512(Bytes{'g', 'e', 'n'});

    // Block 1: coinbase 50 BQT to addr.
    Block b1 = make_block(1, genesis_hash, {make_coinbase(50 * kCoin, addr)});
    CHECK(validate_block_structure(b1, 1, genesis_hash));
    {
        std::string err;
        Block bad = b1;
        bad.header.merkle_root[0] ^= 0x01;
        CHECK(!validate_block_structure(bad, 1, genesis_hash, &err));
        bad = b1;
        bad.header.height = 2;
        CHECK(!validate_block_structure(bad, 1, genesis_hash));  // height mismatch
        bad = b1;
        bad.txs[0].inputs[0].sequence = 2;  // wrong height commitment
        CHECK(!validate_block_structure(bad, 1, genesis_hash, &err));
        CHECK(err.find("coinbase height commitment") != std::string::npos);
    }

    UtxoSet utxo;
    {
        std::string err;
        CHECK(connect_block(b1, utxo, &err));
        CHECK(utxo.size() == 1);
    }
    const Bytes cb_id = txid(b1.txs[0]);
    const OutPoint cb_point{cb_id, 0};
    const Utxo* cb = utxo.get(cb_point);
    CHECK(cb != nullptr);
    CHECK(cb->coinbase);
    CHECK(cb->height == 1);
    CHECK(cb->value == 50 * kCoin);
    CHECK(cb->address == addr);

    // Spend the coinbase (valid witness).
    Transaction spend;
    TxIn in;
    in.prev_txid = cb_id;
    in.prev_vout = 0;
    in.sequence = 0xffffffffu;
    in.public_key = key.pk;
    spend.inputs.push_back(in);
    TxOut o;
    o.value = 50 * kCoin - 1000;  // fee = 1000
    o.address = dest;
    spend.outputs.push_back(o);
    spend.inputs[0].signature = sign_input(key, spend, 0);
    CHECK(validate_tx_structure(spend));
    CHECK(verify_input(spend, 0, addr));

    // Spending before maturity (height 2) must fail; UTXO set unchanged.
    Block early = make_block(2, sha3_512(Bytes{'b', '1'}), {make_coinbase(50 * kCoin, dest), spend});
    {
        UtxoSet copy = utxo;
        std::string err;
        CHECK(!connect_block(early, copy, &err));
        CHECK(err.find("mature") != std::string::npos);
        CHECK(copy.size() == utxo.size());
    }

    // Invalid signature fails.
    Transaction bad_spend = spend;
    bad_spend.inputs[0].signature[0] ^= 0x01;
    Block bad_sig_block =
        make_block(101, sha3_512(Bytes{'b', '1', '0', '0'}), {make_coinbase(50 * kCoin, dest), bad_spend});
    {
        UtxoSet copy = utxo;
        std::string err;
        CHECK(!connect_block(bad_sig_block, copy, &err));
        CHECK(err.find("signature") != std::string::npos);
        CHECK(copy.size() == utxo.size());
    }

    // Double spend inside a single block fails atomically.
    Transaction spend2 = spend;
    spend2.outputs[0].value = 50 * kCoin - 2000;
    spend2.inputs[0].signature = sign_input(key, spend2, 0);
    Block double_spend = make_block(
        101, sha3_512(Bytes{'b', '1', '0', '0'}),
        {make_coinbase(50 * kCoin, dest), spend, spend2});
    {
        UtxoSet copy = utxo;
        std::string err;
        CHECK(!connect_block(double_spend, copy, &err));
        CHECK(err.find("missing or already spent") != std::string::npos);
        CHECK(copy.size() == utxo.size());
    }

    // Valid spend at height 101 (maturity reached); coinbase claims subsidy + fee.
    const int64_t reward = block_subsidy(101) + 1000;
    Block b101 = make_block(101, sha3_512(Bytes{'b', '1', '0', '0'}),
                            {make_coinbase(reward, dest), spend});
    {
        std::string err;
        CHECK(validate_block_structure(b101, 101, sha3_512(Bytes{'b', '1', '0', '0'}), &err));
        CHECK(connect_block(b101, utxo, &err));
    }
    CHECK(utxo.get(cb_point) == nullptr);  // spent
    const Bytes spend_id = txid(spend);
    const Utxo* paid = utxo.get(OutPoint{spend_id, 0});
    CHECK(paid != nullptr);
    CHECK(paid->value == 50 * kCoin - 1000);
    CHECK(!paid->coinbase);
    CHECK(paid->height == 101);
    CHECK(utxo.get(OutPoint{txid(b101.txs[0]), 0}) != nullptr);

    // Coinbase claiming more than subsidy + fees is rejected (UTXO rule).
    {
        UtxoSet fresh;
        std::string err;
        CHECK(connect_block(b1, fresh, &err));
        Block overclaim = make_block(101, sha3_512(Bytes{'b', '1', '0', '0'}),
                                     {make_coinbase(reward + 1, dest), spend});
        CHECK(!connect_block(overclaim, fresh, &err));
        CHECK(err.find("coinbase exceeds subsidy + fees") != std::string::npos);
        CHECK(fresh.size() == 1);  // untouched
        CHECK(fresh.get(cb_point) != nullptr);
    }

    // Real Exode premine: 4 x 250 000 BQT, spendable only at height >= 100.
    {
        std::vector<PremineOutput> outs;
        for (int i = 0; i < 4; ++i) outs.push_back(PremineOutput{addr, kPreminePerAllocation});
        GenesisBlock g = build_genesis("Exode", outs);
        GenesisState gs = make_genesis_state(g);
        CHECK(gs.utxo.size() == 4);

        const OutPoint premine_point = gs.utxo.entries().begin()->first;
        const int64_t premine_value = gs.utxo.entries().begin()->second.value;
        CHECK(premine_value == 250000LL * kCoin);

        Transaction spend_premine;
        TxIn pin;
        pin.prev_txid = premine_point.txid;
        pin.prev_vout = premine_point.vout;
        pin.public_key = key.pk;
        spend_premine.inputs.push_back(pin);
        TxOut pout;
        pout.value = premine_value - 1000;
        pout.address = dest;
        spend_premine.outputs.push_back(pout);
        spend_premine.inputs[0].signature = sign_input(key, spend_premine, 0);

        auto sum_utxo = [](const UtxoSet& set) {
            __int128 s = 0;
            for (const auto& e : set.entries()) s += e.second.value;
            return s;
        };

        // Height 99: immature (coinbase maturity = 100).
        Block b99 = make_block(99, g.hash,
                               {make_coinbase(block_subsidy(99) + 1000, dest), spend_premine});
        {
            UtxoSet copy = gs.utxo;
            std::string err;
            CHECK(!connect_block(b99, copy, &err));
            CHECK(err.find("mature") != std::string::npos);
            CHECK(copy.size() == 4);
        }

        // Height 100: mature, valid block; total money = premine + subsidy(100).
        Block b100 = make_block(100, g.hash,
                                {make_coinbase(block_subsidy(100) + 1000, dest), spend_premine});
        CHECK(validate_block_structure(b100, 100, g.hash));
        {
            UtxoSet copy = gs.utxo;
            std::string err;
            CHECK(connect_block(b100, copy, &err));
            CHECK(copy.get(premine_point) == nullptr);
            CHECK(copy.size() == 5);  // 3 remaining premine + 1 output + 1 coinbase
            CHECK(sum_utxo(copy) ==
                  static_cast<__int128>(kPremine) + block_subsidy(100));
        }

        // Tampered prev_hash link is rejected when checking against the real parent.
        CHECK(!validate_block_structure(b100, 100, sha3_512(Bytes{'x'})));
    }
}

// --- Chain state (step 3) ---------------------------------------------------

struct ChainTestFixture {
    std::vector<HybridSigningKey> auth_keys;
    AuthoritySet auth;
    GenesisBlock genesis;
    SignedCheckpoint genesis_cp;
};

SignedCheckpoint sign_checkpoint_with(const std::vector<HybridSigningKey>& keys,
                                      uint64_t height, const Bytes& block_hash,
                                      uint32_t signers = 5) {
    SignedCheckpoint cp;
    cp.height = height;
    cp.block_hash = block_hash;
    const Bytes msg = checkpoint_message(height, block_hash);
    for (uint32_t i = 0; i < signers; ++i) {
        cp.signatures.push_back(CheckpointSig{i, hybrid_sign(keys[i], msg)});
    }
    return cp;
}

ChainTestFixture make_chain_fixture() {
    ChainTestFixture f;
    for (int i = 0; i < 7; ++i) {
        f.auth_keys.push_back(hybrid_keygen());
        f.auth.public_keys.push_back(f.auth_keys.back().pk);
    }
    f.auth.quorum = kCheckpointQuorum;
    std::vector<PremineOutput> outs;
    for (int i = 1; i <= 4; ++i) {
        Bytes label = {'W', static_cast<uint8_t>('0' + i)};
        outs.push_back(PremineOutput{sha3_512(label), kPreminePerAllocation});
    }
    f.genesis = build_genesis("Exode", outs);
    f.genesis_cp = sign_checkpoint_with(f.auth_keys, 0, f.genesis.hash);
    return f;
}

Bytes chain_addr(uint64_t height, uint64_t variant = 0) {
    Bytes label = {'c', 'b'};
    put_u64_le(label, height);
    put_u64_le(label, variant);
    return sha3_512(label);
}

Block make_chain_block(uint64_t height, const Bytes& prev_hash, uint64_t timestamp,
                       uint32_t bits, const Bytes& addr, int64_t value) {
    Block b;
    b.header.version = 1;
    b.header.height = height;
    b.header.prev_hash = prev_hash;
    b.header.timestamp = timestamp;
    b.header.bits = bits;
    b.header.nonce = 0;
    b.txs.push_back(make_coinbase(value, addr, static_cast<uint32_t>(height)));
    b.header.merkle_root = compute_merkle_root(b.txs);
    for (uint64_t nonce = 0; nonce < 10000000; ++nonce) {
        b.header.nonce = nonce;
        if (check_pow(b.header)) return b;
    }
    throw std::runtime_error("chain test mining failed");
}

uint64_t chainwork_u64(const Bytes& cw) {
    uint64_t v = 0;
    for (size_t i = 24; i < 32; ++i) v = (v << 8) | cw[i];
    return v;
}

__int128 sum_utxo_set(const UtxoSet& set) {
    __int128 s = 0;
    for (const auto& e : set.entries()) s += e.second.value;
    return s;
}

void test_chainstate_anchor(const ChainTestFixture& f) {
    ChainState cs;
    std::string err;
    CHECK(ChainState::init(f.genesis, f.auth, f.genesis_cp, cs, &err));
    CHECK(cs.height() == 0);
    CHECK(cs.tip_hash() == f.genesis.hash);
    CHECK(cs.tip_chainwork() == Bytes(32, 0));
    CHECK(cs.utxo().size() == 4);
    CHECK(sum_utxo_set(cs.utxo()) == kPremine);
    CHECK(cs.active_chain().size() == 1);
    CHECK(cs.has_block(f.genesis.hash));
    CHECK(cs.is_active(f.genesis.hash));
    CHECK(cs.get_block(f.genesis.hash) != nullptr);
    CHECK(cs.last_checkpoint().height == 0);
    CHECK(cs.checkpoints().size() == 1);
    CHECK(cs.params().difficulty_interval == kDifficultyAdjustmentInterval);
    CHECK(cs.params().checkpoint_interval == kCheckpointInterval);
    CHECK(cs.params().max_reorg_depth == kMaxReorgDepth);
    CHECK(chainwork_u64(cs.tip_chainwork()) == 0);

    ChainState bad;
    SignedCheckpoint wrong_hash = f.genesis_cp;
    wrong_hash.block_hash[0] ^= 0x01;
    CHECK(!ChainState::init(f.genesis, f.auth, wrong_hash, bad, &err));

    SignedCheckpoint wrong_height = f.genesis_cp;
    wrong_height.height = 1;
    CHECK(!ChainState::init(f.genesis, f.auth, wrong_height, bad, &err));

    SignedCheckpoint four = f.genesis_cp;
    four.signatures.resize(4);
    CHECK(!ChainState::init(f.genesis, f.auth, four, bad, &err));

    SignedCheckpoint tampered = f.genesis_cp;
    tampered.signatures[0].signature[0] ^= 0x01;
    CHECK(!ChainState::init(f.genesis, f.auth, tampered, bad, &err));

    AuthoritySet bad_quorum = f.auth;
    bad_quorum.quorum = 4;
    CHECK(!ChainState::init(f.genesis, bad_quorum, f.genesis_cp, bad, &err));

    AuthoritySet bad_size = f.auth;
    bad_size.public_keys.pop_back();
    bad_size.quorum = 4;
    CHECK(!ChainState::init(f.genesis, bad_size, f.genesis_cp, bad, &err));

    GenesisBlock bad_genesis = f.genesis;
    bad_genesis.premine[0].amount += 1;
    CHECK(!ChainState::init(bad_genesis, f.auth, f.genesis_cp, bad, &err));

    ChainStateParams bad_params;
    bad_params.difficulty_interval = 0;
    CHECK(!ChainState::init(f.genesis, f.auth, f.genesis_cp, bad, &err, bad_params));
}

void test_chainstate_basic(const ChainTestFixture& f) {
    ChainState cs;
    std::string err;
    CHECK(ChainState::init(f.genesis, f.auth, f.genesis_cp, cs, &err));
    const uint64_t t0 = kGenesisTimestamp;

    const Bytes wlimit = block_work(kPowLimitBits);
    CHECK(wlimit[0] == 0 && wlimit[31] == 2);  // 2^256 / (0x7fffff*2^232+1) = 2

    // Genesis block cannot be accepted as a new block.
    CHECK(!cs.accept_block(cs.get_block(f.genesis.hash)->block, &err));
    CHECK(err.find("genesis") != std::string::npos);

    std::vector<Block> blocks(8);
    std::vector<Bytes> hashes(8);
    hashes[0] = f.genesis.hash;
    for (uint64_t h = 1; h <= 6; ++h) {
        blocks[h] = make_chain_block(h, hashes[h - 1], t0 + 600 * h, kPowLimitBits,
                                     chain_addr(h), block_subsidy(h));
        CHECK(cs.accept_block(blocks[h], &err));
        hashes[h] = block_hash(blocks[h].header);
        CHECK(cs.height() == h);
        CHECK(cs.tip_hash() == hashes[h]);
        CHECK(cs.is_active(hashes[h]));
        CHECK(cs.active_chain().size() == h + 1);
    }
    CHECK(chainwork_u64(cs.tip_chainwork()) == 12);
    CHECK(cs.utxo().size() == 10);
    CHECK(sum_utxo_set(cs.utxo()) ==
          static_cast<__int128>(kPremine) + 6 * static_cast<__int128>(block_subsidy(1)));
    CHECK(cs.get_block(hashes[3]) != nullptr);
    CHECK(cs.get_block(hashes[3])->height == 3);
    CHECK(cs.get_block(hashes[3])->hash == hashes[3]);
    CHECK(chainwork_u64(cs.get_block(hashes[3])->chainwork) == 6);
    Bytes at3;
    CHECK(cs.active_hash(3, at3) && at3 == hashes[3]);
    Bytes at99;
    CHECK(!cs.active_hash(99, at99));

    // Median-time-past over the last 11 blocks (here available 0..6).
    {
        uint64_t mtp = 0;
        CHECK(cs.median_time_past(hashes[6], mtp));
        CHECK(mtp == t0 + 600 * 3);
        CHECK(!cs.median_time_past(sha3_512(Bytes{'n', 'o', 'p', 'e'}), mtp));
    }

    // Duplicate block.
    CHECK(!cs.accept_block(blocks[1], &err));
    CHECK(err.find("duplicate") != std::string::npos);

    // Unknown parent.
    Block orphan = make_chain_block(2, sha3_512(Bytes{'x'}), t0 + 1200, kPowLimitBits,
                                    chain_addr(2), block_subsidy(2));
    CHECK(!cs.accept_block(orphan, &err));
    CHECK(err.find("unknown parent") != std::string::npos);

    // Bad height (parent is tip height 6, claims height 8).
    Block bad_height = make_chain_block(8, hashes[6], t0 + 600 * 7, kPowLimitBits,
                                        chain_addr(8), block_subsidy(8));
    CHECK(!cs.accept_block(bad_height, &err));
    CHECK(err.find("bad block height") != std::string::npos);

    // Bad merkle root.
    Block bad_merkle = make_chain_block(7, hashes[6], t0 + 600 * 7, kPowLimitBits,
                                        chain_addr(7), block_subsidy(7));
    bad_merkle.header.merkle_root[0] ^= 0x01;
    CHECK(!cs.accept_block(bad_merkle, &err));
    CHECK(err.find("merkle") != std::string::npos);

    // Bad PoW.
    Block bad_pow = make_chain_block(7, hashes[6], t0 + 600 * 7, kPowLimitBits,
                                     chain_addr(7), block_subsidy(7));
    do {
        bad_pow.header.nonce += 1;
    } while (check_pow(bad_pow.header));
    CHECK(!check_pow(bad_pow.header));
    CHECK(!cs.accept_block(bad_pow, &err));
    CHECK(err.find("proof of work") != std::string::npos);

    // Wrong bits: valid target but not the expected one.
    Block wrong_bits = make_chain_block(7, hashes[6], t0 + 600 * 7, 0x207ffffeu,
                                        chain_addr(7), block_subsidy(7));
    CHECK(check_pow(wrong_bits.header));
    CHECK(!cs.accept_block(wrong_bits, &err));
    CHECK(err.find("bad block bits") != std::string::npos);

    // Coinbase overclaim rejected by UTXO rules.
    Block overclaim = make_chain_block(7, hashes[6], t0 + 600 * 7, kPowLimitBits,
                                       chain_addr(7), block_subsidy(7) + 1);
    CHECK(!cs.accept_block(overclaim, &err));
    CHECK(err.find("coinbase exceeds") != std::string::npos);

    // State untouched by all rejections.
    CHECK(cs.height() == 6);
    CHECK(cs.tip_hash() == hashes[6]);
    CHECK(cs.utxo().size() == 10);
    CHECK(chainwork_u64(cs.tip_chainwork()) == 12);

    // Timestamp rules: future drift and median-time-past.
    {
        const uint64_t now = static_cast<uint64_t>(std::time(nullptr));
        Block future = make_chain_block(7, hashes[6], now + kMaxFutureBlockDrift + 1000,
                                        kPowLimitBits, chain_addr(7), block_subsidy(7));
        CHECK(!cs.accept_block(future, &err));
        CHECK(err.find("future") != std::string::npos);
        Block old_ts = make_chain_block(7, hashes[6], t0 + 1000, kPowLimitBits,
                                        chain_addr(7), block_subsidy(7));
        CHECK(!cs.accept_block(old_ts, &err));
        CHECK(err.find("median") != std::string::npos);
    }

    // Valid block 7 accepted.
    Block b7 = make_chain_block(7, hashes[6], t0 + 600 * 7, kPowLimitBits,
                                chain_addr(7), block_subsidy(7));
    CHECK(cs.accept_block(b7, &err));
    CHECK(cs.height() == 7);
    CHECK(cs.tip_hash() == block_hash(b7.header));
    CHECK(chainwork_u64(cs.tip_chainwork()) == 14);
    CHECK(cs.utxo().size() == 11);
    CHECK(sum_utxo_set(cs.utxo()) ==
          static_cast<__int128>(kPremine) + 7 * static_cast<__int128>(block_subsidy(1)));

    // Undo journal: connect then disconnect restores an empty UTXO set.
    UtxoSet u;
    BlockUndo undo;
    CHECK(connect_block_with_undo(b7, u, undo, &err));
    CHECK(u.size() == 1);
    CHECK(disconnect_block(u, undo));
    CHECK(u.size() == 0);
}

void test_utxo_undo_spends() {
    HybridSigningKey key = hybrid_keygen();
    const Bytes addr = address_from_public_key(key.pk);
    const Bytes dest = sha3_512(Bytes{'d', 'e', 's', 't'});

    // Initial UTXO: one spendable (non-coinbase) output.
    UtxoSet initial;
    OutPoint op{sha3_512(Bytes{'p', 'r', 'e', 'v'}), 0};
    Utxo u;
    u.value = 10 * kCoin;
    u.address = addr;
    u.height = 0;
    u.coinbase = false;
    CHECK(initial.add(op, u));

    // tx1 spends op -> addr (fee 1000); tx2 spends tx1's output -> dest (fee 500),
    // both in the same block (intra-block chain, exercises reverse-order undo).
    Transaction tx1;
    TxIn in1;
    in1.prev_txid = op.txid;
    in1.prev_vout = 0;
    in1.public_key = key.pk;
    tx1.inputs.push_back(in1);
    TxOut o1;
    o1.value = 10 * kCoin - 1000;
    o1.address = addr;
    tx1.outputs.push_back(o1);
    tx1.inputs[0].signature = sign_input(key, tx1, 0);

    Transaction tx2;
    TxIn in2;
    in2.prev_txid = txid(tx1);
    in2.prev_vout = 0;
    in2.public_key = key.pk;
    tx2.inputs.push_back(in2);
    TxOut o2;
    o2.value = 10 * kCoin - 1500;
    o2.address = dest;
    tx2.outputs.push_back(o2);
    tx2.inputs[0].signature = sign_input(key, tx2, 0);

    Block b = make_block(1, sha3_512(Bytes{'g'}),
                         {make_coinbase(block_subsidy(1) + 1500, dest), tx1, tx2});
    UtxoSet work = initial;
    BlockUndo undo;
    std::string err;
    CHECK(connect_block_with_undo(b, work, undo, &err));
    CHECK(work.get(op) == nullptr);
    CHECK(work.get(OutPoint{txid(tx1), 0}) == nullptr);  // created then spent in same block
    CHECK(work.get(OutPoint{txid(tx2), 0}) != nullptr);
    CHECK(work.size() == 2);  // tx2 output + coinbase
    __int128 sum = 0;
    for (const auto& e : work.entries()) sum += e.second.value;
    CHECK(sum == static_cast<__int128>(10 * kCoin) + block_subsidy(1));

    CHECK(disconnect_block(work, undo));
    CHECK(work.size() == 1);
    const Utxo* restored = work.get(op);
    CHECK(restored != nullptr);
    CHECK(restored->value == 10 * kCoin);
    CHECK(restored->address == addr);
    CHECK(!restored->coinbase);
}

void test_chainstate_retarget(const ChainTestFixture& f) {
    ChainStateParams params;
    params.difficulty_interval = 4;  // shortened for the test (mainnet default is 2016)
    ChainState cs;
    std::string err;
    CHECK(ChainState::init(f.genesis, f.auth, f.genesis_cp, cs, &err, params));
    const uint64_t t0 = kGenesisTimestamp;
    const uint64_t step = 300;  // faster than 600 s -> target tightens

    std::vector<Bytes> hashes(9);
    hashes[0] = f.genesis.hash;
    for (uint64_t h = 1; h <= 3; ++h) {
        Block b = make_chain_block(h, hashes[h - 1], t0 + step * h, kPowLimitBits,
                                   chain_addr(h), block_subsidy(h));
        CHECK(cs.accept_block(b, &err));
        hashes[h] = block_hash(b.header);
    }
    const uint32_t exp4 = calculate_next_bits(kPowLimitBits, t0, t0 + step * 3);
    CHECK(exp4 != kPowLimitBits);
    CHECK(pow_target_valid(exp4));
    {
        uint32_t nb = 0;
        CHECK(cs.next_block_bits(hashes[3], nb) && nb == exp4);
    }

    // Wrong bits at the retarget height rejected.
    Block wrong4 = make_chain_block(4, hashes[3], t0 + step * 4, kPowLimitBits,
                                    chain_addr(4), block_subsidy(4));
    CHECK(!cs.accept_block(wrong4, &err));
    CHECK(err.find("bad block bits") != std::string::npos);

    // Correct retarget block accepted.
    Block b4 = make_chain_block(4, hashes[3], t0 + step * 4, exp4,
                                chain_addr(4), block_subsidy(4));
    CHECK(cs.accept_block(b4, &err));
    hashes[4] = block_hash(b4.header);
    CHECK(cs.get_block(hashes[4])->block.header.bits == exp4);

    // Blocks 5..7 must keep the new bits.
    Block wrong5 = make_chain_block(5, hashes[4], t0 + step * 5, kPowLimitBits,
                                    chain_addr(5), block_subsidy(5));
    CHECK(!cs.accept_block(wrong5, &err));
    CHECK(err.find("bad block bits") != std::string::npos);
    for (uint64_t h = 5; h <= 7; ++h) {
        Block b = make_chain_block(h, hashes[h - 1], t0 + step * h, exp4,
                                   chain_addr(h), block_subsidy(h));
        CHECK(cs.accept_block(b, &err));
        hashes[h] = block_hash(b.header);
    }

    // Second retarget at height 8 uses timestamps of blocks 4 and 7.
    const uint32_t exp8 = calculate_next_bits(exp4, t0 + step * 4, t0 + step * 7);
    CHECK(exp8 != exp4);
    {
        uint32_t nb = 0;
        CHECK(cs.next_block_bits(hashes[7], nb) && nb == exp8);
        CHECK(cs.next_block_bits(hashes[6], nb) && nb == exp4);
    }
    Block wrong8 = make_chain_block(8, hashes[7], t0 + step * 8, exp4,
                                    chain_addr(8), block_subsidy(8));
    CHECK(!cs.accept_block(wrong8, &err));
    CHECK(err.find("bad block bits") != std::string::npos);
    Block b8 = make_chain_block(8, hashes[7], t0 + step * 8, exp8,
                                chain_addr(8), block_subsidy(8));
    CHECK(cs.accept_block(b8, &err));
    hashes[8] = block_hash(b8.header);
    CHECK(cs.get_block(hashes[8])->block.header.bits == exp8);
    CHECK(cs.height() == 8);

    // Chainwork = sum of block works.
    Bytes expected_cw(32, 0);
    const uint32_t seq[9] = {0, kPowLimitBits, kPowLimitBits, kPowLimitBits,
                             exp4, exp4, exp4, exp4, exp8};
    for (int h = 1; h <= 8; ++h) {
        expected_cw = add_chainwork(expected_cw, block_work(seq[h]));
    }
    CHECK(cs.tip_chainwork() == expected_cw);
}

void test_chainstate_reorg(const ChainTestFixture& f) {
    const uint64_t t0 = kGenesisTimestamp;
    auto build_main = [&](ChainState& cs, std::vector<Bytes>& hashes,
                          std::vector<Block>& blocks, uint64_t n, uint64_t variant) {
        std::string e;
        for (uint64_t h = 1; h <= n; ++h) {
            Block b = make_chain_block(h, hashes[h - 1], t0 + 600 * h, kPowLimitBits,
                                       chain_addr(h, variant), block_subsidy(h));
            if (!cs.accept_block(b, &e)) throw std::runtime_error("main chain accept failed: " + e);
            hashes[h] = block_hash(b.header);
            blocks[h] = b;
        }
    };

    ChainState cs;
    std::string err;
    CHECK(ChainState::init(f.genesis, f.auth, f.genesis_cp, cs, &err));
    std::vector<Bytes> hashes(12);
    std::vector<Block> blocks(12);
    hashes[0] = f.genesis.hash;
    build_main(cs, hashes, blocks, 10, 0);
    CHECK(cs.height() == 10);
    CHECK(chainwork_u64(cs.tip_chainwork()) == 20);
    CHECK(cs.utxo().size() == 14);
    const __int128 reward = block_subsidy(1);
    const __int128 sum10 = static_cast<__int128>(kPremine) + 10 * reward;
    CHECK(sum_utxo_set(cs.utxo()) == sum10);
    const Bytes cw10 = cs.tip_chainwork();

    // Side block at height 10 from fork 9: equal work -> stored, no switch.
    Block s10 = make_chain_block(10, hashes[9], t0 + 600 * 10 + 7, kPowLimitBits,
                                 chain_addr(10, 1), block_subsidy(10));
    CHECK(cs.accept_block(s10, &err));
    const Bytes hs10 = block_hash(s10.header);
    CHECK(cs.has_block(hs10));
    CHECK(!cs.is_active(hs10));
    CHECK(cs.height() == 10);
    CHECK(cs.tip_hash() == hashes[10]);
    CHECK(cs.tip_chainwork() == cw10);
    CHECK(cs.utxo().size() == 14);
    CHECK(sum_utxo_set(cs.utxo()) == sum10);

    // Side block 11' overtakes -> reorg switches to the side branch.
    Block s11 = make_chain_block(11, hs10, t0 + 600 * 11 + 7, kPowLimitBits,
                                 chain_addr(11, 1), block_subsidy(11));
    CHECK(cs.accept_block(s11, &err));
    const Bytes hs11 = block_hash(s11.header);
    CHECK(cs.height() == 11);
    CHECK(cs.tip_hash() == hs11);
    CHECK(chainwork_u64(cs.tip_chainwork()) == 22);
    CHECK(cs.active_chain().size() == 12);
    Bytes at9, at10, at11;
    CHECK(cs.active_hash(9, at9) && at9 == hashes[9]);
    CHECK(cs.active_hash(10, at10) && at10 == hs10);
    CHECK(cs.active_hash(11, at11) && at11 == hs11);
    CHECK(!cs.is_active(hashes[10]));
    CHECK(cs.has_block(hashes[10]));
    CHECK(cs.utxo().size() == 4 + 9 + 2);
    CHECK(sum_utxo_set(cs.utxo()) == static_cast<__int128>(kPremine) + 11 * reward);
    const OutPoint old_cb{txid(blocks[10].txs[0]), 0};
    CHECK(cs.utxo().get(old_cb) == nullptr);
    CHECK(cs.utxo().get(OutPoint{txid(s10.txs[0]), 0}) != nullptr);
    CHECK(cs.utxo().get(OutPoint{txid(s11.txs[0]), 0}) != nullptr);

    // Fork deeper than max_reorg_depth (6) is rejected: tip 10, fork at 3 (depth 7).
    ChainState cs2;
    CHECK(ChainState::init(f.genesis, f.auth, f.genesis_cp, cs2, &err));
    std::vector<Bytes> hashes2(12);
    std::vector<Block> blocks2(12);
    hashes2[0] = f.genesis.hash;
    build_main(cs2, hashes2, blocks2, 10, 0);
    Block deep = make_chain_block(4, hashes2[3], t0 + 600 * 4 + 1, kPowLimitBits,
                                  chain_addr(4, 2), block_subsidy(4));
    CHECK(!cs2.accept_block(deep, &err));
    CHECK(err.find("reorg deeper") != std::string::npos);
    CHECK(cs2.height() == 10);
    CHECK(cs2.tip_hash() == hashes2[10]);
    CHECK(cs2.utxo().size() == 14);

    // Invalid side block (coinbase overclaim) rejected, state untouched.
    Block bad_side = make_chain_block(6, hashes2[5], t0 + 600 * 6 + 2, kPowLimitBits,
                                      chain_addr(6, 4), block_subsidy(6) + 1);
    CHECK(!cs2.accept_block(bad_side, &err));
    CHECK(err.find("coinbase exceeds") != std::string::npos);
    CHECK(cs2.height() == 10);
    CHECK(cs2.utxo().size() == 14);

    // Fork exactly max_reorg_depth (6) allowed: tip 10, fork at 4, side 5'..11'.
    ChainState cs3;
    CHECK(ChainState::init(f.genesis, f.auth, f.genesis_cp, cs3, &err));
    std::vector<Bytes> hashes3(12);
    std::vector<Block> blocks3(12);
    hashes3[0] = f.genesis.hash;
    build_main(cs3, hashes3, blocks3, 10, 0);
    Bytes prev = hashes3[4];
    for (uint64_t h = 5; h <= 11; ++h) {
        Block sb = make_chain_block(h, prev, t0 + 600 * h + 3, kPowLimitBits,
                                    chain_addr(h, 3), block_subsidy(h));
        CHECK(cs3.accept_block(sb, &err));
        prev = block_hash(sb.header);
        if (h <= 10) {
            CHECK(cs3.tip_hash() == hashes3[10]);  // equal or lower work: no switch
        } else {
            CHECK(cs3.tip_hash() == prev);  // height 11 overtakes
            CHECK(cs3.height() == 11);
        }
    }
    CHECK(chainwork_u64(cs3.tip_chainwork()) == 22);
    CHECK(cs3.utxo().size() == 4 + 4 + 7);
    CHECK(sum_utxo_set(cs3.utxo()) == static_cast<__int128>(kPremine) + 11 * reward);
    Bytes fork4;
    CHECK(cs3.active_hash(4, fork4) && fork4 == hashes3[4]);
}

void test_chainstate_checkpoints(const ChainTestFixture& f) {
    ChainStateParams params;
    params.checkpoint_interval = 4;  // shortened for the test (mainnet default is 100)
    const uint64_t t0 = kGenesisTimestamp;
    std::string err;

    std::vector<Bytes> hashes(12);
    std::vector<Block> blocks(12);
    hashes[0] = f.genesis.hash;
    ChainState main_cs;
    CHECK(ChainState::init(f.genesis, f.auth, f.genesis_cp, main_cs, &err, params));
    for (uint64_t h = 1; h <= 10; ++h) {
        blocks[h] = make_chain_block(h, hashes[h - 1], t0 + 600 * h, kPowLimitBits,
                                     chain_addr(h, 0), block_subsidy(h));
        hashes[h] = block_hash(blocks[h].header);
        CHECK(main_cs.accept_block(blocks[h], &err));
    }
    CHECK(main_cs.height() == 10);

    auto fresh_state = [&](uint64_t n, ChainState& cs) {
        std::string e;
        if (!ChainState::init(f.genesis, f.auth, f.genesis_cp, cs, &e, params)) return false;
        for (uint64_t h = 1; h <= n; ++h) {
            if (!cs.accept_block(blocks[h], &e)) return false;
        }
        return true;
    };

    const SignedCheckpoint cp8 = sign_checkpoint_with(f.auth_keys, 8, hashes[8]);
    Bytes bad_hash = hashes[8];
    bad_hash[0] ^= 0x01;
    const SignedCheckpoint cp8_conflict = sign_checkpoint_with(f.auth_keys, 8, bad_hash);

    // Valid checkpoint on the chain at height 8.
    ChainState cs;
    CHECK(fresh_state(10, cs));
    CHECK(cs.add_checkpoint(cp8, &err));
    CHECK(cs.last_checkpoint().height == 8);
    CHECK(cs.checkpoints().size() == 2);
    // Idempotent same height/hash accepted.
    CHECK(cs.add_checkpoint(cp8, &err));
    // Conflict with last finalized rejected.
    CHECK(!cs.add_checkpoint(cp8_conflict, &err));
    CHECK(err.find("conflicts with last finalized") != std::string::npos);
    // Tampered signature.
    SignedCheckpoint bad_sig = cp8;
    bad_sig.signatures[0].signature[0] ^= 0x01;
    CHECK(!cs.add_checkpoint(bad_sig, &err));
    CHECK(err.find("invalid checkpoint signatures") != std::string::npos);
    // Only 4 signers.
    SignedCheckpoint four = cp8;
    four.signatures.resize(4);
    CHECK(!cs.add_checkpoint(four, &err));
    CHECK(err.find("invalid checkpoint signatures") != std::string::npos);
    // Height not a multiple of checkpoint_interval rejected before signatures.
    SignedCheckpoint wrong_height;
    wrong_height.height = 5;
    wrong_height.block_hash = hashes[5];
    for (uint32_t i = 0; i < 5; ++i) wrong_height.signatures.push_back(CheckpointSig{i, Bytes{1}});
    CHECK(!cs.add_checkpoint(wrong_height, &err));
    CHECK(err.find("multiple") != std::string::npos);
    // Older checkpoint rejected by monotonicity.
    SignedCheckpoint older;
    older.height = 4;
    older.block_hash = hashes[4];
    CHECK(!cs.add_checkpoint(older, &err));
    CHECK(err.find("conflicts with last finalized") != std::string::npos);

    // Conflict against active chain (last finalized is genesis only).
    ChainState cs_active;
    CHECK(fresh_state(10, cs_active));
    CHECK(!cs_active.add_checkpoint(cp8_conflict, &err));
    CHECK(err.find("contradicts active chain") != std::string::npos);
    CHECK(cs_active.checkpoints().size() == 1);

    // Future checkpoint accepted, then enforced on blocks at that height.
    ChainState cs_future;
    CHECK(fresh_state(6, cs_future));
    CHECK(cs_future.add_checkpoint(cp8, &err));
    CHECK(cs_future.last_checkpoint().height == 8);
    CHECK(cs_future.accept_block(blocks[7], &err));
    CHECK(cs_future.accept_block(blocks[8], &err));
    CHECK(cs_future.height() == 8);

    ChainState cs_future_bad;
    CHECK(fresh_state(7, cs_future_bad));
    CHECK(cs_future_bad.add_checkpoint(cp8, &err));
    Block bad8 = make_chain_block(8, hashes[7], t0 + 600 * 8 + 5, kPowLimitBits,
                                  chain_addr(8, 5), block_subsidy(8));
    CHECK(!cs_future_bad.accept_block(bad8, &err));
    CHECK(err.find("contradicts checkpoint") != std::string::npos);
    CHECK(cs_future_bad.height() == 7);

    // Side branch conflicting with the checkpoint at height 8 is rejected.
    ChainState cs_reorg;
    CHECK(fresh_state(10, cs_reorg));
    CHECK(cs_reorg.add_checkpoint(cp8, &err));
    Bytes prev = hashes[4];
    for (uint64_t h = 5; h <= 7; ++h) {
        Block sb = make_chain_block(h, prev, t0 + 600 * h + 9, kPowLimitBits,
                                    chain_addr(h, 6), block_subsidy(h));
        CHECK(cs_reorg.accept_block(sb, &err));  // candidates, no switch
        prev = block_hash(sb.header);
    }
    CHECK(cs_reorg.tip_hash() == hashes[10]);
    Block sb8 = make_chain_block(8, prev, t0 + 600 * 8 + 9, kPowLimitBits,
                                 chain_addr(8, 6), block_subsidy(8));
    CHECK(!cs_reorg.accept_block(sb8, &err));
    CHECK(err.find("contradicts checkpoint") != std::string::npos);
    CHECK(cs_reorg.height() == 10);

    // Valid reorg above the checkpoint (fork at 8): checkpoint preserved.
    Bytes prev2 = hashes[8];
    for (uint64_t h = 9; h <= 11; ++h) {
        Block sb = make_chain_block(h, prev2, t0 + 600 * h + 11, kPowLimitBits,
                                    chain_addr(h, 7), block_subsidy(h));
        CHECK(cs_reorg.accept_block(sb, &err));
        prev2 = block_hash(sb.header);
        if (h <= 10) {
            CHECK(cs_reorg.tip_hash() == hashes[10]);
        } else {
            CHECK(cs_reorg.tip_hash() == prev2);
        }
    }
    CHECK(cs_reorg.height() == 11);
    CHECK(cs_reorg.is_active(hashes[8]));
    CHECK(cs_reorg.utxo().size() == 4 + 8 + 3);
    CHECK(sum_utxo_set(cs_reorg.utxo()) ==
          static_cast<__int128>(kPremine) + 11 * static_cast<__int128>(block_subsidy(1)));

    // F1 regression: a shorter side branch with strictly more chainwork whose
    // tip is below a finalized checkpoint must be rejected even if the reorg
    // depth is permitted. The retarget at height 4 makes the side branch harder
    // (its timestamps are close to genesis) while the active chain's retarget is
    // less hard (fixed epoch span), so 6 side blocks outweigh 7 active blocks.
    // Timestamps are fixed offsets from genesis (not wall clock) so the test is
    // deterministic over time.
    {
        ChainStateParams f1_params;
        f1_params.checkpoint_interval = 7;
        f1_params.difficulty_interval = 4;
        f1_params.max_reorg_depth = 10;
        const uint64_t t1 = t0 + 502000;
        const uint64_t t2 = t0 + 503000;
        const uint64_t t3 = t0 + 504000;

        ChainState cs_f1;
        CHECK(ChainState::init(f.genesis, f.auth, f.genesis_cp, cs_f1, &err, f1_params));
        std::vector<Bytes> main_hashes(8);
        main_hashes[0] = f.genesis.hash;
        const uint64_t main_ts[8] = {t0, t1, t2, t3, t3 + 1, t3 + 2, t3 + 3, t3 + 4};
        for (uint64_t h = 1; h <= 7; ++h) {
            uint32_t bits = 0;
            CHECK(cs_f1.next_block_bits(main_hashes[h - 1], bits));
            Block b = make_chain_block(h, main_hashes[h - 1], main_ts[h], bits,
                                       chain_addr(h, 20), block_subsidy(h));
            CHECK(cs_f1.accept_block(b, &err));
            main_hashes[h] = block_hash(b.header);
        }
        CHECK(cs_f1.height() == 7);
        const SignedCheckpoint cp7_f1 =
            sign_checkpoint_with(f.auth_keys, 7, main_hashes[7]);
        CHECK(cs_f1.add_checkpoint(cp7_f1, &err));
        CHECK(cs_f1.last_checkpoint().height == 7);

        Bytes side_prev = f.genesis.hash;
        uint64_t side_height = 0;
        for (uint64_t h = 1; h <= 6; ++h) {
            uint32_t bits = 0;
            CHECK(cs_f1.next_block_bits(side_prev, bits));
            Block sb = make_chain_block(h, side_prev, t0 + h, bits,
                                        chain_addr(h, 21), block_subsidy(h));
            const bool accepted = cs_f1.accept_block(sb, &err);
            if (h < 6) {
                CHECK(accepted);
                side_prev = block_hash(sb.header);
                side_height = h;
            } else {
                // Chainwork exceeds the active tip, but the branch tip (6) is
                // below checkpoint 7: switching must be refused.
                CHECK(!accepted);
                CHECK(err.find("contradicts checkpoint") != std::string::npos);
            }
        }
        CHECK(side_height == 5);
        CHECK(cs_f1.height() == 7);
        CHECK(cs_f1.tip_hash() == main_hashes[7]);
        CHECK(cs_f1.is_active(main_hashes[7]));
        CHECK(cs_f1.last_checkpoint().height == 7);
    }
}

void test_mempool() {
    HybridSigningKey key = hybrid_keygen();
    const Bytes addr = address_from_public_key(key.pk);
    const Bytes dest = sha3_512(Bytes{'d', 'e', 's', 't'});
    const Bytes dest2 = sha3_512(Bytes{'d', 'e', 's', 't', '2'});

    UtxoSet utxo;
    auto add_utxo = [&](uint8_t seed, int64_t value, bool coinbase, uint64_t height) {
        OutPoint op{sha3_512(Bytes{'u', seed}), 0};
        Utxo u;
        u.value = value;
        u.address = addr;
        u.height = height;
        u.coinbase = coinbase;
        CHECK(utxo.add(op, u));
        return op;
    };
    const OutPoint u1 = add_utxo(1, 10 * kCoin, false, 0);
    const OutPoint u2 = add_utxo(2, 10 * kCoin, false, 0);
    const OutPoint u3 = add_utxo(3, 10 * kCoin, false, 0);
    const OutPoint u_imm = add_utxo(4, 50 * kCoin, true, 90);
    const uint64_t tip = 100;

    auto signed_tx = [&](const OutPoint& prev, int64_t prev_value, int64_t fee,
                         const Bytes& out_addr) {
        Transaction tx;
        TxIn in;
        in.prev_txid = prev.txid;
        in.prev_vout = prev.vout;
        in.public_key = key.pk;
        tx.inputs.push_back(in);
        TxOut o;
        o.value = prev_value - fee;
        o.address = out_addr;
        tx.outputs.push_back(o);
        tx.inputs[0].signature = sign_input(key, tx, 0);
        return tx;
    };
    auto dummy_tx = [&](const OutPoint& prev, int64_t out_value, const Bytes& out_addr) {
        Transaction tx;
        TxIn in;
        in.prev_txid = prev.txid;
        in.prev_vout = prev.vout;
        in.public_key = key.pk;
        in.signature = Bytes(kHybridSignatureSize, 1);
        tx.inputs.push_back(in);
        TxOut o;
        o.value = out_value;
        o.address = out_addr;
        tx.outputs.push_back(o);
        return tx;
    };

    // txA: u1 -> addr (fee 100000); txC child of A (fee 50000).
    Transaction txA;
    {
        TxIn in;
        in.prev_txid = u1.txid;
        in.prev_vout = 0;
        in.public_key = key.pk;
        txA.inputs.push_back(in);
        TxOut o;
        o.value = 10 * kCoin - 100000;
        o.address = addr;
        txA.outputs.push_back(o);
    }
    const Bytes idA = txid(txA);
    Transaction txC;
    {
        TxIn in;
        in.prev_txid = idA;
        in.prev_vout = 0;
        in.public_key = key.pk;
        txC.inputs.push_back(in);
        TxOut o;
        o.value = 10 * kCoin - 150000;
        o.address = dest2;
        txC.outputs.push_back(o);
    }
    txC.inputs[0].signature = sign_input(key, txC, 0);
    txA.inputs[0].signature = sign_input(key, txA, 0);
    const Bytes idC = txid(txC);

    Transaction txB = signed_tx(u2, 10 * kCoin, 200000, dest);
    Transaction txD = signed_tx(u1, 10 * kCoin, 150000, dest);  // conflicts with txA
    Transaction txE = signed_tx(u3, 10 * kCoin, 500000, dest);
    const Bytes idB = txid(txB);
    const Bytes idE = txid(txE);
    const size_t sizeA = serialize_tx_full(txA).size();
    const size_t sizeB = serialize_tx_full(txB).size();
    const size_t sizeC = serialize_tx_full(txC).size();

    Mempool mp;
    std::string err;

    // Rejections before any state change.
    CHECK(!mp.add(make_coinbase(50 * kCoin, dest), utxo, tip, &err));
    CHECK(err.find("coinbase") != std::string::npos);
    CHECK(!mp.add(dummy_tx(u1, kDust - 1, dest), utxo, tip, &err));
    CHECK(err.find("dust") != std::string::npos);
    CHECK(!mp.add(dummy_tx(u1, kDust, dest), utxo, tip, &err));
    CHECK(err.find("invalid input signature") != std::string::npos);  // boundary: not dust
    CHECK(!mp.add(dummy_tx(u1, 10 * kCoin - 1, dest), utxo, tip, &err));
    CHECK(err.find("fee too low") != std::string::npos);
    CHECK(!mp.add(dummy_tx(u2, 10 * kCoin - 200000, dest), utxo, tip, &err));
    CHECK(err.find("invalid input signature") != std::string::npos);
    CHECK(!mp.add(dummy_tx(OutPoint{sha3_512(Bytes{'u', 9}), 0}, 1000, dest), utxo, tip, &err));
    CHECK(err.find("missing input") != std::string::npos);
    CHECK(!mp.add(dummy_tx(u_imm, 50 * kCoin - 100000, dest), utxo, tip, &err));
    CHECK(err.find("not mature") != std::string::npos);
    CHECK(mp.size() == 0 && mp.bytes() == 0);

    // Valid txA, duplicate, child txC, conflict txD, txB.
    CHECK(mp.add(txA, utxo, tip, &err));
    CHECK(mp.size() == 1);
    CHECK(mp.bytes() == sizeA);
    const MempoolEntry* eA = mp.get(idA);
    CHECK(eA != nullptr);
    CHECK(eA->fee == 100000);
    CHECK(eA->size == sizeA);
    CHECK(eA->fee_rate == 100000ULL * 1000 / sizeA);
    CHECK(eA->depends.empty());
    CHECK(!mp.add(txA, utxo, tip, &err));
    CHECK(err.find("already in mempool") != std::string::npos);

    CHECK(mp.add(txC, utxo, tip, &err));
    const MempoolEntry* eC = mp.get(idC);
    CHECK(eC != nullptr);
    CHECK(eC->fee == 50000);
    CHECK(eC->depends.size() == 1 && eC->depends.count(idA) == 1);
    CHECK(!mp.add(txD, utxo, tip, &err));
    CHECK(err.find("conflict") != std::string::npos);
    CHECK(mp.add(txB, utxo, tip, &err));
    CHECK(mp.size() == 3);
    CHECK(mp.bytes() == sizeA + sizeB + sizeC);
    CHECK(mp.get(idB) != nullptr);

    // Selection by fee rate, parents before children.
    BlockTemplate tpl;
    CHECK(mp.select_for_block(utxo, tip, static_cast<uint64_t>(sizeB + 10), tpl, &err));
    CHECK(tpl.txs.size() == 1 && txid(tpl.txs[0]) == idB);
    CHECK(tpl.total_fees == 200000);
    CHECK(tpl.total_size == sizeB);

    CHECK(mp.select_for_block(utxo, tip, static_cast<uint64_t>(sizeA + sizeB + 16), tpl, &err));
    CHECK(tpl.txs.size() == 2);
    CHECK(txid(tpl.txs[0]) == idB);
    CHECK(txid(tpl.txs[1]) == idA);
    CHECK(tpl.total_fees == 300000);

    CHECK(mp.select_for_block(utxo, tip,
                              static_cast<uint64_t>(sizeA + sizeB + sizeC + 32), tpl, &err));
    CHECK(tpl.txs.size() == 3);
    CHECK(txid(tpl.txs[0]) == idB);
    CHECK(txid(tpl.txs[1]) == idA);
    CHECK(txid(tpl.txs[2]) == idC);
    CHECK(tpl.total_fees == 350000);
    CHECK(tpl.total_size == sizeA + sizeB + sizeC);

    // Stale UTXO: u1 missing -> A skipped, C blocked, B selected.
    UtxoSet missing = utxo;
    CHECK(missing.spend(u1));
    CHECK(mp.select_for_block(missing, tip, 1000000000, tpl, &err));
    CHECK(tpl.txs.size() == 1 && txid(tpl.txs[0]) == idB);

    // remove_for_block: confirmed txB removed; A and C stay with dependency intact.
    Block bB;
    bB.header.version = 1;
    bB.header.height = 1;
    bB.header.prev_hash = Bytes(64, 0);
    bB.header.merkle_root = Bytes(64, 0);
    bB.txs.push_back(make_coinbase(50 * kCoin, dest));
    bB.txs.push_back(txB);
    CHECK(mp.remove_for_block(bB) == 1);
    CHECK(!mp.contains(idB));
    CHECK(mp.contains(idA) && mp.contains(idC));
    CHECK(mp.size() == 2);
    CHECK(mp.bytes() == sizeA + sizeC);
    CHECK(mp.get(idC) != nullptr && mp.get(idC)->depends.count(idA) == 1);

    // Conflicting block (txD spends u1): removes txA and its descendant txC.
    Block bD;
    bD.header.version = 1;
    bD.header.height = 1;
    bD.header.prev_hash = Bytes(64, 0);
    bD.header.merkle_root = Bytes(64, 0);
    bD.txs.push_back(make_coinbase(50 * kCoin, dest));
    bD.txs.push_back(txD);
    CHECK(mp.remove_for_block(bD) == 2);
    CHECK(mp.size() == 0);
    CHECK(mp.bytes() == 0);

    // Eviction: capacity 2; A + B; C (lower rate than A, parent of C = A) rejected.
    MempoolParams small;
    small.max_txs = 2;
    Mempool mp2(small);
    CHECK(mp2.add(txA, utxo, tip, &err));
    CHECK(mp2.add(txB, utxo, tip, &err));
    CHECK(!mp2.add(txC, utxo, tip, &err));
    CHECK(err.find("mempool full") != std::string::npos);
    CHECK(mp2.size() == 2);
    // txE has a higher fee rate: evicts lowest non-ancestor (txA), adds E.
    CHECK(mp2.add(txE, utxo, tip, &err));
    CHECK(mp2.size() == 2);
    CHECK(mp2.contains(idB) && mp2.contains(idE));
    CHECK(!mp2.contains(idA));
    // txC cannot be added anymore (parent txA gone).
    CHECK(!mp2.add(txC, utxo, tip, &err));
    CHECK(err.find("missing input") != std::string::npos);

    // Eviction of a descendant: capacity 2; A + C; E evicts C (lowest rate), not A.
    Mempool mp3(small);
    CHECK(mp3.add(txA, utxo, tip, &err));
    CHECK(mp3.add(txC, utxo, tip, &err));
    CHECK(mp3.add(txE, utxo, tip, &err));
    CHECK(mp3.size() == 2);
    CHECK(mp3.contains(idA) && mp3.contains(idE));
    CHECK(!mp3.contains(idC));

    // Policy params: min relay fee and max tx size.
    MempoolParams high_min;
    high_min.min_relay_fee_per_kb = 100000;
    Mempool mp4(high_min);
    CHECK(!mp4.add(txA, utxo, tip, &err));
    CHECK(err.find("fee too low") != std::string::npos);
    MempoolParams tiny;
    tiny.max_tx_bytes = 1000;
    Mempool mp5(tiny);
    CHECK(!mp5.add(txA, utxo, tip, &err));
    CHECK(err.find("too large") != std::string::npos);

    // Post-reorg purge: u1 disappears from the UTXO set -> txA and its
    // descendant txC are removed, txB (independent) stays.
    Mempool mp_purge;
    CHECK(mp_purge.add(txA, utxo, tip, &err));
    CHECK(mp_purge.add(txB, utxo, tip, &err));
    CHECK(mp_purge.add(txC, utxo, tip, &err));
    CHECK(mp_purge.size() == 3);
    UtxoSet utxo_after_reorg = utxo;
    CHECK(utxo_after_reorg.spend(u1));
    CHECK(mp_purge.purge_invalid(utxo_after_reorg, tip) == 2);
    CHECK(mp_purge.size() == 1);
    CHECK(mp_purge.contains(idB) && !mp_purge.contains(idA) && !mp_purge.contains(idC));
    CHECK(mp_purge.purge_invalid(utxo_after_reorg, tip) == 0);

    // Clear.
    mp2.clear();
    CHECK(mp2.size() == 0 && mp2.bytes() == 0);
}

std::string b64_encode(const Bytes& b) {
    static const char* t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < b.size(); i += 3) {
        uint32_t v = static_cast<uint32_t>(b[i]) << 16;
        int n = 1;
        if (i + 1 < b.size()) {
            v |= static_cast<uint32_t>(b[i + 1]) << 8;
            n = 2;
        }
        if (i + 2 < b.size()) {
            v |= b[i + 2];
            n = 3;
        }
        out.push_back(t[(v >> 18) & 63]);
        out.push_back(t[(v >> 12) & 63]);
        out.push_back(n >= 2 ? t[(v >> 6) & 63] : '=');
        out.push_back(n == 3 ? t[v & 63] : '=');
    }
    return out;
}

bool test_aes_gcm_encrypt(const Bytes& key, const Bytes& nonce, const std::string& aad,
                          const std::string& plain, Bytes& out) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) return false;
    out.assign(plain.size() + 16, 0);
    bool ok = false;
    do {
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()),
                                nullptr) != 1) {
            break;
        }
        if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) != 1) break;
        int len = 0;
        if (!aad.empty() &&
            EVP_EncryptUpdate(ctx, nullptr, &len, reinterpret_cast<const uint8_t*>(aad.data()),
                              static_cast<int>(aad.size())) != 1) {
            break;
        }
        int outl = 0;
        if (!plain.empty() &&
            EVP_EncryptUpdate(ctx, out.data(), &outl,
                              reinterpret_cast<const uint8_t*>(plain.data()),
                              static_cast<int>(plain.size())) != 1) {
            break;
        }
        int fin = 0;
        if (EVP_EncryptFinal_ex(ctx, out.data() + outl, &fin) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out.data() + plain.size()) != 1) {
            break;
        }
        out.resize(plain.size() + 16);
        ok = true;
    } while (false);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

std::string plain_wallet_text(uint32_t index, const Bytes& addr, const HybridSigningKey& key) {
    std::string s = "NAKAMOTO-Q WALLET v1\n";
    s += "index=" + std::to_string(index) + "\n";
    s += "address=" + to_hex(addr) + "\n";
    s += "public_key=" + to_hex(key.pk) + "\n";
    s += "ml_dsa_sk=" + to_hex(key.ml_sk) + "\n";
    s += "slh_dsa_sk=" + to_hex(key.slh_sk) + "\n";
    return s;
}

std::string wallet_envelope(uint32_t index, const Bytes& addr, const std::string& plain,
                            const std::string& pass, const Bytes& salt, const Bytes& nonce) {
    Bytes key(32, 0);
    const unsigned long long maxmem = 128ULL * 8 * (32768 + 1 + 2) * 2ULL + (1ULL << 20);
    if (EVP_PBE_scrypt(pass.data(), pass.size(), salt.data(), salt.size(), 32768, 8, 1, maxmem,
                       key.data(), key.size()) != 1) {
        throw std::runtime_error("test scrypt failed");
    }
    Bytes ct;
    if (!test_aes_gcm_encrypt(key, nonce, "Nakamoto-Q wallet v1", plain, ct)) {
        throw std::runtime_error("test aes failed");
    }
    std::string json = "{";
    json += "\"format\": \"NQ-WALLET-ENC-v1\", ";
    json += "\"wallet\": " + std::to_string(index) + ", ";
    json += "\"address\": \"" + to_hex(addr) + "\", ";
    json += "\"kdf\": {\"name\": \"scrypt\", \"n\": 32768, \"r\": 8, \"p\": 1, \"salt\": \"" +
            b64_encode(salt) + "\"}, ";
    json += "\"cipher\": \"AES-256-GCM\", ";
    json += "\"aad\": \"Nakamoto-Q wallet v1\", ";
    json += "\"nonce\": \"" + b64_encode(nonce) + "\", ";
    json += "\"ciphertext\": \"" + b64_encode(ct) + "\"}";
    return json;
}

bool replace_json_string_field(std::string& json, const std::string& key,
                               const std::string& value) {
    const std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    pos += needle.size();
    pos = json.find(':', pos);
    if (pos == std::string::npos) return false;
    pos = json.find('"', pos);
    if (pos == std::string::npos) return false;
    const size_t end = json.find('"', pos + 1);
    if (end == std::string::npos) return false;
    json.replace(pos + 1, end - pos - 1, value);
    return true;
}

void test_verified_cache_and_parallel_blocks() {
    clear_verified_input_cache();
    HybridSigningKey key = hybrid_keygen();
    const Bytes addr = address_from_public_key(key.pk);
    const Bytes dest = sha3_512(Bytes{'c', 'a', 'c', 'h', 'e'});
    const Bytes prev = sha3_512(Bytes{'p', 'a', 'r', 'b', 'l', 'o', 'c', 'k'});
    UtxoSet utxo;
    std::vector<Transaction> txs;
    int64_t total_fees = 0;
    for (int i = 0; i < 4; ++i) {
        OutPoint op{sha3_512(Bytes{'p', 'a', 'r', static_cast<uint8_t>(i)}), 0};
        CHECK(utxo.add(op, Utxo{50 * kCoin, addr, 0, false}));
        Transaction tx;
        tx.version = 1;
        tx.locktime = 0;
        TxIn in;
        in.prev_txid = op.txid;
        in.prev_vout = 0;
        in.sequence = 0xffffffffu;
        in.public_key = key.pk;
        tx.inputs.push_back(in);
        TxOut o;
        o.value = 50 * kCoin - 1000 - i * 500;
        o.address = dest;
        tx.outputs.push_back(o);
        tx.inputs[0].signature = sign_input(key, tx, 0);
        CHECK(validate_tx_structure(tx));
        total_fees += 1000 + i * 500;
        txs.push_back(std::move(tx));
    }
    std::vector<Transaction> block_txs;
    block_txs.push_back(make_coinbase(block_subsidy(2) + total_fees, dest, 2));
    for (const auto& tx : txs) block_txs.push_back(tx);
    Block b = make_block(2, prev, block_txs);
    const VerifiedCacheStats before = verified_input_cache_stats();
    UtxoSet after = utxo;
    std::string err;
    CHECK(connect_block(b, after, &err));
    const VerifiedCacheStats after_stats = verified_input_cache_stats();
    CHECK(after_stats.misses >= before.misses + 4);
    CHECK(after_stats.inserts >= before.inserts + 4);
    for (const auto& tx : txs) {
        CHECK(after.get(OutPoint{tx.inputs[0].prev_txid, 0}) == nullptr);
        CHECK(after.get(OutPoint{txid(tx), 0}) != nullptr);
    }

    // Invalid signature anywhere rejects the whole multi-tx block, atomically.
    {
        Transaction bad = txs[2];
        bad.inputs[0].signature[0] ^= 0x01;
        Block bb = make_block(
            2, prev,
            {make_coinbase(block_subsidy(2) + total_fees, dest, 2), txs[0], txs[1], bad, txs[3]});
        UtxoSet copy = utxo;
        const size_t size_before = copy.size();
        CHECK(!connect_block(bb, copy, &err));
        CHECK(err.find("signature") != std::string::npos);
        CHECK(copy.size() == size_before);
    }

    // Mempool admission then block connection: verified once (cache hit).
    {
        clear_verified_input_cache();
        Mempool mp;
        UtxoSet one;
        OutPoint op{sha3_512(Bytes{'m', 'e', 'm'}), 0};
        CHECK(one.add(op, Utxo{50 * kCoin, addr, 0, false}));
        const int64_t relay_fee = static_cast<int64_t>(tx_size_for(1, 1));
        Transaction tx;
        tx.version = 1;
        tx.locktime = 0;
        TxIn in;
        in.prev_txid = op.txid;
        in.prev_vout = 0;
        in.sequence = 0xffffffffu;
        in.public_key = key.pk;
        tx.inputs.push_back(in);
        TxOut o;
        o.value = 50 * kCoin - relay_fee;
        o.address = dest;
        tx.outputs.push_back(o);
        tx.inputs[0].signature = sign_input(key, tx, 0);
        CHECK(mp.add(tx, one, 0, &err));
        const VerifiedCacheStats s1 = verified_input_cache_stats();
        CHECK(s1.inserts == 1);
        Block bm =
            make_block(2, prev, {make_coinbase(block_subsidy(2) + relay_fee, dest, 2), tx});
        UtxoSet two = one;
        CHECK(connect_block(bm, two, &err));
        const VerifiedCacheStats s2 = verified_input_cache_stats();
        CHECK(s2.hits >= s1.hits + 1);
        CHECK(s2.misses == s1.misses);
        CHECK(s2.inserts == s1.inserts);
        // Witness mutation keeps txid but changes wtxid -> no false cache hit.
        Transaction mutated = tx;
        CHECK(txid(mutated) == txid(tx));
        mutated.inputs[0].signature[0] ^= 0x01;
        CHECK(!verify_input_cached(mutated, 0, addr));
    }
    clear_verified_input_cache();
}

void test_wallet_codec_io() {
    // Bech32m checksum vector: BIP-350 valid bech32m "A1LQFN3A" (hrp "a", empty data).
    const std::vector<uint8_t> empty;
    const std::vector<uint8_t> ck = bech32m_create_checksum("a", empty);
    static const char kCharset[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    std::string ck_str;
    for (uint8_t v : ck) ck_str.push_back(kCharset[v]);
    CHECK(ck_str == "lqfn3a");

    Bytes sample(64);
    for (int i = 0; i < 64; ++i) sample[i] = static_cast<uint8_t>(i);
    const std::string encoded = encode_address(sample);
    CHECK(encoded ==
          "bqt1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0jqgfzyvjz2f389q5j52ev95hz7vp3xgengdfkxuurjw3m8s7nu0c869v46");
    Bytes decoded;
    CHECK(decode_address(encoded, decoded));
    CHECK(decoded == sample);

    std::string upper = encoded;
    for (char& c : upper) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    CHECK(decode_address(upper, decoded) && decoded == sample);

    std::string mixed = encoded;
    mixed[0] = 'B';
    CHECK(!decode_address(mixed, decoded));

    std::string mutated = encoded;
    mutated[10] = mutated[10] == 'q' ? 'p' : 'q';
    CHECK(!decode_address(mutated, decoded));

    std::string wrong_hrp = encoded;
    wrong_hrp.replace(0, 3, "btc");
    CHECK(!decode_address(wrong_hrp, decoded));

    const std::string truncated = encoded.substr(0, encoded.size() - 1);
    CHECK(!decode_address(truncated, decoded));

    CHECK(decode_address(to_hex(sample), decoded) && decoded == sample);
    CHECK(!decode_address(std::string(126, '0'), decoded));
    CHECK(!decode_address("", decoded));
    bool threw = false;
    try {
        (void)encode_address(Bytes(63, 0));
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CHECK(threw);

    // Plain wallet + hybrid sign/verify round-trip.
    HybridSigningKey key = hybrid_keygen();
    const Bytes addr = address_from_public_key(key.pk);
    const std::string plain = plain_wallet_text(1, addr, key);
    Wallet w;
    std::string err;
    CHECK(load_plain_wallet(plain, w, &err));
    CHECK(w.index == 1);
    CHECK(w.address == addr);
    CHECK(w.key.pk == key.pk);
    CHECK(verify_wallet_key(w, &err));

    std::string bad_plain = plain;
    const Bytes other_addr = sha3_512(Bytes{'o', 't', 'h', 'e', 'r'});
    const size_t apos = bad_plain.find("address=");
    const size_t aend = bad_plain.find('\n', apos);
    bad_plain.replace(apos + 8, aend - (apos + 8), to_hex(other_addr));
    Wallet bad;
    CHECK(!load_plain_wallet(bad_plain, bad, &err));
    CHECK(err.find("address does not match") != std::string::npos);
    CHECK(!load_plain_wallet("public_key=00\n", bad, &err));

    // Encrypted envelope (scrypt + AES-256-GCM).
    const std::string pass = "correct horse battery staple";
    Bytes salt = sha3_512(Bytes{'s', 'a', 'l', 't'});
    salt.resize(16);
    Bytes nonce = sha3_512(Bytes{'n', 'o', 'n', 'c', 'e'});
    nonce.resize(12);
    const std::string env = wallet_envelope(1, addr, plain, pass, salt, nonce);

    Wallet w2;
    CHECK(load_encrypted_wallet(env, pass, w2, &err));
    CHECK(w2.address == addr);
    CHECK(w2.index == 1);
    CHECK(w2.key.ml_sk == key.ml_sk && w2.key.slh_sk == key.slh_sk);

    CHECK(!load_encrypted_wallet(env, "wrong passphrase", w2, &err));
    CHECK(err.find("decryption failed") != std::string::npos);

    std::string bad_fmt = env;
    CHECK(replace_json_string_field(bad_fmt, "format", "NQ-WALLET-ENC-v2"));
    CHECK(!load_encrypted_wallet(bad_fmt, pass, w2, &err));
    CHECK(err.find("format") != std::string::npos);

    std::string bad_aad = env;
    CHECK(replace_json_string_field(bad_aad, "aad", "Nakamoto-Q wallet v2"));
    CHECK(!load_encrypted_wallet(bad_aad, pass, w2, &err));
    CHECK(err.find("AAD") != std::string::npos);

    std::string bad_addr = env;
    CHECK(replace_json_string_field(bad_addr, "address", to_hex(other_addr)));
    CHECK(!load_encrypted_wallet(bad_addr, pass, w2, &err));
    CHECK(err.find("envelope address mismatch") != std::string::npos);

    std::string bad_ct = env;
    size_t cpos = bad_ct.find("\"ciphertext\": \"");
    CHECK(cpos != std::string::npos);
    cpos += std::string("\"ciphertext\": \"").size();
    bad_ct[cpos] = bad_ct[cpos] == 'A' ? 'B' : 'A';
    CHECK(!load_encrypted_wallet(bad_ct, pass, w2, &err));
    CHECK(err.find("decryption failed") != std::string::npos);

    std::string bad_n = env;
    const size_t npos = bad_n.find("\"n\": 32768");
    CHECK(npos != std::string::npos);
    bad_n.replace(npos, std::string("\"n\": 32768").size(), "\"n\": 32767");
    CHECK(!load_encrypted_wallet(bad_n, pass, w2, &err));
    CHECK(err.find("scrypt") != std::string::npos);

    CHECK(!load_encrypted_wallet("{", pass, w2, &err));

    // New wallet creation (encrypt + reload + key self-check).
    Wallet created;
    std::string env_created;
    CHECK(create_encrypted_wallet("new passphrase", created, env_created, &err));
    CHECK(created.address.size() == kAddressSize);
    CHECK(!created.key.ml_sk.empty() && !created.key.slh_sk.empty());
    Wallet reloaded;
    CHECK(load_encrypted_wallet(env_created, "new passphrase", reloaded, &err));
    CHECK(reloaded.address == created.address);
    CHECK(reloaded.key.pk == created.key.pk);
    CHECK(!load_encrypted_wallet(env_created, "bad passphrase", reloaded, &err));
    CHECK(verify_wallet_key(reloaded, &err));
    const std::string wpath =
        (std::filesystem::temp_directory_path() / "nq_test_wallet.key.enc").string();
    std::remove(wpath.c_str());
    Wallet file_wallet;
    CHECK(create_wallet_file(wpath, "file passphrase", file_wallet, &err));
    Wallet file_loaded;
    CHECK(load_encrypted_wallet_file(wpath, "file passphrase", file_loaded, &err));
    CHECK(file_loaded.address == file_wallet.address);
    std::remove(wpath.c_str());
}

void test_wallet_build_tx() {
    HybridSigningKey key = hybrid_keygen();
    const Bytes addr = address_from_public_key(key.pk);
    const Bytes dest = sha3_512(Bytes{'d', 'e', 's', 't'});
    Wallet w;
    w.index = 1;
    w.address = addr;
    w.key = std::move(key);

    auto make_utxo = [&](uint8_t seed, int64_t value, uint64_t height, bool coinbase) {
        UtxoInput u;
        u.outpoint = OutPoint{sha3_512(Bytes{'w', seed}), 0};
        u.value = value;
        u.height = height;
        u.coinbase = coinbase;
        u.address = addr;
        return u;
    };
    const uint64_t rate = 1000;  // 1000 units per 1000 bytes = 1 unit/byte

    // Main: 50 BQT mature coinbase (height 1), tip 101, amount 1 BQT.
    const UtxoInput u50 = make_utxo(1, 50 * kCoin, 1, true);
    const UtxoInput u5 = make_utxo(2, 5 * kCoin, 0, false);
    TxPlan plan;
    std::string err;
    CHECK(build_transaction(w, {u50, u5}, dest, 1 * kCoin, rate, 101, Bytes{}, plan, &err));
    CHECK(plan.spent.size() == 1);
    CHECK(plan.spent[0].outpoint == u50.outpoint);
    CHECK(plan.tx.inputs.size() == 1);
    CHECK(plan.tx.outputs.size() == 2);
    CHECK(plan.tx.outputs[0].value == 1 * kCoin);
    CHECK(plan.tx.outputs[0].address == dest);
    CHECK(plan.tx.outputs[1].address == addr);
    CHECK(plan.size == tx_size_for(1, 2));
    CHECK(plan.size == 37323);
    CHECK(plan.fee == 37323);
    CHECK(plan.change == 50 * kCoin - 1 * kCoin - plan.fee);
    CHECK(plan.tx.outputs[1].value == plan.change);
    CHECK(validate_tx_structure(plan.tx));
    CHECK(verify_input(plan.tx, 0, addr));

    // Deterministic: reversed available order gives the same txid.
    TxPlan plan_rev;
    CHECK(build_transaction(w, {u5, u50}, dest, 1 * kCoin, rate, 101, Bytes{}, plan_rev, &err));
    CHECK(txid(plan_rev.tx) == txid(plan.tx));

    // connect_block accepts the built tx (coinbase UTXO height 1 mature at 101).
    UtxoSet utxo;
    CHECK(utxo.add(u50.outpoint, Utxo{u50.value, addr, u50.height, true}));
    Block b = make_block(101, sha3_512(Bytes{'p'}),
                         {make_coinbase(block_subsidy(101) + plan.fee, dest), plan.tx});
    {
        UtxoSet copy = utxo;
        CHECK(connect_block(b, copy, &err));
        CHECK(copy.get(u50.outpoint) == nullptr);
        CHECK(copy.get(OutPoint{txid(plan.tx), 0}) != nullptr);
        const Utxo* ch = copy.get(OutPoint{txid(plan.tx), 1});
        CHECK(ch != nullptr && ch->value == plan.change && ch->address == addr);
    }

    // Immature coinbase excluded -> insufficient funds.
    const UtxoInput u_imm = make_utxo(3, 50 * kCoin, 50, true);  // mature at 150
    TxPlan tmp;
    CHECK(!build_transaction(w, {u_imm}, dest, 1 * kCoin, rate, 100, Bytes{}, tmp, &err));
    CHECK(err.find("insufficient") != std::string::npos);

    // Exact match: no change output, fee == size(1,1).
    const int64_t size1 = static_cast<int64_t>(tx_size_for(1, 1));
    CHECK(size1 == 37247);
    const UtxoInput u_exact = make_utxo(4, 1 * kCoin + size1, 0, false);
    CHECK(build_transaction(w, {u_exact}, dest, 1 * kCoin, rate, 0, Bytes{}, tmp, &err));
    CHECK(tmp.tx.outputs.size() == 1);
    CHECK(tmp.change == 0);
    CHECK(tmp.fee == size1);
    CHECK(tmp.size == static_cast<size_t>(size1));

    // Change below kDust is added to the fee (no change output).
    const UtxoInput u_dust = make_utxo(5, 1 * kCoin + size1 + (kDust - 1), 0, false);
    CHECK(build_transaction(w, {u_dust}, dest, 1 * kCoin, rate, 0, Bytes{}, tmp, &err));
    CHECK(tmp.tx.outputs.size() == 1);
    CHECK(tmp.change == 0);
    CHECK(tmp.fee == size1 + (kDust - 1));
    CHECK(tmp.size == static_cast<size_t>(size1));

    // Multi-input: 2 BQT (not enough alone) + 1 BQT -> 2 inputs, 2 outputs.
    const UtxoInput ua = make_utxo(6, 2 * kCoin, 0, false);
    const UtxoInput ub = make_utxo(7, 1 * kCoin, 0, false);
    CHECK(build_transaction(w, {ua, ub}, dest, 2 * kCoin, rate, 0, Bytes{}, tmp, &err));
    CHECK(tmp.spent.size() == 2);
    CHECK(tmp.tx.inputs.size() == 2);
    CHECK(tmp.tx.outputs.size() == 2);
    CHECK(tmp.size == tx_size_for(2, 2));
    CHECK(tmp.fee == static_cast<int64_t>(tx_size_for(2, 2)));
    CHECK(tmp.change == 3 * kCoin - 2 * kCoin - tmp.fee);
    CHECK(verify_input(tmp.tx, 0, addr));
    CHECK(verify_input(tmp.tx, 1, addr));

    // Rejections.
    CHECK(!build_transaction(w, {u50}, dest, 0, rate, 101, Bytes{}, tmp, &err));
    CHECK(err.find("amount") != std::string::npos);
    CHECK(!build_transaction(w, {u50}, Bytes(10, 0), 1000, rate, 101, Bytes{}, tmp, &err));
    CHECK(err.find("recipient") != std::string::npos);
    CHECK(!build_transaction(w, {u50}, dest, 1000, 999, 101, Bytes{}, tmp, &err));
    CHECK(err.find("fee rate") != std::string::npos);
    UtxoInput foreign = u50;
    foreign.address = dest;
    CHECK(!build_transaction(w, {foreign}, dest, 1000, rate, 101, Bytes{}, tmp, &err));
    CHECK(err.find("does not belong") != std::string::npos);
    CHECK(!build_transaction(w, {u50, u50}, dest, 1000, rate, 101, Bytes{}, tmp, &err));
    CHECK(err.find("duplicate") != std::string::npos);
    CHECK(!build_transaction(w, {u50}, dest, 51 * kCoin, rate, 101, Bytes{}, tmp, &err));
    CHECK(err.find("insufficient") != std::string::npos);

    // Batch: 1 input -> 100 outputs (one witness pays for all payments).
    {
        std::vector<Payment> payments;
        for (int i = 0; i < 100; ++i) {
            Payment p;
            p.address = sha3_512(Bytes{'b', 'a', 't', 'c', 'h', static_cast<uint8_t>(i)});
            p.amount = 1000;
            payments.push_back(p);
        }
        TxPlan batch;
        CHECK(build_transaction_batch(w, {u50}, payments, rate, 101, Bytes{}, batch, &err));
        CHECK(batch.spent.size() == 1);
        CHECK(batch.tx.inputs.size() == 1);
        CHECK(batch.tx.outputs.size() == 101);
        CHECK(batch.size == tx_size_for(1, 101));
        CHECK(batch.size == 44847);
        CHECK(batch.fee == static_cast<int64_t>(batch.size));
        CHECK(batch.change == 50 * kCoin - 100000 - batch.fee);
        CHECK(batch.tx.outputs[0].address == payments[0].address);
        CHECK(batch.tx.outputs[0].value == 1000);
        CHECK(batch.tx.outputs[99].address == payments[99].address);
        CHECK(batch.tx.outputs[99].value == 1000);
        CHECK(batch.tx.outputs[100].address == addr);
        CHECK(batch.tx.outputs[100].value == batch.change);
        CHECK(batch.size / payments.size() < 500);
        CHECK(validate_tx_structure(batch.tx));
        CHECK(verify_input(batch.tx, 0, addr));

        UtxoSet buset;
        CHECK(buset.add(u50.outpoint, Utxo{u50.value, addr, u50.height, true}));
        Block bb = make_block(101, sha3_512(Bytes{'b', 'a', 't', 'c', 'h'}),
                              {make_coinbase(block_subsidy(101) + batch.fee, dest), batch.tx});
        CHECK(connect_block(bb, buset, &err));
        CHECK(buset.get(u50.outpoint) == nullptr);
        const Utxo* paid0 = buset.get(OutPoint{txid(batch.tx), 0});
        CHECK(paid0 != nullptr && paid0->value == 1000 &&
              paid0->address == payments[0].address);
    }

    // Batch keeps largest-first minimal input selection (1 big input preferred).
    {
        const UtxoInput u_small = make_utxo(11, 3 * kCoin, 0, false);
        std::vector<Payment> two = {{dest, 1000}, {dest, 1000}};
        TxPlan bp;
        CHECK(build_transaction_batch(w, {u_small, u50}, two, rate, 101, Bytes{}, bp, &err));
        CHECK(bp.spent.size() == 1);
        CHECK(bp.spent[0].outpoint == u50.outpoint);
        CHECK(bp.tx.outputs.size() == 3);  // 2 payments + change
    }

    // Batch needing 2 inputs, and batch rejections.
    {
        std::vector<Payment> two_big = {{dest, 1 * kCoin}, {dest, 1 * kCoin}};
        TxPlan bp;
        CHECK(build_transaction_batch(w, {ua, ub}, two_big, rate, 0, Bytes{}, bp, &err));
        CHECK(bp.spent.size() == 2);
        CHECK(bp.tx.outputs.size() == 3);
        CHECK(bp.size == tx_size_for(2, 3));
        CHECK(bp.fee == static_cast<int64_t>(bp.size));

        CHECK(!build_transaction_batch(w, {u50}, {}, rate, 101, Bytes{}, bp, &err));
        CHECK(err.find("no payments") != std::string::npos);
        CHECK(!build_transaction_batch(w, {u50}, {{Bytes(10, 0), 1000}}, rate, 101, Bytes{}, bp,
                                       &err));
        CHECK(err.find("recipient") != std::string::npos);
        CHECK(!build_transaction_batch(w, {u50}, {{dest, 0}}, rate, 101, Bytes{}, bp, &err));
        CHECK(err.find("amount") != std::string::npos);
        CHECK(!build_transaction_batch(w, {u50}, {{dest, kMaxMoney}, {dest, kMaxMoney}}, rate, 101,
                                       Bytes{}, bp, &err));
        CHECK(err.find("output sum") != std::string::npos);
        std::vector<Payment> huge(14000);
        for (auto& p : huge) p = Payment{dest, 1000};
        CHECK(!build_transaction_batch(w, {u50}, huge, rate, 101, Bytes{}, bp, &err));
        CHECK(err.find("too large") != std::string::npos);
    }

    // Sweep: spends every eligible UTXO into one output minus fee.
    {
        TxPlan sp;
        CHECK(build_sweep_transaction(w, {u50, u5}, Bytes{}, rate, 101, sp, &err));
        CHECK(sp.spent.size() == 2);
        CHECK(sp.tx.inputs.size() == 2);
        CHECK(sp.tx.outputs.size() == 1);
        CHECK(sp.tx.outputs[0].address == addr);
        CHECK(sp.size == tx_size_for(2, 1));
        CHECK(sp.fee == static_cast<int64_t>(sp.size));
        CHECK(sp.change == 0);
        CHECK(sp.tx.outputs[0].value == (50 + 5) * kCoin - sp.fee);
        CHECK(verify_input(sp.tx, 0, addr));
        CHECK(verify_input(sp.tx, 1, addr));

        CHECK(build_sweep_transaction(w, {u50, u5}, dest, rate, 101, sp, &err));
        CHECK(sp.tx.outputs.size() == 1 && sp.tx.outputs[0].address == dest);

        TxPlan sp2;
        CHECK(build_sweep_transaction(w, {u_imm, u5}, Bytes{}, rate, 100, sp2, &err));
        CHECK(sp2.spent.size() == 1 && sp2.spent[0].outpoint == u5.outpoint);

        CHECK(!build_sweep_transaction(w, {}, Bytes{}, rate, 0, sp, &err));
        CHECK(err.find("insufficient") != std::string::npos);
        CHECK(!build_sweep_transaction(w, {u_imm}, Bytes{}, rate, 100, sp, &err));
        CHECK(err.find("insufficient") != std::string::npos);
        CHECK(!build_sweep_transaction(w, {u50}, Bytes(5, 0), rate, 101, sp, &err));
        CHECK(err.find("destination") != std::string::npos);

        const UtxoInput u_tiny = make_utxo(12, size1 + kDust - 1, 0, false);
        CHECK(!build_sweep_transaction(w, {u_tiny}, Bytes{}, rate, 0, sp, &err));
        CHECK(err.find("below dust") != std::string::npos);
        const UtxoInput u_nofee = make_utxo(13, size1, 0, false);
        CHECK(!build_sweep_transaction(w, {u_nofee}, Bytes{}, rate, 0, sp, &err));
        CHECK(err.find("insufficient") != std::string::npos);
    }
}

std::string plain_authority_text(uint32_t index, const Bytes& id, const HybridSigningKey& key) {
    std::string s = "NAKAMOTO-Q AUTHORITY v1\n";
    s += "index=" + std::to_string(index) + "\n";
    s += "authority_id=" + to_hex(id) + "\n";
    s += "public_key=" + to_hex(key.pk) + "\n";
    s += "ml_dsa_sk=" + to_hex(key.ml_sk) + "\n";
    s += "slh_dsa_sk=" + to_hex(key.slh_sk) + "\n";
    return s;
}

std::string authority_envelope(uint32_t index, const Bytes& id, const std::string& plain,
                               const std::string& pass, const Bytes& salt, const Bytes& nonce) {
    Bytes key(32, 0);
    const unsigned long long maxmem = 128ULL * 8 * (32768 + 1 + 2) * 2ULL + (1ULL << 20);
    if (EVP_PBE_scrypt(pass.data(), pass.size(), salt.data(), salt.size(), 32768, 8, 1, maxmem,
                       key.data(), key.size()) != 1) {
        throw std::runtime_error("test scrypt failed");
    }
    Bytes ct;
    if (!test_aes_gcm_encrypt(key, nonce, "Nakamoto-Q authority v1", plain, ct)) {
        throw std::runtime_error("test aes failed");
    }
    std::string json = "{";
    json += "\"format\": \"NQ-AUTHORITY-ENC-v1\", ";
    json += "\"index\": " + std::to_string(index) + ", ";
    json += "\"authority_id\": \"" + to_hex(id) + "\", ";
    json += "\"kdf\": {\"name\": \"scrypt\", \"n\": 32768, \"r\": 8, \"p\": 1, \"salt\": \"" +
            b64_encode(salt) + "\"}, ";
    json += "\"cipher\": \"AES-256-GCM\", ";
    json += "\"aad\": \"Nakamoto-Q authority v1\", ";
    json += "\"nonce\": \"" + b64_encode(nonce) + "\", ";
    json += "\"ciphertext\": \"" + b64_encode(ct) + "\"}";
    return json;
}

std::string authorities_json(const std::vector<HybridSigningKey>& keys, uint64_t quorum = 5) {
    std::string json = "{\n";
    json += "  \"chain\": \"Bitquantique\",\n";
    json += "  \"genesis_name\": \"Exode\",\n";
    json += "  \"committee_size\": " + std::to_string(keys.size()) + ",\n";
    json += "  \"quorum\": " + std::to_string(quorum) + ",\n";
    json += "  \"authorities\": [\n";
    for (size_t i = 0; i < keys.size(); ++i) {
        const Bytes id = authority_id_from_public_key(keys[i].pk);
        json += "    { \"index\": " + std::to_string(i) + ", \"authority_id\": \"" + to_hex(id) +
                "\", \"public_key\": \"" + to_hex(keys[i].pk) +
                "\", \"public_key_algorithm\": \"ML-DSA-87 || SLH-DSA-SHAKE-256s\" }";
        json += (i + 1 < keys.size()) ? ",\n" : "\n";
    }
    json += "  ]\n}\n";
    return json;
}

void test_authority(const ChainTestFixture& f) {
    const Bytes id0 = authority_id_from_public_key(f.auth_keys[0].pk);
    {
        static const char kDom[] = "NQ-AUTH-v1";
        Bytes in(kDom, kDom + sizeof(kDom) - 1);
        in.insert(in.end(), f.auth_keys[0].pk.begin(), f.auth_keys[0].pk.end());
        CHECK(id0 == sha3_512(in));
        bool threw = false;
        try {
            (void)authority_id_from_public_key(Bytes(10, 0));
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CHECK(threw);
    }

    // Plain authority + verify (hybrid sign/verify round-trip).
    const std::string plain = plain_authority_text(0, id0, f.auth_keys[0]);
    AuthorityKey ak;
    std::string err;
    CHECK(load_plain_authority(plain, ak, &err));
    CHECK(ak.index == 0);
    CHECK(ak.authority_id == id0);
    CHECK(ak.public_key == f.auth_keys[0].pk);
    CHECK(verify_authority_key(ak, &err));

    std::string bad_plain = plain;
    const Bytes other_id = sha3_512(Bytes{'x'});
    const size_t ipos = bad_plain.find("authority_id=");
    const size_t iend = bad_plain.find('\n', ipos);
    bad_plain.replace(ipos + 13, iend - (ipos + 13), to_hex(other_id));
    AuthorityKey bad;
    CHECK(!load_plain_authority(bad_plain, bad, &err));
    CHECK(err.find("does not match") != std::string::npos);
    CHECK(!load_plain_authority("public_key=00\n", bad, &err));

    // Encrypted envelope (scrypt + AES-256-GCM, authority AAD).
    const std::string pass = "authority passphrase";
    Bytes salt = sha3_512(Bytes{'s', 'a', 'l', 't'});
    salt.resize(16);
    Bytes nonce = sha3_512(Bytes{'n', 'o', 'n', 'c', 'e'});
    nonce.resize(12);
    const std::string env = authority_envelope(0, id0, plain, pass, salt, nonce);
    AuthorityKey ak2;
    CHECK(load_encrypted_authority(env, pass, ak2, &err));
    CHECK(ak2.authority_id == id0 && ak2.key.ml_sk == f.auth_keys[0].ml_sk);
    CHECK(!load_encrypted_authority(env, "wrong", ak2, &err));
    CHECK(err.find("decryption failed") != std::string::npos);
    std::string bad_aad = env;
    CHECK(replace_json_string_field(bad_aad, "aad", "Nakamoto-Q wallet v1"));
    CHECK(!load_encrypted_authority(bad_aad, pass, ak2, &err));
    CHECK(err.find("AAD") != std::string::npos);
    std::string bad_fmt = env;
    CHECK(replace_json_string_field(bad_fmt, "format", "NQ-WALLET-ENC-v1"));
    CHECK(!load_encrypted_authority(bad_fmt, pass, ak2, &err));
    std::string bad_id = env;
    CHECK(replace_json_string_field(bad_id, "authority_id", to_hex(other_id)));
    CHECK(!load_encrypted_authority(bad_id, pass, ak2, &err));
    CHECK(err.find("authority_id mismatch") != std::string::npos);

    // Parse authorities JSON (fixture: 7 keys, quorum 5).
    AuthoritySet set;
    CHECK(parse_authorities_json(authorities_json(f.auth_keys), set, &err));
    CHECK(set.public_keys.size() == 7);
    CHECK(set.quorum == 5);
    for (size_t i = 0; i < 7; ++i) CHECK(set.public_keys[i] == f.auth_keys[i].pk);
    CHECK(!parse_authorities_json("{}", set, &err));
    CHECK(!parse_authorities_json(authorities_json(f.auth_keys, 8), set, &err));
    std::string bad_committee = authorities_json(f.auth_keys);
    const size_t cpos = bad_committee.find("\"committee_size\": 7");
    CHECK(cpos != std::string::npos);
    bad_committee.replace(cpos, std::string("\"committee_size\": 7").size(),
                          "\"committee_size\": 6");
    CHECK(!parse_authorities_json(bad_committee, set, &err));
    std::string dup = authorities_json(f.auth_keys);
    const size_t dpos = dup.find("\"index\": 1");
    CHECK(dpos != std::string::npos);
    dup.replace(dpos, std::string("\"index\": 1").size(), "\"index\": 0");
    CHECK(!parse_authorities_json(dup, set, &err));
    std::string bad_id_json = authorities_json(f.auth_keys);
    const size_t apos = bad_id_json.find("\"authority_id\": \"");
    CHECK(apos != std::string::npos);
    const size_t astart = apos + std::string("\"authority_id\": \"").size();
    bad_id_json[astart] = bad_id_json[astart] == '0' ? '1' : '0';
    CHECK(!parse_authorities_json(bad_id_json, set, &err));

    // Sign a checkpoint at height 100 with 5 authorities; reuse signatures.
    const Bytes block_hash = sha3_512(Bytes{'b', 'l', 'o', 'c', 'k', '1', '0', '0'});
    std::vector<CheckpointSig> sigs;
    for (uint32_t i = 0; i < 5; ++i) {
        const Bytes aid = authority_id_from_public_key(f.auth_keys[i].pk);
        AuthorityKey k;
        CHECK(load_plain_authority(plain_authority_text(i, aid, f.auth_keys[i]), k, &err));
        CHECK(k.index == i);
        CheckpointSig sig;
        CHECK(sign_checkpoint(k, 100, block_hash, sig, &err));
        CHECK(sig.signer_index == i);
        CHECK(sig.signature.size() == kHybridSignatureSize);
        CHECK(hybrid_verify(f.auth_keys[i].pk, checkpoint_message(100, block_hash),
                            sig.signature));
        sigs.push_back(sig);
    }
    {
        CheckpointSig sig;
        CHECK(!sign_checkpoint(ak, 105, block_hash, sig, &err));
        CHECK(err.find("multiple") != std::string::npos);
        CHECK(!sign_checkpoint(ak, 100, Bytes(10, 0), sig, &err));
    }

    // Fragment JSON round-trip.
    const std::string frag_json = signature_fragment_to_json(sigs[0]);
    CheckpointSig frag;
    CHECK(parse_signature_fragment_json(frag_json, frag, &err));
    CHECK(frag.signer_index == 0 && frag.signature == sigs[0].signature);
    CHECK(!parse_signature_fragment_json("{}", frag, &err));

    // Assemble 5/7.
    SignedCheckpoint cp;
    CHECK(assemble_checkpoint(set, 100, block_hash, sigs, cp, &err));
    CHECK(cp.height == 100);
    CHECK(cp.block_hash == block_hash);
    CHECK(cp.signatures.size() == 5);
    CHECK(verify_checkpoint(set, cp));
    const std::string cp_json = checkpoint_to_json(cp);
    SignedCheckpoint cp2;
    CHECK(parse_checkpoint_json(cp_json, cp2, &err));
    CHECK(cp2.height == 100 && cp2.block_hash == block_hash && cp2.signatures.size() == 5);
    CHECK(verify_checkpoint(set, cp2));

    // Only 4 signatures -> quorum not reached.
    std::vector<CheckpointSig> four(sigs.begin(), sigs.begin() + 4);
    CHECK(!assemble_checkpoint(set, 100, block_hash, four, cp, &err));
    CHECK(err.find("quorum") != std::string::npos);
    // Duplicate signer.
    std::vector<CheckpointSig> dup_sigs = sigs;
    dup_sigs[4].signer_index = 0;
    CHECK(!assemble_checkpoint(set, 100, block_hash, dup_sigs, cp, &err));
    CHECK(err.find("duplicate") != std::string::npos);
    // Out-of-range signer.
    std::vector<CheckpointSig> oor = sigs;
    oor[4].signer_index = 7;
    CHECK(!assemble_checkpoint(set, 100, block_hash, oor, cp, &err));
    CHECK(err.find("out of range") != std::string::npos);
    // Tampered signature.
    std::vector<CheckpointSig> bad_sig = sigs;
    bad_sig[2].signature[0] ^= 0x01;
    CHECK(!assemble_checkpoint(set, 100, block_hash, bad_sig, cp, &err));
    CHECK(err.find("invalid signature") != std::string::npos);
    // Wrong block hash / height invalidates signatures.
    Bytes other_hash = block_hash;
    other_hash[0] ^= 0x01;
    CHECK(!assemble_checkpoint(set, 100, other_hash, sigs, cp, &err));
    CHECK(err.find("invalid signature") != std::string::npos);
    CHECK(!assemble_checkpoint(set, 200, block_hash, sigs, cp, &err));

    // Real project files (when run from chain/): genesis checkpoint verifies.
    {
        std::ifstream fin1("../genesis_checkpoint.json");
        std::ifstream fin2("../public/authorities_public.json");
        if (fin1 && fin2) {
            std::ostringstream s1, s2;
            s1 << fin1.rdbuf();
            s2 << fin2.rdbuf();
            AuthoritySet real_set;
            SignedCheckpoint real_cp;
            CHECK(parse_authorities_json(s2.str(), real_set, &err));
            CHECK(parse_checkpoint_json(s1.str(), real_cp, &err));
            CHECK(real_cp.height == 0);
            CHECK(verify_checkpoint(real_set, real_cp));
        }
    }
}

void test_p2p_codec() {
    // Message framing.
    const Bytes payload = from_hex("01020304");
    const Bytes raw = encode_message(MsgType::Ping, payload);
    MsgType t;
    Bytes p;
    std::string err;
    CHECK(decode_message(raw, 1000, t, p, &err));
    CHECK(t == MsgType::Ping && p == payload);
    CHECK(!decode_message(raw, 2, t, p, &err));  // too large
    Bytes bad = raw;
    bad[0] ^= 0x01;
    CHECK(!decode_message(bad, 1000, t, p, &err));
    CHECK(!decode_message(Bytes(5, 0), 1000, t, p, &err));
    Bytes trailing = raw;
    trailing.push_back(0);
    CHECK(!decode_message(trailing, 1000, t, p, &err));

    // Version roundtrip.
    VersionMsg v;
    v.version = 1;
    v.network = "Bitquantique-regtest";
    v.start_height = 42;
    v.tip_hash = sha3_512(Bytes{'t'});
    v.nonce = 7;
    VersionMsg v2;
    CHECK(decode_version(encode_version(v), v2, &err));
    CHECK(v2.version == 1 && v2.network == v.network && v2.start_height == 42 &&
          v2.tip_hash == v.tip_hash && v2.nonce == 7);
    CHECK(!decode_version(Bytes{1, 2, 3}, v2, &err));

    // Inv roundtrip + caps.
    InvMsg inv;
    inv.items.push_back(InvItem{1, sha3_512(Bytes{'a'})});
    inv.items.push_back(InvItem{2, sha3_512(Bytes{'b'})});
    InvMsg inv2;
    CHECK(decode_inv(encode_inv(inv), 10, inv2, &err));
    CHECK(inv2.items.size() == 2 && inv2.items[0].type == 1 &&
          inv2.items[0].hash == inv.items[0].hash);
    CHECK(!decode_inv(encode_inv(inv), 1, inv2, &err));  // too many items
    Bytes inv_raw = encode_inv(inv);
    inv_raw[4] = 3;  // bad first item type
    CHECK(!decode_inv(inv_raw, 10, inv2, &err));
    CHECK(!decode_inv(Bytes(inv_raw.begin(), inv_raw.end() - 1), 10, inv2, &err));

    // Checkpoint roundtrip + malformed.
    SignedCheckpoint cp;
    cp.height = 100;
    cp.block_hash = sha3_512(Bytes{'c'});
    CheckpointSig s;
    s.signer_index = 0;
    s.signature = Bytes(kHybridSignatureSize, 0xAA);
    cp.signatures.push_back(s);
    SignedCheckpoint cp2;
    CHECK(decode_checkpoint(encode_checkpoint(cp), cp2, &err));
    CHECK(cp2.height == 100 && cp2.block_hash == cp.block_hash &&
          cp2.signatures.size() == 1 && cp2.signatures[0].signature == s.signature);
    const Bytes cp_raw = encode_checkpoint(cp);
    CHECK(!decode_checkpoint(Bytes(cp_raw.begin(), cp_raw.end() - 1), cp2, &err));
    Bytes cp_trailing = cp_raw;
    cp_trailing.push_back(0);
    CHECK(!decode_checkpoint(cp_trailing, cp2, &err));

    // Tx/block strict deserialization roundtrip + malformed inputs.
    HybridSigningKey key = hybrid_keygen();
    const Bytes addr = address_from_public_key(key.pk);
    Transaction tx;
    {
        TxIn in;
        in.prev_txid = sha3_512(Bytes{'p', 'r', 'e', 'v'});
        in.prev_vout = 0;
        in.public_key = key.pk;
        in.signature = Bytes(kHybridSignatureSize, 1);
        tx.inputs.push_back(in);
        TxOut o;
        o.value = 1000;
        o.address = addr;
        tx.outputs.push_back(o);
    }
    const Bytes tx_raw = serialize_tx_full(tx);
    Transaction tx2;
    CHECK(deserialize_tx_full(tx_raw, tx2, &err));
    CHECK(serialize_tx_full(tx2) == tx_raw);
    CHECK(!deserialize_tx_full(Bytes(tx_raw.begin(), tx_raw.end() - 1), tx2, &err));
    Bytes tx_trailing = tx_raw;
    tx_trailing.push_back(0);
    CHECK(!deserialize_tx_full(tx_trailing, tx2, &err));
    CHECK(!deserialize_tx_full(Bytes(4, 0), tx2, &err));
    // Huge input count rejected before allocation.
    Bytes huge;
    put_u32_le(huge, 1);
    put_u32_le(huge, 100000);
    CHECK(!deserialize_tx_full(huge, tx2, &err));

    Block b = make_block(1, sha3_512(Bytes{'p'}), {make_coinbase(50 * kCoin, addr), tx});
    const Bytes b_raw = serialize_block(b);
    Block b2;
    CHECK(deserialize_block(b_raw, b2, &err));
    CHECK(serialize_block(b2) == b_raw);
    CHECK(!deserialize_block(Bytes(b_raw.begin(), b_raw.end() - 1), b2, &err));
    Bytes b_trailing = b_raw;
    b_trailing.push_back(0);
    CHECK(!deserialize_block(b_trailing, b2, &err));
    CHECK(!deserialize_block(Bytes(10, 0), b2, &err));

    // Locator (getblocks/getheaders) and Headers codecs.
    LocatorMsg loc;
    loc.version = 1;
    loc.locator_hashes.push_back(sha3_512(Bytes{'l', '1'}));
    loc.locator_hashes.push_back(sha3_512(Bytes{'l', '2'}));
    loc.stop_hash.assign(64, 0);
    LocatorMsg loc2;
    CHECK(decode_locator(encode_locator(loc), 64, loc2, &err));
    CHECK(loc2.version == 1 && loc2.locator_hashes.size() == 2 &&
          loc2.locator_hashes[0] == loc.locator_hashes[0] &&
          loc2.locator_hashes[1] == loc.locator_hashes[1] && loc2.stop_hash == loc.stop_hash);
    CHECK(!decode_locator(encode_locator(loc), 1, loc2, &err));
    const Bytes loc_raw = encode_locator(loc);
    CHECK(!decode_locator(Bytes(loc_raw.begin(), loc_raw.end() - 1), 64, loc2, &err));
    Bytes loc_trailing = loc_raw;
    loc_trailing.push_back(0);
    CHECK(!decode_locator(loc_trailing, 64, loc2, &err));
    Bytes loc_huge;
    put_u32_le(loc_huge, 1);
    put_u32_le(loc_huge, 100000);
    CHECK(!decode_locator(loc_huge, 64, loc2, &err));

    HeadersMsg hm;
    hm.headers.push_back(b.header);
    BlockHeader h2 = b.header;
    h2.height = 2;
    h2.prev_hash = block_hash(b.header);
    h2.nonce += 1;
    hm.headers.push_back(h2);
    HeadersMsg hm2;
    CHECK(decode_headers(encode_headers(hm), 10, hm2, &err));
    CHECK(hm2.headers.size() == 2 && hm2.headers[0].height == 1 &&
          hm2.headers[1].height == 2 && hm2.headers[1].prev_hash == h2.prev_hash &&
          hm2.headers[1].nonce == h2.nonce);
    CHECK(!decode_headers(encode_headers(hm), 1, hm2, &err));
    const Bytes hm_raw = encode_headers(hm);
    CHECK(!decode_headers(Bytes(hm_raw.begin(), hm_raw.end() - 1), 10, hm2, &err));
    Bytes hm_trailing = hm_raw;
    hm_trailing.push_back(0);
    CHECK(!decode_headers(hm_trailing, 10, hm2, &err));
    Bytes hm_huge;
    put_u32_le(hm_huge, 100000);
    CHECK(!decode_headers(hm_huge, 2000, hm2, &err));
    CHECK(decode_headers(Bytes{0, 0, 0, 0}, 10, hm2, &err) && hm2.headers.empty());

    // Compact block relay codecs (BIP152-style, strict bounds).
    SendCmpctMsg sc;
    sc.version = 1;
    sc.enabled = true;
    SendCmpctMsg sc2;
    CHECK(decode_sendcmpct(encode_sendcmpct(sc), sc2, &err));
    CHECK(sc2.version == 1 && sc2.enabled);
    const Bytes sc_raw = encode_sendcmpct(sc);
    CHECK(!decode_sendcmpct(Bytes(sc_raw.begin(), sc_raw.end() - 1), sc2, &err));
    Bytes sc_trailing = sc_raw;
    sc_trailing.push_back(0);
    CHECK(!decode_sendcmpct(sc_trailing, sc2, &err));
    Bytes sc_bad = sc_raw;
    sc_bad[4] = 2;
    CHECK(!decode_sendcmpct(sc_bad, sc2, &err));

    CompactBlockRequest cbr;
    cbr.block_hash = block_hash(b.header);
    CompactBlockRequest cbr2;
    CHECK(decode_compact_block_request(encode_compact_block_request(cbr), cbr2, &err));
    CHECK(cbr2.block_hash == cbr.block_hash);
    CHECK(!decode_compact_block_request(Bytes(63, 0), cbr2, &err));
    CHECK(!decode_compact_block_request(Bytes(65, 0), cbr2, &err));

    CompactBlockMsg cbm;
    cbm.header = b.header;
    cbm.coinbase = b.txs[0];
    const Bytes wid = wtxid(tx);
    cbm.short_ids.emplace_back(wid.begin(), wid.begin() + kCompactShortIdSize);
    cbm.short_ids.push_back(Bytes(kCompactShortIdSize, 0xAB));
    CompactBlockMsg cbm2;
    CHECK(decode_compact_block(encode_compact_block(cbm), 100, cbm2, &err));
    CHECK(cbm2.header.height == b.header.height && cbm2.header.nonce == b.header.nonce);
    CHECK(txid(cbm2.coinbase) == txid(cbm.coinbase));
    CHECK(cbm2.short_ids.size() == 2 && cbm2.short_ids[0] == cbm.short_ids[0] &&
          cbm2.short_ids[1] == cbm.short_ids[1]);
    CHECK(!decode_compact_block(encode_compact_block(cbm), 2, cbm2, &err));
    CHECK(!decode_compact_block(encode_compact_block(cbm), 1, cbm2, &err));
    const Bytes cbm_raw = encode_compact_block(cbm);
    CHECK(!decode_compact_block(Bytes(cbm_raw.begin(), cbm_raw.end() - 1), 100, cbm2, &err));
    Bytes cbm_trailing = cbm_raw;
    cbm_trailing.push_back(0);
    CHECK(!decode_compact_block(cbm_trailing, 100, cbm2, &err));
    Bytes cbm_short;
    put_u32_le(cbm_short, 1);
    cbm_short.push_back(0);  // non-coinbase tx payload: invalid length
    CHECK(!decode_compact_block(cbm_short, 100, cbm2, &err));

    GetBlockTxnMsg gbt;
    gbt.block_hash = block_hash(b.header);
    gbt.indexes = {1, 3};
    GetBlockTxnMsg gbt2;
    CHECK(decode_get_block_txn(encode_get_block_txn(gbt), 10, gbt2, &err));
    CHECK(gbt2.block_hash == gbt.block_hash && gbt2.indexes == gbt.indexes);
    CHECK(!decode_get_block_txn(encode_get_block_txn(gbt), 1, gbt2, &err));
    const Bytes gbt_raw = encode_get_block_txn(gbt);
    CHECK(!decode_get_block_txn(Bytes(gbt_raw.begin(), gbt_raw.end() - 1), 10, gbt2, &err));
    Bytes gbt_trailing = gbt_raw;
    gbt_trailing.push_back(0);
    CHECK(!decode_get_block_txn(gbt_trailing, 10, gbt2, &err));
    Bytes gbt_huge;
    gbt_huge.assign(64, 0);
    put_u32_le(gbt_huge, 100000);
    CHECK(!decode_get_block_txn(gbt_huge, 10000, gbt2, &err));

    BlockTxnMsg bt;
    bt.block_hash = block_hash(b.header);
    bt.txs.emplace_back(1, tx);
    BlockTxnMsg bt2;
    CHECK(decode_block_txn(encode_block_txn(bt), 10, bt2, &err));
    CHECK(bt2.block_hash == bt.block_hash && bt2.txs.size() == 1 &&
          bt2.txs[0].first == 1 && txid(bt2.txs[0].second) == txid(tx));
    CHECK(!decode_block_txn(encode_block_txn(bt), 0, bt2, &err));
    const Bytes bt_raw = encode_block_txn(bt);
    CHECK(!decode_block_txn(Bytes(bt_raw.begin(), bt_raw.end() - 1), 10, bt2, &err));
    Bytes bt_trailing = bt_raw;
    bt_trailing.push_back(0);
    CHECK(!decode_block_txn(bt_trailing, 10, bt2, &err));
}

void drain_net(std::map<uint64_t, std::unique_ptr<P2PNode>>& net) {
    for (int guard = 0; guard < 1000; ++guard) {
        bool moved = false;
        for (auto& [id, node] : net) {
            auto out = node->take_outbox();
            for (auto& [peer, raw] : out) {
                auto it = net.find(peer);
                if (it == net.end()) continue;
                if (node->is_banned(peer)) continue;
                it->second->on_message(id, raw);
                moved = true;
            }
        }
        if (!moved) break;
    }
}

void test_p2p_nodes(const ChainTestFixture& f) {
    const uint64_t t0 = kGenesisTimestamp;
    HybridSigningKey wallet_key = hybrid_keygen();
    const Bytes wallet_addr = address_from_public_key(wallet_key.pk);
    const Bytes dest = sha3_512(Bytes{'d', 'e', 's', 't'});

    // Base chain: blocks 1..101; block 1 coinbase 50 BQT to wallet (mature at 101),
    // other coinbases are zero-value.
    ChainState base;
    std::string err;
    CHECK(ChainState::init(f.genesis, f.auth, f.genesis_cp, base, &err));
    std::vector<Bytes> hashes(103);
    hashes[0] = f.genesis.hash;
    Block b1 = make_chain_block(1, hashes[0], t0 + 600, kPowLimitBits, wallet_addr,
                                50 * kCoin);
    CHECK(base.accept_block(b1, &err));
    hashes[1] = block_hash(b1.header);
    for (uint64_t h = 2; h <= 101; ++h) {
        Block b = make_chain_block(h, hashes[h - 1], t0 + 600 * h, kPowLimitBits,
                                   chain_addr(h, 5), 0);
        CHECK(base.accept_block(b, &err));
        hashes[h] = block_hash(b.header);
    }
    CHECK(base.height() == 101);
    CHECK(base.utxo().size() == 5);  // 4 premine + block 1 coinbase

    Wallet w;
    w.index = 1;
    w.address = wallet_addr;
    w.key = std::move(wallet_key);
    UtxoInput u;
    u.outpoint = OutPoint{txid(b1.txs[0]), 0};
    u.value = 50 * kCoin;
    u.height = 1;
    u.coinbase = true;
    u.address = wallet_addr;
    TxPlan plan;
    CHECK(build_transaction(w, {u}, dest, 1 * kCoin, 1000, 101, Bytes{}, plan, &err));
    const Bytes tx_id = txid(plan.tx);

    // Valid checkpoint at height 100 (5 of 7 authorities).
    SignedCheckpoint cp100;
    cp100.height = 100;
    cp100.block_hash = hashes[100];
    for (uint32_t i = 0; i < 5; ++i) {
        cp100.signatures.push_back(
            CheckpointSig{i, hybrid_sign(f.auth_keys[i], checkpoint_message(100, hashes[100]))});
    }

    P2PParams pp;
    std::map<uint64_t, std::unique_ptr<P2PNode>> net;
    net[1] = std::make_unique<P2PNode>(base, Mempool{}, pp, 11);
    net[2] = std::make_unique<P2PNode>(base, Mempool{}, pp, 22);
    net[3] = std::make_unique<P2PNode>(base, Mempool{}, pp, 33);
    net[1]->add_peer(2);
    net[2]->add_peer(1);
    net[2]->add_peer(3);
    net[3]->add_peer(2);
    drain_net(net);
    CHECK(net[1]->peer(2) != nullptr && net[1]->peer(2)->handshake_done);
    CHECK(net[2]->peer(1) != nullptr && net[2]->peer(1)->handshake_done);
    CHECK(net[2]->peer(3) != nullptr && net[2]->peer(3)->handshake_done);
    CHECK(net[3]->peer(2) != nullptr && net[3]->peer(2)->handshake_done);

    // Block 102 propagates A -> B -> C.
    Block b102 = make_chain_block(102, hashes[101], t0 + 600 * 102, kPowLimitBits,
                                  chain_addr(102, 9), 0);
    CHECK(net[1]->submit_block(b102, &err));
    drain_net(net);
    const Bytes h102 = block_hash(b102.header);
    CHECK(net[1]->chain().height() == 102);
    CHECK(net[2]->chain().height() == 102 && net[2]->chain().tip_hash() == h102);
    CHECK(net[3]->chain().height() == 102 && net[3]->chain().tip_hash() == h102);

    // Tx propagates A -> B -> C.
    CHECK(net[1]->submit_transaction(plan.tx, &err));
    drain_net(net);
    CHECK(net[1]->mempool().contains(tx_id));
    CHECK(net[2]->mempool().contains(tx_id));
    CHECK(net[3]->mempool().contains(tx_id));

    // Checkpoint gossip A -> B -> C.
    CHECK(net[1]->submit_checkpoint(cp100, &err));
    drain_net(net);
    CHECK(net[2]->chain().last_checkpoint().height == 100);
    CHECK(net[3]->chain().last_checkpoint().height == 100);
    CHECK(net[2]->chain().checkpoints().count(100) == 1);
    CHECK(net[3]->chain().checkpoints().count(100) == 1);

    // F6: replaying a known checkpoint (even with a bogus signature for the
    // same height/hash) is ignored without verification, penalty or dirty flag.
    (void)net[2]->take_dirty();
    net[2]->on_message(1, encode_message(MsgType::Checkpoint, encode_checkpoint(cp100)));
    CHECK(!net[2]->dirty());
    SignedCheckpoint replay_bad = cp100;
    replay_bad.signatures[0].signature[0] ^= 0x01;
    net[2]->on_message(1, encode_message(MsgType::Checkpoint, encode_checkpoint(replay_bad)));
    CHECK(!net[2]->is_banned(1));
    CHECK(!net[2]->dirty());
    (void)net[1]->take_dirty();
    CHECK(net[1]->submit_checkpoint(cp100, &err));
    CHECK(!net[1]->dirty());

    // Persistence roundtrip: save state (blocks + checkpoints + mempool), reload.
    {
        const std::string spath =
            (std::filesystem::temp_directory_path() / "nq_test_state.dat").string();
        std::remove(spath.c_str());
        CHECK(save_state(spath, net[1]->chain(), net[1]->mempool(), &err));
        ChainState reloaded_chain;
        Mempool reloaded_mempool;
        CHECK(load_state(spath, f.genesis, f.auth, f.genesis_cp, reloaded_chain, reloaded_mempool,
                         ChainStateParams{}, &err));
        CHECK(reloaded_chain.height() == 102);
        CHECK(reloaded_chain.tip_hash() == h102);
        CHECK(reloaded_chain.tip_chainwork() == net[1]->chain().tip_chainwork());
        CHECK(reloaded_chain.utxo().size() == net[1]->chain().utxo().size());
        CHECK(reloaded_chain.last_checkpoint().height == 100);
        CHECK(reloaded_chain.checkpoints().count(100) == 1);
        CHECK(reloaded_mempool.contains(tx_id));
        CHECK(reloaded_mempool.get(tx_id) != nullptr &&
              reloaded_mempool.get(tx_id)->fee == plan.fee);
        // Tampered state: truncated file rejected.
        std::string raw_state;
        CHECK(keyfile::read_file(spath, raw_state));
        const std::string bad_path =
            (std::filesystem::temp_directory_path() / "nq_test_state_bad.dat").string();
        {
            std::ofstream fbad(bad_path, std::ios::binary | std::ios::trunc);
            fbad.write(raw_state.data(), static_cast<std::streamsize>(raw_state.size() / 2));
        }
        ChainState bad_chain;
        Mempool bad_mempool;
        CHECK(!load_state(bad_path, f.genesis, f.auth, f.genesis_cp, bad_chain, bad_mempool,
                          ChainStateParams{}, &err));
        // Wrong genesis rejected.
        std::vector<PremineOutput> other_outs;
        for (int i = 0; i < 4; ++i) {
            other_outs.push_back(PremineOutput{sha3_512(Bytes{'o', static_cast<uint8_t>('0' + i)}),
                                               kPreminePerAllocation});
        }
        GenesisBlock other_genesis = build_genesis("Exode", other_outs);
        CHECK(!load_state(spath, other_genesis, f.auth, f.genesis_cp, bad_chain, bad_mempool,
                          ChainStateParams{}, &err));
        CHECK(err.find("genesis mismatch") != std::string::npos);
        std::remove(spath.c_str());
        std::remove(bad_path.c_str());
    }

    // genesis_allocation.json parser.
    {
        std::string json = "{\n";
        json += "  \"chain\": \"Bitquantique\",\n";
        json += "  \"ticker\": \"BQT\",\n";
        json += "  \"genesis_name\": \"Exode\",\n";
        json += "  \"genesis_hash\": \"" + to_hex(f.genesis.hash) + "\",\n";
        json += "  \"total_amount\": " + std::to_string(f.genesis.total_amount) + ",\n";
        json += "  \"outputs\": [\n";
        for (size_t i = 0; i < f.genesis.premine.size(); ++i) {
            json += "    { \"wallet\": " + std::to_string(i + 1) + ", \"address\": \"" +
                    to_hex(f.genesis.premine[i].address) + "\", \"amount\": " +
                    std::to_string(f.genesis.premine[i].amount) + " }";
            json += (i + 1 < f.genesis.premine.size()) ? ",\n" : "\n";
        }
        json += "  ]\n}\n";
        GenesisBlock parsed;
        CHECK(parse_genesis_allocation_json(json, parsed, &err));
        CHECK(parsed.hash == f.genesis.hash);
        CHECK(verify_genesis(parsed));
        std::string bad_hash = json;
        const size_t hpos = bad_hash.find(to_hex(f.genesis.hash));
        CHECK(hpos != std::string::npos);
        bad_hash[hpos] = bad_hash[hpos] == '0' ? '1' : '0';
        CHECK(!parse_genesis_allocation_json(bad_hash, parsed, &err));
        CHECK(!parse_genesis_allocation_json("{}", parsed, &err));
    }

    // Compact block relay: block 103 spends plan.tx which B and C already have
    // in their mempool -> reconstructed from short ids, no full block sent.
    CHECK(net[1]->peer(2) != nullptr && net[1]->peer(2)->compact_enabled);
    CHECK(net[2]->peer(1) != nullptr && net[2]->peer(1)->compact_enabled);
    auto make_tx_block = [&](uint64_t height, const Bytes& prev_hash, const Transaction& tx,
                             int64_t fee) {
        Block blk;
        blk.header.version = 1;
        blk.header.height = height;
        blk.header.prev_hash = prev_hash;
        blk.header.timestamp = t0 + 600 * height;
        blk.header.bits = kPowLimitBits;
        blk.header.nonce = 0;
        blk.txs.push_back(
            make_coinbase(block_subsidy(height) + fee, chain_addr(height, 9),
                          static_cast<uint32_t>(height)));
        blk.txs.push_back(tx);
        blk.header.merkle_root = compute_merkle_root(blk.txs);
        for (uint64_t nonce = 0; nonce < 10000000; ++nonce) {
            blk.header.nonce = nonce;
            if (check_pow(blk.header)) return blk;
        }
        throw std::runtime_error("compact test mining failed");
    };
    Block b103 = make_tx_block(103, h102, plan.tx, plan.fee);
    CHECK(net[1]->submit_block(b103, &err));
    drain_net(net);
    const Bytes h103 = block_hash(b103.header);
    CHECK(net[1]->chain().height() == 103 && net[1]->chain().tip_hash() == h103);
    CHECK(net[2]->chain().height() == 103 && net[2]->chain().tip_hash() == h103);
    CHECK(net[3]->chain().height() == 103 && net[3]->chain().tip_hash() == h103);
    CHECK(net[2]->compact_blocks_accepted() == 2);
    CHECK(net[3]->compact_blocks_accepted() == 2);
    CHECK(net[2]->pending_compact_count() == 0);

    // Compact block with missing transactions: GetBlockTxn -> BlockTxn -> accept.
    {
        std::map<uint64_t, std::unique_ptr<P2PNode>> net2;
        net2[1] = std::make_unique<P2PNode>(base, Mempool{}, pp, 71);
        net2[2] = std::make_unique<P2PNode>(base, Mempool{}, pp, 72);
        net2[1]->add_peer(2);
        net2[2]->add_peer(1);
        drain_net(net2);
        CHECK(net2[1]->peer(2)->compact_enabled && net2[2]->peer(1)->compact_enabled);
        Block b102b = make_chain_block(102, hashes[101], t0 + 600 * 102, kPowLimitBits,
                                       chain_addr(102, 9), 0);
        CHECK(net2[1]->submit_block(b102b, &err));
        drain_net(net2);
        CHECK(net2[1]->chain().height() == 102 && net2[2]->chain().height() == 102);
        CHECK(net2[2]->compact_blocks_accepted() == 1);
        Block b103b = make_tx_block(103, block_hash(b102b.header), plan.tx, plan.fee);
        CHECK(net2[1]->submit_block(b103b, &err));
        drain_net(net2);
        const Bytes h103b = block_hash(b103b.header);
        CHECK(net2[1]->chain().height() == 103);
        CHECK(net2[2]->chain().height() == 103 && net2[2]->chain().tip_hash() == h103b);
        CHECK(net2[1]->compact_blocks_accepted() == 0);
        CHECK(net2[2]->compact_blocks_accepted() == 2);
        CHECK(net2[2]->pending_compact_count() == 0);
        CHECK(net2[2]->mempool().size() == 0);
    }

    // Fake-peer tests on node E (isolated).
    P2PNode E(base, Mempool{}, pp, 44);
    auto fake_handshake = [&](P2PNode& node, uint64_t peer_id, const std::string& network) {
        node.add_peer(peer_id);
        (void)node.take_outbox();
        VersionMsg v;
        v.version = pp.protocol_version;
        v.network = network;
        v.start_height = 0;
        v.tip_hash = Bytes(64, 0);
        v.nonce = peer_id;
        node.on_message(peer_id, encode_message(MsgType::Version, encode_version(v)));
        (void)node.take_outbox();
    };

    // Ping -> Pong.
    fake_handshake(E, 50, pp.network);
    CHECK(E.peer(50) != nullptr && E.peer(50)->handshake_done);
    Bytes ping_payload;
    put_u64_le(ping_payload, 0x1122334455667788ULL);
    E.on_message(50, encode_message(MsgType::Ping, ping_payload));
    auto out = E.take_outbox();
    CHECK(out.size() == 1 && out[0].first == 50);
    MsgType ptype;
    Bytes ppayload;
    CHECK(decode_message(out[0].second, 1000, ptype, ppayload, &err));
    CHECK(ptype == MsgType::Pong && ppayload == ping_payload);

    // SendCmpct handshake message enables compact announcements for the peer.
    CHECK(E.peer(50) != nullptr && !E.peer(50)->compact_enabled);
    SendCmpctMsg sc;
    sc.version = 1;
    sc.enabled = true;
    E.on_message(50, encode_message(MsgType::SendCmpct, encode_sendcmpct(sc)));
    CHECK(E.peer(50) != nullptr && E.peer(50)->compact_enabled);

    // Unsolicited CompactBlock (no prior request) -> malformed -> banned.
    fake_handshake(E, 58, pp.network);
    CompactBlockMsg unsolicited;
    unsolicited.header = b102.header;
    unsolicited.coinbase = make_coinbase(0, chain_addr(102, 2), 102);
    E.on_message(58, encode_message(MsgType::CompactBlock, encode_compact_block(unsolicited)));
    CHECK(E.is_banned(58));

    // Malformed bytes -> banned.
    fake_handshake(E, 51, pp.network);
    E.on_message(51, Bytes{1, 2, 3});
    CHECK(E.is_banned(51));

    // Wrong network -> banned.
    E.add_peer(52);
    (void)E.take_outbox();
    VersionMsg badnet;
    badnet.version = pp.protocol_version;
    badnet.network = "other";
    badnet.tip_hash = Bytes(64, 0);
    E.on_message(52, encode_message(MsgType::Version, encode_version(badnet)));
    CHECK(E.is_banned(52));

    // Non-handshake message before Version -> banned.
    E.add_peer(53);
    (void)E.take_outbox();
    InvMsg inv;
    inv.items.push_back(InvItem{1, sha3_512(Bytes{'i'})});
    E.on_message(53, encode_message(MsgType::Inv, encode_inv(inv)));
    CHECK(E.is_banned(53));

    // Invalid PoW block -> banned, chain untouched.
    fake_handshake(E, 54, pp.network);
    Block bad_block = make_chain_block(102, base.tip_hash(), t0 + 600 * 102 + 5,
                                       kPowLimitBits, chain_addr(102, 8), 0);
    do {
        bad_block.header.nonce += 1;
    } while (check_pow(bad_block.header));
    E.on_message(54, encode_message(MsgType::Block, serialize_block(bad_block)));
    CHECK(E.is_banned(54));
    CHECK(E.chain().height() == 101);

    // Unknown parent block -> ignored, not banned.
    fake_handshake(E, 55, pp.network);
    Block orphan = make_chain_block(102, sha3_512(Bytes{'u', 'n', 'k'}),
                                    t0 + 600 * 102 + 6, kPowLimitBits, chain_addr(102, 7), 0);
    E.on_message(55, encode_message(MsgType::Block, serialize_block(orphan)));
    CHECK(!E.is_banned(55));
    CHECK(E.chain().height() == 101);

    // Invalid tx signature -> banned, mempool untouched.
    fake_handshake(E, 56, pp.network);
    Transaction bad_tx = plan.tx;
    bad_tx.outputs[0].value -= 1;  // changes txid -> signature no longer matches
    CHECK(txid(bad_tx) != tx_id);
    E.on_message(56, encode_message(MsgType::Tx, serialize_tx_full(bad_tx)));
    CHECK(E.is_banned(56));
    CHECK(E.mempool().size() == 0);

    // Invalid checkpoint signature -> banned, checkpoint not stored.
    fake_handshake(E, 57, pp.network);
    SignedCheckpoint bad_cp = cp100;
    bad_cp.signatures[0].signature[0] ^= 0x01;
    E.on_message(57, encode_message(MsgType::Checkpoint, encode_checkpoint(bad_cp)));
    CHECK(E.is_banned(57));
    CHECK(E.chain().last_checkpoint().height == 0);

    // Oversized message (max_message_bytes) -> banned.
    P2PParams small = pp;
    small.max_message_bytes = 32;
    P2PNode F(base, Mempool{}, small, 45);
    F.add_peer(60);
    (void)F.take_outbox();
    VersionMsg v;
    v.version = pp.protocol_version;
    v.network = pp.network;
    v.tip_hash = Bytes(64, 0);
    F.on_message(60, encode_message(MsgType::Version, encode_version(v)));
    CHECK(F.is_banned(60));

    auto make_unique_inv = [](uint8_t type, size_t n, uint8_t tag) {
        InvMsg inv;
        inv.items.reserve(n);
        for (size_t i = 0; i < n; ++i) {
            Bytes label = {'i', 'n', 'v', tag};
            put_u64_le(label, i);
            inv.items.push_back(InvItem{type, sha3_512(label)});
        }
        return inv;
    };

    // F2: massive Inv from one peer is bounded (global/per-peer caps, items
    // processed per message, compact requests) and cannot block sync.
    {
        P2PParams lim = pp;
        lim.max_requested_tx = 25;
        lim.max_requested_tx_per_peer = 20;
        lim.max_requested_blocks = 30;
        lim.max_requested_blocks_per_peer = 10;
        lim.max_compact_requests = 8;
        lim.max_compact_requests_per_peer = 4;
        lim.max_inv_process_items = 30;
        lim.max_getdata_items = 100;
        lim.max_outbox_messages = 64;
        lim.max_outbox_bytes = 1024 * 1024;
        P2PNode G(base, Mempool{}, lim, 61);
        fake_handshake(G, 70, lim.network);
        (void)G.take_outbox();

        InvMsg txinv = make_unique_inv(1, 5000, 1);
        G.on_message(70, encode_message(MsgType::Inv, encode_inv(txinv)));
        CHECK(G.requested_tx_count() == lim.max_requested_tx_per_peer);
        {
            auto out = G.take_outbox();
            CHECK(out.size() == 1);
            MsgType t;
            Bytes p;
            CHECK(decode_message(out[0].second, lim.max_message_bytes, t, p, &err));
            CHECK(t == MsgType::GetData);
            InvMsg got;
            CHECK(decode_inv(p, lim.max_getdata_items, got, &err));
            CHECK(got.items.size() == lim.max_requested_tx_per_peer);
        }
        fake_handshake(G, 71, lim.network);
        (void)G.take_outbox();
        InvMsg txinv2 = make_unique_inv(1, 5000, 2);
        G.on_message(71, encode_message(MsgType::Inv, encode_inv(txinv2)));
        CHECK(G.requested_tx_count() == lim.max_requested_tx);
        (void)G.take_outbox();

        SendCmpctMsg sc2;
        sc2.version = 1;
        sc2.enabled = true;
        G.on_message(70, encode_message(MsgType::SendCmpct, encode_sendcmpct(sc2)));
        (void)G.take_outbox();
        InvMsg binv = make_unique_inv(2, 5000, 3);
        G.on_message(70, encode_message(MsgType::Inv, encode_inv(binv)));
        CHECK(G.compact_request_count() == lim.max_compact_requests_per_peer);
        CHECK(G.requested_block_count() == lim.max_compact_requests_per_peer);
        CHECK(G.requested_block_count() <= lim.max_requested_blocks_per_peer);
        {
            auto out = G.take_outbox();
            CHECK(out.size() == lim.max_compact_requests_per_peer);
            for (const auto& item : out) {
                MsgType t;
                Bytes p;
                CHECK(decode_message(item.second, lim.max_message_bytes, t, p, &err));
                CHECK(t == MsgType::GetCompactBlock);
            }
        }
    }

    // F3: GetData duplicates are deduplicated; queue() enforces message and byte
    // budgets before storing anything.
    {
        P2PNode G(base, Mempool{}, pp, 62);
        CHECK(G.submit_transaction(plan.tx, &err));
        fake_handshake(G, 80, pp.network);
        (void)G.take_outbox();
        InvMsg req;
        req.items.assign(1000, InvItem{1, tx_id});
        G.on_message(80, encode_message(MsgType::GetData, encode_inv(req)));
        {
            auto out = G.take_outbox();
            CHECK(out.size() == 1);
            MsgType t;
            Bytes p;
            CHECK(decode_message(out[0].second, pp.max_message_bytes, t, p, &err));
            CHECK(t == MsgType::Tx);
        }
        InvMsg breq;
        breq.items.assign(1000, InvItem{2, base.tip_hash()});
        G.on_message(80, encode_message(MsgType::GetData, encode_inv(breq)));
        {
            auto out = G.take_outbox();
            CHECK(out.size() == 1);
            MsgType t;
            Bytes p;
            CHECK(decode_message(out[0].second, pp.max_message_bytes, t, p, &err));
            CHECK(t == MsgType::Block);
        }

        P2PParams bpp = pp;
        bpp.max_outbox_messages = 2;
        P2PNode B2(base, Mempool{}, bpp, 63);
        fake_handshake(B2, 81, bpp.network);
        (void)B2.take_outbox();
        InvMsg many;
        for (uint64_t h = 1; h <= 5; ++h) {
            Bytes bh;
            CHECK(base.active_hash(h, bh));
            many.items.push_back(InvItem{2, bh});
        }
        B2.on_message(81, encode_message(MsgType::GetData, encode_inv(many)));
        CHECK(B2.take_outbox().size() == bpp.max_outbox_messages);

        P2PParams obpp = pp;
        obpp.max_outbox_messages = 100;
        obpp.max_outbox_bytes = 400;
        P2PNode B3(base, Mempool{}, obpp, 64);
        fake_handshake(B3, 82, obpp.network);
        (void)B3.take_outbox();
        B3.on_message(82, encode_message(MsgType::GetData, encode_inv(many)));
        auto byte_bounded = B3.take_outbox();
        size_t total_bytes = 0;
        for (const auto& item : byte_bounded) total_bytes += item.second.size();
        CHECK(byte_bounded.size() < 5);
        CHECK(total_bytes <= obpp.max_outbox_bytes);
    }

    // F5: oversized compact coinbase rejected before pending storage.
    {
        P2PNode G(base, Mempool{}, pp, 65);
        fake_handshake(G, 90, pp.network);
        SendCmpctMsg sc;
        sc.version = 1;
        sc.enabled = true;
        G.on_message(90, encode_message(MsgType::SendCmpct, encode_sendcmpct(sc)));
        (void)G.take_outbox();

        BlockHeader hdr;
        hdr.version = 1;
        hdr.height = 102;
        hdr.prev_hash = base.tip_hash();
        hdr.merkle_root = sha3_512(Bytes{'b', 'i', 'g', 'c', 'b'});
        hdr.timestamp = t0 + 600 * 102 + 20;
        hdr.bits = kPowLimitBits;
        hdr.nonce = 0;
        const Bytes bh = block_hash(hdr);
        InvMsg inv;
        inv.items.push_back(InvItem{2, bh});
        G.on_message(90, encode_message(MsgType::Inv, encode_inv(inv)));
        {
            auto out = G.take_outbox();
            CHECK(out.size() == 1);
            MsgType t;
            Bytes p;
            CHECK(decode_message(out[0].second, pp.max_message_bytes, t, p, &err));
            CHECK(t == MsgType::GetCompactBlock);
        }
        CompactBlockMsg big;
        big.header = hdr;
        big.coinbase = make_coinbase(0, chain_addr(102, 40), 102);
        for (int i = 0; i < 100; ++i) {
            TxOut o;
            o.value = 1;
            o.address = chain_addr(102, 41);
            big.coinbase.outputs.push_back(o);
        }
        CHECK(serialize_tx_full(big.coinbase).size() > pp.max_compact_coinbase_bytes);
        const Bytes raw_big = encode_compact_block(big);
        CompactBlockMsg tmp;
        CHECK(!decode_compact_block(raw_big, pp.max_compact_txs, tmp, &err));
        G.on_message(90, encode_message(MsgType::CompactBlock, raw_big));
        CHECK(G.is_banned(90));
        CHECK(G.pending_compact_count() == 0);
        G.remove_peer(90);
        CHECK(G.compact_request_count() == 0);
        CHECK(G.requested_block_count() == 0);
    }

    // F2/F5: pending compact + request cleanup on disconnect, and timeout GC.
    {
        P2PParams tpp = pp;
        tpp.request_timeout_ms = 50;
        P2PNode G(base, Mempool{}, tpp, 66);
        fake_handshake(G, 91, tpp.network);
        SendCmpctMsg sc;
        sc.version = 1;
        sc.enabled = true;
        G.on_message(91, encode_message(MsgType::SendCmpct, encode_sendcmpct(sc)));
        (void)G.take_outbox();
        BlockHeader hdr;
        hdr.version = 1;
        hdr.height = 103;
        hdr.prev_hash = base.tip_hash();
        hdr.merkle_root = sha3_512(Bytes{'p', 'e', 'n', 'd'});
        hdr.timestamp = t0 + 600 * 103 + 20;
        hdr.bits = kPowLimitBits;
        hdr.nonce = 0;
        const Bytes bh = block_hash(hdr);
        InvMsg inv;
        inv.items.push_back(InvItem{2, bh});
        G.on_message(91, encode_message(MsgType::Inv, encode_inv(inv)));
        (void)G.take_outbox();
        CompactBlockMsg cb;
        cb.header = hdr;
        cb.coinbase = make_coinbase(0, chain_addr(103, 42), 103);
        cb.short_ids.push_back(Bytes(kCompactShortIdSize, 0xAB));
        G.on_message(91, encode_message(MsgType::CompactBlock, encode_compact_block(cb)));
        CHECK(G.pending_compact_count() == 1);
        (void)G.take_outbox();
        G.remove_peer(91);
        CHECK(G.pending_compact_count() == 0);
        CHECK(G.requested_block_count() == 0);
        CHECK(G.compact_request_count() == 0);

        P2PNode H(base, Mempool{}, tpp, 67);
        fake_handshake(H, 92, tpp.network);
        H.on_message(92, encode_message(MsgType::SendCmpct, encode_sendcmpct(sc)));
        (void)H.take_outbox();
        InvMsg txinv;
        txinv.items.push_back(InvItem{1, sha3_512(Bytes{'s', 't', 'a', 'l', 'e'})});
        H.on_message(92, encode_message(MsgType::Inv, encode_inv(txinv)));
        CHECK(H.requested_tx_count() == 1);
        (void)H.take_outbox();
        BlockHeader hdr2 = hdr;
        hdr2.height = 104;
        hdr2.merkle_root = sha3_512(Bytes{'t', 'i', 'm', 'e', 'o', 'u', 't'});
        const Bytes bh2 = block_hash(hdr2);
        InvMsg binv;
        binv.items.push_back(InvItem{2, bh2});
        H.on_message(92, encode_message(MsgType::Inv, encode_inv(binv)));
        (void)H.take_outbox();
        CompactBlockMsg cb2;
        cb2.header = hdr2;
        cb2.coinbase = make_coinbase(0, chain_addr(104, 43), 104);
        cb2.short_ids.push_back(Bytes(kCompactShortIdSize, 0xCD));
        H.on_message(92, encode_message(MsgType::CompactBlock, encode_compact_block(cb2)));
        CHECK(H.pending_compact_count() == 1);
        std::this_thread::sleep_for(std::chrono::milliseconds(90));
        Bytes ping_payload;
        put_u64_le(ping_payload, 1);
        H.on_message(92, encode_message(MsgType::Ping, ping_payload));
        CHECK(H.pending_compact_count() == 0);
        CHECK(H.requested_tx_count() == 0);
        CHECK(H.requested_block_count() == 0);
        CHECK(H.compact_request_count() == 0);
    }
}

void test_mempool_reorg_storage(const ChainTestFixture& f) {
    const uint64_t t0 = kGenesisTimestamp;
    HybridSigningKey wallet_key = hybrid_keygen();
    const Bytes wallet_addr = address_from_public_key(wallet_key.pk);

    std::vector<PremineOutput> outs;
    for (int i = 0; i < 4; ++i) {
        outs.push_back(PremineOutput{wallet_addr, kPreminePerAllocation});
    }
    GenesisBlock gen = build_genesis("Exode", outs);
    SignedCheckpoint gen_cp = sign_checkpoint_with(f.auth_keys, 0, gen.hash);

    ChainState chain;
    std::string err;
    CHECK(ChainState::init(gen, f.auth, gen_cp, chain, &err));

    Wallet w;
    w.index = 1;
    w.address = wallet_addr;
    w.key = std::move(wallet_key);

    std::vector<Bytes> hashes(103);
    hashes[0] = gen.hash;
    for (uint64_t h = 1; h <= 99; ++h) {
        Block b = make_chain_block(h, hashes[h - 1], t0 + 600 * h, kPowLimitBits,
                                   chain_addr(h, 30), 0);
        CHECK(chain.accept_block(b, &err));
        hashes[h] = block_hash(b.header);
    }

    UtxoInput premine_in;
    bool found_premine = false;
    for (const auto& [op, entry] : chain.utxo().entries()) {
        if (entry.address == wallet_addr && entry.value == kPreminePerAllocation) {
            premine_in.outpoint = op;
            premine_in.value = entry.value;
            premine_in.height = entry.height;
            premine_in.coinbase = entry.coinbase;
            premine_in.address = entry.address;
            found_premine = true;
            break;
        }
    }
    CHECK(found_premine);
    TxPlan plan1;
    CHECK(build_sweep_transaction(w, {premine_in}, wallet_addr, 1000, 100, plan1, &err));
    const Bytes id_tx1 = txid(plan1.tx);

    auto make_tx_block = [&](uint64_t height, const Bytes& prev_hash, uint64_t ts,
                             const Transaction& tx, int64_t fee) {
        Block b;
        b.header.version = 1;
        b.header.height = height;
        b.header.prev_hash = prev_hash;
        b.header.timestamp = ts;
        b.header.bits = kPowLimitBits;
        b.header.nonce = 0;
        b.txs.push_back(make_coinbase(block_subsidy(height) + fee, chain_addr(height, 31),
                                      static_cast<uint32_t>(height)));
        b.txs.push_back(tx);
        b.header.merkle_root = compute_merkle_root(b.txs);
        for (uint64_t nonce = 0; nonce < 10000000; ++nonce) {
            b.header.nonce = nonce;
            if (check_pow(b.header)) return b;
        }
        throw std::runtime_error("mempool reorg test mining failed");
    };

    Block b100 = make_tx_block(100, hashes[99], t0 + 600 * 100, plan1.tx, plan1.fee);
    CHECK(chain.accept_block(b100, &err));
    hashes[100] = block_hash(b100.header);
    Block b101 = make_chain_block(101, hashes[100], t0 + 600 * 101, kPowLimitBits,
                                  chain_addr(101, 30), 0);
    CHECK(chain.accept_block(b101, &err));
    hashes[101] = block_hash(b101.header);

    UtxoInput tx1_out;
    tx1_out.outpoint = OutPoint{id_tx1, 0};
    tx1_out.value = plan1.tx.outputs[0].value;
    tx1_out.height = 100;
    tx1_out.coinbase = false;
    tx1_out.address = wallet_addr;
    TxPlan plan2;
    CHECK(build_sweep_transaction(w, {tx1_out}, wallet_addr, 1000, 101, plan2, &err));
    const Bytes id_tx2 = txid(plan2.tx);
    Mempool mp;
    CHECK(mp.add(plan2.tx, chain.utxo(), chain.height(), &err));
    CHECK(mp.contains(id_tx2));
    CHECK(chain.utxo().get(tx1_out.outpoint) != nullptr);

    // Side branch (fork at 99) that removes block 100 (and its tx output).
    std::vector<Block> branch;
    Bytes prev = hashes[99];
    for (uint64_t h = 100; h <= 102; ++h) {
        Block sb = make_chain_block(h, prev, t0 + 600 * h + 50, kPowLimitBits,
                                    chain_addr(h, 32), 0);
        branch.push_back(sb);
        prev = block_hash(sb.header);
    }
    const Bytes branch_tip = prev;

    ChainState chain_for_p2p = chain;
    Mempool mempool_for_p2p = mp;

    // Save a state file with a stale mempool entry (chain reorged but no purge):
    // load_state must skip the invalid mempool entry and still load the chain.
    for (const auto& sb : branch) CHECK(chain.accept_block(sb, &err));
    CHECK(chain.height() == 102);
    CHECK(chain.tip_hash() == branch_tip);
    CHECK(chain.utxo().get(tx1_out.outpoint) == nullptr);
    CHECK(mp.contains(id_tx2));
    const std::string stale_path =
        (std::filesystem::temp_directory_path() / "nq_test_stale_state.dat").string();
    std::remove(stale_path.c_str());
    CHECK(save_state(stale_path, chain, mp, &err));
    {
        ChainState loaded;
        Mempool lmp;
        CHECK(load_state(stale_path, gen, f.auth, gen_cp, loaded, lmp, ChainStateParams{}, &err));
        CHECK(loaded.height() == 102);
        CHECK(loaded.tip_hash() == branch_tip);
        CHECK(lmp.size() == 0);
        CHECK(!lmp.contains(id_tx2));
    }

    // P2P path: submit_block triggers reorg purge, dropping tx2 and descendants.
    P2PNode node(std::move(chain_for_p2p), std::move(mempool_for_p2p), P2PParams{}, 999);
    CHECK(node.mempool().contains(id_tx2));
    for (const auto& sb : branch) CHECK(node.submit_block(sb, &err));
    CHECK(node.chain().height() == 102);
    CHECK(node.chain().tip_hash() == branch_tip);
    CHECK(node.mempool().size() == 0);
    CHECK(!node.mempool().contains(id_tx2));

    const std::string clean_path =
        (std::filesystem::temp_directory_path() / "nq_test_clean_state.dat").string();
    std::remove(clean_path.c_str());
    CHECK(save_state(clean_path, node.chain(), node.mempool(), &err));
    {
        ChainState loaded;
        Mempool lmp;
        CHECK(load_state(clean_path, gen, f.auth, gen_cp, loaded, lmp, ChainStateParams{}, &err));
        CHECK(loaded.height() == 102);
        CHECK(loaded.tip_hash() == branch_tip);
        CHECK(lmp.size() == 0);
    }
    std::remove(stale_path.c_str());
    std::remove(clean_path.c_str());
}

void test_initial_sync(const ChainTestFixture& f) {
    const uint64_t t0 = kGenesisTimestamp;
    const uint64_t kHeight = 101;
    ChainState base;
    std::string err;
    CHECK(ChainState::init(f.genesis, f.auth, f.genesis_cp, base, &err));
    std::vector<Bytes> hashes(kHeight + 1);
    std::vector<BlockHeader> headers(kHeight + 1);
    hashes[0] = f.genesis.hash;
    for (uint64_t h = 1; h <= kHeight; ++h) {
        Block b = make_chain_block(h, hashes[h - 1], t0 + 600 * h, kPowLimitBits,
                                   chain_addr(h, 3), h == 1 ? 50 * kCoin : 0);
        CHECK(base.accept_block(b, &err));
        hashes[h] = block_hash(b.header);
        headers[h] = b.header;
    }
    CHECK(base.height() == kHeight);
    CHECK(base.tip_hash() == hashes[kHeight]);

    P2PParams pp;
    P2PNode server(base, Mempool{}, pp, 11);
    auto handshake = [&](P2PNode& node, uint64_t pid) {
        node.add_peer(pid);
        (void)node.take_outbox();
        VersionMsg v;
        v.version = pp.protocol_version;
        v.network = pp.network;
        v.start_height = 0;
        v.tip_hash.assign(64, 0);
        v.nonce = pid;
        node.on_message(pid, encode_message(MsgType::Version, encode_version(v)));
        (void)node.take_outbox();  // VerAck + automatic GetHeaders
    };
    auto collect = [&](P2PNode& node) {
        auto out = node.take_outbox();
        std::vector<std::pair<MsgType, Bytes>> msgs;
        for (auto& item : out) {
            MsgType t;
            Bytes pl;
            std::string e;
            if (decode_message(item.second, pp.max_message_bytes, t, pl, &e)) {
                msgs.emplace_back(t, std::move(pl));
            }
        }
        return msgs;
    };

    handshake(server, 100);
    CHECK(server.peer(100) != nullptr && server.peer(100)->handshake_done);

    // GetHeaders from genesis: full active chain headers, heights 1..kHeight.
    LocatorMsg req;
    req.version = pp.protocol_version;
    req.locator_hashes = {f.genesis.hash};
    req.stop_hash.assign(64, 0);
    server.on_message(100, encode_message(MsgType::GetHeaders, encode_locator(req)));
    {
        auto msgs = collect(server);
        CHECK(msgs.size() == 1 && msgs[0].first == MsgType::Headers);
        HeadersMsg hm;
        CHECK(decode_headers(msgs[0].second, pp.max_headers, hm, &err));
        CHECK(hm.headers.size() == kHeight);
        CHECK(hm.headers.front().height == 1);
        CHECK(hm.headers.back().height == kHeight);
        CHECK(hm.headers.back().prev_hash == hashes[kHeight - 1]);
    }

    // Locator mid-chain: response starts right after the known block.
    req.locator_hashes = {hashes[50]};
    server.on_message(100, encode_message(MsgType::GetHeaders, encode_locator(req)));
    {
        auto msgs = collect(server);
        CHECK(msgs.size() == 1 && msgs[0].first == MsgType::Headers);
        HeadersMsg hm;
        CHECK(decode_headers(msgs[0].second, pp.max_headers, hm, &err));
        CHECK(hm.headers.size() == kHeight - 50);
        CHECK(hm.headers.front().height == 51);
        CHECK(hm.headers.back().height == kHeight);
    }

    // Stop hash truncates (inclusive) and unknown locator falls back to height 1.
    req.locator_hashes = {hashes[50]};
    req.stop_hash = hashes[60];
    server.on_message(100, encode_message(MsgType::GetHeaders, encode_locator(req)));
    {
        auto msgs = collect(server);
        HeadersMsg hm;
        CHECK(msgs.size() == 1 && msgs[0].first == MsgType::Headers);
        CHECK(decode_headers(msgs[0].second, pp.max_headers, hm, &err));
        CHECK(hm.headers.size() == 10);
        CHECK(hm.headers.front().height == 51);
        CHECK(hm.headers.back().height == 60);
    }
    req.locator_hashes = {sha3_512(Bytes{'u', 'n', 'k', 'n', 'o', 'w', 'n'})};
    req.stop_hash.assign(64, 0);
    server.on_message(100, encode_message(MsgType::GetHeaders, encode_locator(req)));
    {
        auto msgs = collect(server);
        HeadersMsg hm;
        CHECK(msgs.size() == 1 && msgs[0].first == MsgType::Headers);
        CHECK(decode_headers(msgs[0].second, pp.max_headers, hm, &err));
        CHECK(hm.headers.size() == kHeight && hm.headers.front().height == 1);
    }

    // GetBlocks from genesis: Inv of block hashes, optional stop hash.
    req.locator_hashes = {f.genesis.hash};
    req.stop_hash.assign(64, 0);
    server.on_message(100, encode_message(MsgType::GetBlocks, encode_locator(req)));
    {
        auto msgs = collect(server);
        CHECK(msgs.size() == 1 && msgs[0].first == MsgType::Inv);
        InvMsg inv;
        CHECK(decode_inv(msgs[0].second, pp.max_inv_items, inv, &err));
        CHECK(inv.items.size() == kHeight);
        CHECK(inv.items.front().type == static_cast<uint8_t>(InvType::Block));
        CHECK(inv.items.front().hash == hashes[1]);
        CHECK(inv.items.back().hash == hashes[kHeight]);
    }
    req.locator_hashes = {hashes[40]};
    req.stop_hash = hashes[45];
    server.on_message(100, encode_message(MsgType::GetBlocks, encode_locator(req)));
    {
        auto msgs = collect(server);
        CHECK(msgs.size() == 1 && msgs[0].first == MsgType::Inv);
        InvMsg inv;
        CHECK(decode_inv(msgs[0].second, pp.max_inv_items, inv, &err));
        CHECK(inv.items.size() == 5);
        CHECK(inv.items.front().hash == hashes[41]);
        CHECK(inv.items.back().hash == hashes[45]);
    }

    // Malformed locator -> banned.
    handshake(server, 101);
    server.on_message(101, encode_message(MsgType::GetHeaders, Bytes{1, 2, 3}));
    CHECK(server.is_banned(101));

    // Header for an unknown parent: ignored, not banned, no pending state.
    handshake(server, 102);
    {
        HeadersMsg orphan;
        BlockHeader h;
        h.version = 1;
        h.height = 1;
        h.prev_hash = sha3_512(Bytes{'o', 'r', 'p', 'h', 'a', 'n'});
        h.merkle_root.assign(64, 0);
        h.timestamp = t0 + 600;
        h.bits = kPowLimitBits;
        h.nonce = 0;
        orphan.headers.push_back(h);
        server.on_message(102, encode_message(MsgType::Headers, encode_headers(orphan)));
        CHECK(!server.is_banned(102));
        CHECK(server.pending_headers() == 0);
        CHECK(server.queued_header_blocks() == 0);
        CHECK(collect(server).empty());
    }

    // Header with invalid PoW -> banned, nothing queued.
    handshake(server, 103);
    {
        HeadersMsg bad;
        BlockHeader h = headers[1];
        do {
            h.nonce += 1;
        } while (check_pow(h));
        bad.headers.push_back(h);
        server.on_message(103, encode_message(MsgType::Headers, encode_headers(bad)));
        CHECK(server.is_banned(103));
        CHECK(server.pending_headers() == 0);
    }

    // Broken linkage inside a batch -> banned, batch not partially applied.
    handshake(server, 104);
    {
        HeadersMsg bad;
        bad.headers.push_back(headers[1]);
        BlockHeader h2 = headers[2];
        h2.prev_hash = f.genesis.hash;
        bad.headers.push_back(h2);
        server.on_message(104, encode_message(MsgType::Headers, encode_headers(bad)));
        CHECK(server.is_banned(104));
        CHECK(server.pending_headers() == 0);
        CHECK(server.queued_header_blocks() == 0);
    }

    // Header with unexpected difficulty bits -> banned.
    handshake(server, 105);
    {
        HeadersMsg bad;
        BlockHeader h = headers[1];
        h.bits = 0x207ffffeu;
        bad.headers.push_back(h);
        server.on_message(105, encode_message(MsgType::Headers, encode_headers(bad)));
        CHECK(server.is_banned(105));
    }

    // Fresh node initial sync in memory with small header/block batches.
    P2PParams sync_pp = pp;
    sync_pp.max_headers = 32;
    sync_pp.max_blocks_in_flight = 8;
    ChainState fresh;
    CHECK(ChainState::init(f.genesis, f.auth, f.genesis_cp, fresh, &err));
    std::map<uint64_t, std::unique_ptr<P2PNode>> net;
    net[1] = std::make_unique<P2PNode>(base, Mempool{}, sync_pp, 201);
    net[2] = std::make_unique<P2PNode>(std::move(fresh), Mempool{}, sync_pp, 202);
    // A malicious peer fills non-sync requested_blocks_ via Inv without ever
    // answering; this must not prevent syncing from the honest peer.
    handshake(*net[2], 999);
    InvMsg evil;
    evil.items.reserve(100);
    for (size_t i = 0; i < 100; ++i) {
        Bytes label = {'e', 'v', 'i', 'l'};
        put_u64_le(label, i);
        evil.items.push_back(InvItem{2, sha3_512(label)});
    }
    net[2]->on_message(999, encode_message(MsgType::Inv, encode_inv(evil)));
    CHECK(net[2]->requested_block_count() > 0);
    CHECK(net[2]->requested_block_count() <= sync_pp.max_requested_blocks_per_peer);
    (void)net[2]->take_outbox();
    net[1]->add_peer(2);
    net[2]->add_peer(1);
    drain_net(net);
    CHECK(net[2]->chain().height() == kHeight);
    CHECK(net[2]->chain().tip_hash() == hashes[kHeight]);
    CHECK(net[2]->chain().utxo().size() == base.utxo().size());
    CHECK(net[2]->pending_headers() == 0);
    CHECK(net[2]->queued_header_blocks() == 0);
    net[2]->remove_peer(999);
    CHECK(net[2]->requested_block_count() == 0);
    CHECK(net[2]->dirty());
    CHECK(net[1]->chain().height() == kHeight);
}

void test_transport_framing() {
    std::string err;
    const Bytes payload = from_hex("01020304");
    const Bytes raw = encode_message(MsgType::Ping, payload);
    Bytes msg;

    // Partial delivery across two reads.
    FrameReader fr(1024);
    CHECK(fr.feed(raw.data(), 5, &err));
    CHECK(fr.next(msg, &err) == FrameReader::Status::NeedMore);
    CHECK(fr.buffered_bytes() == 5);
    CHECK(fr.feed(raw.data() + 5, raw.size() - 5, &err));
    CHECK(fr.next(msg, &err) == FrameReader::Status::Message);
    CHECK(msg == raw);
    CHECK(fr.next(msg, &err) == FrameReader::Status::NeedMore);

    // Two frames in one read.
    const Bytes raw2 = encode_message(MsgType::Pong, payload);
    Bytes both = raw;
    both.insert(both.end(), raw2.begin(), raw2.end());
    FrameReader fr2(1024);
    CHECK(fr2.feed(both.data(), both.size(), &err));
    CHECK(fr2.next(msg, &err) == FrameReader::Status::Message && msg == raw);
    CHECK(fr2.next(msg, &err) == FrameReader::Status::Message && msg == raw2);
    CHECK(fr2.next(msg, &err) == FrameReader::Status::NeedMore);

    // Bad magic, unknown type, oversized length rejected at the header.
    Bytes bad_magic = raw;
    bad_magic[0] ^= 0x01;
    FrameReader fr3(1024);
    CHECK(!fr3.feed(bad_magic.data(), bad_magic.size(), &err));
    CHECK(fr3.failed());
    CHECK(err.find("magic") != std::string::npos);

    Bytes bad_type = raw;
    bad_type[4] = 99;
    FrameReader fr4(1024);
    CHECK(!fr4.feed(bad_type.data(), bad_type.size(), &err));
    CHECK(err.find("type") != std::string::npos);

    Bytes huge;
    put_u32_le(huge, 0x31545142u);
    put_u32_le(huge, 1);
    put_u32_le(huge, 0xffffffffu);
    FrameReader fr5(1024);
    CHECK(!fr5.feed(huge.data(), huge.size(), &err));
    CHECK(err.find("too large") != std::string::npos);

    // Declared max payload is enforced on the declared buffer too.
    Bytes over;
    put_u32_le(over, 0x31545142u);
    put_u32_le(over, 1);
    put_u32_le(over, 16);
    over.insert(over.end(), 17, 0);
    FrameReader fr6(16);
    CHECK(!fr6.feed(over.data(), over.size(), &err));
    CHECK(err.find("buffer limit") != std::string::npos);

    // Truncated frame stays NeedMore; reset clears the reader.
    FrameReader fr7(1024);
    CHECK(fr7.feed(raw.data(), raw.size() - 1, &err));
    CHECK(fr7.next(msg, &err) == FrameReader::Status::NeedMore);
    fr7.reset();
    CHECK(fr7.buffered_bytes() == 0 && !fr7.failed());

    // Token bucket.
    TokenBucket tb(100, 200, 0);
    CHECK(tb.consume(200, 0));
    CHECK(!tb.consume(1, 0));
    CHECK(tb.consume(100, 1000));
    CHECK(!tb.consume(1, 1000));
    CHECK(tb.available(3000) == 200);

    // Endpoint parsing / loopback detection.
    std::string host;
    uint16_t port = 0;
    CHECK(parse_endpoint("127.0.0.1:8333", host, port) && host == "127.0.0.1" && port == 8333);
    CHECK(parse_endpoint("[::1]:8333", host, port) && host == "::1" && port == 8333);
    CHECK(!parse_endpoint("127.0.0.1", host, port));
    CHECK(!parse_endpoint("127.0.0.1:0", host, port));
    CHECK(!parse_endpoint("127.0.0.1:99999", host, port));
    CHECK(!parse_endpoint("127.0.0.1:abc", host, port));
    CHECK(is_loopback_host("127.0.0.1"));
    CHECK(is_loopback_host("::1"));
    CHECK(is_loopback_host("localhost"));
    CHECK(!is_loopback_host("0.0.0.0"));
}

void test_transport_tcp(const ChainTestFixture& f) {
    const uint64_t t0 = kGenesisTimestamp;
    HybridSigningKey wallet_key = hybrid_keygen();
    const Bytes wallet_addr = address_from_public_key(wallet_key.pk);
    const Bytes dest = sha3_512(Bytes{'d', 'e', 's', 't'});

    ChainState base;
    std::string err;
    CHECK(ChainState::init(f.genesis, f.auth, f.genesis_cp, base, &err));
    std::vector<Bytes> hashes(103);
    hashes[0] = f.genesis.hash;
    Block b1 = make_chain_block(1, hashes[0], t0 + 600, kPowLimitBits, wallet_addr,
                                50 * kCoin);
    CHECK(base.accept_block(b1, &err));
    hashes[1] = block_hash(b1.header);
    for (uint64_t h = 2; h <= 101; ++h) {
        Block b = make_chain_block(h, hashes[h - 1], t0 + 600 * h, kPowLimitBits,
                                   chain_addr(h, 5), 0);
        CHECK(base.accept_block(b, &err));
        hashes[h] = block_hash(b.header);
    }
    CHECK(base.height() == 101);

    Wallet w;
    w.index = 1;
    w.address = wallet_addr;
    w.key = std::move(wallet_key);
    UtxoInput u;
    u.outpoint = OutPoint{txid(b1.txs[0]), 0};
    u.value = 50 * kCoin;
    u.height = 1;
    u.coinbase = true;
    u.address = wallet_addr;
    TxPlan plan;
    CHECK(build_transaction(w, {u}, dest, 1 * kCoin, 1000, 101, Bytes{}, plan, &err));
    const Bytes tx_id = txid(plan.tx);

    SignedCheckpoint cp100;
    cp100.height = 100;
    cp100.block_hash = hashes[100];
    for (uint32_t i = 0; i < 5; ++i) {
        cp100.signatures.push_back(
            CheckpointSig{i, hybrid_sign(f.auth_keys[i], checkpoint_message(100, hashes[100]))});
    }

    P2PParams pp;
    TransportParams tp;
    tp.p2p = pp;
    TcpNode A(P2PNode(base, Mempool{}, pp, 11), tp);
    TcpNode B(P2PNode(base, Mempool{}, pp, 22), tp);
    TcpNode C(P2PNode(base, Mempool{}, pp, 33), tp);
    bool a_listening = A.listen("127.0.0.1", 0, &err);
    CHECK(a_listening);
    CHECK(A.listening_port() != 0);
    uint64_t id_ba = 0, id_ca = 0;
    CHECK(B.connect_peer("127.0.0.1", A.listening_port(), id_ba, &err));
    CHECK(C.connect_peer("127.0.0.1", A.listening_port(), id_ca, &err));

    auto pump_until = [&](const std::function<bool()>& pred, int timeout_ms) {
        const uint64_t end = monotonic_ms() + static_cast<uint64_t>(timeout_ms);
        while (monotonic_ms() < end) {
            A.poll_once(1);
            B.poll_once(1);
            C.poll_once(1);
            if (pred()) return true;
        }
        return pred();
    };
    CHECK(pump_until(
        [&] {
            const PeerInfo* ba = B.p2p().peer(id_ba);
            const PeerInfo* ca = C.p2p().peer(id_ca);
            if (ba == nullptr || ca == nullptr || !ba->handshake_done || !ca->handshake_done) {
                return false;
            }
            if (A.p2p().peers().size() != 2) return false;
            for (const auto& [id, info] : A.p2p().peers()) {
                (void)id;
                if (!info.handshake_done) return false;
            }
            return true;
        },
        30000));

    // Block 102 relayed B -> A -> C over real TCP sockets.
    Block b102 = make_chain_block(102, hashes[101], t0 + 600 * 102, kPowLimitBits,
                                  chain_addr(102, 9), 0);
    CHECK(B.p2p().submit_block(b102, &err));
    const Bytes h102 = block_hash(b102.header);
    CHECK(pump_until(
        [&] {
            return A.p2p().chain().height() == 102 && A.p2p().chain().tip_hash() == h102 &&
                   C.p2p().chain().height() == 102 && C.p2p().chain().tip_hash() == h102;
        },
        90000));
    CHECK(B.p2p().dirty());
    CHECK(B.p2p().take_dirty());
    CHECK(!B.p2p().take_dirty());

    // Transaction relayed C -> A -> B.
    CHECK(C.p2p().submit_transaction(plan.tx, &err));
    CHECK(pump_until(
        [&] {
            return A.p2p().mempool().contains(tx_id) && B.p2p().mempool().contains(tx_id);
        },
        90000));

    // Checkpoint gossip A -> B and C.
    CHECK(A.p2p().submit_checkpoint(cp100, &err));
    CHECK(pump_until(
        [&] {
            return B.p2p().chain().last_checkpoint().height == 100 &&
                   C.p2p().chain().last_checkpoint().height == 100;
        },
        90000));
    CHECK(A.messages_in() > 0 && A.messages_out() > 0 && A.bytes_in() > 0 && A.bytes_out() > 0);

    // Fresh node D initial sync over real TCP from A (102 blocks).
    {
        ChainState fresh;
        CHECK(ChainState::init(f.genesis, f.auth, f.genesis_cp, fresh, &err));
        TcpNode D(P2PNode(std::move(fresh), Mempool{}, pp, 55), tp);
        uint64_t id_da = 0;
        CHECK(D.connect_peer("127.0.0.1", A.listening_port(), id_da, &err));
        const uint64_t sync_end = monotonic_ms() + 240000;
        while (monotonic_ms() < sync_end) {
            A.poll_once(1);
            D.poll_once(1);
            if (D.p2p().chain().height() == 102 && D.p2p().chain().tip_hash() == h102) break;
        }
        CHECK(D.p2p().chain().height() == 102);
        CHECK(D.p2p().chain().tip_hash() == h102);
        CHECK(D.p2p().pending_headers() == 0);
        CHECK(D.p2p().requested_block_count() == 0);
    }

    // SOCKS5 proxy connect (Tor-style): domain target preserved, echo works.
    {
        uint16_t bound = 0;
        std::string lerr;
        int lfd = tcp_listen("127.0.0.1", 0, bound, 8, &lerr);
        CHECK(lfd >= 0);
        std::string seen_host;
        uint16_t seen_port = 0;
        bool echo_ok = false;
        std::thread thr([&] {
            int cfd = -1;
            for (int i = 0; i < 200 && cfd < 0; ++i) {
                bool wb = false;
                cfd = tcp_accept(lfd, seen_host, wb, nullptr);
                if (cfd < 0) std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            if (cfd < 0) return;
            auto read_exact = [&](uint8_t* b, size_t n) {
                size_t off = 0;
                const uint64_t end = monotonic_ms() + 3000;
                while (off < n && monotonic_ms() < end) {
                    const ssize_t r = ::recv(cfd, b + off, n - off, 0);
                    if (r > 0) {
                        off += static_cast<size_t>(r);
                        continue;
                    }
                    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                        pollfd p{};
                        p.fd = cfd;
                        p.events = POLLIN;
                        (void)::poll(&p, 1, 20);
                        continue;
                    }
                    break;
                }
                return off == n;
            };
            uint8_t g[3];
            if (!read_exact(g, 3) || g[0] != 5 || g[1] != 1 || g[2] != 0) {
                ::close(cfd);
                return;
            }
            const uint8_t ok[2] = {5, 0};
            (void)!::send(cfd, ok, 2, 0);
            uint8_t hdr[4];
            if (!read_exact(hdr, 4) || hdr[0] != 5 || hdr[1] != 1 || hdr[3] != 3) {
                ::close(cfd);
                return;
            }
            uint8_t l = 0;
            if (!read_exact(&l, 1)) {
                ::close(cfd);
                return;
            }
            Bytes host(l);
            if (!read_exact(host.data(), l)) {
                ::close(cfd);
                return;
            }
            uint8_t portb[2];
            if (!read_exact(portb, 2)) {
                ::close(cfd);
                return;
            }
            seen_host.assign(host.begin(), host.end());
            seen_port = static_cast<uint16_t>((portb[0] << 8) | portb[1]);
            const uint8_t rep[10] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 0};
            (void)!::send(cfd, rep, 10, 0);
            uint8_t echo[2];
            if (read_exact(echo, 2)) {
                (void)!::send(cfd, echo, 2, 0);
                echo_ok = true;
            }
            ::close(cfd);
        });
        int cfd = socks5_connect("127.0.0.1", bound, "peer.onion", 4242, 3000, &err);
        CHECK(cfd >= 0);
        if (cfd >= 0) {
            CHECK(socket_write_all(cfd, Bytes{'h', 'i'}, 1000, &err));
            uint8_t buf[2] = {0, 0};
            size_t off = 0;
            const uint64_t end = monotonic_ms() + 3000;
            while (off < 2 && monotonic_ms() < end) {
                const ssize_t r = ::recv(cfd, buf + off, 2 - off, 0);
                if (r > 0) {
                    off += static_cast<size_t>(r);
                    continue;
                }
                if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                    pollfd p{};
                    p.fd = cfd;
                    p.events = POLLIN;
                    (void)::poll(&p, 1, 20);
                    continue;
                }
                break;
            }
            CHECK(off == 2 && buf[0] == 'h' && buf[1] == 'i');
            tcp_close(cfd);
        }
        thr.join();
        CHECK(seen_host == "peer.onion" && seen_port == 4242);
        CHECK(echo_ok);
        tcp_close(lfd);
    }
    // SOCKS5 auth rejection is reported.
    {
        uint16_t bound = 0;
        std::string lerr;
        int lfd = tcp_listen("127.0.0.1", 0, bound, 8, &lerr);
        CHECK(lfd >= 0);
        std::thread thr([&] {
            int cfd = -1;
            for (int i = 0; i < 200 && cfd < 0; ++i) {
                bool wb = false;
                cfd = tcp_accept(lfd, lerr, wb, nullptr);
                if (cfd < 0) std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            if (cfd < 0) return;
            pollfd p{};
            p.fd = cfd;
            p.events = POLLIN;
            if (::poll(&p, 1, 1000) > 0) {
                uint8_t g[3];
                (void)::recv(cfd, g, sizeof(g), 0);
                const uint8_t no[2] = {5, 0xff};
                (void)!::send(cfd, no, 2, 0);
            }
            ::close(cfd);
        });
        err.clear();
        int cfd = socks5_connect("127.0.0.1", bound, "peer.onion", 4242, 1500, &err);
        CHECK(cfd < 0);
        CHECK(err.find("rejected") != std::string::npos);
        thr.join();
        tcp_close(lfd);
    }

    // I2P SAM v3 bridge (fake local bridge): hello, transient session, stream connect, echo.
    {
        uint16_t bound = 0;
        std::string lerr;
        int lfd = tcp_listen("127.0.0.1", 0, bound, 8, &lerr);
        CHECK(lfd >= 0);
        std::string seen_dest;
        std::string sess_id;
        bool proto_ok = false;
        bool echo_ok = false;
        const std::string kDest = "abcdefghijklmnopqrstuvwxyz234567.b32.i2p";
        std::thread thr([&] {
            int cfd = -1;
            for (int i = 0; i < 200 && cfd < 0; ++i) {
                bool wb = false;
                cfd = tcp_accept(lfd, lerr, wb, nullptr);
                if (cfd < 0) std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            if (cfd < 0) return;
            auto read_line = [&](std::string& line) {
                line.clear();
                const uint64_t end = monotonic_ms() + 3000;
                while (monotonic_ms() < end) {
                    uint8_t b = 0;
                    const ssize_t r = ::recv(cfd, &b, 1, 0);
                    if (r == 1) {
                        if (b == '\n') return true;
                        if (b != '\r') line.push_back(static_cast<char>(b));
                        continue;
                    }
                    if (r == 0) return false;
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        pollfd p{};
                        p.fd = cfd;
                        p.events = POLLIN;
                        (void)::poll(&p, 1, 20);
                        continue;
                    }
                    return false;
                }
                return false;
            };
            auto send_str = [&](const std::string& s) {
                return ::send(cfd, s.data(), s.size(), 0) ==
                       static_cast<ssize_t>(s.size());
            };
            auto token_value = [&](const std::string& line, const std::string& key) {
                size_t p = line.find(key);
                if (p == std::string::npos) return std::string();
                p += key.size();
                size_t e = line.find(' ', p);
                if (e == std::string::npos) e = line.size();
                return line.substr(p, e - p);
            };
            std::string line;
            bool ok = read_line(line) && line.rfind("HELLO VERSION", 0) == 0 &&
                      send_str("HELLO REPLY RESULT=OK VERSION=3.3\n");
            if (ok) {
                ok = read_line(line) &&
                     line.rfind("SESSION CREATE STYLE=STREAM ID=", 0) == 0 &&
                     line.find(" DESTINATION=TRANSIENT") != std::string::npos;
            }
            if (ok) {
                sess_id = token_value(line, "ID=");
                ok = !sess_id.empty() && send_str("SESSION STATUS RESULT=OK DESTINATION=abc\n");
            }
            if (ok) ok = read_line(line) && line.rfind("STREAM CONNECT ID=", 0) == 0;
            if (ok) {
                const std::string id2 = token_value(line, "ID=");
                seen_dest = token_value(line, "DESTINATION=");
                ok = id2 == sess_id && send_str("STREAM STATUS RESULT=OK\n");
            }
            proto_ok = ok;
            if (ok) {
                uint8_t echo[2] = {0, 0};
                size_t off = 0;
                const uint64_t end = monotonic_ms() + 3000;
                while (off < 2 && monotonic_ms() < end) {
                    const ssize_t r = ::recv(cfd, echo + off, 2 - off, 0);
                    if (r > 0) {
                        off += static_cast<size_t>(r);
                        continue;
                    }
                    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                        pollfd p{};
                        p.fd = cfd;
                        p.events = POLLIN;
                        (void)::poll(&p, 1, 20);
                        continue;
                    }
                    break;
                }
                if (off == 2) {
                    (void)!::send(cfd, echo, 2, 0);
                    echo_ok = true;
                }
            }
            ::close(cfd);
        });
        err.clear();
        int cfd = i2p_sam_connect("127.0.0.1", bound, kDest, 3000, &err);
        CHECK(cfd >= 0);
        if (cfd >= 0) {
            CHECK(socket_write_all(cfd, Bytes{'h', 'i'}, 1000, &err));
            uint8_t buf[2] = {0, 0};
            size_t off = 0;
            const uint64_t end = monotonic_ms() + 3000;
            while (off < 2 && monotonic_ms() < end) {
                const ssize_t r = ::recv(cfd, buf + off, 2 - off, 0);
                if (r > 0) {
                    off += static_cast<size_t>(r);
                    continue;
                }
                if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                    pollfd p{};
                    p.fd = cfd;
                    p.events = POLLIN;
                    (void)::poll(&p, 1, 20);
                    continue;
                }
                break;
            }
            CHECK(off == 2 && buf[0] == 'h' && buf[1] == 'i');
            tcp_close(cfd);
        }
        thr.join();
        CHECK(proto_ok);
        CHECK(seen_dest == kDest);
        CHECK(echo_ok);
        tcp_close(lfd);
    }
    // I2P SAM destination validation and stream rejection.
    CHECK(!i2p_sam_valid_destination(""));
    CHECK(!i2p_sam_valid_destination("bad dest"));
    CHECK(!i2p_sam_valid_destination("abc\ndef"));
    CHECK(i2p_sam_valid_destination("abcDEF012+/=.-_"));
    {
        uint16_t bound = 0;
        std::string lerr;
        int lfd = tcp_listen("127.0.0.1", 0, bound, 8, &lerr);
        CHECK(lfd >= 0);
        std::thread thr([&] {
            int cfd = -1;
            for (int i = 0; i < 200 && cfd < 0; ++i) {
                bool wb = false;
                cfd = tcp_accept(lfd, lerr, wb, nullptr);
                if (cfd < 0) std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            if (cfd < 0) return;
            auto read_line = [&]() {
                std::string line;
                const uint64_t end = monotonic_ms() + 3000;
                while (monotonic_ms() < end) {
                    uint8_t b = 0;
                    const ssize_t r = ::recv(cfd, &b, 1, 0);
                    if (r == 1) {
                        if (b == '\n') return line;
                        if (b != '\r') line.push_back(static_cast<char>(b));
                        continue;
                    }
                    if (r == 0) break;
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                        pollfd p{};
                        p.fd = cfd;
                        p.events = POLLIN;
                        (void)::poll(&p, 1, 20);
                        continue;
                    }
                    break;
                }
                return line;
            };
            auto send_str = [&](const std::string& s) {
                (void)!::send(cfd, s.data(), s.size(), 0);
            };
            (void)read_line();
            send_str("HELLO REPLY RESULT=OK VERSION=3.3\n");
            (void)read_line();
            send_str("SESSION STATUS RESULT=OK\n");
            (void)read_line();
            send_str("STREAM STATUS RESULT=CANT_REACH_PEER\n");
            ::close(cfd);
        });
        err.clear();
        int cfd = i2p_sam_connect("127.0.0.1", bound, "peer.b32.i2p", 2000, &err);
        CHECK(cfd < 0);
        CHECK(err.find("stream connect") != std::string::npos);
        thr.join();
        tcp_close(lfd);
    }

    // Server E: framing error, rate limit, handshake timeout, outbox bound.
    TransportParams tp_e;
    tp_e.p2p = pp;
    tp_e.handshake_timeout_ms = 200;
    tp_e.max_msgs_per_sec = 1;
    tp_e.max_msgs_burst = 3;
    TcpNode E(P2PNode(base, Mempool{}, pp, 44), tp_e);
    CHECK(E.listen("127.0.0.1", 0, &err));

    // Bad frame (huge declared length) dropped and penalized at the header.
    int badfd = tcp_connect("127.0.0.1", E.listening_port(), 2000, &err);
    CHECK(badfd >= 0);
    Bytes garbage;
    put_u32_le(garbage, 0x31545142u);
    put_u32_le(garbage, 1);
    put_u32_le(garbage, 0xffffffffu);
    CHECK(socket_write_all(badfd, garbage, 1000, &err));
    for (int i = 0; i < 200 && E.dropped_invalid_peers() == 0; ++i) E.poll_once(2);
    CHECK(E.dropped_invalid_peers() >= 1);
    CHECK(E.active_peers() == 0);
    tcp_close(badfd);

    // Handshake timeout for a silent client.
    int silentfd = tcp_connect("127.0.0.1", E.listening_port(), 2000, &err);
    CHECK(silentfd >= 0);
    const uint64_t t_end = monotonic_ms() + 600;
    while (monotonic_ms() < t_end) E.poll_once(5);
    CHECK(E.active_peers() == 0);
    tcp_close(silentfd);

    // Message rate limit: 4th Version frame in a burst of 3 drops the peer.
    int fastfd = tcp_connect("127.0.0.1", E.listening_port(), 2000, &err);
    CHECK(fastfd >= 0);
    VersionMsg v;
    v.version = pp.protocol_version;
    v.network = pp.network;
    v.tip_hash = Bytes(64, 0);
    v.nonce = 77;
    const Bytes vframe = encode_message(MsgType::Version, encode_version(v));
    Bytes burst;
    for (int i = 0; i < 4; ++i) burst.insert(burst.end(), vframe.begin(), vframe.end());
    const size_t drops_before = E.dropped_peers();
    CHECK(socket_write_all(fastfd, burst, 2000, &err));
    for (int i = 0; i < 200 && E.dropped_peers() == drops_before; ++i) E.poll_once(5);
    CHECK(E.dropped_peers() > drops_before);
    CHECK(E.active_peers() == 0);
    tcp_close(fastfd);

    // Outbox bound: a tiny max_outbox_bytes drops the peer on the Version queue.
    TransportParams tp_f;
    tp_f.p2p = pp;
    tp_f.max_outbox_bytes = 8;
    TcpNode F(P2PNode(base, Mempool{}, pp, 45), tp_f);
    CHECK(F.listen("127.0.0.1", 0, &err));
    int tinyfd = tcp_connect("127.0.0.1", F.listening_port(), 2000, &err);
    CHECK(tinyfd >= 0);
    for (int i = 0; i < 50 && F.active_peers() == 0 && F.dropped_peers() == 0; ++i) {
        F.poll_once(2);
    }
    CHECK(F.dropped_peers() >= 1);
    CHECK(F.active_peers() == 0);
    tcp_close(tinyfd);
}

void test_monetary() {
    CHECK(money_range(0));
    CHECK(money_range(kMaxMoney));
    CHECK(!money_range(-1));
    CHECK(!money_range(kMaxMoney + 1));

    CHECK(block_subsidy(0) == 0);
    CHECK(block_subsidy(1) == 50 * kCoin);
    CHECK(block_subsidy(210000) == 50 * kCoin);
    CHECK(block_subsidy(210001) == 25 * kCoin);
    CHECK(block_subsidy(1 + 64 * 210000) == 0);

    CHECK(premine_at(0) == kPremine);
    CHECK(premine_at(1) == 0);

    const uint64_t end = 64ULL * 210000ULL;
    CHECK(total_supply(end) == 2199999997690000LL);
    CHECK(total_supply(end + 1000000) == 2199999997690000LL);
    CHECK(total_supply(end) < kMaxMoney);
    CHECK(total_supply(1) == kPremine + 50 * kCoin);

    const int64_t two_max[] = {kMaxMoney, kMaxMoney};
    const int64_t one_max[] = {kMaxMoney};
    const int64_t neg[] = {-1};
    const int64_t split[] = {60 * kCoin, 40 * kCoin};

    CHECK(check_outputs(one_max, 1));
    CHECK(!check_outputs(two_max, 2));
    CHECK(!check_outputs(neg, 1));
    CHECK(check_outputs(split, 2));
    CHECK(check_tx(100 * kCoin, split, 2, 0));
    CHECK(check_tx(105 * kCoin, split, 2, 5 * kCoin));
    CHECK(!check_tx(105 * kCoin, split, 2, 6 * kCoin));  // hidden burn refused
    CHECK(!check_tx(99 * kCoin, split, 2, 0));
    CHECK(!check_tx(100 * kCoin, split, 2, -1));
    CHECK(!check_tx(kMaxMoney + 1, nullptr, 0, 0));
    CHECK(!check_tx(100 * kCoin, split, 2, kMaxMoney + 1));
}

}  // namespace

int main() {
    try {
        set_pow_limit_bits_for_tests(kDevPowLimitBits);
        test_hashes();
        test_signatures();
        test_kem();
        test_address();
        test_chainparams();
        test_genesis();
        test_finality();
        test_tx_and_merkle();
        test_block_and_utxo();
        const ChainTestFixture chain_fixture = make_chain_fixture();
        test_chainstate_anchor(chain_fixture);
        test_chainstate_basic(chain_fixture);
        test_utxo_undo_spends();
        test_chainstate_retarget(chain_fixture);
        test_chainstate_reorg(chain_fixture);
        test_chainstate_checkpoints(chain_fixture);
        test_mempool();
        test_verified_cache_and_parallel_blocks();
        test_wallet_codec_io();
        test_wallet_build_tx();
        test_authority(chain_fixture);
        test_p2p_codec();
        test_p2p_nodes(chain_fixture);
        test_mempool_reorg_storage(chain_fixture);
        test_initial_sync(chain_fixture);
        test_transport_framing();
        test_transport_tcp(chain_fixture);
        test_monetary();
    } catch (const std::exception& e) {
        std::cerr << "FATAL: " << e.what() << "\n";
        return 2;
    }
    std::cout << "passed=" << g_pass << " failed=" << g_fail << "\n";
    return g_fail == 0 ? 0 : 1;
}
