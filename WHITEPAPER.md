# BitQuantique: A Post-Quantum Peer-to-Peer Electronic Cash System

**NAKAMOTO-Q**
`bitquantique@proton.me`

*Version 1.1 — 30 December 2026 · supersedes version 1.0*

*Adaptation note: this paper follows the structure and some wording of [1] (the MIT-licensed Bitcoin whitepaper) and replaces its cryptography, finality and monetary parameters with the design described here.*

*Abstract. A purely peer-to-peer version of electronic cash would allow online payments
to be sent directly from one party to another without going through a financial
institution. Digital signatures provide part of the solution, but the main benefits are
lost if a trusted third party is still required to prevent double-spending. We propose a
solution to the double-spending problem using a peer-to-peer network secured by
post-quantum hybrid cryptography and proof of work. The chain is called BitQuantique,
its unit is BQT, and its genesis block is named Exode. Every critical function combines
two independent post-quantum families and verifies both: ML-DSA-87 and
SLH-DSA-SHAKE-256s for signatures, ML-KEM-1024 and HQC-5 for hybrid key encapsulation
(implemented for future v2 addresses; not used in v1 consensus), SHA3-512 and
SHAKE256 for hashing, and RandomX for proof of work. No elliptic curve, no RSA and no
Diffie-Hellman primitive is used. Signed checkpoints from a 5-of-7 committee every 100
blocks bound reorganizations to 6 blocks; a new node anchors on the signed genesis
checkpoint. The network timestamps transactions by hashing them into an ongoing chain
of hash-based proof of work, forming a record that cannot be changed without redoing the
proof of work.*

Version 1.1 keeps the version 1.0 consensus rules unchanged and documents the V2 engineering work — batched payments, UTXO sweeps, compact block relay, a verified-transaction cache, parallel block verification, hardened finality and network limits, key memory hardening, and an off-consensus mining guard — together with the design of a proof-of-stake finality tier with slashing, specified but not yet active.

## 1. Introduction

Commerce on the Internet has come to rely almost exclusively on financial institutions
serving as trusted third parties to process electronic payments. While the system works
well enough for most transactions, it still suffers from the inherent weaknesses of the
trust-based model. Completely non-reversible transactions are not really possible, since
financial institutions cannot avoid mediating disputes. The cost of mediation increases
transaction costs, limiting the minimum practical transaction size and cutting off the
possibility for small casual transactions, and there is a broader cost in the loss of
ability to make non-reversible payments for non-reversible services. With the possibility
of reversal, the need for trust spreads. Merchants must be wary of their customers,
hassling them for more information than would otherwise be necessary. A certain
percentage of fraud is accepted as unavoidable. These costs and payment uncertainties can
be avoided in person by using physical currency, but no mechanism exists to make payments
over a communications channel without a trusted party.

An electronic payment system based on cryptographic proof instead of trust allows any
two willing parties to transact directly with each other without the need for a trusted
third party. Transactions that are computationally impractical to reverse would protect
sellers from fraud, and routine escrow mechanisms could easily be implemented to protect
buyers. In this paper, we propose such a system, with two changes to the original
proposal [1]. First, every cryptographic primitive is post-quantum and hybrid: signatures
use ML-DSA-87 [4] and SLH-DSA-SHAKE-256s [5], hybrid key encapsulation (ML-KEM-1024 [3]
and HQC-5 [6]) is implemented for future v2 addresses and is not used in v1 consensus,
hashing uses SHA3-512 and SHAKE256 [2], and both components of each hybrid
are verified, never one or the other. Elliptic-curve, RSA and Diffie-Hellman primitives
are absent from the code and rejected by a guard script. Second, finality is bounded by
signed checkpoints: a committee of seven authorities signs each checkpoint every 100
blocks with a 5-of-7 quorum, reorganizations are limited to 6 blocks, and any chain that
contradicts a known checkpoint is rejected. A new node starts from the signed genesis
checkpoint. The v1 committee is a disclosed trust and governance dependency (keys kept offline); the v2
design replaces it with bonded proof of stake.

The chain is called BitQuantique, its unit is BQT, and its genesis block is named Exode.
The proof-of-work function is RandomX [7], oriented to general-purpose CPUs.

## 2. Transactions

We define an electronic coin as a chain of digital signatures. Each owner transfers the
coin to the next by digitally signing a hash of the previous transaction and the public
key of the next owner and adding these to the end of the coin. A payee can verify the
signatures to verify the chain of ownership.

Each transaction input references a previous output by transaction id and output index
and carries a hybrid signature: an ML-DSA-87 signature and an SLH-DSA-SHAKE-256s
signature over the same sighash, computed with domain separation. An input is valid only
if both signatures verify against the public key committed to by the address. The public
keys are 2,656 bytes and a hybrid signature is 34,419 bytes. Addresses are 64 bytes,
derived as SHA3-512("NQ-ADDR-v1" ‖ public key) and written either as hexadecimal or as a
Bech32m-checksum string with human-readable part `bqt` [9] (64-byte payload rendered as
113 characters, beyond BIP-350's 90-character witness limit); the checksum protects
against typing errors. The transaction id excludes the witness data, while the witness transaction id
includes it; a separate sighash commits to the spent outputs.

The problem of course is the payee can't verify that one of the owners did not double-spend
the coin. A common solution is to introduce a trusted central authority, or mint, that
checks every transaction for double spending. After each transaction, the coin must be
returned to the mint to issue a new coin, and only coins issued directly from the mint
are trusted not to be double-spent. The problem with this solution is that the fate of
the entire money system depends on the company running the mint, with every transaction
having to go through them just as a bank does. We need a way for the payee to know that
the previous owners did not sign any earlier transactions. For our purposes, the earliest
transaction is the one that counts, so we don't care about later attempted
double-spends. The only way to confirm the absence of a transaction is to be aware of all
transactions. In the mint-based model, the mint was aware of all transactions and decided
which arrived first. To accomplish this without a trusted party, transactions must be
publicly announced, and we need a system for participants to agree on a single history of
the order in which they were received. The payee needs proof that at the time of each
transaction, the majority of nodes agreed it was the first received.

Outputs carry a value in base units (1 BQT = 10⁸ units) and an address. Outputs below
the dust threshold of 546 units are invalid, and unconfirmed transactions must pay a
relay fee of at least ⌈size × rate / 1000⌉ units.

![Figure 1. Transactions: chain of signatures.](docs/fig1-tx-chain.png)


## 3. Timestamp Server

The solution we propose begins with a timestamp server. A timestamp server works by taking
a hash of a block of items to be timestamped and widely publishing the hash, such as in a
newspaper or Usenet post. The timestamp proves that the data must have existed at the
time, obviously, in order to get into the hash. Each timestamp includes the previous
timestamp in its hash, forming a chain, with each additional timestamp reinforcing the
ones before it.

A block header contains the version, the height, the hash of the previous block, the
Merkle root of the transactions, the timestamp, the compact target and the nonce. The
block identity is SHA3-512 over the serialized header and is distinct from the
proof-of-work hash. The Merkle tree [8] uses SHA3-512 with domain-separated leaves and
nodes. A block's timestamp must be greater than the median of the last 11 blocks and no
more than 2 hours in the future. The genesis block, Exode, carries the initial allocation
and is fixed in the source; its hash anchors the chain.

![Figure 2. Timestamp chain.](docs/fig2-chain.png)


## 4. Proof-of-Work

To implement a distributed timestamp server on a peer-to-peer basis, we will need to use
a proof-of-work system similar to Adam Back's Hashcash [10], rather than newspaper or
Usenet posts. The proof-of-work involves scanning for a value that when hashed, such as
with RandomX, the hash begins with a number of zero bits. The average work required is
exponential in the number of zero bits required and can be verified by executing a single
hash. For our timestamp network, we implement the proof-of-work by incrementing a nonce
in the block until a value is found that gives the block's proof-of-work hash the required
zero bits. Once the CPU effort has been expended to make it satisfy the proof-of-work,
the block cannot be changed without redoing the work. As later blocks are chained after
it, the work to change the block would include redoing all the blocks after it.

The proof-of-work difficulty is adjusted every 2,016 blocks, targeting 10 minutes per
block, with the target clamped to a factor of 4 up or down per adjustment; if blocks are
generated too fast, the target becomes harder. The easiest accepted target
is `pow_limit = 0x1e0fffff` on mainnet (the unit tests use a development limit,
`0x207fffff`). Work accumulates as
2²⁵⁶ / (target + 1) in big-endian 256-bit arithmetic. A block carries at most 32 MiB of
data and at most 2,048 hybrid signature verifications; the mempool enforces a further
budget of 4,096.

$$ work = 2^256 / (target + 1) $$
$$ next_target = clamp( prev_target × actual_timespan / expected_timespan , prev_target ÷ 4 , prev_target × 4 ) $$


RandomX is memory-hard and oriented to general-purpose CPUs, which keeps the cost of
participation low and makes specialized hardware less attractive. The proof-of-work hash
is computed separately from the block identity; both cover the same header fields.

To solve the problem of coins spent from an old checkpoint or a hidden fork, checkpoints
signed by the authority committee are enforced. Each checkpoint covers a block height
multiple of 100 and is signed by at least 5 of 7 authorities over
SHA3-512("NQ-CHECKPOINT-v1" ‖ height ‖ block hash); signatures are hybrid, the same as
for transactions. A reorganization may roll back at most 6 blocks. Any chain that
contradicts a checkpoint, or that is built on a signer index outside the committee, is
rejected. The genesis checkpoint, height 0, is signed by the committee and anchors a new
node. **This is the price of security in v1:** finality independent of hashrate and
reorganisations bounded to 6 blocks during the early phase, accepting a disclosed
5-of-7 federation that can enforce or reject a chain but cannot spend coins, move funds
or forge transactions (keys are kept offline); the v2 design replaces it with bonded
proof of stake.

![Figure 3. Finality: 5-of-7 checkpoints and reorg ≤ 6.](docs/fig3-finality.png)


## 5. Network

The steps to run the network are as follows:

1. New transactions are broadcast to all nodes.
2. Each node collects new transactions into a block.
3. Each node works on finding a difficult proof-of-work for its block.
4. When a node finds a proof-of-work, it broadcasts the block to all nodes.
5. Nodes accept the block only if all transactions in it are valid and not already spent.
6. Nodes express their acceptance of the block by working on creating the next block in
   the chain, using the hash of the accepted block as the previous hash.

Nodes always consider the longest chain to be the correct one and will keep working on
it. If two nodes broadcast different versions of the next block simultaneously, some
nodes may receive one or the other first. In that case, they work on the first one they
received, but save the other branch in case it becomes a longer one. The tie will be
broken when the next proof-of-work is found and one branch becomes longer; the nodes that
were working on the other branch will then switch to the longer one.

New transaction broadcasts do not necessarily need to reach all nodes. As long as they
reach many nodes, they will get into a block before long. Block broadcasts are also
tolerant of dropped messages. If a node does not receive a block, it will request it when
it sees the next block and realizes it missed one.

The transport is a TCP framing with magic `BQT1`, a message type and a bounded length.
The message set covers Version and VerAck for the handshake, Inv and GetData for
inventory, Tx and Block for propagation, Checkpoint for finality gossip, Ping and Pong
for liveness, and GetBlocks, GetHeaders and Headers for initial synchronization. On
connect, a node requests headers in batches of up to 2,000 and validates the link to its
own chain, the expected bits and the proof of work before requesting blocks, which are
fetched in bounded batches of 16. Peers that send malformed frames, invalid proof of
work, invalid signatures or messages out of order accumulate a ban score and are
disconnected. Connections can be opened directly, over Tor through a no-authentication
SOCKS5 proxy, or over I2P through a SAM v3 session; the node binds to loopback by
default, and rate limits and bounded queues limit the work any single peer can cause.

## 6. Incentive

By convention, the first transaction in a block is a special transaction that starts a new
coin owned by the creator of the block. This adds an incentive for nodes to support the
network, and provides a way to initially distribute coins into circulation, since there is
no central authority to issue them. The steady addition of a constant amount of new coins
is analogous to gold miners expending resources to add gold to circulation. In our case,
it's CPU time and electricity that is expended.

The incentive can also be funded with transaction fees. If the output value of a
transaction is less than its input value, the difference is a transaction fee that is
added to the value of the reward in the block containing the transaction. Once a
predetermined number of coins have entered circulation, the incentive can transition
entirely to transaction fees and be completely inflation-free.

The first block pays 50 BQT; the subsidy halves every 210,000 blocks and becomes zero
after 33 halvings (around block 6,930,001, about 132 years); the implementation loops
over at most 64 eras. The total actually issued is
21,999,999.9769 BQT, never reaching the 22,000,000 BQT cap. Genesis block Exode carries
a premine of 1,000,000 BQT, split into four public outputs of 250,000 BQT each, or
about 4.55% of the maximum supply. It is a disclosed genesis allocation with four
distinct purposes: (1) protocol development, (2) security (external audits and bug
bounty), (3) ecosystem (developer grants, documentation, seed infrastructure), and
(4) long-term founder reserve. The four addresses are public (genesis_allocation.json)
and their keys are kept offline and are not part of the repository. Coinbase outputs mature after 100 blocks. Fees are collected
by the miner of the block; the mempool is capped at 1,024 transactions or 8 MiB, orders
transactions by fee rate, and evicts descendants of the lowest fee-rate entries first.

**Open from the first block.** The first coins are not assigned; they are earned, by
whoever expends the CPU time. The author may mine early blocks — openly: mining addresses
and totals are published, and nothing exists outside the disclosed genesis. Proof of work
is RandomX on general-purpose CPUs, open to anyone; no party is meant to hold the
hashrate, and the security of the chain rests on the cost of the work, not on who
performs it. The ledger is the disclosure.

**Mining opens on 1 January 2027 at 00:00 UK time (00:00 UTC, 01:00 CET).** The initial node set is 30 dedicated full nodes, BQT-01 to BQT-30: 4 nodes are online at opening (BQT-01 to BQT-04) and nodes are
added progressively over time, up to 30 (BQT-05 to BQT-30). The software is open source; anyone can mine from the first block.

$$ S = 1 000 000 + Σ(i=0…32) 210 000 × floor(50 × 10^8 / 2^i) / 10^8 = 21 999 999.9769 BQT < 22 000 000 BQT $$


The incentive may help encourage nodes to stay honest. If a greedy attacker is able to
assemble more CPU power than all the honest nodes, he would have to choose between using
it to defraud people by stealing back his payments, or using it to generate new coins. He
ought to find it more profitable to play by the rules, such rules that favour him with
more new coins than everyone else combined, than to undermine the system and the validity
of his own wealth. The signed checkpoints limit the depth of any attempt to rewrite
history.

## 7. Reclaiming Disk Space

Once the latest transaction in a coin is buried under enough blocks, the spent
transactions before it can be discarded to save disk space. A block header is a few
hundred bytes, and the Merkle root of the transactions allows a node to prove that a
transaction is part of a block without storing the full chain.

Our implementation keeps the unspent transaction output set and a per-block undo journal
used to roll back up to 6 blocks during a reorganization; state is written atomically to
`chainstate.dat` (temporary file and rename) and validated by replay on load. Spent
outputs are removed from the set; unspent outputs remain until spent. The witness data is
excluded from transaction ids but committed by the witness id and sighash. A block's
transactions occupy at most 32 MiB, and every signature verification counts toward the
block budget of 2,048.

![Figure 4. Merkle tree: SHA3-512 over the transactions of a block.](docs/fig4-merkle.png)


## 8. Simplified Verification

A full node verifies every block and every transaction, and keeps the complete state. A
new node does not need to trust another node's chain: it anchors on the signed genesis
checkpoint and validates the header chain from height 0, checking proof of work, the
expected compact target for each epoch and the link between consecutive headers before
downloading blocks. Up to 10,000 headers may be pending while blocks for the earlier
batches are being downloaded.

It is possible to verify payments without running a full network node, by storing only
the headers of the longest chain and checking the proofs that transactions are included
in the blocks and that checkpoints are signed by the committee. Such a lightweight
client is planned for a later version; in v1, the node and the wallet are separate
processes, and the wallet builds transactions from its own unspent outputs.

## 9. Combining and Splitting Value

Although it would be possible to handle coins individually, it would be unwieldy to make
a separate transaction for every cent in a transfer. To allow value to be split and
combined, transactions contain multiple inputs and outputs. Normally there will be
either a single input from a larger previous transaction or multiple inputs combining
smaller amounts, and at most two outputs: one for the payment, and one returning the
change back to the sender.

Coin selection is deterministic: unspent outputs are sorted by value descending, then by
transaction id and index; outputs below the dust threshold of 546 units are added to the
fee rather than creating dust; and a change output goes back to the sending wallet unless
it would fall below dust. An input requires its hybrid signature, which is 34,419 bytes;
a transaction with n inputs and m outputs occupies 16 + 37,155 × n + 76 × m bytes. This
makes transactions larger than the elliptic-curve equivalent: a hybrid post-quantum
signature is roughly 500 times larger than an elliptic-curve signature. That size is the
price of security. No elliptic curve exists anywhere in the protocol's own cryptographic
design, so there is no Shor attack surface; 32 MiB blocks, batched payments and sweeps keep payment capacity high
while every input still carries its full hybrid witness, and the signature budget is
sized accordingly. The number of inputs and outputs is bounded by
the 1 MiB per-transaction and 32 MiB per-block limits.

$$ fee = ⌈ size × rate / 1000 ⌉      size = 16 + 37 155 × n + 76 × m $$


## 10. Privacy

The traditional banking model achieves a level of privacy by limiting access to
information to the parties involved and the trusted third party. The necessity to
announce all transactions publicly precludes this method, but privacy can still be
maintained by breaking the flow of information in another place: by keeping public keys
anonymous. The public can see that someone is sending an amount to someone else, but
without information linking the transaction to anyone. This is similar to the level of
information released by the stock exchanges, where the time and size of individual trades,
the "tape", is made public, but without telling who the parties were.

As an additional firewall, a new key pair should be used for each transaction to keep
them from being linked to a common owner. Some linking is still unavoidable with
multi-input transactions, which necessarily reveal that their inputs were owned by the
same owner. In v1, amounts and addresses are public, as in the original model. Nodes can
be reached over Tor and I2P, which keeps the network layer separate from the transaction
graph. The version 2 upgrade specified in `chain/SPEC_V2.md` replaces the checkpoint federation
with a proof-of-stake finality tier; one-time addresses derived from the hybrid key
encapsulation mechanism and hidden amounts with commitments and zero-knowledge proofs are
research tracks for later versions (v3).

![Figure 5. Privacy: traditional vs peer-to-peer.](docs/fig5-privacy.png)



## 11. Calculations

We consider the scenario of an attacker trying to generate an alternate chain faster than
the honest chain. Even if this is accomplished, it does not throw the system open to
arbitrary changes. The attacker can only change his own transactions to take back money
he recently spent.

The race between the honest chain and an attacker chain can be characterized as a
Binomial Random Walk. The success event is the honest chain being extended by one block,
increasing its lead by +1, and the failure event is the attacker's chain being extended
by one block, reducing the gap by −1. The probability that the attacker catches up from
a deficit of z blocks is (q/p)ᶻ if p > q, and 1 otherwise. Assuming the honest chain is
extended at average rate p and the attacker at q, the attacker's probability of success
falls exponentially with the number of confirmations.

The probability an attacker can change a transaction after z confirmations is bounded by
the same expression, and becomes negligible for z well above 6. Beyond that bound, the
signed checkpoint enforces finality independently of hashrate: a chain that contradicts
a checkpoint is rejected even if it has more work. The checkpoint quorum is 5 of 7
authorities, so finality holds as long as at least 5 keys are honest and uncompromised;
three compromised keys would break it. This is the price of security in v1 (a disclosed
5-of-7 federation that cannot spend coins) and the subject of the v2 proof-of-stake
tier.

$$ λ = z (q / p) $$
$$ P(z) = 1 − Σ(k=0…z) ( λ^k e^(−λ) / k! ) ( 1 − ( q / p )^(z − k) ) $$
$$ P = ( q / p )^z  if q < p ;   P = 1  if q ≥ p $$


For the cryptographic layer, the hybrid signature requires forging both an ML-DSA-87 and
a SLH-DSA-SHAKE-256s signature; the hybrid key encapsulation combines an ML-KEM-1024
secret and an HQC-5 secret with SHA3-512 (it is implemented for future v2 addresses; v1
transactions use signatures only). The security parameter is at least the stronger of the two
components, at NIST category 5 for the lattice parameters (2²⁵⁶ classical, 2¹²⁸ quantum
search by Grover). Concretely, breaking a key requires about 2¹²⁸ = 3.40×10³⁸ generic
quantum operations: even with 10 billion quantum robots each testing about 7.8
iterations per second (7.81×10¹⁰ iterations/s), it would take 4.36×10²⁷ s, about
1.38×10²⁰ years — roughly 10 billion times the age of the Universe (13.8 billion years).
At 10¹⁵ iterations/s it is still about 780,000 times the age of the Universe; at 10¹⁸
iterations/s (physically unreasonable), still about 780 times. Grover parallelization is
sub-linear (√S), which only lengthens this time. This is a generic bound: it does not
cover implementation bugs, side channels or key theft. Keys at rest are encrypted with scrypt (N = 32,768, r = 8, p = 1,
32 MiB per attempt) and AES-256-GCM with domain-separated associated data.

## 12. Conclusion

We have proposed a post-quantum peer-to-peer electronic cash system that relies on no
elliptic curve in its protocol cryptography and no trusted third party for keys or
transactions. In v1, finality uses a disclosed 5-of-7 authority committee (a known trust dependency,
keys kept offline); the v2 design replaces it with bonded proof of stake. The system relies on a multi-family hybrid: ML-DSA-87 and
SLH-DSA-SHAKE-256s for signatures, hybrid key encapsulation ML-KEM-1024 and HQC-5 for
future v2 addresses, SHA3-512 and SHAKE256 for hashing, and RandomX for proof of work. Both components of every hybrid are
verified. Signed 5-of-7 checkpoints bound reorganizations to 6 blocks and make finality
independent of hashrate; the monetary policy is capped at 21,999,999.9769 BQT and the
genesis allocation is disclosed. We have proposed a system for electronic transactions
without relying on trust, with the cryptographic layer replaced by standard post-quantum
primitives and verified by an explicit test suite and CBMC bounded checks.

## 13. Version 2 engineering (consensus unchanged)

Version 1.1 documents the V2 engineering work built on the version 1.0 rules. No consensus
parameter changes: the genesis block Exode, the premine, the 21,999,999.9769 BQT cap, the
proof-of-work limit `0x1e0fffff`, the 100-block coinbase maturity, the 5-of-7 checkpoints
every 100 blocks, the 6-block reorganization bound and every cryptographic primitive are
identical to version 1.0.

**Batched payments and UTXO sweep.** A batched payment spends its inputs and pays many
recipients in one transaction, so a single hybrid witness (37,155 bytes) covers every
output. A transaction with one input paying 100 recipients plus one change output (101 outputs)
occupies 44,847 bytes, about 448 bytes per payment, instead of 100 separate transactions at 3,732,300 bytes (37,323
bytes per payment): roughly 83 times less weight. A 32 MiB block carries about 748 such
batched transactions, or 74,800 payments, against roughly 450 two-input transactions.
The sweep command consolidates eligible coinbase and UTXO inputs into a single output,
up to 28 inputs per transaction under the 1 MiB mempool transaction cap. Coin selection
stays deterministic (largest input first), every input keeps its full hybrid signature
verified on both components, and the fee formula is unchanged.

**Compact block relay.** Version 1.1 adds a BIP 152-like compact block relay (message
types 13 to 17). A block is announced by its header, its coinbase and 6-byte short
identifiers derived from the wtxid of the expected transactions; a peer rebuilds it from
its mempool and requests only the missing transactions, falling back to the full block
after two failed attempts. A reconstructed block goes through the complete validation
path (structure, coinbase height commitment, Merkle root, RandomX proof of work, UTXO,
maturity, fees, hybrid signatures, checkpoints). Unsolicited or malformed compact
messages are penalized; pending compact state is bounded (coinbase at most 4 KiB, pending
at most 8 MiB) with timeouts and garbage collection.

**Verified-transaction cache and parallel block verification.** A bounded cache (200,000
entries, thread-safe) stores successful hybrid verifications keyed by wtxid, input index
and previous-output address: a transaction verified in the mempool is not verified twice
when a block includes it. Because the key covers the full witness, any mutation changes
the wtxid and produces a miss; unknown transactions are always verified. Block validation
performs a consensus and UTXO pre-scan, verifies inputs in parallel (up to 32 threads)
and applies the UTXO state only if every input is valid, exactly as atomically as before.

**Hardened finality, mempool and network limits.** A reorganization can never remove a
checkpoint already on the active chain, even through a shorter branch with more work. A
checkpoint already known (same height and hash) is ignored without re-verification or a
disk write. After a reorganization, transactions that became invalid and their
descendants are purged from the mempool, and reload tolerates invalid mempool entries.
The peer-to-peer layer enforces global and per-peer caps on requested transactions,
blocks and compact-block state, with timeouts, garbage collection, de-duplicated
GetData, a bounded outbox with message and byte budgets, and bounded Inv processing.

**Key memory hardening.** Wallet and authority secrets are assembled directly in a
cleansable buffer without intermediate copies; signing keys, wallets and authority keys
are non-copyable; move operations wipe the destination; secrets are cleansed on error
paths including AES-GCM authentication failure; key-generation temporaries are
RAII-cleaned; core dumps are disabled. The build enables stack protector and FORTIFY
where available and produces PIE binaries.

**Mining guard (off-consensus).** An optional guard decides whether a miner keeps mining
against an economic threshold, the greater of a minimum price and cost times one plus a
margin, with hysteresis, cooldown and a kill switch. It holds no key, signs nothing,
never takes part in consensus, and fails closed when price data is missing or invalid. It
is a policy tool for operators, not a protocol rule.

**Agents and automated payments.** An autonomous agent needs no account and no permission. It can generate a wallet, derive its bqt1… address, build, sign and broadcast a transaction — or pay hundreds of recipients in one batched transaction — using the open source command-line tools, and verify every rule of the chain itself. Hybrid post-quantum signatures protect keys meant to remain safe for decades, the horizon over which autonomous software is expected to operate. The chain does not know, and does not need to know, whether a transaction was prepared by a person or by a program. As with any key, the operator remains responsible for protecting the wallet file and its passphrase: post-quantum signatures protect against quantum attacks, not against a compromised host or a leaked passphrase.

After the initial node set of 30 nodes (BQT-01 to BQT-30), additional nodes are intended to be operated by autonomous software agents and added progressively over time, with no fixed upper bound: anyone — human or agent — can run a node, the software is open source and needs no account or permission.

## 14. Proof-of-stake finality (v2 specification, not active)

The v2 consensus upgrade is a design draft in `chain/SPEC_V2.md`; no v2 consensus code
exists in version 1.0 and none is activated by version 1.1. It replaces the 5-of-7
checkpoint federation with economic finality while keeping proof of work for block
production and Sybil resistance. Validators bond BQT in a UTXO bond output; voting power
equals bonded stake; at most 128 validators form the active set per epoch. An epoch is
100 blocks, aligned with the checkpoint interval. A certificate is valid when validators
holding at least two thirds of the active stake sign the same checkpoint with the same
hybrid signature (ML-DSA-87 and SLH-DSA-SHAKE-256s, both verified). Once a certificate is
known, any chain that contradicts it is rejected regardless of work. Equivocation, two
conflicting votes at the same height, burns the bond (100% slashing); unbonding takes
2,016 blocks (about two weeks) during which the bond remains slashable. Activation is a
soft fork after 90% of a 2,016-block window signals support, following a testnet
rehearsal and an external audit. Limits are stated honestly: proof-of-stake security is
economic, stake concentration is a risk, long-range attacks are mitigated by bonding
delays and weak subjectivity, and there is no inactivity slashing in v2.0. The genesis,
the premine, the supply and the monetary invariants are unchanged.

## 15. What changed in version 1.1

- Title page: Version 1.1, 30 December 2026, supersedes version 1.0.
- Abstract: one sentence added on the V2 engineering work and the v2 finality design.
- New section 13: batched payments, UTXO sweep, compact block relay, verified-transaction
  cache, parallel block verification, hardened finality, mempool and network limits, key
  memory hardening, and the off-consensus mining guard.
- New section 14: the proof-of-stake finality specification (draft, not active).
- New section 15: this change list.
- Privacy: version numbering clarified (v2 = proof-of-stake finality; later versions =
  one-time KEM addresses; v3 research = hidden amounts).
- Status: 1,714 C++ checks in Release and under ASan/UBSan, 28 CBMC bounded checks, 30 Python
  mining-guard tests, and two libFuzzer campaigns — 14,586,873,440 executions over 24
  hours (24 workers) and 46,754,432,987 executions over 72 hours (25 workers) —
  61,341,306,427 executions in total, 0 crash, 0 artifact, 0 OOM.
- Reference [12] added (BIP 152 compact block relay).
- Consensus: unchanged.

## Status and verification

The source code, the specification and the public documents are released under the MIT
license. The project is experimental and has not yet been independently audited. Mainnet
v1 opens on 1 January 2027 at 00:00 UTC as an experimental network; an independent
external audit remains required before any meaningful value is stored. The portable
C++20 implementation passes 1,714 checks
in Release and under ASan/UBSan; 28 properties are verified with CBMC 6.11.0 bounded model checking
(unwind-bounded) under strict overflow and bounds flags (6 on monetary arithmetic, 22 on consensus rules); a guard
script rejects any elliptic-curve primitive; the mining guard passes 30 Python tests;
cppcheck and clang-tidy report no warnings; and two libFuzzer campaigns ran 14,586,873,440
executions over 24 hours (24 workers) and 46,754,432,987 executions over 72 hours (25
workers), 61,341,306,427 executions in total, with 0 crash, 0 artifact and 0 OOM. The mainnet proof-of-work limit is `0x1e0fffff`
(0x207fffff is used by the unit tests only). Planned for later versions are the v2
proof-of-stake finality tier after testnet rehearsal and external audit, one-time
addresses via hybrid KEM, hidden amounts, and an independent external audit before meaningful
value is stored.

## References

[1] S. Nakamoto, *Bitcoin: A Peer-to-Peer Electronic Cash System*, 2008.

[2] NIST FIPS 202, *SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions*, 2015.

[3] NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, 2024.

[4] NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard*, 2024.

[5] NIST FIPS 205, *Stateless Hash-Based Digital Signature Standard*, 2024.

[6] NIST IR 8545, *Status Report on the Fourth Round of the NIST Post-Quantum Cryptography Standardization Process* (HQC selection), 2025; HQC specification v5.1, 2026.

[7] RandomX, *Proof of Work algorithm based on random code execution*, specification and source code.

[8] R. C. Merkle, *A Digital Signature Based on a Conventional Encryption Function*, CRYPTO '87.

[9] BIP 350, *Bech32m format for witness address encoding* (checksum only; this project uses a 64-byte, 113-character payload beyond BIP-350's 90-character witness limit); BIP 34, *Block v2, Height in coinbase*.

[10] A. Back, *Hashcash — A Denial of Service Counter-Measure*, 2002.

[11] OpenSSL 4.1.0; liboqs 0.17.0.
[12] BIP 152, *Compact Block Relay*, 2016.
