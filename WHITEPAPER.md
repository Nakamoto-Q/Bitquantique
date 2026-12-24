# Bitquantique: A Post-Quantum Peer-to-Peer Electronic Cash System

**NAKAMOTO-Q**
`bitquantique@proton.me`

*Abstract. A purely peer-to-peer version of electronic cash would allow online payments
to be sent directly from one party to another without going through a financial
institution. Digital signatures provide part of the solution, but the main benefits are
lost if a trusted third party is still required to prevent double-spending. We propose a
solution to the double-spending problem using a peer-to-peer network secured by
post-quantum hybrid cryptography and proof of work. The chain is called Bitquantique,
its unit is BQT, and its genesis block is named Exode. Every critical function combines
two independent post-quantum families and verifies both: ML-DSA-87 and
SLH-DSA-SHAKE-256s for signatures, ML-KEM-1024 and HQC-5 for key exchange, SHA3-512 and
SHAKE256 for hashing, and RandomX for proof of work. No elliptic curve, no RSA and no
Diffie-Hellman primitive is used. Signed checkpoints from a 5-of-7 committee every 100
blocks bound reorganizations to 6 blocks; a new node anchors on the signed genesis
checkpoint. The network timestamps transactions by hashing them into an ongoing chain
of hash-based proof of work, forming a record that cannot be changed without redoing the
proof of work.*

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
use ML-DSA-87 [4] and SLH-DSA-SHAKE-256s [5], key exchange uses ML-KEM-1024 [3] and
HQC-5 [6], hashing uses SHA3-512 and SHAKE256 [2], and both components of each hybrid
are verified, never one or the other. Elliptic-curve, RSA and Diffie-Hellman primitives
are absent from the code and rejected by a guard script. Second, finality is bounded by
signed checkpoints: a committee of seven authorities signs each checkpoint every 100
blocks with a 5-of-7 quorum, reorganizations are limited to 6 blocks, and any chain that
contradicts a known checkpoint is rejected. A new node starts from the signed genesis
checkpoint.

The chain is called Bitquantique, its unit is BQT, and its genesis block is named Exode.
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
Bech32m string with human-readable part `bqt` [9]; a checksum protects against typing
errors. The transaction id excludes the witness data, while the witness transaction id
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

The proof-of-work difficulty is determined by a moving average targeting an average
number of blocks per hour. If they're generated too fast, the difficulty increases.
Difficulty is adjusted every 2,016 blocks, targeting 10 minutes per block, with the
target clamped to a factor of 4 up or down per adjustment. The easiest accepted target
is `pow_limit = 0x1e0fffff` on mainnet (the unit tests use a development limit,
`0x207fffff`). Work accumulates as
2²⁵⁶ / (target + 1) in big-endian 256-bit arithmetic. A block carries at most 32 MiB of
data and at most 2,048 hybrid signature verifications; the mempool enforces a further
budget of 4,096.

$$ work = 2^256 / (target + 1) $$
$$ next_target = clamp( prev_target × actual_timespan / expected_timespan , prev_target ÷ 4 , prev_target × 4 ) $$


RandomX is memory-hard and oriented to general-purpose CPUs, which keeps the cost of
participation low and makes specialized hardware less attractive. The proof-of-work hash
is independent of the block identity, so the same header defines both.

To solve the problem of coins spent from an old checkpoint or a hidden fork, checkpoints
signed by the authority committee are enforced. Each checkpoint covers a block height
multiple of 100 and is signed by at least 5 of 7 authorities over
SHA3-512("NQ-CHECKPOINT-v1" ‖ height ‖ block hash); signatures are hybrid, the same as
for transactions. A reorganization may roll back at most 6 blocks. Any chain that
contradicts a checkpoint, or that is built on a signer index outside the committee, is
rejected. The genesis checkpoint, height 0, is signed by the committee and anchors a new
node.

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

The first block pays 50 BQT; the subsidy halves every 210,000 blocks until it becomes
zero after 64 eras, around block 13,440,001. The total actually issued is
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

$$ S = 1 000 000 + 50 × 210 000 × Σ(i=0…63) 2^(−i) = 21 999 999.9769 BQT < 22 000 000 BQT $$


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
makes transactions larger than the elliptic-curve equivalent, and the block limits and
signature budget are sized accordingly. The number of inputs and outputs is bounded by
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
graph. Version 2 plans one-time addresses derived from the hybrid key encapsulation
mechanism; version 3 is a research track exploring hidden amounts with commitments and
zero-knowledge proofs.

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
three compromised keys would break it. This trade-off is accepted in v1 and is the
subject of the v2 proof-of-stake tier.

$$ λ = z (q / p) $$
$$ P(z) = 1 − Σ(k=0…z) ( λ^k e^(−λ) / k! ) ( 1 − ( q / p )^(z − k) ) $$
$$ P = ( q / p )^z  if q < p ;   P = 1  if q ≥ p $$


For the cryptographic layer, the hybrid signature requires forging both an ML-DSA-87 and
a SLH-DSA-SHAKE-256s signature; the hybrid key exchange combines an ML-KEM-1024 secret and
an HQC-5 secret with SHA3-512. The security parameter is at least the stronger of the two
components, at NIST category 5 for the lattice parameters (2²⁵⁶ classical, 2¹²⁸ quantum
search by Grover). Keys at rest are encrypted with scrypt (N = 32,768, r = 8, p = 1,
32 MiB per attempt) and AES-256-GCM with domain-separated associated data.

## 12. Conclusion

We have proposed a post-quantum peer-to-peer electronic cash system that relies on no
elliptic curve and no trusted third party, but on a multi-family hybrid: ML-DSA-87 and
SLH-DSA-SHAKE-256s for signatures, ML-KEM-1024 and HQC-5 for key exchange, SHA3-512 and
SHAKE256 for hashing, and RandomX for proof of work. Both components of every hybrid are
verified. Signed 5-of-7 checkpoints bound reorganizations to 6 blocks and make finality
independent of hashrate; the monetary policy is capped at 21,999,999.9769 BQT and the
genesis allocation is disclosed. We have proposed a system for electronic transactions
without relying on trust, with the cryptographic layer replaced by standard post-quantum
primitives and verified by an explicit test suite and formal bounds.

## Status and verification

The source code, the specification and the public documents are released under the MIT
license. The project is experimental: it has not yet been independently audited, and no
public network has been launched. The portable C++20 implementation passes 1,321 tests
in Release and under ASan/UBSan; 28 properties are proved with CBMC 6.11.0 under strict
overflow and bounds flags (6 on monetary arithmetic, 22 on consensus rules); a guard
script rejects any elliptic-curve primitive; cppcheck and clang-tidy report no warnings;
and a 24-hour libFuzzer campaign ran 14,586,873,440 executions across 24 workers with 0
crash and 0 artifact. The mainnet proof-of-work limit is `0x1e0fffff` (0x207fffff is used
by the unit tests only). Planned for later versions are one-time addresses via hybrid
KEM, a proof-of-stake finality tier with slashing, hidden amounts, and an independent
external audit before any public network.

## References

[1] S. Nakamoto, *Bitcoin: A Peer-to-Peer Electronic Cash System*, 2008.

[2] NIST FIPS 202, *SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions*, 2015.

[3] NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, 2024.

[4] NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard*, 2024.

[5] NIST FIPS 205, *Stateless Hash-Based Digital Signature Standard*, 2024.

[6] NIST IR 8545, *Status Report on the Fourth Round of the NIST Post-Quantum Cryptography Standardization Process* (HQC selection), 2025; HQC specification v5.1, 2026.

[7] RandomX, *Proof of Work algorithm based on random code execution*, specification and source code.

[8] R. C. Merkle, *A Digital Signature Based on a Conventional Encryption Function*, CRYPTO '87.

[9] BIP 350, *Bech32m format for witness address encoding*; BIP 34, *Block v2, Height in coinbase*.

[10] A. Back, *Hashcash — A Denial of Service Counter-Measure*, 2002.

[11] OpenSSL 4.1.0; liboqs 0.17.0.
