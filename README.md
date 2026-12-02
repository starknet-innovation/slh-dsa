# SLH-DSA account on Starknet, verified on-chain

A Starknet account whose transactions are authorised by an SLH-DSA-SHA2-128s signature
(FIPS 205) that is verified on-chain by ordinary execution, split across several
transactions. The key is post-quantum and rests on hash functions only.

> **Experimental and unaudited.** This is research code. Do not use it to protect
> anything of value.

## Result

It works on Starknet Sepolia. On 2026-12-02 an account with no classical key executed
a transaction that carried an empty signature, after its SLH-DSA signature had been
verified on-chain by two ordinary transactions.

| Step | Transaction | L2 gas | Fee (test STRK) |
|---|---|--:|--:|
| Part 1, `verify_lower` (1,133 SHA-256 blocks) | [`0x015f25ac…b9acbd`](https://sepolia.voyager.online/tx/0x015f25ac2aaa42092127c4d3ec01dc0e0cbb03843b47d13c23d5e9a8fab9acbd) | 988,285,945 | 33.00 |
| Part 2, `verify_upper` (1,172 blocks) | [`0x06d1be1e…682f08`](https://sepolia.voyager.online/tx/0x06d1be1ef6a7894eb7d19e475e6c6aa6244283e25961876ed13d93dea6682f08) | 1,016,169,373 | 33.94 |
| Account transaction, empty signature | [`0x4b3cccea…6c96b`](https://sepolia.voyager.online/tx/0x4b3ccceac12c01f35e232a91544c087f18bae27fb81f5c3955e9466de86c96b) | 1,274,343 | 0.05 |
| **Total** | | **2,005,729,661** | **67.00** |

The three transactions landed within 20 blocks, 32 seconds from the block of part 1 to
the block of the account transaction. The L2 gas price was 33.4 gwei-fri. Part 2 also
made the account pay the configured 1 STRK refund to the relayer. Declaring the class
cost 28.73 STRK once (860,390,080 gas) and deploying the account 0.17 STRK.

Before the account transaction was sent, a fee estimate of the same transaction with the
amount changed by one unit failed in `__validate__` with `Transaction not approved`.

All hashes, gas figures and fees are in [`deployments.json`](deployments.json).

The class used in the run (`0x06e50686…5979bb`) was built from an earlier version of
this source. That version stored one refund amount in the account, signed messages with
no expiry, and used the `…_V1` domain tags. The current source signs the refund and the
expiry with each message (see *What the key signs*). It has not been declared or run
on-chain; everything in this section, in `run/` and in `deployments.json` describes the
earlier class.

## Measured cost

Local figures come from `python3 scripts/measure.py` (Scarb 2.22.0, Starknet Foundry
0.65.0), which runs `snforge test test_costs --detailed-resources` with
`--tracked-resource sierra-gas` and then `cairo-steps`, and subtracts a baseline test
from each measured test. They are the cost of one contract call, without the sending
account's own overhead. They are for the test signatures in `vectors/` and the current
source; the cost follows the number of SHA-256 blocks, which varies per signature.

| Call | Sierra gas | Cairo steps | SHA-256 blocks |
|---|--:|--:|--:|
| `verify_lower`, cut at layer 3 | 967,889,435 | 2,332,547 | 1,118 |
| `verify_upper`, layers 3 to 6 | 972,757,645 | 2,325,834 | 1,127 |
| **Both parts** | **1,940,647,080** | **4,658,381** | 2,245 |
| `__validate__` of the account transaction | 164,080 | 1,568 | 0 |
| `__execute__` with one call | 386,580 | 3,814 | 0 |
| `execute_from_outside`, layers 3 to 6 and one call | 908,784,214 | 2,178,299 | 1,052 |
| Three-way split, part 1 (cut at 2) | 744,446,080 | 1,799,118 | 859 |
| Three-way split, part 2 (layers 2 to 4) | 722,966,220 | 1,726,149 | 838 |
| Three-way split, part 3 (layers 5 to 6) | 474,465,305 | 1,138,660 | 549 |

That is about 865,000 gas per SHA-256 block. The limits, read from the sequencer's
versioned constants for 0.14.3, 0.14.4 and 0.14.5 (Sepolia ran 0.14.4 on 2026-12-02),
are 1,110,000,000 gas and 10,000,000 steps for `__execute__`, and 100,000,000 gas and
1,000,000 steps for `__validate__`. Each part fits in one `__execute__`; `__validate__`
uses 0.16% of its gas limit.

### On Sepolia

The receipts agree with the local figures. Each verification transaction used 4 to 7
million gas more than its contract call measured locally at the same block count, which
is the sending account, the calldata and the transaction itself.

Three things were learnt on the network and not from the tests:

- **The sender's account class decides the price.** From an account whose class is
  Sierra 1.6.0, the node estimated 7,449,769,040 L2 gas (248.7 STRK) for a first part
  that it estimated at 1,001,957,550 (33.5 STRK) from an account whose class is Sierra
  1.7.0. The likely cause is that a transaction sent by a pre-1.7 class is metered in
  Cairo steps, callees included; that reading was not checked against the sequencer
  code. A relayer must use a recent account class. Only the estimates were compared;
  nothing was sent from the old class.
- **Fee estimates run about 10% high.** The dry runs gave 1,087,115,331 and
  1,117,787,102 gas; the receipts show 988,285,945 and 1,016,169,373. The cause was not
  investigated.
- **Where the limit bites.** `scripts/probe_cap.py` asked the node to estimate first
  parts of growing size, sending nothing. Parts of up to 1,257 SHA-256 blocks were
  estimated; parts of 1,287 and more failed. That matches 1.11 billion gas at 865,000
  gas per block, about 1,280 blocks. No transaction near the limit was actually sent.

This signature was heavier than average (2,304 blocks; the mean over 1,000 signatures
is 2,190). Scaled to the mean at the measured gas per block, a signature costs about
1.91 billion gas; that figure is derived, not measured.

## How it works

The verifier is part of the account class. `__validate__` may not call other
contracts, so the approval it reads must be in the account's own storage, and only
code running at the account's address can write there. A separate verifier contract
would need the account to trust a call into it, which validation cannot make. The cost
is a larger class (14,545 CASM felts, limit 81,920), declared once for all accounts.

**Three transactions** (the Sepolia run):

1. Anyone calls `verify_lower(msg, sig, split)`. It hashes the message, checks FORS and
   the first `split` hypertree layers, and stores a key that commits to the checkpoint.
2. The signed caller, or anyone if none was signed, calls `verify_upper(tx_hash, caller,
   execute_before, refund, from, sig)`. It recomputes the message from these four
   values, requires the checkpoint, climbs to PK.root, approves the transaction hash
   until `execute_before` and pays the caller the signed refund.
3. The account's own transaction carries an empty signature. `__validate__` reads the
   approval of its transaction hash and checks that it has not expired. Anyone can
   broadcast it, since it needs no signature.

**Two transactions**: `execute_from_outside(outside, from, sig)` replaces steps 2 and 3.
`outside` holds the calls, the outside nonce, the refund, a validity window and the
address allowed to send it. The call verifies the upper part and runs the calls at once.
The sender of that transaction pays, so there is no account transaction and no fee
bound to sign.

Both were built and measured. The merged form saves one small transaction (about 0.6
million gas of 1,941 million), so the saving is latency and simplicity, not cost. Its
price is headroom: the upper part and the calls share one 1.11 billion gas limit, which
left about 200 million gas for the calls with the test signature. The Sepolia run used
the three-transaction form because the task asked for an account transaction with an
empty signature.

### What the key signs

- **Transaction flow**: `Poseidon('SLH_DSA_PLAIN_TX_V2', chain_id, account, tx_hash,
  caller, execute_before, refund.low, refund.high)`, where `caller` is the only address
  allowed to send the last part, or zero for anyone. The real transaction hash binds the sender,
  chain, nonce, calldata, tip, resource bounds, paymaster data, data-availability modes
  and account deployment data. The wrapper adds the domain tag, the chain and account a
  second time, and the terms of the approval. The chain and account are needed because
  an approval pays a refund: with a bare hash, a signature could be completed in another
  account that uses the same key, or at the same address on another chain, and paid
  there.
- **Outside flow**: `Poseidon('SLH_DSA_PLAIN_OUTSIDE_V2', chain_id, account, caller,
  nonce, execute_after, execute_before, refund.low, refund.high, Poseidon(calls))`,
  where `nonce` is the account's own outside nonce and `caller` has the same meaning.
  It binds no fee field.

**The terms are signed, not stored.**

- `refund` is what the account pays, in its fee token, to whoever sends the last part.
  The account stores no refund amount. An earlier version did, and changed it by
  self-call only: a refund the account could not pay then blocked every last part,
  including the one that would have lowered it. Now a refund that cannot be paid blocks
  one signature, and the owner signs again with another amount.
- `caller` is the relayer the owner signs for. The first parts can be sent by anyone,
  since they prove nothing and pay nothing. The last part, which pays the refund, is
  refused from any other address, and naming another address changes the message. A
  zero `caller` leaves the last part open to anyone.
- `execute_before` is the block timestamp from which the signature is dead. The last
  part refuses an expired signature and pays nothing for it. In the transaction flow
  `__validate__` refuses the account transaction from that time on; in the outside flow
  the calls run only while `execute_after <= timestamp < execute_before`.
- During validation a sequencer may round the block timestamp down (to the hour, as far
  as is known; this was not checked against the sequencer code), so an approved
  transaction can stay valid for that long after `execute_before`.

The message is signed as its 32-byte big-endian encoding, pure mode, empty context.

### Replay and binding

- **Between the parts.** A checkpoint key is `Poseidon(pk_hash, msg, layer, tree, leaf,
  node)`. A stored checkpoint proves nothing: the first part accepts any signature,
  valid or not. Only the last part compares the result with PK.root.
- **Across accounts and chains.** Checkpoints live in each account's storage. The last
  part recomputes the message with its own address and chain id, so it never finds a
  checkpoint made for another account or chain.
- **Across nonces.** The transaction hash contains the nonce. The outside flow has its
  own nonce, which must match and then increases.
- **Between the flows.** The two messages have different domain tags, and each last
  part recomputes its own, so a signature made for one flow cannot finish the other.
- **Same signature again.** Approvals are never cleared and are kept per transaction
  hash, so the last part refuses a transaction that was approved before, by this
  signature or by another one with other terms. A transaction is paid for once.
- **By someone else.** A last part signed for one `caller` is refused from any other
  address, in both flows. The account transaction itself can be broadcast by anyone.

### Signatures that do not fit

`scripts/parts.py` counts the SHA-256 blocks of each part before anything is sent. If a
part of the two-way split exceeds the budget (default 1,250 blocks, about 1.08 billion
gas), it switches to a three-way split at layers 2 and 5, which the contract supports
through `verify_middle`. If that does not fit either it exits with status 2 and the
signer signs again; signing is randomised. Over the 1,000 signatures of
`vectors/split_stats.json`, the upper part exceeded 1,250 blocks 3.4% of the time
and the lower part never did (maximum 1,223). On Sepolia the limit sat between 1,257
and 1,287 blocks, so two parts are enough for about 29 signatures in 30, and the
three-way split or a new signature covers the rest.

## Who pays

The account cannot pay for the verification transactions: `__validate__` cannot check
the signature, so anyone could make it pay for garbage.

What is implemented: **a relayer pays, and the account refunds it on success.** The
refund is an amount of the account's fee token that the key signs with each message.
The fee token is set at deployment. The refund is paid to the caller of the last part,
after the signature has been verified and at most once per signature. Garbage costs the account nothing. A relayer
runs the full verification off-chain first (`scripts/ref_verify.py` does it in
milliseconds), so garbage costs the relayer nothing either. The relayer holds no
authority over the account.

Weaknesses:

- **The account depends on someone else to transact.** If no relayer serves it, it is
  stuck. Any funded account can relay, including the owner's own classical account,
  but then the fee payer is not post-quantum.
- **The refund is fixed at signing**, not the real cost. If gas prices rise above it
  before the parts land, relaying is a loss and stops; the owner signs again with a
  higher amount. If they fall, the account overpays.
- **The refund goes to whoever sends the last part**, never to the sender of an earlier
  one. If the owner signs for one `caller`, only that relayer can send it. If the owner
  signs for anyone (`caller` zero), someone who watches the first part land can send
  the last part first and collect; the honest relayer then loses the fee of the first
  part, about half the total. A relayer should refuse signatures that do not name it.
- **Naming a relayer ties the signature to it.** If that relayer stops, the signature is
  useless and the owner signs again for another one.
- **A failed refund reverts the last part.** If the account lacks the balance, the
  relayer pays for about 960 million gas and gets nothing. Relayers must check first.
  The account itself is not blocked: the owner signs again with a refund it can pay.
- **In the outside flow the relayer also bears the calls.** If they revert, the whole
  transaction reverts and the nonce is not consumed.

## Tests

```bash
snforge test                  # 40 tests: 24 behaviour, 16 cost measurement
python3 scripts/measure.py    # the table above
python3 scripts/ref_verify.py vectors/pub.der vectors/tx.msg.bin vectors/tx.sig.bin
```

Sepolia accepts only Sierra 1.10.0 classes, so the toolchain is Scarb 2.22.0 with
Starknet Foundry 0.65.0 (see `.tool-versions`). A declaration must go through a node
whose bundled compiler supports Sierra 1.10.0; Pathfinder v0.24.3 does.

Covered: accept in two and in three parts, and through `execute_from_outside`. Reject a
changed message, key, signature (either part) or checkpoint (node, tree, leaf, layer);
the last part before the first; a missing middle part; replay in the same account; replay
in another account with the same key and on another chain; an approval for another
transaction hash; a non-empty signature; other transaction versions; a transaction
signature used for outside execution and the reverse; a wrong outside nonce; a changed
refund, expiry, window or caller; an expired approval, before and after it is given; an
outside execution too early, too late or from another caller; a last part of the
transaction flow sent by someone other than the signed caller; a second signature over a
transaction already approved. One test shows that a refund the fee token refuses blocks
that signature only, and that a second signature with a zero refund goes through.

The fixtures are real OpenSSL signatures made with a throwaway key; the public key and
signatures are in `vectors/`, the private key is not kept. `vectors/run.*` are those of
the Sepolia run, made with another throwaway key (`vectors/run.pub.der`). To make a new
one:

```bash
openssl genpkey -algorithm SLH-DSA-SHA2-128s -out key.pem
openssl pkey -in key.pem -pubout -outform DER -out pub.der
openssl pkeyutl -sign -inkey key.pem -in msg.bin -out sig.bin
python3 scripts/ref_verify.py pub.der msg.bin sig.bin --cairo tests/fixture_tx.cairo
```

`msg.bin` is the 32-byte big-endian encoding of the signed felt. The three fixtures
sign the messages asserted in `fixtures_sign_the_messages_the_contract_computes`; if a
message format changes, all three must be signed again.

## Layout

| Path | What it is |
|---|---|
| `src/lib.cairo` | `SlhDsaPlainAccount` |
| `src/slh_dsa.cairo` | The SLH-DSA-SHA2-128s verifier, whole and in parts |
| `scripts/ref_verify.py` | Python reference verifier; also writes the Cairo fixtures |
| `scripts/segments.py`, `scripts/split_stats.py` | Segment calldata and SHA-256 block statistics over real signatures |
| `tests/` | Behaviour tests, cost tests, mocks and three signature fixtures |
| `scripts/measure.py` | Prints the cost table from the cost tests |
| `scripts/parts.py` | Cuts a signature into the account's calls and checks they fit |
| `driver/tx.mjs` | Builds the account transaction, its hash and the message to sign |
| `vectors/` | Public keys, messages and signatures of the fixtures and of the run |
| `measurements.json` | Output of `scripts/measure.py --json` |
| `scripts/probe_cap.py` | Locates the gas limit in SHA-256 blocks with fee estimates |
| `scripts/estimate.py`, `scripts/receipt.py` | Fee estimate without a signature; receipt as JSON |
| `run/` | Inputs and receipts of the Sepolia run |
| `deployments.json` | Sepolia addresses, transactions, gas and fees of the run |

## Comparison with a SNIP-36 proof route

The same verifier was run earlier through SNIP-36: the signature is verified off-chain
in virtual transactions, and proofs of those are carried by real transactions.

| | SNIP-36 route (mainnet, 2026-11-30) | Plain route (Sepolia, 2026-12-02) |
|---|---|---|
| Transactions per signature | 4, each carrying a proof | 3 (2 with `execute_from_outside`, not run on-chain) |
| L2 gas | about 300 million | 2,005,729,661 |
| Fee | 9.30 STRK | 67.00 test STRK at 33.4 gwei-fri |
| Off-chain work | 4 proofs, 446 s, 3.6 to 5.3 GB | none; splitting the signature takes milliseconds |
| Time on chain | about 330 blocks | 20 blocks, 32 s |
| What it trusts | Block producers checking SNIP-36 proofs honestly; not yet covered by the L1 proof | Ordinary execution, covered by Starknet's proof like any transaction |
| What is signed | A custom intent hash, because of the proof-facts circularity | The real transaction hash, wrapped with domain, chain and account |
| Who can send the account transaction | Whoever holds the last proof | Anyone |
| Class declaration, once | 25.55 STRK for three contracts, with deployment | 28.73 STRK for one class |

The plain route costs about 6.7 times the gas of the SNIP-36 route and needs no prover,
no waiting for reference blocks and no trust beyond the chain itself. The earlier
estimate of 1.88 billion gas for the plain route is replaced by 2.006 billion measured
for this signature, and about 1.91 billion derived for an average one. At the price
implied by the earlier estimate (57 STRK for 1.88 billion gas), the measured run would
cost about 61 STRK; that is arithmetic, not a mainnet measurement. The two routes were
run on different networks and days, so compare the gas, not the fees.

Both routes leave the same question open: who pays before the signature is known to be
valid.

## SLH-DSA-SHAKE-128s

The figures of draft PR
[cairo-pq-verifiers#24](https://github.com/OpenZeppelin/cairo-pq-verifiers/pull/24)
were re-measured from its head `985d48f`, with
`snforge test slh_dsa --detailed-resources --max-n-steps 50000000` run once for Sierra
gas and once with `--tracked-resource cairo-steps`, verify test minus baseline test.

| One SLH-DSA-SHAKE-128s verification | Sierra gas | Cairo steps |
|---|--:|--:|
| PR fixture, PR toolchain (Scarb 2.18.0, snforge 0.59.0) | 410,340,991 | 843,750 |
| PR fixture, Scarb 2.22.0 and snforge 0.65.0 | 396,550,161 | 722,003 |
| Fresh OpenSSL 3.6.3 signature, Scarb 2.22.0 and snforge 0.65.0 | 413,123,631 | 749,462 |

The PR's claim reproduces exactly on its own toolchain. Running it on 2.22.0 needed
dependency bumps and a trimmed workspace. The PR's verifier accepted a fresh OpenSSL
signature and rejected it for another message. The cost varies with the signature, as
for SHA-2: the fixture makes 2,099 Keccak syscalls and the OpenSSL signature 2,189. In
the same harness SHA2-128s measured 1.80 billion gas, in line with the 1.86 and 1.94
billion measured here for two different signatures.

About 400 million gas fits in one `__execute__` (limit 1.11 billion) with a wide
margin. It still does not fit in `__validate__`: the steps would (limit 1,000,000) but
the gas is four times the 100 million limit.

**A one-transaction SHAKE variant is the better design**, if the signer can use the
SHAKE parameter set. Both sets are in FIPS 205 at the same security category, with
hash-only assumptions. With SHAKE the relayer sends one transaction that verifies the
whole signature and either approves the transaction hash or runs the calls. That
removes the checkpoints, the stale partial state, the binding between parts, the block
budget and the three-way fallback, and costs about a fifth of the gas. It does not
remove the relayer: validation still cannot check the signature, so the fee-payer
problem is unchanged.

Caveats: the PR is a draft; its own tests use one fixture per parameter set generated
by `slhdsa-c`, with no ACVP vectors; the cost rests on the price of the Keccak builtin
(136,189 gas each in the 0.14.4 constants), which is a protocol parameter. The SHAKE
variant was not built here, and no SHAKE transaction was sent on-chain.

## What remains unsolved

- **The fee payer.** The account still cannot start its own transactions. The refund
  makes relaying pay for itself but has the weaknesses listed under *Who pays*.
- **Cost.** 67 test STRK for one transaction on Sepolia. A fee payer using an old
  account class would pay about seven times more.
- **Storage that is never cleared.** One slot per approved message stays forever, to
  stop a signature being paid for twice. Checkpoints from abandoned or garbage first
  parts, and from the middle part of a three-way split, also stay. They prove nothing
  and anyone can write them, at the full cost of a first part.
- **No way to cancel before the expiry.** An approved transaction stays valid until its
  nonce is used or `execute_before` passes, with the rounding described under *What the
  key signs*. A signed outside execution can be completed, by the signed caller or by
  anyone if none was signed, until its window closes or the outside nonce moves. The
  owner chooses the window; nothing enforces a short one.
- **Fee bounds are fixed at signing**, as part of the transaction hash. If prices rise
  above them before the account transaction lands, the verification is wasted and the
  refund has already been paid. The same holds if the approval expires first, or if the
  nonce was used by another transaction: the last part does not check either.
- **Wallet simulation.** A query-version transaction is refused, and before approval a
  fee estimate works only with validation skipped.
- **Missing account features.** No `is_valid_signature` (a view call would cost the
  full verification), no SRC-5, no `__validate_deploy__` (the account is deployed by
  someone else), no declare support, no key rotation.
- **Private core-library externs.** `src/slh_dsa.cairo` redeclares the SHA-256 state
  handle functions to reuse the state of the first block; without that the number of
  compressions doubles. Cairo 2.22 warns about externs outside the core library.
- **The key was a throwaway OpenSSL key on disk.** No wallet or hardware signer.

Not tested:

- No mainnet run. Mainnet costs above are arithmetic.
- The three-way split and `execute_from_outside` pass the local tests but were not run
  on Sepolia.
- The signed refund and expiry pass the local tests but were not run on any network.
  The expiry check in `__validate__` reads the block timestamp, which was not tried
  against a sequencer.
- No transaction was sent near the gas limit; the limit was located with fee estimates.
- The cause of the higher price from old account classes, and of the 10% gap between
  estimates and receipts, was not traced in the sequencer code.
- Behaviour under congestion: each verification transaction uses about 1 billion gas,
  and what share of a block that is, or how it delays inclusion, was not studied.
- The cost statistics over 1,000 signatures are block counts from the Python
  reference, not on-chain runs. Two signatures were run locally and one on Sepolia.
- The SHAKE variant was measured from the PR's code only.

## Licence

Apache-2.0; see [LICENSE](LICENSE).
