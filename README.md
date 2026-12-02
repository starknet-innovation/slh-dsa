# SLH-DSA accounts on Starknet through SNIP-36 proofs

A prototype of a Starknet account whose transactions are authorised by an
SLH-DSA-SHA2-128s signature (FIPS 205), verified off-chain and attested on-chain with
[SNIP-36](https://community.starknet.io/t/snip-36-in-protocol-proof-verification/116123)
proofs.

> **Experimental and unaudited.** This is research code. Do not use it to protect
> anything of value.

## Result

It works on Starknet Sepolia and on Starknet mainnet. In both runs an account with no
classical key executed a transaction that carried an empty signature and one proof:

| Network | Date | Account transaction |
|---|---|---|
| Sepolia | 2026-11-27 | [`0x3d891a05…083558`](https://sepolia.voyager.online/tx/0x3d891a057d96cbde29d8338e920612b6f526d284f8cd3064554e904ad083558) |
| Mainnet | 2026-11-30 | [`0x02da5468…ec165`](https://voyager.online/tx/0x2da54682c62ae5b751ababa1707f37fd4927c89c77a8dac78086d2c87fec165) |

The contracts have the same class hashes and addresses on both networks.

It is also expensive. One signature needs four proofs, four proof-bearing transactions
and about eight minutes of single-threaded browser proving.

| One SLH-DSA-SHA2-128s verification | Measured |
|---|--:|
| SHA-256 compressions | about 2,170 (1,959 to 2,424 over 1,000 OpenSSL signatures) |
| Cairo steps, as one call | 4,455,039 |
| Sierra gas, as one call | about 1.87 billion |
| Proofs needed | 4 |
| Proving time per proof | 104 to 133 s, 3.6 to 5.3 GB |
| Fees on Sepolia | 8.64 test STRK for the four transactions |
| Fees on mainnet | 9.30 STRK for the four transactions, after 25.55 STRK to declare and deploy |

The two runs signed different transactions, so their signatures and segment sizes
differ. On mainnet the four proofs took 446 s in total and the whole run spanned
about 330 blocks, from the first proof's reference block to the account transaction.

For comparison, the `__validate__` limits are 1,000,000 steps and 100,000,000 gas, so
the signature cannot be checked on-chain directly.

## How it works

The signer cannot sign the transaction hash, because that hash covers the proof facts,
which would in turn have to cover the hash. It signs an **intent hash** instead: a
Poseidon hash of every other field that matters (calls, nonce, fee bounds, chain,
account address).

Verifying the signature in one virtual transaction is not possible: it exceeds the
1.11 billion Sierra gas cap of `__execute__`, and the prover rejects traces much above
1.8 million steps. The verification is therefore cut at hypertree layers into a chain
of segments.

1. **First segment** (`attest_lower`): hashes the message, checks FORS and the first
   layers, and emits a key that commits to the checkpoint it reached.
2. **Record** (`record_lower`): a real transaction carrying that proof stores the key
   in the verifier contract. Anyone can send it.
3. **Middle segments** (`attest_middle`): each requires the previous key to be
   recorded, climbs more layers and emits the next key, which is recorded the same way.
4. **Last segment** (`attest_upper`): climbs to the public-key root and emits the
   attestation `[pk_hash, intent_hash]`.
5. **Account transaction**: the account's `__validate__` recomputes the intent hash
   and checks that the proof facts contain exactly that attestation from the verifier.

A recorded checkpoint proves nothing by itself. Every key commits to the public key,
the message, the layer, the tree and leaf indices and the node, so the segments compose
to exactly one full verification.

The run used the cuts 1, 3 and 5: FORS with layer 0, then two layers per segment.

## Layout

| Path | What it is |
|---|---|
| `src/slh_dsa.cairo` | The verifier, as a whole (`verify`) and in segments |
| `src/split.cairo` | `SlhDsaSplitVerifier`: the segment entry points and the checkpoint registry |
| `src/verifier.cairo` | Single-call verifier, kept for measurement; too large to prove |
| `account/` | `SlhDsaProofAccount`: checks the attestation in `__validate__` |
| `plain/` | `SlhDsaPlainAccount`: the same signature verified on-chain without proofs, in two transactions; see [`plain/README.md`](plain/README.md) |
| `executor/` | `SlhDsaVirtualExecutor`: keyless sender of the virtual transactions |
| `scripts/ref_verify.py` | Python reference verifier; also writes the Cairo fixture |
| `scripts/segments.py` | Cuts a signature into segment calldata |
| `scripts/split_stats.py` | Hash-count statistics over real OpenSSL signatures |
| `driver/` | Scripts that drive the browser prover and build the account transaction |
| `proving-proxy/` | Synthetic workload used for an early proving-time estimate |
| `vectors/` | Public key, message and signature of the test vector |
| `deployments.json` | Sepolia addresses, class hashes and the transactions of the run |
| `deployments-mainnet.json` | The same for mainnet, with fees and per-segment proving figures |

## Running the tests

Sepolia accepts only Sierra 1.10.0 classes, so the toolchain is Scarb 2.22.0 with
Starknet Foundry 0.65.0 (see `.tool-versions`).

```bash
snforge test                    # verifier and split verifier: 28 tests
(cd account && snforge test)    # account: 28 tests
(cd executor && snforge test)   # executor: 16 tests
python3 scripts/ref_verify.py vectors/pub.der vectors/msg.bin vectors/sig.bin
```

The Cairo fixture is a real OpenSSL signature. To make a new one:

```bash
openssl genpkey -algorithm SLH-DSA-SHA2-128s -out key.pem
openssl pkey -in key.pem -pubout -outform DER -out pub.der
openssl pkeyutl -sign -inkey key.pem -in msg.bin -out sig.bin
python3 scripts/ref_verify.py pub.der msg.bin sig.bin --cairo src/fixture.cairo
```

`msg.bin` is the 32-byte big-endian encoding of the signed felt. Private keys are not
kept in this repository.

## Reproducing the runs

Both runs need
[snip-36-prover-wasm](https://github.com/starknet-innovation/snip-36-prover-wasm) with
an executor that compiles Sierra 1.10.0, which releases from v1.1.0 include.

- **Mainnet** used the released v1.1.2 modules and that repository's own
  `scripts/custom-input.mjs` and `scripts/custom-run.mjs`. Run `npm run demo:build`
  there first; without it `custom-run` waits for a page that never becomes ready.
  Segment calldata comes from `scripts/segments.py`, and the account transaction and
  its intent hash from `driver/intent.mjs`.
- **Sepolia** predates those releases. It used the scripts in `driver/` (see
  [`driver/README.md`](driver/README.md) and `driver/e2e/chain.sh`) and a quick,
  non-reproducible rebuild of the executor, recorded in `driver/executor-rebuild.patch`.
  That rebuild was later done properly in
  [snip-36-prover-wasm#29](https://github.com/starknet-innovation/snip-36-prover-wasm/pull/29).

Declarations of Sierra 1.10.0 classes must go through a node whose bundled compiler
supports them. Pathfinder v0.24.3 does; v0.24.2 and Juno v0.16.8 do not.

## Limits and open questions

- **The mainnet deployment is a test.** The contracts there are the same unaudited
  code, and the account is controlled by a throwaway key.
- **Proof checking is not yet covered by Starknet's L1 proof.** The SNIP-36 draft has
  proofs verified by consensus in its first phase, so the account's safety rests on
  block producers checking the proof honestly, which a plain on-chain signature check
  would not need.
- **Who pays for the record transactions.** The account cannot authorise them from a
  partial verification, since anyone can produce a first segment for a garbage
  signature. The run used a classical account as relayer. This is unsolved.
- **Prover limit.** A 1.77M-step segment proved and a 2.49M-step one crashed the
  prover. The exact limit was not located.
- **Private core-library externs.** `src/slh_dsa.cairo` redeclares the SHA-256 state
  handle functions to reuse the state of the first block. Without that, the number of
  compressions doubles. Cairo 2.22 warns about externs outside the core library.
- **Fee bounds are fixed at signing time**, because they are part of the intent hash.
  The run set them at twice the prices of the moment.
- **Latency.** Each proof must reference a block at least 10 blocks old, and each
  segment after the first must reference a block that contains the previous record.
- **The key in both test runs was a throwaway OpenSSL key on disk.** There is no wallet
  or hardware-signer integration.

For most accounts, an on-chain Falcon-512 verifier is cheaper and immediate; see
[cairo-pq-verifiers](https://github.com/OpenZeppelin/cairo-pq-verifiers). SLH-DSA over
SNIP-36 only makes sense where hash-only assumptions and a FIPS 205 signer are required
and transactions are rare.

## Related work

- [snip-36-prover-wasm](https://github.com/starknet-innovation/snip-36-prover-wasm) and
  [snip-36-prover-backend](https://github.com/starknet-innovation/snip-36-prover-backend):
  the provers.
- [snip-36-prover-wasm#30](https://github.com/starknet-innovation/snip-36-prover-wasm/pull/30):
  a generic version of the driver in this repository.
- [snip-36-prover-backend#163](https://github.com/starknet-innovation/snip-36-prover-backend/pull/163):
  a configurable L2 gas budget for virtual transactions.
- [cairo-pq-verifiers#24](https://github.com/OpenZeppelin/cairo-pq-verifiers/pull/24):
  SLH-DSA benchmarks against the validation limits.

## Licence

Apache-2.0; see [LICENSE](LICENSE). The executor account and the proof-fact checks are
modelled on the CoinFlip executor and bank contracts of snip-36-prover-wasm, which is
also Apache-2.0.
