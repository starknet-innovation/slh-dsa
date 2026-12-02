// Builds the account's own transaction (empty signature), its hash, and the message the
// SLH-DSA key must sign. Mirrors `tx_message` in src/lib.cairo. Sends nothing.
//
// node driver/tx.mjs --account 0x.. --to 0x.. --function name --calldata 0x..,0x.. \
//   --nonce 0x0 --chain SN_SEPOLIA --l2-amount N --l2-price FRI --l1-price FRI \
//   --l1-data-amount N --l1-data-price FRI --execute-before UNIX_SECONDS --refund FRI \
//   --caller 0x.. --out FILE
//
// --execute-before is the block timestamp from which the approval is dead, --refund what
// the account pays whoever sends the last verification part, and --caller the only
// address allowed to send that part (0x0 for anyone, who can then take the refund from
// the relayer that paid for the earlier parts). All three are signed.
//
// node driver/tx.mjs --check FILE   recomputes the hash of a transaction as returned by
//   starknet_getTransactionByHash (the JSON-RPC `result`) and compares it.
import { createRequire } from "node:module";
import { readFile, writeFile } from "node:fs/promises";
const require = createRequire(import.meta.url);
const { poseidonHashMany, keccak } = require("@scure/starknet");

const hex = (v) => "0x" + BigInt(v).toString(16);
const short = (s) => BigInt("0x" + Buffer.from(s, "ascii").toString("hex"));
const selector = (name) => keccak(new TextEncoder().encode(name)) & ((1n << 250n) - 1n);
const daMode = (m) => (m === "L1" || m === 0 ? 0n : 1n);

// Starknet v3 invoke transaction hash.
export function invokeHash(tx, chain) {
  const bound = (name, b) =>
    (short(name) << 192n) | (BigInt(b.max_amount) << 128n) | BigInt(b.max_price_per_unit);
  const rb = tx.resource_bounds;
  const fee = poseidonHashMany([
    BigInt(tx.tip), bound("L1_GAS", rb.l1_gas), bound("L2_GAS", rb.l2_gas),
    bound("L1_DATA", rb.l1_data_gas),
  ]);
  const da = (daMode(tx.nonce_data_availability_mode) << 32n) | daMode(tx.fee_data_availability_mode);
  const fields = [
    short("invoke"), BigInt(tx.version), BigInt(tx.sender_address), fee,
    poseidonHashMany(tx.paymaster_data.map(BigInt)), short(chain), BigInt(tx.nonce), da,
    poseidonHashMany(tx.account_deployment_data.map(BigInt)),
    poseidonHashMany(tx.calldata.map(BigInt)),
  ];
  return poseidonHashMany(fields);
}

const LOW = (1n << 128n) - 1n;
export const txMessage = (chain, account, txHash, caller, executeBefore, refund) =>
  poseidonHashMany([
    short("SLH_DSA_PLAIN_TX_V2"), short(chain), BigInt(account), BigInt(txHash),
    BigInt(caller), BigInt(executeBefore), BigInt(refund) & LOW, BigInt(refund) >> 128n,
  ]);

const args = {};
for (let i = 2; i < process.argv.length; i += 2) args[process.argv[i].slice(2)] = process.argv[i + 1];

if (args.check) {
  const tx = JSON.parse(await readFile(args.check, "utf8"));
  const got = invokeHash(tx, args.chain ?? "SN_SEPOLIA");
  console.log(`node ${hex(tx.transaction_hash)}\nours ${hex(got)}`);
  process.exit(got === BigInt(tx.transaction_hash) ? 0 : 1);
}

for (const name of ["account", "to", "function", "nonce", "chain", "execute-before", "refund", "caller", "out"]) {
  if (args[name] === undefined) throw new Error(`missing --${name}`);
}
const executeBefore = BigInt(args["execute-before"]);
const refund = BigInt(args.refund);
if (executeBefore <= 0n || executeBefore >= 1n << 64n) throw new Error("--execute-before out of range");
if (refund < 0n || refund >= 1n << 256n) throw new Error("--refund out of range");
const inner = (args.calldata ?? "").split(",").filter(Boolean).map(BigInt);
// Serde of Array<Call> with one call: also the transaction calldata.
const calls = [1n, BigInt(args.to), selector(args.function), BigInt(inner.length), ...inner];
const bound = (amount, price) => ({ max_amount: hex(amount ?? 0), max_price_per_unit: hex(price) });
const transaction = {
  type: "INVOKE", version: "0x3", sender_address: hex(args.account), calldata: calls.map(hex),
  signature: [], nonce: hex(args.nonce),
  resource_bounds: {
    l1_gas: bound(0, args["l1-price"]),
    l2_gas: bound(args["l2-amount"], args["l2-price"]),
    l1_data_gas: bound(args["l1-data-amount"], args["l1-data-price"]),
  },
  tip: "0x0", paymaster_data: [], account_deployment_data: [],
  nonce_data_availability_mode: "L1", fee_data_availability_mode: "L1",
};
const txHash = invokeHash(transaction, args.chain);
const message = txMessage(args.chain, args.account, txHash, args.caller, executeBefore, refund);
const rb = transaction.resource_bounds;
const maxFee = ["l1_gas", "l2_gas", "l1_data_gas"]
  .reduce((sum, k) => sum + BigInt(rb[k].max_amount) * BigInt(rb[k].max_price_per_unit), 0n);
await writeFile(args.out, JSON.stringify(
  {
    tx_hash: hex(txHash), message: hex(message), caller: hex(args.caller),
    execute_before: executeBefore.toString(),
    refund_fri: refund.toString(), max_fee_fri: maxFee.toString(), transaction,
  }, null, 1));
console.log(
  `tx_hash ${hex(txHash)}\nmessage ${hex(message)}\nmax fee ${Number(maxFee) / 1e18} STRK\n` +
  `refund ${Number(refund) / 1e18} STRK to ${BigInt(args.caller) === 0n ? "anyone" : hex(args.caller)}\nexecute before ${new Date(Number(executeBefore) * 1000).toISOString()}`);
