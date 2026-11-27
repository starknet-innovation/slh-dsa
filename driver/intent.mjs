// Builds the account's real transaction and the intent hash its SLH-DSA key must sign.
// Mirrors `intent_hash` in account/src/lib.cairo. Sends nothing.
//
// node driver/intent.mjs --account 0x.. --to 0x.. --function name --calldata 0x..,0x.. \
//   --nonce 0x0 --chain SN_SEPOLIA --l2-price FRI --l1-price FRI --l1-data-price FRI --out FILE
import { createRequire } from "node:module";
import { writeFile } from "node:fs/promises";
const require = createRequire(import.meta.url);
const { poseidonHashMany, keccak } = require("@scure/starknet");

const args = {};
for (let i = 2; i < process.argv.length; i += 2) args[process.argv[i].slice(2)] = process.argv[i + 1];
const hex = (v) => "0x" + BigInt(v).toString(16);
const short = (s) => BigInt("0x" + Buffer.from(s, "ascii").toString("hex"));
const selector = (name) => keccak(new TextEncoder().encode(name)) & ((1n << 250n) - 1n);

const inner = (args.calldata ?? "").split(",").filter(Boolean).map(BigInt);
// Serde of Array<Call> with one call: also the transaction calldata.
const calls = [1n, BigInt(args.to), selector(args.function), BigInt(inner.length), ...inner];
// The bounds are part of what is signed, so they are fixed now, at twice today's prices.
const bounds = [
  ["L1_GAS", 0n, 2n * BigInt(args["l1-price"])],
  ["L2_GAS", 0x7000000n, 2n * BigInt(args["l2-price"])],
  ["L1_DATA", 0x400n, 2n * BigInt(args["l1-data-price"])],
];
const intent = poseidonHashMany([
  short("SLH_DSA_INTENT_V1"), short(args.chain), BigInt(args.account), BigInt(args.nonce), 0n,
  BigInt(bounds.length), ...bounds.flatMap(([name, amount, price]) => [short(name), amount, price]),
  poseidonHashMany([]), 0n, 0n, poseidonHashMany([]), poseidonHashMany(calls),
]);
const bound = ([, amount, price]) => ({ max_amount: hex(amount), max_price_per_unit: hex(price) });
const transaction = {
  type: "INVOKE", version: "0x3", sender_address: hex(args.account), calldata: calls.map(hex),
  signature: [], nonce: hex(args.nonce),
  resource_bounds: { l1_gas: bound(bounds[0]), l2_gas: bound(bounds[1]), l1_data_gas: bound(bounds[2]) },
  tip: "0x0", paymaster_data: [], account_deployment_data: [],
  nonce_data_availability_mode: "L1", fee_data_availability_mode: "L1",
};
const maxFee = bounds.reduce((sum, [, amount, price]) => sum + amount * price, 0n);
await writeFile(args.out, JSON.stringify({ intent_hash: hex(intent), max_fee_fri: maxFee.toString(), transaction }, null, 1));
console.log(`intent ${hex(intent)}  max fee ${Number(maxFee) / 1e18} STRK`);
