// Builds RUN_DIR/browser-input.json for one segment: a zero-fee virtual INVOKE v3 from
// the keyless executor that calls one entrypoint of the split verifier. Sends nothing.
//
// node build-input.mjs --segment segmentN.json --executor 0x.. --verifier 0x.. \
//   --nonce 0x0 --block-hash 0x.. --out RUN_DIR [--endpoint URL]
import { keccak } from "@scure/starknet";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";

const NETWORKS = {
  mainnet: {
    chain: "SN_MAIN",
    captured: "0x534e5f4d41494e",
    endpoints: [
      "https://mainnet.nodes.starknet.org/rpc/v0_10",
      "https://api.zan.top/public/starknet-mainnet/rpc/v0_10",
    ],
  },
  sepolia: {
    chain: "SN_SEPOLIA",
    captured: "0x534e5f5345504f4c4941",
    endpoints: [
      "https://sepolia.nodes.starknet.org/rpc/v0_10",
      "https://api.zan.top/public/starknet-sepolia/rpc/v0_10",
    ],
  },
};
const networkName =
  process.argv[process.argv.indexOf("--network") + 1 || -1] ?? "sepolia";
const NETWORK = NETWORKS[process.argv.includes("--network") ? networkName : "sepolia"];
if (!NETWORK) throw Error("--network must be mainnet or sepolia");
const ENDPOINTS = NETWORK.endpoints;
const args = {};
for (let i = 2; i < process.argv.length; i += 2) {
  if (!process.argv[i].startsWith("--") || process.argv[i + 1] === undefined)
    throw Error("Expected --name value pairs");
  args[process.argv[i].slice(2)] = process.argv[i + 1];
}
for (const name of ["segment", "executor", "verifier", "nonce", "block-hash", "out"])
  if (!args[name]) throw Error("Missing --" + name);
const endpoint = args.endpoint ?? ENDPOINTS[0];
if (!ENDPOINTS.includes(endpoint))
  throw Error("The browser transport only accepts: " + ENDPOINTS.join(", "));

const hex = (n) => "0x" + BigInt(n).toString(16);
const felt = (value) => {
  if (!/^0x[0-9a-f]{1,64}$/i.test(value)) throw Error("Not a hex felt: " + value);
  return hex(value);
};
const selector = (name) => hex(keccak(new TextEncoder().encode(name)));

const segment = JSON.parse(await readFile(args.segment, "utf8"));
if (!["attest_lower", "attest_middle", "attest_upper"].includes(segment.selector_name))
  throw Error("Unexpected entrypoint " + segment.selector_name);
const inner = segment.calldata.map(felt);
// Serde of Array<Call> with one call: [n_calls, to, selector, calldata_len, ...calldata].
const calldata = [
  "0x1",
  felt(args.verifier),
  selector(segment.selector_name),
  hex(inner.length),
  ...inner,
];
if (calldata.length > 5000) throw Error("Calldata exceeds the 5,000-felt limit");

const zero = (amount) => ({ max_amount: hex(amount), max_price_per_unit: "0x0" });
const input = {
  request: {
    captured_chain_id: NETWORK.captured,
    chain_info: {
      chain_id: NETWORK.chain,
      fee_token_addresses: {
        eth_fee_token_address:
          "0x49d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7",
        strk_fee_token_address:
          "0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d",
      },
      is_l3: false,
    },
    transaction: {
      sender_address: felt(args.executor),
      calldata,
      // The executor holds no key; the WASM executor only requires a non-empty signature.
      signature: ["0x0"],
      nonce: felt(args.nonce),
      resource_bounds: {
        l1_gas: zero(65536n),
        // The execute cap is 1.11e9 Sierra gas; the request must allow at least that.
        l2_gas: zero(BigInt(args["l2-gas"] ?? "0x42294180")),
        l1_data_gas: zero(432n),
      },
      tip: "0x0",
      paymaster_data: [],
      account_deployment_data: [],
      nonce_data_availability_mode: "L1",
      fee_data_availability_mode: "L1",
    },
  },
  source: { endpoint, block_id: { block_hash: felt(args["block-hash"]) } },
};
await mkdir(args.out, { recursive: true });
const file = path.join(args.out, "browser-input.json");
await writeFile(file, JSON.stringify(input));
console.log(
  `Wrote ${file}: ${segment.selector_name} (${selector(segment.selector_name)}), ` +
    `${calldata.length} calldata felts, expected ${segment.sha256_blocks} SHA-256 blocks`,
);
