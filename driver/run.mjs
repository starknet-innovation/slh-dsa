// Runs one segment through the snip-36-prover-wasm browser Workers (real Chromium, real
// Wasm). Adapted from that repo's scripts/browser-e2e.mjs, without its Sepolia-specific
// replay and invalid-signature controls. Reads RUN_DIR/browser-input.json; sends no
// transaction.
//
// RUN_DIR=runs/seg1 node run.mjs [--execution-only] [--timeout-minutes 90]
// WASM_REPO overrides the prover checkout (default ~/ws/snip-36-prover-wasm).
import { chromium } from "playwright";
import http from "node:http";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { homedir } from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { inflateRawSync } from "node:zlib";

if (process.env.STARKNET_PRIVATE_KEY)
  throw Error("Do not pass signing credentials to the browser step");
const flags = process.argv.slice(2);
const executionOnly = flags.includes("--execution-only");
const t = flags.indexOf("--timeout-minutes");
const timeoutMs = (t >= 0 ? Number(flags[t + 1]) : 90) * 60 * 1000;
if (!(timeoutMs > 0)) throw Error("Bad --timeout-minutes");
const repo = path.resolve(process.env.WASM_REPO ?? path.join(homedir(), "ws/snip-36-prover-wasm"));
const web = path.join(repo, "web");
const dir = path.resolve(process.env.RUN_DIR ?? "runs/default");
await mkdir(dir, { recursive: true });
const input = JSON.parse(await readFile(path.join(dir, "browser-input.json")));
const wasm = await readFile(path.join(web, "sequencer-prover.wasm"));
const expectedWasm = {
  bytes: wasm.length,
  sha256: createHash("sha256").update(wasm).digest("hex"),
};
const profile = await import(pathToFileURL(path.join(web, "prover-profile.mjs")).href);

// Same headers as the repo's scripts/server.mjs (the Workers need cross-origin isolation).
const types = { ".wasm": "application/wasm", ".html": "text/html", ".css": "text/css", ".json": "application/json" };
const server = http.createServer(async (req, res) => {
  try {
    if (req.method !== "GET") throw Error();
    let file = decodeURIComponent(new URL(req.url, "http://localhost").pathname);
    if (file === "/") file = "/index.html";
    file = path.resolve(web, "." + file);
    if (!file.startsWith(web + path.sep)) throw Error();
    const body = await readFile(file);
    res.writeHead(200, {
      "Content-Type": types[path.extname(file)] ?? "text/javascript",
      "Cross-Origin-Opener-Policy": "same-origin",
      "Cross-Origin-Embedder-Policy": "credentialless",
      "Cache-Control": "no-store",
    });
    res.end(body);
  } catch {
    res.writeHead(404);
    res.end("Not found");
  }
});
await new Promise((resolve, reject) => {
  server.once("error", reject);
  server.listen(0, "127.0.0.1", resolve);
});

// Minimal ZIP reader (central directory; stored or deflated entries).
function unzip(buf, name) {
  let end = buf.length - 22;
  while (end >= 0 && buf.readUInt32LE(end) !== 0x06054b50) end--;
  if (end < 0) throw Error("Not a ZIP archive");
  let at = buf.readUInt32LE(end + 16);
  for (let n = buf.readUInt16LE(end + 10); n > 0; n--) {
    const method = buf.readUInt16LE(at + 10),
      size = buf.readUInt32LE(at + 20),
      nameLen = buf.readUInt16LE(at + 28),
      extra = buf.readUInt16LE(at + 30),
      comment = buf.readUInt16LE(at + 32),
      local = buf.readUInt32LE(at + 42);
    if (buf.toString("utf8", at + 46, at + 46 + nameLen) === name) {
      const start = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
      const data = buf.subarray(start, start + size);
      return method === 0 ? data : inflateRawSync(data);
    }
    at += 46 + nameLen + extra + comment;
  }
  throw Error(name + " not in archive");
}

const hex = (n) => "0x" + BigInt(n).toString(16);
// Same rule as proofFacts() in the repo's scripts/transaction.mjs.
function proofFacts(output) {
  if (
    output.length < 3 ||
    BigInt(output[0]) !== 1n ||
    BigInt(output[1]) !== BigInt(output.length - 1) ||
    BigInt(output[2]) !== BigInt(profile.PROGRAM)
  )
    throw Error("Unexpected bootloader statement/program");
  const variant = BigInt("0x" + Buffer.from("VIRTUAL_SNOS").toString("hex"));
  return [profile.PROOF_VERSION, hex(variant), ...output.slice(2).map(hex)];
}

async function saveExecution(page, index) {
  // The PIE can be large, so it is pulled out of the page in base64 chunks instead of
  // one message.
  const meta = await page.evaluate((i) => {
    const { pie, ...rest } = window.receipts[i];
    return { rest, length: pie.length };
  }, index);
  const chunks = [];
  const CHUNK = 4 * 1024 * 1024;
  for (let from = 0; from < meta.length; from += CHUNK)
    chunks.push(
      Buffer.from(
        await page.evaluate(
          ({ i, from, to }) => {
            const bytes = new Uint8Array(window.receipts[i].pie.slice(from, to));
            let s = "";
            for (let k = 0; k < bytes.length; k += 0x8000)
              s += String.fromCharCode(...bytes.subarray(k, k + 0x8000));
            return btoa(s);
          },
          { i: index, from, to: from + CHUNK },
        ),
        "base64",
      ),
    );
  const pie = Buffer.concat(chunks);
  if (createHash("sha256").update(pie).digest("hex") !== meta.rest.report.pie_sha256)
    throw Error("PIE bytes do not match the Worker's hash");
  await writeFile(path.join(dir, "cairo-pie.zip"), pie);
  // execution.json keeps everything except the PIE bytes, which are in cairo-pie.zip.
  await writeFile(path.join(dir, "execution.json"), JSON.stringify(meta.rest));
  const resources = JSON.parse(unzip(pie, "execution_resources.json").toString());
  await writeFile(path.join(dir, "execution_resources.json"), JSON.stringify(resources, null, 1));
  console.log("== Execution complete");
  console.log("PIE bytes:", pie.length, " steps:", resources.n_steps, " memory holes:", resources.n_memory_holes);
  console.log("Builtins:", JSON.stringify(resources.builtin_instance_counter));
  const r = meta.rest.report;
  console.log(
    `Timing: state+execution ${(r.acquisition_execution_witness_ms / 1000).toFixed(1)} s, ` +
      `virtual OS ${(r.virtual_os_ms / 1000).toFixed(1)} s; executor Wasm memory ` +
      `${(r.wasm_linear_memory_bytes / 2 ** 30).toFixed(2)} GiB`,
  );
  console.log("Virtual OS output:", JSON.stringify(meta.rest.output));
  const ex = meta.rest.execution ?? {};
  console.log("Expected message hashes:", JSON.stringify(ex.expected_message_hashes ?? "(field not present)"));
  console.log("Expected config hash:", JSON.stringify(ex.expected_config_hash ?? "(field not present)"));
}

async function saveProof(page, index) {
  const receipt = await page.evaluate((i) => window.receipts[i], index);
  await writeFile(path.join(dir, "proof.json"), JSON.stringify(receipt));
  const proof = Buffer.from(receipt.proof);
  await writeFile(path.join(dir, "proof.bin"), proof);
  await writeFile(path.join(dir, "proof.b64"), proof.toString("base64"));
  const facts = proofFacts(receipt.output_preimage);
  await writeFile(path.join(dir, "proof_facts.txt"), facts.join(","));
  await writeFile(path.join(dir, "proof_facts.json"), JSON.stringify(facts));
  const r = receipt.report;
  if (r.wasm_sha256 !== expectedWasm.sha256 || r.wasm_bytes !== expectedWasm.bytes)
    throw Error("Browser did not prove with the expected WASM bytes");
  console.log("== Proof complete");
  console.log(
    `Proof bytes: ${proof.length}; prove ${(r.prove_ms / 1000).toFixed(1)} s, total ` +
      `${(r.total_ms / 1000).toFixed(1)} s (load ${(r.load_ms / 1000).toFixed(1)} s, init ${(r.init_ms / 1000).toFixed(1)} s)`,
  );
  const memory = Object.fromEntries(Object.entries(r).filter(([k]) => /memory|bytes|peak|alloc/i.test(k)));
  console.log("Prover memory and sizes:", JSON.stringify(memory));
  console.log("Proof facts:", JSON.stringify(facts));
}

let browser;
try {
  browser = await chromium.launch({
    headless: true,
    args: ["--disable-dev-shm-usage"],
    env: { PATH: process.env.PATH, HOME: process.env.HOME, LANG: "C.UTF-8" },
  });
  const page = await browser.newPage();
  page.on("pageerror", (e) => console.error("Browser error:", e.message));
  page.on("console", (m) => {
    if (m.type() === "error") console.error("Browser console:", m.text());
  });
  await page.goto(`http://127.0.0.1:${server.address().port}/`);
  await page.waitForFunction(() => typeof window.startRun === "function");
  const started = Date.now();
  await page.evaluate(
    ({ input, options }) => {
      window.startRun(input.request, input.source, options);
    },
    { input, options: { executionOnly, expectedWasm } },
  );
  let saved = 0,
    lastStatus = "";
  for (;;) {
    const state = await page.evaluate(() => ({
      error: window.runError,
      done: Boolean(window.runComplete),
      receipts: (window.receipts ?? []).map((r) => r.kind),
      status: document.querySelector("#status")?.textContent ?? "",
      memory: document.querySelector("#memory")?.textContent ?? "",
    }));
    if (state.status !== lastStatus) {
      lastStatus = state.status;
      console.log(`[${((Date.now() - started) / 1000).toFixed(0)} s] ${state.status} ${state.memory}`);
    }
    for (; saved < state.receipts.length; saved++) {
      if (state.receipts[saved] === "execution") await saveExecution(page, saved);
      else if (state.receipts[saved] === "proof") await saveProof(page, saved);
    }
    if (state.error) throw Error(state.error);
    if (state.done) break;
    if (Date.now() - started > timeoutMs) throw Error("Timed out waiting for the browser run");
    await new Promise((resolve) => setTimeout(resolve, 2000));
  }
  console.log(`Done in ${((Date.now() - started) / 1000).toFixed(0)} s. Outputs in ${dir}`);
} finally {
  await browser?.close();
  await new Promise((resolve) => server.close(resolve));
}
