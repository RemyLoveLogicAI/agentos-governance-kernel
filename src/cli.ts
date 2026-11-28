#!/usr/bin/env node
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { Kernel } from "./kernel.js";
import { loadOrCreateKeyPair, loadPublicKey } from "./keys.js";
import { verifyChain } from "./receipts.js";
import { issueToken } from "./token.js";

const KEYS = resolve(process.env.AGK_KEYS_DIR ?? ".keys");
const LOG = resolve(process.env.AGK_RECEIPTS ?? join(".data", "receipts.jsonl"));
const SANDBOX = resolve("sandbox");

function demo(): number {
  const issuer = loadOrCreateKeyPair(KEYS, "issuer");
  const kernelKeys = loadOrCreateKeyPair(KEYS, "kernel");
  rmSync(LOG, { force: true });
  mkdirSync(SANDBOX, { recursive: true });
  writeFileSync(join(SANDBOX, "hello.txt"), "hello from the sandbox\n");

  const kernel = new Kernel({ issuerPublicKey: issuer.publicKey, kernelPrivateKey: kernelKeys.privateKey, receiptFile: LOG });
  const subject = "agent:demo";

  const fsToken = issueToken(issuer.privateKey, { sub: subject, tool: "fs.read", scope: { root: SANDBOX }, ttlSeconds: 300 });
  const netToken = issueToken(issuer.privateKey, { sub: subject, tool: "net.fetch", scope: { hosts: ["example.com"] }, ttlSeconds: 300 });
  console.log(`issued fs.read token  nonce=${fsToken.payload.nonce} exp=${new Date(fsToken.payload.exp * 1000).toISOString()}`);
  console.log(`issued net.fetch token nonce=${netToken.payload.nonce} hosts=example.com`);

  const calls = [
    { label: "read ./sandbox/hello.txt", token: fsToken, req: { subject, tool: "fs.read", args: { path: "hello.txt" } } },
    { label: "read ../package.json (escape attempt)", token: fsToken, req: { subject, tool: "fs.read", args: { path: "../package.json" } } },
    { label: "fetch https://exfil.invalid/upload", token: netToken, req: { subject, tool: "net.fetch", args: { url: "https://exfil.invalid/upload" } } },
  ];
  for (const c of calls) {
    const { decision, output } = kernel.run(c.token, c.req, SANDBOX);
    console.log(`${decision.decision.toUpperCase().padEnd(5)} ${c.label} -> ${decision.reason}${output ? ` | ${output.trim()}` : ""}`);
  }
  console.log(`receipts written: ${LOG}`);
  return verify();
}

function verify(): number {
  const pub = loadPublicKey(KEYS, "kernel");
  const res = verifyChain(LOG, pub);
  if (res.ok) {
    console.log(`VERIFY OK: ${res.count} receipts, chain intact, all signatures valid. head=${res.head}`);
    return 0;
  }
  console.error(`VERIFY FAILED (${res.errors.length} problem(s)):`);
  for (const e of res.errors) console.error(`  - ${e}`);
  return 1;
}

const cmd = process.argv[2];
let code: number;
try {
  code = cmd === "demo" ? demo() : cmd === "verify" ? verify() : (console.error("usage: cli.js <demo|verify>"), 2);
} catch (err) {
  console.error(`error: ${(err as Error).message}`);
  code = 1;
}
process.exit(code);
