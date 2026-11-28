import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPair } from "../src/keys.js";
import { authorize } from "../src/gate.js";
import { issueToken } from "../src/token.js";
import { ReceiptLog, verifyChain } from "../src/receipts.js";

const issuer = generateKeyPair();
const kernelKeys = generateKeyPair();
const sandbox = mkdtempSync(join(tmpdir(), "agk-sandbox-"));
const subject = "agent:test";
const ctx = { issuerPublicKey: issuer.publicKey };

test("valid token within scope is allowed", () => {
  const t = issueToken(issuer.privateKey, { sub: subject, tool: "fs.read", scope: { root: sandbox }, ttlSeconds: 60 });
  const d = authorize(t, { subject, tool: "fs.read", args: { path: "notes/a.txt" } }, ctx);
  assert.equal(d.decision, "allow");
});

test("expired token is denied", () => {
  const past = Math.floor(Date.now() / 1000) - 3600;
  const t = issueToken(issuer.privateKey, { sub: subject, tool: "fs.read", scope: { root: sandbox }, ttlSeconds: 60, now: past });
  const d = authorize(t, { subject, tool: "fs.read", args: { path: "a.txt" } }, ctx);
  assert.deepEqual(d, { decision: "deny", reason: "expired" });
});

test("path outside scope is denied", () => {
  const t = issueToken(issuer.privateKey, { sub: subject, tool: "fs.read", scope: { root: sandbox }, ttlSeconds: 60 });
  for (const path of ["../etc/passwd", "/etc/passwd", "a/../../b"]) {
    const d = authorize(t, { subject, tool: "fs.read", args: { path } }, ctx);
    assert.deepEqual(d, { decision: "deny", reason: "path_outside_scope" }, path);
  }
});

test("wrong tool for token is denied", () => {
  const t = issueToken(issuer.privateKey, { sub: subject, tool: "fs.read", scope: { root: sandbox }, ttlSeconds: 60 });
  const d = authorize(t, { subject, tool: "net.fetch", args: { url: "https://example.com" } }, ctx);
  assert.deepEqual(d, { decision: "deny", reason: "tool_not_granted" });
});

test("spoofed signature is denied", () => {
  const attacker = generateKeyPair();
  const spoofed = issueToken(attacker.privateKey, { sub: subject, tool: "fs.read", scope: { root: "/" }, ttlSeconds: 60 });
  assert.deepEqual(authorize(spoofed, { subject, tool: "fs.read", args: { path: "etc/passwd" } }, ctx), { decision: "deny", reason: "bad_signature" });

  const real = issueToken(issuer.privateKey, { sub: subject, tool: "fs.read", scope: { root: sandbox }, ttlSeconds: 60 });
  const widened = { ...real, payload: { ...real.payload, scope: { root: "/" } } };
  assert.deepEqual(authorize(widened, { subject, tool: "fs.read", args: { path: "etc/passwd" } }, ctx), { decision: "deny", reason: "bad_signature" });
});

test("egress to non-allowlisted host is denied", () => {
  const t = issueToken(issuer.privateKey, { sub: subject, tool: "net.fetch", scope: { hosts: ["example.com"] }, ttlSeconds: 60 });
  assert.equal(authorize(t, { subject, tool: "net.fetch", args: { url: "https://example.com/x" } }, ctx).decision, "allow");
  for (const url of ["https://evil.example.net/", "https://example.com.evil.net/", "https://sub.example.com/"]) {
    assert.deepEqual(authorize(t, { subject, tool: "net.fetch", args: { url } }, ctx), { decision: "deny", reason: "egress_host_not_allowlisted" }, url);
  }
  assert.deepEqual(authorize(t, { subject, tool: "net.fetch", args: { url: "http://example.com/" } }, ctx), { decision: "deny", reason: "insecure_scheme" });
});

test("missing token is denied by default", () => {
  assert.deepEqual(authorize(undefined, { subject, tool: "fs.read", args: { path: "a" } }, ctx), { decision: "deny", reason: "no_token" });
});

function writeLog(): string {
  const file = join(mkdtempSync(join(tmpdir(), "agk-log-")), "receipts.jsonl");
  const log = new ReceiptLog(file, kernelKeys.privateKey);
  log.append({ subject, tool: "fs.read", args: { path: "a" }, decision: "allow", reason: "ok" });
  log.append({ subject, tool: "fs.read", args: { path: "../b" }, decision: "deny", reason: "path_outside_scope" });
  log.append({ subject, tool: "net.fetch", args: { url: "https://x.invalid" }, decision: "deny", reason: "egress_host_not_allowlisted" });
  return file;
}

test("untampered receipt chain verifies", () => {
  const res = verifyChain(writeLog(), kernelKeys.publicKey);
  assert.equal(res.ok, true, res.errors.join("; "));
  assert.equal(res.count, 3);
});

test("tampered receipt is detected by verify", () => {
  const file = writeLog();
  const lines = readFileSync(file, "utf8").trim().split("\n");
  const r = JSON.parse(lines[1]!);
  r.decision = "allow"; // flip a deny into an allow
  lines[1] = JSON.stringify(r);
  writeFileSync(file, lines.join("\n") + "\n");
  const res = verifyChain(file, kernelKeys.publicKey);
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.includes("bad signature")));
  assert.ok(res.errors.some((e) => e.includes("prev_hash mismatch")));
});

test("deleted receipt breaks the chain", () => {
  const file = writeLog();
  const lines = readFileSync(file, "utf8").trim().split("\n");
  lines.splice(1, 1);
  writeFileSync(file, lines.join("\n") + "\n");
  assert.equal(verifyChain(file, kernelKeys.publicKey).ok, false);
});

test("receipts signed by a different key fail verify", () => {
  const other = generateKeyPair();
  assert.equal(verifyChain(writeLog(), other.publicKey).ok, false);
});
