import { sign, verify, type KeyObject } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { canonicalize, sha256Hex } from "./canonical.js";

export const GENESIS = "0".repeat(64);

export interface ReceiptBody {
  seq: number;
  prev_hash: string;
  ts: string;
  subject: string;
  tool: string;
  args_digest: string;
  decision: "allow" | "deny";
  reason: string;
}

export interface Receipt extends ReceiptBody {
  sig: string; // base64url Ed25519 over canonical(body)
}

export function receiptHash(r: Receipt): string {
  return sha256Hex(canonicalize(r));
}

function bodyOf(r: Receipt): ReceiptBody {
  const { sig: _sig, ...body } = r;
  return body;
}

export class ReceiptLog {
  private prevHash = GENESIS;
  private seq = 0;

  constructor(private readonly file: string, private readonly kernelKey: KeyObject) {
    mkdirSync(dirname(file), { recursive: true });
    if (existsSync(file)) {
      const lines = readLines(file);
      const last = lines.at(-1);
      if (last) {
        const r = JSON.parse(last) as Receipt;
        this.prevHash = receiptHash(r);
        this.seq = r.seq + 1;
      }
    }
  }

  append(entry: { subject: string; tool: string; args: unknown; decision: "allow" | "deny"; reason: string; ts?: Date }): Receipt {
    const body: ReceiptBody = {
      seq: this.seq,
      prev_hash: this.prevHash,
      ts: (entry.ts ?? new Date()).toISOString(),
      subject: entry.subject,
      tool: entry.tool,
      args_digest: sha256Hex(canonicalize(entry.args ?? null)),
      decision: entry.decision,
      reason: entry.reason,
    };
    const sig = sign(null, Buffer.from(canonicalize(body)), this.kernelKey).toString("base64url");
    const receipt: Receipt = { ...body, sig };
    appendFileSync(this.file, JSON.stringify(receipt) + "\n");
    this.prevHash = receiptHash(receipt);
    this.seq += 1;
    return receipt;
  }
}

function readLines(file: string): string[] {
  return readFileSync(file, "utf8").split("\n").filter((l) => l.trim().length > 0);
}

export interface VerifyResult {
  ok: boolean;
  count: number;
  head: string;
  errors: string[];
}

/** Re-check every signature and every hash link in the log. */
export function verifyChain(file: string, kernelPub: KeyObject): VerifyResult {
  const errors: string[] = [];
  if (!existsSync(file)) return { ok: false, count: 0, head: GENESIS, errors: [`missing log: ${file}`] };
  const lines = readLines(file);
  if (lines.length === 0) errors.push("empty log");
  let prev = GENESIS;
  lines.forEach((line, i) => {
    let r: Receipt;
    try {
      r = JSON.parse(line) as Receipt;
    } catch {
      errors.push(`line ${i + 1}: invalid JSON`);
      prev = sha256Hex(line);
      return;
    }
    if (r.seq !== i) errors.push(`line ${i + 1}: seq ${r.seq} != ${i}`);
    if (r.prev_hash !== prev) errors.push(`line ${i + 1}: prev_hash mismatch (chain broken)`);
    let sigOk = false;
    try {
      sigOk = verify(null, Buffer.from(canonicalize(bodyOf(r))), kernelPub, Buffer.from(String(r.sig), "base64url"));
    } catch {
      sigOk = false;
    }
    if (!sigOk) errors.push(`line ${i + 1}: bad signature`);
    prev = receiptHash(r);
  });
  return { ok: errors.length === 0, count: lines.length, head: prev, errors };
}
