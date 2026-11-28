import { randomBytes, sign, verify, type KeyObject } from "node:crypto";
import { canonicalize } from "./canonical.js";

export type Tool = "fs.read" | "net.fetch";

export interface Scope {
  /** fs.read: directory every requested path must resolve inside. */
  root?: string;
  /** net.fetch: exact hostnames allowed for egress. */
  hosts?: string[];
}

export interface TokenPayload {
  v: 1;
  sub: string;
  tool: Tool;
  scope: Scope;
  iat: number; // unix seconds
  exp: number; // unix seconds
  nonce: string;
}

export interface CapabilityToken {
  payload: TokenPayload;
  sig: string; // base64url Ed25519 over canonical(payload)
}

export interface IssueOptions {
  sub: string;
  tool: Tool;
  scope: Scope;
  ttlSeconds: number;
  now?: number; // unix seconds
}

export function issueToken(issuerKey: KeyObject, opts: IssueOptions): CapabilityToken {
  const iat = opts.now ?? Math.floor(Date.now() / 1000);
  const payload: TokenPayload = {
    v: 1,
    sub: opts.sub,
    tool: opts.tool,
    scope: opts.scope,
    iat,
    exp: iat + opts.ttlSeconds,
    nonce: randomBytes(16).toString("hex"),
  };
  const sig = sign(null, Buffer.from(canonicalize(payload)), issuerKey).toString("base64url");
  return { payload, sig };
}

export function verifyTokenSignature(token: CapabilityToken, issuerPub: KeyObject): boolean {
  try {
    return verify(null, Buffer.from(canonicalize(token.payload)), issuerPub, Buffer.from(token.sig, "base64url"));
  } catch {
    return false;
  }
}
