import { resolve, relative, isAbsolute, sep } from "node:path";
import type { KeyObject } from "node:crypto";
import { verifyTokenSignature, type CapabilityToken, type Tool } from "./token.js";

export interface ToolRequest {
  subject: string;
  tool: Tool | string;
  args: Record<string, unknown>;
}

export interface Decision {
  decision: "allow" | "deny";
  reason: string;
}

export interface GateContext {
  issuerPublicKey: KeyObject;
  now?: number; // unix seconds
  /** Optional replay guard: nonces already consumed. */
  seenNonces?: Set<string>;
}

const deny = (reason: string): Decision => ({ decision: "deny", reason });

/** Deny-by-default policy gate. Every branch that is not an explicit allow is a deny. */
export function authorize(token: CapabilityToken | undefined, req: ToolRequest, ctx: GateContext): Decision {
  if (!token || typeof token !== "object" || !token.payload || typeof token.sig !== "string") {
    return deny("no_token");
  }
  if (!verifyTokenSignature(token, ctx.issuerPublicKey)) return deny("bad_signature");

  const p = token.payload;
  const now = ctx.now ?? Math.floor(Date.now() / 1000);
  if (p.v !== 1) return deny("unsupported_version");
  if (typeof p.exp !== "number" || now >= p.exp) return deny("expired");
  if (typeof p.iat !== "number" || p.iat > now + 60) return deny("not_yet_valid");
  if (p.sub !== req.subject) return deny("subject_mismatch");
  if (p.tool !== req.tool) return deny("tool_not_granted");
  if (ctx.seenNonces?.has(p.nonce)) return deny("replayed_nonce");

  let result: Decision;
  switch (p.tool) {
    case "fs.read":
      result = checkFsRead(p.scope.root, req.args);
      break;
    case "net.fetch":
      result = checkNetFetch(p.scope.hosts, req.args);
      break;
    default:
      result = deny("unknown_tool");
  }
  if (result.decision === "allow") ctx.seenNonces?.add(p.nonce);
  return result;
}

function checkFsRead(root: unknown, args: Record<string, unknown>): Decision {
  if (typeof root !== "string" || root.length === 0) return deny("scope_missing_root");
  if (typeof args.path !== "string") return deny("bad_args");
  const absRoot = resolve(root);
  const target = resolve(absRoot, args.path);
  const rel = relative(absRoot, target);
  if (rel === "" || rel.startsWith("..") || rel.split(sep)[0] === ".." || isAbsolute(rel)) {
    return deny("path_outside_scope");
  }
  return { decision: "allow", reason: "fs.read within scope" };
}

function checkNetFetch(hosts: unknown, args: Record<string, unknown>): Decision {
  if (!Array.isArray(hosts) || hosts.length === 0) return deny("scope_missing_hosts");
  if (typeof args.url !== "string") return deny("bad_args");
  let url: URL;
  try {
    url = new URL(args.url);
  } catch {
    return deny("bad_url");
  }
  if (url.protocol !== "https:") return deny("insecure_scheme");
  if (url.username || url.password) return deny("credentials_in_url");
  const host = url.hostname.toLowerCase();
  if (!hosts.map((h) => String(h).toLowerCase()).includes(host)) return deny("egress_host_not_allowlisted");
  return { decision: "allow", reason: "net.fetch host allowlisted" };
}
