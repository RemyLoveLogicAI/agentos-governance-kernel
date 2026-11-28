import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { KeyObject } from "node:crypto";
import { authorize, type Decision, type ToolRequest } from "./gate.js";
import { ReceiptLog } from "./receipts.js";
import type { CapabilityToken } from "./token.js";

export interface KernelOptions {
  issuerPublicKey: KeyObject;
  kernelPrivateKey: KeyObject;
  receiptFile: string;
}

/** Gate + receipt in one call: every decision is recorded before anything runs. */
export class Kernel {
  private readonly log: ReceiptLog;
  private readonly seenNonces = new Set<string>();

  constructor(private readonly opts: KernelOptions) {
    this.log = new ReceiptLog(opts.receiptFile, opts.kernelPrivateKey);
  }

  decide(token: CapabilityToken | undefined, req: ToolRequest, now?: number): Decision {
    const d = authorize(token, req, { issuerPublicKey: this.opts.issuerPublicKey, now });
    this.log.append({ subject: req.subject, tool: String(req.tool), args: req.args, decision: d.decision, reason: d.reason });
    return d;
  }

  /** Executes only local, side-effect-free tools. net.fetch is decided but never performed in this demo. */
  run(token: CapabilityToken | undefined, req: ToolRequest, root?: string): { decision: Decision; output?: string } {
    const decision = this.decide(token, req);
    if (decision.decision !== "allow") return { decision };
    if (req.tool === "fs.read" && root && typeof req.args.path === "string") {
      return { decision, output: readFileSync(resolve(root, req.args.path), "utf8") };
    }
    return { decision, output: "(allowed; no network call made by the demo)" };
  }
}
