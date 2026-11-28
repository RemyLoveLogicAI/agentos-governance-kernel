# agentos-governance-kernel

A minimal, local-first governance kernel for AI agents. Before an agent touches a tool, the kernel checks a signed **capability token**, makes a **deny-by-default** decision, and writes a **hash-chained, signed receipt** of that decision. Anyone holding the kernel's public key can re-check the whole log later.

- TypeScript on Node 20+; the only crypto is Node's built-in Ed25519 and SHA-256.
- Zero runtime dependencies (dev-only: `typescript`, `@types/node`).
- No external services, no paid APIs, no network calls. Keys are generated at runtime into a gitignored `./.keys`.

## 60-second quickstart

```bash
git clone https://github.com/RemyLoveLogicAI/agentos-governance-kernel.git
cd agentos-governance-kernel
npm ci
npm test         # 11 node:test cases
npm run demo     # issue tokens, 1 allowed + 2 denied calls, write receipts, verify
npm run verify   # re-check the receipt chain; exits non-zero on tamper
```

Expected demo output:

```
ALLOW read ./sandbox/hello.txt -> fs.read within scope | hello from the sandbox
DENY  read ../package.json (escape attempt) -> path_outside_scope
DENY  fetch https://exfil.invalid/upload -> egress_host_not_allowlisted
VERIFY OK: 3 receipts, chain intact, all signatures valid. head=<sha256>
```

## How it fits together

| Piece | File | What it does |
|---|---|---|
| Capability tokens | `src/token.ts` | Ed25519-signed JSON granting one subject one tool and a scope, with `iat`, `exp` and a random `nonce`. |
| Policy gate | `src/gate.ts` | `authorize(token, request)`; denies unless signature, version, expiry, subject, tool and scope all pass. |
| Receipts | `src/receipts.ts` | Appends a signed receipt per decision to JSONL, each linked to the hash of the previous one. `verifyChain` re-checks it all. |
| Kernel | `src/kernel.ts` | Gate + receipt in one call; the receipt is written before any tool runs. |
| CLI | `src/cli.ts` | `demo` and `verify`. |

Supported tools and scopes:

- `fs.read` with `scope.root`: the requested path must resolve strictly inside `root` (`..`, absolute paths and traversal are denied).
- `net.fetch` with `scope.hosts`: `https:` only, exact hostname match against the allowlist, no credentials in the URL. The demo decides egress but never performs it.

## Threat model (what this does and does not cover)

- **Covered:** a token counterfeited or edited after signing (scope widening, expiry extension) fails signature checks.
- **Covered:** expired tokens, a token used for the wrong subject or tool, path traversal out of the sandbox, egress to hosts not on the allowlist, plain-HTTP egress.
- **Covered:** after-the-fact edits, deletions or reordering of receipts are caught by `verify` (bad signature and/or broken `prev_hash` link).
- **Not covered:** an attacker who holds the kernel private key can rewrite the whole log; anchor the chain head somewhere external (see roadmap) to close this.
- **Not covered:** tool execution isolation. The gate decides; sandboxing the process that acts (for example a rootless Podman or Colima container) is a separate layer.
- **Not covered:** key storage hardening. `.keys/` is plain PEM files with `0600` permissions; use an OS keychain or HSM for anything real.

## Receipt format

One JSON object per line in `.data/receipts.jsonl`:

```json
{
  "seq": 1,
  "prev_hash": "<sha256 hex of the previous receipt, or 64 zeros for the first>",
  "ts": "2026-11-28T11:05:00.000Z",
  "subject": "agent:demo",
  "tool": "fs.read",
  "args_digest": "<sha256 hex of canonical JSON of the request args>",
  "decision": "deny",
  "reason": "path_outside_scope",
  "sig": "<base64url Ed25519 signature by the kernel key>"
}
```

- `sig` signs the canonical JSON (keys sorted, no whitespace) of every field except `sig`.
- The next receipt's `prev_hash` is the SHA-256 of the canonical JSON of the whole receipt, `sig` included.
- Args are stored as a digest only, so the log does not leak request contents.

## No proof, no claim

Don't trust this README; check it.

```bash
npm run demo && npm run verify          # VERIFY OK, exit 0

# flip one deny into an allow
node -e 'const fs=require("fs");const f=".data/receipts.jsonl";const l=fs.readFileSync(f,"utf8").trim().split("\n");const r=JSON.parse(l[1]);r.decision="allow";l[1]=JSON.stringify(r);fs.writeFileSync(f,l.join("\n")+"\n")'

node dist/src/cli.js verify; echo "exit=$?"   # VERIFY FAILED ... exit=1
```

CI runs the same tamper check on every push (Node 20 and 22), and fails if `verify` ever accepts a modified log.

## Roadmap

- **M0 (this repo):** signed capability tokens, deny-by-default gate for `fs.read` / `net.fetch`, hash-chained signed receipts, `verify`, CI.
- **M1:** persistent nonce store for single-use tokens, token revocation list, key rotation with key IDs in tokens and receipts.
- **M2:** policy as data (declarative rules per subject/tool), more tools (`fs.write`, `proc.exec`) with argument-level constraints, a small local HTTP sidecar for agents in any language.
- **M3:** external anchoring of the chain head (git tag, transparency log), execution isolation via rootless Podman/Colima, and a receipt viewer.

## License

MIT © 2026 LoveLogicAI LLC
