import { generateKeyPairSync, createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export interface KeyPair { privateKey: KeyObject; publicKey: KeyObject }

export function generateKeyPair(): KeyPair {
  return generateKeyPairSync("ed25519");
}

/** Load an Ed25519 key pair from `dir/<name>.{key,pub}.pem`, generating it on first use. */
export function loadOrCreateKeyPair(dir: string, name: string): KeyPair {
  const priv = join(dir, `${name}.key.pem`);
  const pub = join(dir, `${name}.pub.pem`);
  if (existsSync(priv) && existsSync(pub)) {
    return {
      privateKey: createPrivateKey(readFileSync(priv)),
      publicKey: createPublicKey(readFileSync(pub)),
    };
  }
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const kp = generateKeyPair();
  writeFileSync(priv, kp.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  writeFileSync(pub, kp.publicKey.export({ type: "spki", format: "pem" }));
  return kp;
}

export function loadPublicKey(dir: string, name: string): KeyObject {
  return createPublicKey(readFileSync(join(dir, `${name}.pub.pem`)));
}
