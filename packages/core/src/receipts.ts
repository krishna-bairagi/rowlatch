import type { ChangeReceiptPayload, SignedChangeReceipt } from "./types.ts";
import { canonicalJson, sha256Hex } from "./undo.ts";

export interface Ed25519KeyPairHex {
  publicKeyHex: string;
  privateKeyPkcs8Hex: string;
  fingerprint: string;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex: string): Uint8Array {
  if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) {
    throw new Error("Invalid hex encoding.");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export async function generateReceiptKeyPair(): Promise<Ed25519KeyPairHex> {
  const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const pkcs8Priv = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  const publicKeyHex = bytesToHex(rawPub);
  const fingerprint = await sha256Hex(rawPub);
  return {
    publicKeyHex,
    privateKeyPkcs8Hex: bytesToHex(pkcs8Priv),
    fingerprint,
  };
}

export async function signChangeReceipt(
  payload: ChangeReceiptPayload,
  keyPair: Ed25519KeyPairHex
): Promise<SignedChangeReceipt> {
  const canonical = canonicalJson(payload);
  const payloadBytes = new TextEncoder().encode(canonical);
  const payloadSha256 = await sha256Hex(payloadBytes);

  const privBytes = hexToBytes(keyPair.privateKeyPkcs8Hex);
  const privCopy = new Uint8Array(privBytes.byteLength);
  privCopy.set(privBytes);
  const privKey = await crypto.subtle.importKey("pkcs8", privCopy, { name: "Ed25519" }, false, ["sign"]);

  const sigCopy = new Uint8Array(payloadBytes.byteLength);
  sigCopy.set(payloadBytes);
  const sigBuf = await crypto.subtle.sign({ name: "Ed25519" }, privKey, sigCopy);
  const signatureHex = bytesToHex(new Uint8Array(sigBuf));

  return {
    payload,
    payloadSha256,
    publicKeyHex: keyPair.publicKeyHex,
    keyFingerprint: keyPair.fingerprint,
    signatureHex,
  };
}

export interface VerifyReceiptOptions {
  pinnedPublicKeyHex?: string;
  pinnedFingerprint?: string;
  expectedCommitSha?: string;
  expectedPrevReceiptHash?: string;
}

export interface VerifyReceiptResult {
  valid: boolean;
  errors: string[];
  computedPayloadSha256: string;
  computedFingerprint: string;
}

/**
 * Verifies a signed RowLatch Ed25519 Change Receipt with strict fail-closed checks:
 * - Exact payload SHA-256 integrity
 * - Exact 64-hex public key fingerprint match
 * - Ed25519 cryptographic signature verification via Web Crypto
 * - Optional pinned public key / 64-hex fingerprint / commitSha / chain prevReceiptHash verification
 */
export async function verifyChangeReceipt(
  receipt: SignedChangeReceipt,
  options: VerifyReceiptOptions = {}
): Promise<VerifyReceiptResult> {
  const errors: string[] = [];
  const canonical = canonicalJson(receipt.payload);
  const payloadBytes = new TextEncoder().encode(canonical);
  const computedPayloadSha256 = await sha256Hex(payloadBytes);

  if (computedPayloadSha256 !== receipt.payloadSha256) {
    errors.push(`Payload SHA-256 mismatch (expected ${receipt.payloadSha256}, computed ${computedPayloadSha256}).`);
  }

  let computedFingerprint = "";
  try {
    const pubBytes = hexToBytes(receipt.publicKeyHex);
    if (pubBytes.length !== 32) {
      errors.push(`Invalid Ed25519 public key length (${pubBytes.length} bytes, expected 32).`);
    } else {
      computedFingerprint = await sha256Hex(pubBytes);
      if (computedFingerprint !== receipt.keyFingerprint) {
        errors.push(`Key fingerprint mismatch (receipt claims ${receipt.keyFingerprint}, computed ${computedFingerprint}).`);
      }

      if (options.pinnedPublicKeyHex && options.pinnedPublicKeyHex.toLowerCase() !== receipt.publicKeyHex.toLowerCase()) {
        errors.push("Pinned public key mismatch.");
      }

      if (options.pinnedFingerprint) {
        if (!/^[0-9a-f]{64}$/i.test(options.pinnedFingerprint)) {
          errors.push("Pinned fingerprint must be an exact 64-character SHA-256 hex digest.");
        } else if (options.pinnedFingerprint.toLowerCase() !== computedFingerprint.toLowerCase()) {
          errors.push("Pinned key fingerprint mismatch.");
        }
      }

      const pubCopy = new Uint8Array(pubBytes.byteLength);
      pubCopy.set(pubBytes);
      const pubKey = await crypto.subtle.importKey("raw", pubCopy, { name: "Ed25519" }, false, ["verify"]);

      const sigBytes = hexToBytes(receipt.signatureHex);
      const sigCopy = new Uint8Array(sigBytes.byteLength);
      sigCopy.set(sigBytes);
      const dataCopy = new Uint8Array(payloadBytes.byteLength);
      dataCopy.set(payloadBytes);

      const sigOk = await crypto.subtle.verify({ name: "Ed25519" }, pubKey, sigCopy, dataCopy);
      if (!sigOk) {
        errors.push("Ed25519 cryptographic signature verification failed.");
      }
    }
  } catch (err) {
    errors.push(`Cryptographic verification error: ${(err as Error).message}`);
  }

  if (options.expectedCommitSha && receipt.payload.commitSha !== options.expectedCommitSha) {
    errors.push(`Commit SHA mismatch (expected ${options.expectedCommitSha}, receipt has ${receipt.payload.commitSha ?? "null"}).`);
  }

  if (options.expectedPrevReceiptHash && receipt.payload.prevReceiptHash !== options.expectedPrevReceiptHash) {
    errors.push(`Receipt hash-chain broken (expected prev=${options.expectedPrevReceiptHash}, got ${receipt.payload.prevReceiptHash}).`);
  }

  return {
    valid: errors.length === 0,
    errors,
    computedPayloadSha256,
    computedFingerprint,
  };
}
