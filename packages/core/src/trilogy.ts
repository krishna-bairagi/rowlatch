import { verifyChangeReceipt } from "./receipts.ts";
import type { SignedChangeReceipt } from "./types.ts";
import { canonicalJson, sha256Hex } from "./undo.ts";

/**
 * Cryptographic Autonomous Agent Safety Trilogy Verifier:
 * Joins and verifies Ed25519 receipts across ALL THREE flagship planes:
 *   1. ShroudKey  — Secrets & Network Egress Receipt
 *   2. AlibiLock  — Code & Test Claim Causality Dossier
 *   3. RowLatch   — Database Mutation & Surgical UNDO Receipt
 */

export interface ExternalEd25519Envelope {
  payload?: Record<string, unknown>;
  payloadSha256?: string;
  publicKeyHex?: string;
  keyFingerprint?: string;
  signatureHex?: string;
  // Support AlibiLock / ShroudKey naming variants cleanly
  dossier?: Record<string, unknown>;
  receipt?: Record<string, unknown>;
  signature?: string;
  publicKey?: string;
  fingerprint?: string;
  // Native ShroudKey (`shroudkey.receipt.v1`) & AlibiLock (`alibilock.dossier.v1`) SPKI-PEM fields
  schema?: string;
  publicKeyPem?: string;
  signatureBase64?: string;
  [key: string]: unknown;
}

export interface TrilogyVerificationOptions {
  rowlatchReceipt: SignedChangeReceipt;
  rowlatchPinnedFingerprint: string;
  shroudkeyReceipt?: ExternalEd25519Envelope;
  shroudkeyPinnedFingerprint?: string;
  alibilockDossier?: ExternalEd25519Envelope;
  alibilockPinnedFingerprint?: string;
  expectedCommitSha?: string;
}

export interface TrilogyPlaneResult {
  plane: "shroudkey" | "alibilock" | "rowlatch";
  present: boolean;
  valid: boolean;
  fingerprint: string | null;
  digest: string | null;
  errors: string[];
}

export interface TrilogyVerificationReport {
  valid: boolean;
  linkedCommitSha: string | null;
  trilogyRootHash: string;
  planes: {
    shroudkey: TrilogyPlaneResult;
    alibilock: TrilogyPlaneResult;
    rowlatch: TrilogyPlaneResult;
  };
  crossLinkErrors: string[];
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

function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function pemToDer(pem: string): Uint8Array {
  const b64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  return base64ToBytes(b64);
}

async function verifyExternalPlane(
  plane: "shroudkey" | "alibilock",
  env: ExternalEd25519Envelope | undefined,
  pinnedFingerprint: string | undefined
): Promise<TrilogyPlaneResult> {
  if (!env) {
    return { plane, present: false, valid: true, fingerprint: null, digest: null, errors: [] };
  }

  const errors: string[] = [];
  if (!pinnedFingerprint || !/^[0-9a-f]{64}$/i.test(pinnedFingerprint)) {
    errors.push(`${plane}: fail-closed — requires exact 64-hex pinned fingerprint.`);
    return { plane, present: true, valid: false, fingerprint: null, digest: null, errors };
  }

  // Native ShroudKey (`shroudkey.receipt.v1`) SPKI-PEM/base64 verification
  if (plane === "shroudkey" && env.schema === "shroudkey.receipt.v1" && typeof env.publicKeyPem === "string" && typeof env.signatureBase64 === "string") {
    const enc = new TextEncoder();
    const signingPayload = canonicalJson({
      schema: env.schema,
      sessionId: env.sessionId,
      generatedAt: env.generatedAt,
      agent: env.agent,
      mode: env.mode,
      eventCount: env.eventCount,
      headHash: env.headHash,
      stats: env.stats,
      publicKeyPem: env.publicKeyPem,
    });
    const digest = await sha256Hex(enc.encode(signingPayload));
    const fp = await sha256Hex(enc.encode(env.publicKeyPem.trim()));
    if (fp.toLowerCase() !== pinnedFingerprint.toLowerCase()) {
      errors.push(`${plane}: pinned fingerprint mismatch.`);
    }
    try {
      const spkiDer = pemToDer(env.publicKeyPem);
      const spkiCopy = new Uint8Array(spkiDer.byteLength);
      spkiCopy.set(spkiDer);
      const key = await crypto.subtle.importKey("spki", spkiCopy, { name: "Ed25519" }, false, ["verify"]);
      const sig = base64ToBytes(env.signatureBase64);
      const sigCopy = new Uint8Array(sig.byteLength);
      sigCopy.set(sig);
      const msg = enc.encode(signingPayload);
      const msgCopy = new Uint8Array(msg.byteLength);
      msgCopy.set(msg);
      if (!(await crypto.subtle.verify({ name: "Ed25519" }, key, sigCopy, msgCopy))) {
        errors.push(`${plane}: native ShroudKey Ed25519 signature verification failed.`);
      }
    } catch (err) {
      errors.push(`${plane}: native ShroudKey crypto error: ${(err as Error).message}`);
    }
    return { plane, present: true, valid: errors.length === 0, fingerprint: fp, digest, errors };
  }

  // Native AlibiLock (`alibilock.dossier.v1`) SPKI-PEM/base64 verification
  if (plane === "alibilock" && env.schema === "alibilock.dossier.v1" && typeof env.publicKeyPem === "string" && typeof env.signatureBase64 === "string" && env.report && typeof env.report === "object") {
    const enc = new TextEncoder();
    const computedReportSha = await sha256Hex(enc.encode(canonicalJson(env.report)));
    if (env.reportSha256 !== computedReportSha) {
      errors.push(`${plane}: native AlibiLock reportSha256 mismatch.`);
    }
    let fp: string | null = null;
    try {
      const spkiDer = pemToDer(env.publicKeyPem);
      fp = await sha256Hex(spkiDer);
      if (fp.toLowerCase() !== pinnedFingerprint.toLowerCase()) {
        errors.push(`${plane}: pinned fingerprint mismatch.`);
      }
      const signedPayload = canonicalJson({
        schema: "alibilock.dossier.v1",
        repoName: env.repoName ?? null,
        commitSha: env.commitSha ?? null,
        reportSha256: env.reportSha256,
      });
      const spkiCopy = new Uint8Array(spkiDer.byteLength);
      spkiCopy.set(spkiDer);
      const key = await crypto.subtle.importKey("spki", spkiCopy, { name: "Ed25519" }, false, ["verify"]);
      const sig = base64ToBytes(env.signatureBase64);
      const sigCopy = new Uint8Array(sig.byteLength);
      sigCopy.set(sig);
      const msg = enc.encode(signedPayload);
      const msgCopy = new Uint8Array(msg.byteLength);
      msgCopy.set(msg);
      if (!(await crypto.subtle.verify({ name: "Ed25519" }, key, sigCopy, msgCopy))) {
        errors.push(`${plane}: native AlibiLock Ed25519 signature verification failed.`);
      }
    } catch (err) {
      errors.push(`${plane}: native AlibiLock crypto error: ${(err as Error).message}`);
    }
    return { plane, present: true, valid: errors.length === 0, fingerprint: fp, digest: computedReportSha, errors };
  }

  const body = env.payload ?? env.dossier ?? env.receipt;
  const pubHex = env.publicKeyHex ?? env.publicKey;
  const sigHex = env.signatureHex ?? env.signature;

  if (!body || typeof body !== "object") {
    errors.push(`${plane}: missing payload/dossier/receipt object.`);
    return { plane, present: true, valid: false, fingerprint: null, digest: null, errors };
  }
  if (!pubHex || !sigHex) {
    errors.push(`${plane}: missing Ed25519 publicKeyHex or signatureHex.`);
    return { plane, present: true, valid: false, fingerprint: null, digest: null, errors };
  }

  const canonical = canonicalJson(body);
  const bytes = new TextEncoder().encode(canonical);
  const digest = await sha256Hex(bytes);

  if (env.payloadSha256 && env.payloadSha256.toLowerCase() !== digest.toLowerCase()) {
    errors.push(`${plane}: payloadSha256 mismatch.`);
  }

  let fp: string | null = null;
  try {
    const pubBytes = hexToBytes(pubHex);
    fp = await sha256Hex(pubBytes);
    if (fp.toLowerCase() !== pinnedFingerprint.toLowerCase()) {
      errors.push(`${plane}: pinned fingerprint mismatch.`);
    }
    const pubCopy = new Uint8Array(pubBytes.byteLength);
    pubCopy.set(pubBytes);
    const key = await crypto.subtle.importKey("raw", pubCopy, { name: "Ed25519" }, false, ["verify"]);
    const sigBytes = hexToBytes(sigHex);
    const sigCopy = new Uint8Array(sigBytes.byteLength);
    sigCopy.set(sigBytes);
    const dataCopy = new Uint8Array(bytes.byteLength);
    dataCopy.set(bytes);
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, key, sigCopy, dataCopy);
    if (!ok) {
      errors.push(`${plane}: Ed25519 signature verification failed.`);
    }
  } catch (err) {
    errors.push(`${plane}: crypto error: ${(err as Error).message}`);
  }

  return { plane, present: true, valid: errors.length === 0, fingerprint: fp, digest, errors };
}

/**
 * Verifies a cross-plane Autonomous Agent Safety Trilogy bundle (ShroudKey + AlibiLock + RowLatch),
 * enforcing pinned 64-hex Ed25519 fingerprints on every supplied artifact and checking cryptographic
 * cross-references inside `rowlatchReceipt.payload.trilogyLinks` and `commitSha` binding.
 */
export async function verifyTrilogyBundle(opts: TrilogyVerificationOptions): Promise<TrilogyVerificationReport> {
  const rlRes = await verifyChangeReceipt(opts.rowlatchReceipt, {
    pinnedFingerprint: opts.rowlatchPinnedFingerprint,
    expectedCommitSha: opts.expectedCommitSha,
  });

  const rowlatchPlane: TrilogyPlaneResult = {
    plane: "rowlatch",
    present: true,
    valid: rlRes.valid,
    fingerprint: rlRes.computedFingerprint || null,
    digest: rlRes.computedPayloadSha256,
    errors: rlRes.errors,
  };

  const shroudkeyPlane = await verifyExternalPlane(
    "shroudkey",
    opts.shroudkeyReceipt,
    opts.shroudkeyPinnedFingerprint
  );
  const alibilockPlane = await verifyExternalPlane(
    "alibilock",
    opts.alibilockDossier,
    opts.alibilockPinnedFingerprint
  );

  const crossLinkErrors: string[] = [];
  const links = opts.rowlatchReceipt.payload.trilogyLinks;

  // P0-15: Fail closed if RowLatch trilogyLinks commits to a plane whose artifact was stripped,
  // or if a pin was supplied for a missing plane, or if trilogyLinks omits a supplied plane's digest!
  if (links?.shroudkeyReceiptHash && !shroudkeyPlane.present) {
    crossLinkErrors.push(
      `ShroudKey artifact missing: RowLatch trilogyLinks commits to ${links.shroudkeyReceiptHash.slice(0, 12)}...`
    );
  } else if (opts.shroudkeyPinnedFingerprint && !shroudkeyPlane.present) {
    crossLinkErrors.push("ShroudKey pinned fingerprint provided but shroudkeyReceipt artifact is missing.");
  } else if (shroudkeyPlane.present && links?.shroudkeyReceiptHash) {
    if (links.shroudkeyReceiptHash.toLowerCase() !== (shroudkeyPlane.digest ?? "").toLowerCase()) {
      crossLinkErrors.push(
        `ShroudKey cross-link mismatch: RowLatch references ${links.shroudkeyReceiptHash}, got ${shroudkeyPlane.digest}.`
      );
    }
  } else if (shroudkeyPlane.present && links && !links.shroudkeyReceiptHash) {
    crossLinkErrors.push("Unlinked ShroudKey artifact: RowLatch trilogyLinks does not commit to shroudkeyReceiptHash.");
  }

  if (links?.alibilockDossierHash && !alibilockPlane.present) {
    crossLinkErrors.push(
      `AlibiLock artifact missing: RowLatch trilogyLinks commits to ${links.alibilockDossierHash.slice(0, 12)}...`
    );
  } else if (opts.alibilockPinnedFingerprint && !alibilockPlane.present) {
    crossLinkErrors.push("AlibiLock pinned fingerprint provided but alibilockDossier artifact is missing.");
  } else if (alibilockPlane.present && links?.alibilockDossierHash) {
    if (links.alibilockDossierHash.toLowerCase() !== (alibilockPlane.digest ?? "").toLowerCase()) {
      crossLinkErrors.push(
        `AlibiLock cross-link mismatch: RowLatch references ${links.alibilockDossierHash}, got ${alibilockPlane.digest}.`
      );
    }
  } else if (alibilockPlane.present && links && !links.alibilockDossierHash) {
    crossLinkErrors.push("Unlinked AlibiLock artifact: RowLatch trilogyLinks does not commit to alibilockDossierHash.");
  }

  const trilogyRootHash = await sha256Hex(
    canonicalJson({
      shroudkey: shroudkeyPlane.digest,
      alibilock: alibilockPlane.digest,
      rowlatch: rowlatchPlane.digest,
      commitSha: opts.rowlatchReceipt.payload.commitSha,
    })
  );

  const valid =
    rowlatchPlane.valid &&
    shroudkeyPlane.valid &&
    alibilockPlane.valid &&
    crossLinkErrors.length === 0;

  return {
    valid,
    linkedCommitSha: opts.rowlatchReceipt.payload.commitSha,
    trilogyRootHash,
    planes: {
      shroudkey: shroudkeyPlane,
      alibilock: alibilockPlane,
      rowlatch: rowlatchPlane,
    },
    crossLinkErrors,
  };
}
