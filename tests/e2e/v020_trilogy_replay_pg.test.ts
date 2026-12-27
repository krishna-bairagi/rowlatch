import { afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  canonicalJson,
  generateReceiptKeyPair,
  replayProposalsAgainstPolicy,
  SAAS_DEMO_CATALOG,
  sha256Hex,
  signChangeReceipt,
  verifyTrilogyBundle,
  type ExternalEd25519Envelope,
} from "@rowlatch/core";
import {
  evaluateAgainstLivePostgres,
  introspectLivePostgres,
  PgWireAirlockProxy,
  RowLatchStore,
  seedDemoSqliteDb,
} from "@rowlatch/daemon";
import { main as cliMain } from "../../packages/cli/src/index.ts";

const cleanupDirs: string[] = [];
function makeTempDir(): string {
  const d = mkdtempSync(join(tmpdir(), "rowlatch-v020-"));
  cleanupDirs.push(d);
  return d;
}

afterEach(() => {
  while (cleanupDirs.length > 0) {
    rmSync(cleanupDirs.pop()!, { recursive: true, force: true });
  }
});

async function signExternal(payload: Record<string, unknown>, kp: Awaited<ReturnType<typeof generateReceiptKeyPair>>): Promise<ExternalEd25519Envelope> {
  const bytes = new TextEncoder().encode(canonicalJson(payload));
  const payloadSha256 = await sha256Hex(bytes);
  const privBytes = new Uint8Array(kp.privateKeyPkcs8Hex.match(/.{2}/g)!.map((h) => parseInt(h, 16)));
  const privKey = await crypto.subtle.importKey("pkcs8", privBytes, { name: "Ed25519" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privKey, bytes));
  const signatureHex = Array.from(sig).map((b) => b.toString(16).padStart(2, "0")).join("");
  return {
    payload,
    payloadSha256,
    publicKeyHex: kp.publicKeyHex,
    keyFingerprint: kp.fingerprint,
    signatureHex,
  };
}

describe("RowLatch v0.2.0 — Trilogy Proof Bridge & Historical Policy Replay", () => {
  test("cryptographically verifies 3-plane ShroudKey + AlibiLock + RowLatch Trilogy bundle and catches 1-byte cross-plane tamper", async () => {
    const skKp = await generateReceiptKeyPair();
    const alKp = await generateReceiptKeyPair();
    const rlKp = await generateReceiptKeyPair();

    const skEnv = await signExternal({ plane: "shroudkey", sessionId: "sk_1", leakedBytes: 0, commitSha: "abc1234" }, skKp);
    const alEnv = await signExternal({ plane: "alibilock", dossierId: "al_1", verdict: "PASS", commitSha: "abc1234" }, alKp);

    const rlReceipt = await signChangeReceipt(
      {
        schemaVersion: "rowlatch.receipt.v1",
        receiptId: "rcpt_trilogy_01",
        createdAt: "2026-12-27T12:00:00Z",
        projectHash: "proj_01",
        databaseName: "acme_saas_prod",
        dialect: "postgres",
        actor: "claude-code",
        verdict: "HOLD_APPROVAL",
        status: "APPROVED_COMMITTED",
        sqlSha256: await sha256Hex("UPDATE users SET status='archived' WHERE id=105;"),
        sqlPreview: "UPDATE users SET status='archived' WHERE id=105;",
        planHash: await sha256Hex("plan_trilogy"),
        rootRows: 1,
        cascadeRows: 0,
        preImageRootHash: await sha256Hex("pre_trilogy"),
        postImageRootHash: await sha256Hex("post_trilogy"),
        undoSha256: await sha256Hex("undo_trilogy"),
        approver: "alice@acme.io",
        commitSha: "abc1234",
        prevReceiptHash: "GENESIS",
        trilogyLinks: {
          shroudkeyReceiptHash: skEnv.payloadSha256,
          alibilockDossierHash: alEnv.payloadSha256,
        },
      },
      rlKp
    );

    const ok = await verifyTrilogyBundle({
      rowlatchReceipt: rlReceipt,
      rowlatchPinnedFingerprint: rlKp.fingerprint,
      shroudkeyReceipt: skEnv,
      shroudkeyPinnedFingerprint: skKp.fingerprint,
      alibilockDossier: alEnv,
      alibilockPinnedFingerprint: alKp.fingerprint,
      expectedCommitSha: "abc1234",
    });
    expect(ok.valid).toBe(true);
    expect(ok.planes.shroudkey.valid).toBe(true);
    expect(ok.planes.alibilock.valid).toBe(true);
    expect(ok.planes.rowlatch.valid).toBe(true);
    expect(ok.crossLinkErrors.length).toBe(0);

    // Swap AlibiLock dossier with another valid signed dossier (replay/swap attack!) -> cross-link MUST fail!
    const swappedAl = await signExternal({ plane: "alibilock", dossierId: "al_OTHER", verdict: "PASS" }, alKp);
    const crossFail = await verifyTrilogyBundle({
      rowlatchReceipt: rlReceipt,
      rowlatchPinnedFingerprint: rlKp.fingerprint,
      shroudkeyReceipt: skEnv,
      shroudkeyPinnedFingerprint: skKp.fingerprint,
      alibilockDossier: swappedAl,
      alibilockPinnedFingerprint: alKp.fingerprint,
    });
    expect(crossFail.valid).toBe(false);
    expect(crossFail.crossLinkErrors.length).toBe(1);

    // Verify CLI `rowlatch trilogy verify` works end-to-end
    const dir = makeTempDir();
    const rlFile = join(dir, "rl.json");
    const skFile = join(dir, "sk.json");
    const alFile = join(dir, "al.json");
    writeFileSync(rlFile, JSON.stringify(rlReceipt), "utf8");
    writeFileSync(skFile, JSON.stringify(skEnv), "utf8");
    writeFileSync(alFile, JSON.stringify(alEnv), "utf8");
    const cliCode = await cliMain([
      "trilogy",
      "verify",
      "--rowlatch",
      rlFile,
      "--rowlatch-fp",
      rlKp.fingerprint,
      "--shroudkey",
      skFile,
      "--shroudkey-fp",
      skKp.fingerprint,
      "--alibilock",
      alFile,
      "--alibilock-fp",
      alKp.fingerprint,
      "--commit-sha",
      "abc1234",
    ]);
    expect(cliCode).toBe(0);
  });

  test("replays historical SQLite WAL proposals against a stricter candidate policy and detects exact verdict deltas", async () => {
    const dir = makeTempDir();
    const prevHome = process.env.ROWLATCH_HOME;
    process.env.ROWLATCH_HOME = join(dir, "home");
    const dbPath = join(dir, "app.db");
    const adapter = seedDemoSqliteDb(dbPath);
    const store = await RowLatchStore.open(dir);

    try {
      const p1 = await adapter.previewMutation("UPDATE audit_logs SET action = 'ok' WHERE id = 401;");
      store.saveProposal({
        id: "prop_replay_1",
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        actor: "claude-code",
        source: "cli",
        databaseName: "app.db",
        dialect: "sqlite",
        sql: "UPDATE audit_logs SET action = 'ok' WHERE id = 401;",
        sqlSha256: await sha256Hex("UPDATE audit_logs SET action = 'ok' WHERE id = 401;"),
        verdict: p1.evaluation.verdict,
        riskScore: p1.evaluation.riskScore,
        status: "AUTO_APPROVED",
        planHash: p1.blast.planHash,
        preImageRootHash: p1.blast.preImageRootHash,
        postImageRootHash: p1.undoPlan.postImageRootHash,
        rootRows: p1.blast.rootRowCount,
        cascadeRows: p1.blast.cascadeRowCount,
        reversible: true,
        irreversibilityReasons: [],
        findings: p1.evaluation.findings,
        lockHazards: [],
        rowDiffs: p1.blast.rowDiffs,
        undoSql: p1.undoPlan.undoSql,
        undoSha256: p1.undoPlan.undoSha256,
        approver: "policy:auto",
        rejectionReason: null,
        receiptId: null,
      });

      const report = replayProposalsAgainstPolicy(
        store.listProposals(50),
        { readonlyMode: true },
        adapter.introspectSchema()
      );
      expect(report.totalReplayed).toBe(1);
      expect(report.changedCount).toBe(1);
      expect(report.stricterCount).toBe(1);
      expect(report.deltas[0]!.originalVerdict).toBe("ALLOW");
      expect(report.deltas[0]!.newVerdict).toBe("BLOCK");
    } finally {
      store.close();
      adapter.close();
      if (prevHome === undefined) delete process.env.ROWLATCH_HOME;
      else process.env.ROWLATCH_HOME = prevHome;
    }
  });
});

// Live PostgreSQL 16 Container Integration Suite — automatically runs in GitHub Actions CI when ROWLATCH_TEST_PG_URL is set!
const LIVE_PG_URL = process.env.ROWLATCH_TEST_PG_URL;
describe("Live PostgreSQL 16 Introspection & Wire Proxy E2E (when ROWLATCH_TEST_PG_URL is configured)", () => {
  test.skipIf(!LIVE_PG_URL)("introspects real PostgreSQL 16 catalog/FKs, evaluates EXPLAIN, and enforces wire airlock on live psql", async () => {
    const url = LIVE_PG_URL!;
    const setup = spawnSync(
      "psql",
      [
        url,
        "-v",
        "ON_ERROR_STOP=1",
        "-c",
        `
        DROP TABLE IF EXISTS pg_invoices CASCADE;
        DROP TABLE IF EXISTS pg_orders CASCADE;
        DROP TABLE IF EXISTS pg_users CASCADE;
        CREATE TABLE pg_users (id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, email VARCHAR(120) NOT NULL);
        CREATE TABLE pg_orders (id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, user_id INT NOT NULL REFERENCES pg_users(id) ON DELETE CASCADE, amount INT NOT NULL);
        CREATE TABLE pg_invoices (id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, order_id INT NOT NULL REFERENCES pg_orders(id) ON DELETE CASCADE);
        INSERT INTO pg_users (email) VALUES ('cto@acme.io'), ('billing@contest-media.com'), ('qa-test@sandbox.local');
        INSERT INTO pg_orders (user_id, amount) VALUES (1, 1000), (2, 2000), (3, 0);
        INSERT INTO pg_invoices (order_id) VALUES (1), (2), (3);
        ANALYZE pg_users; ANALYZE pg_orders; ANALYZE pg_invoices;
        `,
      ],
      { encoding: "utf8" }
    );
    expect(setup.status).toBe(0);

    const ctx = introspectLivePostgres(url);
    expect(ctx.catalog.tables.map((t) => t.name)).toContain("pg_users");
    expect(ctx.catalog.foreignKeys.some((fk) => fk.fromTable === "pg_orders" && fk.onDelete === "CASCADE")).toBe(true);

    const evalRes = evaluateAgainstLivePostgres(url, "DELETE FROM pg_users WHERE email LIKE '%test%';");
    expect(evalRes.evaluation.verdict).toBe("HOLD_APPROVAL");
    expect(evalRes.evaluation.findings.some((f) => f.code === "FK_CASCADE_BLAST_RADIUS")).toBe(true);

    // Route REAL `psql` client through RowLatch PgWireAirlockProxy -> Live Postgres 16!
    const parsedUrl = new URL(url);
    const proxy = new PgWireAirlockProxy({
      listenHost: "127.0.0.1",
      listenPort: 0,
      upstreamHost: parsedUrl.hostname,
      upstreamPort: Number(parsedUrl.port || 5432),
      catalog: ctx.catalog,
    });
    const bound = await proxy.start();
    try {
      const proxiedUrl = new URL(url);
      proxiedUrl.hostname = "127.0.0.1";
      proxiedUrl.port = String(bound.port);
      proxiedUrl.searchParams.set("sslmode", "disable");

      // Async helper so PgWireAirlockProxy's event loop stays unblocked while psql talks to it!
      const runPsqlAsync = async (args: string[]) => {
        const proc = Bun.spawn(["psql", ...args], { stdout: "pipe", stderr: "pipe" });
        const [stdout, stderr, status] = await Promise.all([
          new Response(proc.stdout).text(),
          new Response(proc.stderr).text(),
          proc.exited,
        ]);
        return { status, stdout, stderr };
      };

      // Safe SELECT succeeds through real proxy -> real PG 16!
      const okRead = await runPsqlAsync([proxiedUrl.toString(), "-t", "-A", "-c", "SELECT count(*) FROM pg_users;"]);
      expect(okRead.status).toBe(0);
      expect(okRead.stdout.trim()).toBe("3");

      // Unbounded DELETE blocked by proxy BEFORE reaching real PG 16!
      const badWrite = await runPsqlAsync([proxiedUrl.toString(), "-c", "DELETE FROM pg_users;"]);
      expect(badWrite.status).not.toBe(0);
      expect(badWrite.stderr).toContain("RowLatch Airlock BLOCK");

      // Confirm all 3 users still exist in real PG 16!
      const verifyCount = await runPsqlAsync([url, "-t", "-A", "-c", "SELECT count(*) FROM pg_users;"]);
      expect(verifyCount.stdout.trim()).toBe("3");
    } finally {
      await proxy.stop();
    }
  });
});
