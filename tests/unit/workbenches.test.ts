import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  canonicalJson, PLAYGROUND_SCENARIOS, type EvaluationResult, type ProposalRecord, type VerifyReceiptResult,
} from "@rowlatch/core";
import { RowLatchStore, RowLatchStudioServer, seedDemoSqliteDb } from "@rowlatch/daemon";
import { evaluate, freshDatabase, ReceiptChain, tamperByte } from "../../apps/playground/src/engine.ts";
import { StudioClient, Unauthorized } from "../../apps/studio/src/client.ts";
import { rewriteStatement } from "../../apps/shared/src/ui.ts";

function runScenario(index: number, seconds = 30, db = freshDatabase()) {
  const scenario = PLAYGROUND_SCENARIOS[index]!;
  return evaluate(db, {
    text: scenario.input, actor: scenario.actor, mode: scenario.kind === "orm_hook" ? "orm_hook" : "sql",
    dialect: db.catalog.dialect, seconds,
  });
}

describe("Browser playground", () => {
  test("previews all six inputs with exact snapshots and no changes to live rows", async () => {
    const db = freshDatabase();
    const before = db.getAllData();
    const previews = await Promise.all(PLAYGROUND_SCENARIOS.map((_, i) => runScenario(i, 30, db)));
    expect(db.getAllData()).toEqual(before);
    expect(previews.map((p) => p.result.verdict)).toEqual(PLAYGROUND_SCENARIOS.map((s) => s.expectedVerdict));
    expect(previews.map((p) => p.snapshot?.blast.totalAffectedRows)).toEqual([23, 4, undefined, 8, 16, 1]);
    expect(previews[4]!.hook?.exitCode).toBe(2);
    expect(previews[4]!.sql).toBe("TRUNCATE TABLE orders CASCADE");
    for (const preview of previews.filter((p) => p.result.verdict === "BLOCK")) {
      expect(preview.unavailable).toBeTruthy();
    }
  });

  test("lock queue responds to the slider and the suggested SQL removes the volatile rewrite", async () => {
    for (const seconds of [0, 30, 120]) {
      const preview = await runScenario(2, seconds);
      const hazard = preview.hazards[0]!;
      expect(hazard.tableRewrite).toBe(true);
      expect(hazard.queueAmplificationRisk?.estimatedBlockedQueries ?? 0).toBe(seconds * 25);
      const safer = await evaluate(freshDatabase(), { ...preview.input, text: hazard.safeRewriteSql! });
      expect(safer.hazards.some((h) => h.tableRewrite)).toBe(false);
    }
  });

  test("a drifted order prevents deletion and a separate signup survives CAS undo", async () => {
    const db = freshDatabase();
    db.catalog.dialect = "sqlite";
    const preview = await runScenario(0, 30, db);
    const plan = preview.snapshot!;
    expect(plan.undoPlan.undoSql).not.toContain("OVERRIDING SYSTEM VALUE");
    db.mutateConcurrentRow("orders", "id", 202, { amount_cents: 120001 });
    expect((await db.commitWithCas(preview.sql, plan.blast.planHash)).committed).toBe(false);
    expect(db.getRows("users")).toHaveLength(6);
    const update = await runScenario(5, 30, db);
    const { blast, undoPlan } = update.snapshot!;
    expect(update.unavailable).toBe("");
    expect((await db.commitWithCas(update.sql, blast.planHash)).committed).toBe(true);
    db.insertConcurrentRow("users", { id: 107, org_id: 1, email: "signup@acme.io", role: "member", status: "active" });
    expect((await db.executeUndoWithCas(blast.rowDiffs, undoPlan.topologicalOrder)).undone).toBe(true);
    expect(db.getRows("users").find((row) => row.id === 105)?.status).toBe("trial");
    expect(db.getRows("users")).toHaveLength(7);
  });

  test("a SHARE lock rewrite preserves the other statements and comments", async () => {
    const sql = "SET lock_timeout = '2s';\n-- Index\nCREATE INDEX by_user ON orders(user_id);\nSELECT 1;";
    const preview = await evaluate(freshDatabase(), { ...(await runScenario(2)).input, text: sql });
    const hazard = preview.hazards[0]!;
    expect(hazard.lockTier).toBe("SHARE");
    const rewritten = rewriteStatement(sql, hazard.statementIndex, hazard.safeRewriteSql!);
    expect(rewritten).toStartWith("SET lock_timeout = '2s';\n-- Index\nCREATE INDEX CONCURRENTLY");
    expect(rewritten).toEndWith("SELECT 1;");
  });

  test("one altered canonical byte fails Ed25519 and leaves the original chain valid", async () => {
    const chain = new ReceiptChain();
    const first = await chain.issue(await runScenario(0), "HELD", () => true);
    expect(first.signed.keyFingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(first.signed.payload.prevReceiptHash).toBe("GENESIS");
    const edited = tamperByte(first.signed);
    const a = Buffer.from(canonicalJson(first.signed.payload));
    const b = Buffer.from(canonicalJson(edited.payload));
    expect(a.length).toBe(b.length);
    expect(a.filter((byte, i) => byte !== b[i])).toHaveLength(1);
    expect((await first.check(edited)).valid).toBe(false);
    expect((await first.check(first.signed)).valid).toBe(true);
    const next = await chain.issue(await runScenario(2), "BLOCKED", () => true);
    expect(next.signed.payload.prevReceiptHash).toBe(first.signed.payloadSha256);
    expect(next.verification.valid).toBe(true);
  });
});

test("Studio client and daemon exchange authenticated SSE, proposals, decisions, schema and signed receipts", async () => {
  const root = mkdtempSync(join(tmpdir(), "rowlatch-studio-"));
  const previousHome = process.env.ROWLATCH_HOME;
  process.env.ROWLATCH_HOME = join(root, "home");
  const adapter = seedDemoSqliteDb(join(root, "test.db"));
  const store = await RowLatchStore.open(root);
  const server = new RowLatchStudioServer(adapter, store);
  // Pass real Fetch requests and responses in process. No TCP listener is needed.
  const send = (path: string, init: RequestInit) => {
    const request = new Request(new URL(path, server.url), init);
    request.headers.set("Host", new URL(server.url).host);
    expect(new URL(request.url).search).toBe("");
    return server["handleRequest"](request, resolve(import.meta.dir, "../../apps/studio/public"));
  };
  const client = new StudioClient(server.token, send);
  try {
    const page = await send("/", {});
    expect(page.headers.get("Content-Security-Policy")).toContain("script-src 'self'");
    expect(await page.text()).not.toContain(server.token);
    await expect(new StudioClient("invalid", send).json("schema")).rejects.toBeInstanceOf(Unauthorized);
    const ready = Promise.withResolvers<void>();
    const updated = Promise.withResolvers<void>();
    const stream = client.listen(ready.resolve, updated.resolve);
    await ready.promise;
    const snapshot = await client.load();
    expect(snapshot.schema.foreignKeys).toHaveLength(4);
    const propose = async (sql: string) => (await client.json<{ proposal: ProposalRecord }>("propose", { sql })).proposal;
    const mutation = "DELETE FROM users WHERE id = 105;";
    const rejected = await propose(mutation);
    await updated.promise;
    await client.json(`proposals/${rejected.id}/reject`, {});
    expect(store.getProposal(rejected.id)?.status).toBe("REJECTED");
    await expect(client.json(`proposals/${rejected.id}/approve`, {})).rejects.toThrow("REJECTED");
    const p = await propose(mutation);
    expect(p.status).toBe("PENDING");
    expect(p.cascadeRows).toBe(3);
    await client.json(`proposals/${p.id}/approve`, {});
    await expect(client.json(`proposals/${p.id}/reject`, {})).rejects.toThrow("APPROVED_COMMITTED");
    expect((await client.load()).schema.tables.find((t) => t.name === "users")?.rowCountEstimate).toBe(5);
    const undo = await client.json<{ restoredRows: number }>(`proposals/${p.id}/undo`, {});
    expect(undo.restoredRows).toBe(4);
    const latest = await client.load();
    expect(latest.receipts).toHaveLength(2);
    expect(latest.receipts[0]!.payload.prevReceiptHash).toBe(latest.receipts[1]!.payloadSha256);
    const { result } = await client.json<{ result: VerifyReceiptResult }>("receipts/verify", {
      receipt: latest.receipts[0], pinnedFingerprint: latest.keyFingerprint,
    });
    expect(result.valid).toBe(true);
    const { evaluation } = await client.json<{ evaluation: EvaluationResult }>("check-migration", {
      sql: PLAYGROUND_SCENARIOS[2]!.input, dialect: "postgres",
    });
    expect(evaluation.lockHazards[0]!.lockTier).toBe("ACCESS_EXCLUSIVE");
    const stale = await propose(mutation);
    adapter.db.exec("UPDATE orders SET amount_cents = 200 WHERE id = 207");
    await expect(client.json(`proposals/${stale.id}/approve`, {})).rejects.toThrow("TOCTOU_DRIFT_ABORT");
    expect(store.getProposal(stale.id)?.status).toBe("TOCTOU_ABORTED");
    server.stop();
    await stream;
  } finally {
    client.close();
    server.stop();
    adapter.close();
    store.close();
    if (previousHome === undefined) delete process.env.ROWLATCH_HOME;
    else process.env.ROWLATCH_HOME = previousHome;
    rmSync(root, { recursive: true, force: true });
  }
});
