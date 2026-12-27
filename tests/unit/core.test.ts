import { describe, expect, test } from "bun:test";
import {
  analyzeDdlLocks,
  analyzeSqlBatch,
  buildSarifReport,
  compileUndoPlan,
  computeCascadeGraph,
  decodeBackendFrame,
  decodeFrontendFrame,
  decodeStartupFrame,
  encodeBind,
  encodeErrorResponse,
  encodeExecute,
  encodeParse,
  encodeReadyForQuery,
  encodeSimpleQuery,
  encodeSSLRequest,
  encodeStartupMessage,
  encodeSync,
  evaluateOrmHookCommand,
  evaluateSql,
  generateReceiptKeyPair,
  MiniRelationalDb,
  PLAYGROUND_SCENARIOS,
  parseRowLatchToml,
  PgWireSessionTracker,
  SAAS_DEMO_CATALOG,
  SAAS_DEMO_DATA,
  sha256Hex,
  signChangeReceipt,
  verifyChangeReceipt,
} from "@rowlatch/core";

describe("@rowlatch/core SQL AST & Hidden-Mutation Classifier", () => {
  test("lexes dollar quotes, escaped quotes, nested block comments and splits multi-statement batches", () => {
    const sql = `
      /* outer /* nested ; comment */ still comment */
      SELECT 'semi;colon''inside', $$dollar;quote$$;
      DELETE FROM users WHERE id = 1;
    `;
    const batch = analyzeSqlBatch(sql, "postgres");
    expect(batch.statementCount).toBe(2);
    expect(batch.isMultiStatement).toBe(true);
    expect(batch.statements[0]!.category).toBe("READ_ONLY");
    expect(batch.statements[1]!.category).toBe("DML_DELETE");
    expect(batch.statements[1]!.targetTable).toBe("users");
  });

  test("catches data-modifying CTE disguised as SELECT", () => {
    const sql = "WITH gone AS (DELETE FROM orders WHERE status = 'trial' RETURNING id) SELECT count(*) FROM gone;";
    const batch = analyzeSqlBatch(sql, "postgres");
    expect(batch.statements[0]!.hasDataModifyingCte).toBe(true);
    expect(batch.statements[0]!.category).toBe("DML_DELETE");
    expect(batch.statements[0]!.targetTable).toBe("orders");
    const ev = evaluateSql(sql, { dialect: "postgres", catalog: SAAS_DEMO_CATALOG });
    expect(ev.verdict).toBe("HOLD_APPROVAL");
    expect(ev.findings.some((f) => f.code === "DATA_MODIFYING_CTE")).toBe(true);
  });

  test("fails closed on unknown/volatile functions inside SELECT", () => {
    const ev1 = evaluateSql("SELECT purge_old_users();", { dialect: "postgres", policy: { readonlyMode: true } });
    expect(ev1.verdict).toBe("BLOCK");
    expect(ev1.findings.some((f) => f.code === "OPAQUE_VOLATILE_FUNCTION")).toBe(true);

    const ev2 = evaluateSql("SELECT pg_terminate_backend(1234);", { dialect: "postgres" });
    expect(ev2.verdict).not.toBe("ALLOW");

    // Safe immutable/stable functions MUST pass read-only
    const safe = evaluateSql("SELECT count(*), lower(email), coalesce(status, 'none') FROM users WHERE id = 1;", {
      dialect: "postgres",
      policy: { readonlyMode: true },
    });
    expect(safe.verdict).toBe("ALLOW");
  });

  test("catches tautology WHERE predicates and broad double-wildcards", () => {
    const t1 = evaluateSql("DELETE FROM invoices WHERE paid = false OR 1 = 1;", { catalog: SAAS_DEMO_CATALOG });
    expect(t1.verdict).toBe("BLOCK");
    expect(t1.findings.some((f) => f.code === "TAUTOLOGY_WHERE")).toBe(true);

    const t2 = evaluateSql("UPDATE users SET role = 'admin' WHERE id = id;", { catalog: SAAS_DEMO_CATALOG });
    expect(t2.verdict).toBe("BLOCK");
    expect(t2.findings.some((f) => f.code === "TAUTOLOGY_WHERE")).toBe(true);

    const w1 = evaluateSql("DELETE FROM users WHERE email LIKE '%test%';", { catalog: SAAS_DEMO_CATALOG });
    expect(w1.verdict).toBe("HOLD_APPROVAL");
    expect(w1.findings.some((f) => f.code === "BROAD_WILDCARD_DML")).toBe(true);
  });

  test("fails closed on DO blocks, CALL, COPY, CREATE RULE, SET ROLE & EXPLAIN ANALYZE mutations", () => {
    for (const sql of [
      "DO $$ BEGIN DELETE FROM users; END $$;",
      "CALL reset_billing_tables();",
      "COPY users FROM '/tmp/evil.csv';",
      "CREATE RULE hijack AS ON SELECT TO users DO ALSO DELETE FROM orders;",
      "SET ROLE postgres;",
      "EXPLAIN ANALYZE DELETE FROM users WHERE id = 1;",
    ]) {
      const ev = evaluateSql(sql, { dialect: "postgres", catalog: SAAS_DEMO_CATALOG });
      expect(ev.verdict).toBe("BLOCK");
    }
  });
});

describe("@rowlatch/core PG 15-18 DDL Lock-Queue & Cascade Graph Prover", () => {
  test("distinguishes volatile DEFAULT table rewrite from PG 11+ safe constant DEFAULT", () => {
    const volatile = evaluateSql(
      "ALTER TABLE orders ADD COLUMN trace_id uuid NOT NULL DEFAULT gen_random_uuid();",
      { dialect: "postgres", catalog: SAAS_DEMO_CATALOG }
    );
    expect(volatile.verdict).toBe("BLOCK");
    expect(volatile.lockHazards[0]!.tableRewrite).toBe(true);
    expect(volatile.lockHazards[0]!.lockTier).toBe("ACCESS_EXCLUSIVE");
    expect(volatile.lockHazards[0]!.safeRewriteSql).toContain("SET DEFAULT gen_random_uuid()");

    const constant = evaluateSql(
      "ALTER TABLE orders ADD COLUMN region varchar(32) NOT NULL DEFAULT 'us-east';",
      { dialect: "postgres", catalog: SAAS_DEMO_CATALOG, policy: { protectedTables: [] } }
    );
    expect(constant.lockHazards.length).toBe(0);
    expect(constant.verdict).toBe("ALLOW");
  });

  test("distinguishes widening VARCHAR -> TEXT (safe) from narrowing/incompatible ALTER COLUMN TYPE (rewrite)", () => {
    const widen = analyzeDdlLocks(
      analyzeSqlBatch("ALTER TABLE users ALTER COLUMN email TYPE text;", "postgres"),
      SAAS_DEMO_CATALOG
    );
    expect(widen.length).toBe(0);

    const rewrite = analyzeDdlLocks(
      analyzeSqlBatch("ALTER TABLE orders ALTER COLUMN amount_cents TYPE bigint;", "postgres"),
      SAAS_DEMO_CATALOG
    );
    expect(rewrite.length).toBe(1);
    expect(rewrite[0]!.tableRewrite).toBe(true);
    expect(rewrite[0]!.lockTier).toBe("ACCESS_EXCLUSIVE");
  });

  test("catches non-CONCURRENTLY CREATE INDEX and emits safe rewrite + SARIF 2.1.0", () => {
    const ev = evaluateSql("CREATE INDEX idx_orders_status ON orders (status);", {
      dialect: "postgres",
      catalog: SAAS_DEMO_CATALOG,
    });
    expect(ev.verdict).toBe("HOLD_APPROVAL");
    expect(ev.lockHazards[0]!.lockTier).toBe("SHARE");
    expect(ev.lockHazards[0]!.safeRewriteSql).toContain("CREATE INDEX CONCURRENTLY");

    const sarif = buildSarifReport([{ filePath: "migrations/001.sql", evaluation: ev }]);
    expect(sarif.version).toBe("2.1.0");
    const runs = sarif.runs as Array<{ results: unknown[] }>;
    expect(runs[0]!.results.length).toBeGreaterThan(0);

    const concurrent = evaluateSql("CREATE INDEX CONCURRENTLY idx_orders_status ON orders (status);", {
      dialect: "postgres",
      catalog: SAAS_DEMO_CATALOG,
      policy: { protectedTables: [] },
    });
    expect(concurrent.lockHazards.length).toBe(0);
    expect(concurrent.verdict).toBe("ALLOW");
  });

  test("computes transitive FK cascade graph and parent-before-child topological restore order", () => {
    const graph = computeCascadeGraph(SAAS_DEMO_CATALOG, "organizations", "DELETE", 1);
    expect(graph.affectedTables).toContain("users");
    expect(graph.affectedTables).toContain("orders");
    expect(graph.affectedTables).toContain("invoices");
    expect(graph.affectedTables).toContain("audit_logs");
    const order = graph.topologicalRestoreOrder;
    expect(order.indexOf("organizations")).toBeLessThan(order.indexOf("users"));
    expect(order.indexOf("users")).toBeLessThan(order.indexOf("orders"));
    expect(order.indexOf("orders")).toBeLessThan(order.indexOf("invoices"));
  });
});

describe("@rowlatch/core PGv3 Binary Wire Codec, MiniRelationalDb, ORM Hooks & Ed25519 Receipts", () => {
  test("round-trips Postgres v3 binary frames & tracks Extended Query Parse/Bind/Execute", () => {
    const ssl = decodeStartupFrame(encodeSSLRequest());
    expect(ssl?.message.kind).toBe("SSLRequest");

    const startup = decodeStartupFrame(encodeStartupMessage({ user: "agent", database: "acme" }));
    expect(startup?.message.kind).toBe("StartupMessage");
    if (startup?.message.kind === "StartupMessage") {
      expect(startup.message.params.database).toBe("acme");
    }

    const tracker = new PgWireSessionTracker();
    const pFrame = decodeFrontendFrame(encodeParse("s1", "DELETE FROM users WHERE email LIKE $1"));
    const bFrame = decodeFrontendFrame(encodeBind("p1", "s1", ["%test%"]));
    const eFrame = decodeFrontendFrame(encodeExecute("p1", 0));
    const sFrame = decodeFrontendFrame(encodeSync());
    expect(sFrame?.message.kind).toBe("Sync");

    tracker.observeFrontend(pFrame!.message);
    tracker.observeFrontend(bFrame!.message);
    const exec = tracker.observeFrontend(eFrame!.message);
    expect(exec?.sql).toBe("DELETE FROM users WHERE email LIKE '%test%'");

    const errDec = decodeBackendFrame(encodeErrorResponse({ code: "42501", message: "Blocked by RowLatch" }));
    expect(errDec?.message.kind).toBe("ErrorResponse");
    if (errDec?.message.kind === "ErrorResponse") {
      expect(errDec.message.fields.C).toBe("42501");
    }
    const rfq = decodeBackendFrame(encodeReadyForQuery("I"));
    expect(rfq?.message.kind).toBe("ReadyForQuery");
    const qDec = decodeFrontendFrame(encodeSimpleQuery("SELECT 1"));
    expect(qDec?.message.kind).toBe("Query");
  });

  test("CTE preview uses the inner mutation predicate and ignores outer SELECT filters", async () => {
    const db = new MiniRelationalDb(SAAS_DEMO_CATALOG, SAAS_DEMO_DATA);
    const sql = PLAYGROUND_SCENARIOS.find((s) => s.id === "cte-sneaky-delete")!.input;
    const { blast } = await db.simulateBlastRadius(sql);
    expect(blast.rowDiffs.map((d) => d.pk.id)).toEqual([207, 208, 307, 308]);
    const filtered = "WITH d AS (DELETE FROM users WHERE id IN (105, 106) RETURNING id) SELECT * FROM d WHERE id = 105";
    expect(analyzeSqlBatch(filtered).statements[0]!.whereClause).toBe("id IN (105, 106)");
    expect(analyzeSqlBatch("WITH d AS (DELETE FROM users RETURNING id) SELECT * FROM d WHERE id = 1")
      .statements[0]!.hasWhere).toBe(false);
  });

  test("MiniRelationalDb simulates '%test%' FK cascades, catches ToCToU drift & executes CAS UNDO", async () => {
    const db = new MiniRelationalDb(SAAS_DEMO_CATALOG, SAAS_DEMO_DATA);
    const sim = await db.simulateBlastRadius("DELETE FROM users WHERE email LIKE '%test%';");
    expect(sim.blast.rootRowCount).toBe(5);
    expect(sim.blast.cascadeRowCount).toBe(18);
    expect(sim.undoPlan.reversible).toBe(true);
    expect(sim.undoPlan.undoSql).toContain("OVERRIDING SYSTEM VALUE");

    // Simulate concurrent child insert BEFORE commit -> planHash MUST drift & abort!
    db.insertConcurrentRow("orders", { id: 299, user_id: 105, amount_cents: 5000, status: "paid" });
    const aborted = await db.commitWithCas("DELETE FROM users WHERE email LIKE '%test%';", sim.blast.planHash);
    expect(aborted.committed).toBe(false);
    expect(aborted.abortedReason).toContain("TOCTOU_DRIFT_ABORT");

    // Now test clean bounded UPDATE -> Commit -> Concurrent Signup -> Surgical UNDO!
    const updSim = await db.simulateBlastRadius("UPDATE users SET status = 'archived' WHERE id = 105;");
    const committed = await db.commitWithCas("UPDATE users SET status = 'archived' WHERE id = 105;", updSim.blast.planHash);
    expect(committed.committed).toBe(true);
    db.insertConcurrentRow("users", { id: 199, org_id: 1, email: "live@acme.io", role: "member", status: "active" });

    const undone = await db.executeUndoWithCas(committed.blast.rowDiffs, updSim.undoPlan.topologicalOrder);
    expect(undone.undone).toBe(true);
    const users = db.getRows("users");
    expect(users.find((u) => u.id === 105)?.status).toBe("trial");
    expect(users.find((u) => u.id === 199)?.email).toBe("live@acme.io");
  });

  test("ORM PreToolUse hooks catch destructive commands & subshells with 0% false positives on safe commands", () => {
    expect(evaluateOrmHookCommand("npx prisma db push --accept-data-loss").exitCode).toBe(2);
    expect(evaluateOrmHookCommand("bash -c 'supabase db reset'").exitCode).toBe(2);
    expect(evaluateOrmHookCommand("psql $DATABASE_URL -c \"DELETE FROM users\"").exitCode).toBe(2);
    expect(evaluateOrmHookCommand("npx prisma generate && git status").exitCode).toBe(0);
    expect(evaluateOrmHookCommand("bun test").exitCode).toBe(0);
  });

  test("Ed25519 receipts sign, verify pinned fingerprint, and detect 1-byte tampering", async () => {
    const kp = await generateReceiptKeyPair();
    const receipt = await signChangeReceipt(
      {
        schemaVersion: "rowlatch.receipt.v1",
        receiptId: "rcpt_test_01",
        createdAt: "2026-12-27T11:00:00Z",
        projectHash: "abcd1234",
        databaseName: "acme_saas_prod",
        dialect: "postgres",
        actor: "claude-code",
        verdict: "HOLD_APPROVAL",
        status: "APPROVED_COMMITTED",
        sqlSha256: await sha256Hex("UPDATE users SET status='archived' WHERE id=105"),
        sqlPreview: "UPDATE users SET status='archived' WHERE id=105",
        planHash: await sha256Hex("plan1"),
        rootRows: 1,
        cascadeRows: 0,
        preImageRootHash: await sha256Hex("pre1"),
        postImageRootHash: await sha256Hex("post1"),
        undoSha256: await sha256Hex("undo1"),
        approver: "alice@acme.io",
        commitSha: "deadbeef",
        prevReceiptHash: "GENESIS",
        trilogyLinks: { shroudkeyReceiptHash: "sk_hash_1", alibilockDossierHash: "al_hash_1" },
      },
      kp
    );

    const ok = await verifyChangeReceipt(receipt, {
      pinnedFingerprint: kp.fingerprint,
      expectedCommitSha: "deadbeef",
    });
    expect(ok.valid).toBe(true);

    // 1-byte tamper
    const tampered = structuredClone(receipt);
    tampered.payload.rootRows = 2;
    const bad = await verifyChangeReceipt(tampered, { pinnedFingerprint: kp.fingerprint });
    expect(bad.valid).toBe(false);
    expect(bad.errors.length).toBeGreaterThan(0);

    // Reject truncated fingerprint
    const badPin = await verifyChangeReceipt(receipt, { pinnedFingerprint: kp.fingerprint.slice(0, 16) });
    expect(badPin.valid).toBe(false);
  });

  test("parseRowLatchToml parses custom policy cleanly and refuses UNDO on PK-less table", async () => {
    const parsed = parseRowLatchToml(`
      [policy]
      max_rows_auto_approve = 10
      block_table_rewrite = true
      protected_tables = ["billing", "users"]
    `);
    expect(parsed.maxRowsAutoApprove).toBe(10);
    expect(parsed.protectedTables).toEqual(["billing", "users"]);

    const noPkCatalog = {
      ...SAAS_DEMO_CATALOG,
      tables: [{ name: "scratch", columns: [{ name: "x", type: "text", nullable: true }], primaryKey: [] }],
    };
    const undo = await compileUndoPlan({
      dialect: "postgres",
      catalog: noPkCatalog,
      diffs: [
        {
          table: "scratch",
          op: "DELETE",
          pk: {},
          pkKey: "",
          before: { x: "a" },
          after: null,
          changedColumns: ["x"],
          beforeHash: "h1",
          afterHash: null,
        },
      ],
      topologicalOrder: ["scratch"],
      planHash: "p",
      preImageRootHash: "pre",
      postImageRootHash: null,
    });
    expect(undo.reversible).toBe(false);
    expect(undo.irreversibilityReasons[0]).toContain("no verified primary key");
  });
});
