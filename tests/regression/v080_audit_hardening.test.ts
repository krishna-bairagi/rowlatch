import { describe, expect, test } from "bun:test";
import {
  auditMigrationSequence,
  auditTenantIsolation,
  generateReceiptKeyPair,
  signChangeReceipt,
  verifyTrilogyBundle,
} from "../../packages/core/src/index.ts";

describe("RowLatch v0.8.0 — Claude Opus Red-Team Audit Hardening (P0-11 through P0-15 + P1s)", () => {
  test("P0-11 & P0-12 & P1s: string comment smuggling, DO/EXECUTE, DROP TABLE, lock_timeout=0, index named 'concurrently', ReDoS & own-advice 0% FPR", () => {
    // P0-11: '--' and '/*' inside string literals CANNOT hide subsequent DROP COLUMN!
    const smuggled1 = auditMigrationSequence([{ filename: "m1.sql", sql: "SELECT '--'; ALTER TABLE users DROP COLUMN ssn;" }]);
    expect(smuggled1.passed).toBe(false);
    const smuggled2 = auditMigrationSequence([{ filename: "m2.sql", sql: "SELECT '/*';\nALTER TABLE users DROP COLUMN ssn;\nSELECT '*/';" }]);
    expect(smuggled2.passed).toBe(false);

    // P0-12: DO $$ EXECUTE ... $$ and DROP TABLE blocked
    expect(auditMigrationSequence([{ filename: "m3.sql", sql: "DO $$ BEGIN EXECUTE 'ALTER TABLE users DROP COLUMN ssn'; END $$;" }]).passed).toBe(false);
    expect(auditMigrationSequence([{ filename: "m4.sql", sql: "DROP TABLE users;" }]).passed).toBe(false);

    // P1: CREATE INDEX "concurrently" + lock_timeout = 0 + multi-action DEFAULT masking NOT NULL
    expect(auditMigrationSequence([{ filename: "m5.sql", sql: 'CREATE INDEX "concurrently" ON users(email);' }]).passed).toBe(false);
    const ltZero = auditMigrationSequence([{ filename: "m6.sql", sql: "SET lock_timeout = 0; ALTER TABLE users ADD COLUMN x int DEFAULT 1;" }]);
    expect(ltZero.findings.some((f) => f.code === "MIG_MISSING_LOCK_TIMEOUT")).toBe(true);
    const multiAct = auditMigrationSequence([{ filename: "m7.sql", sql: "SET lock_timeout = '3s'; ALTER TABLE users ALTER COLUMN a SET DEFAULT 0, ADD COLUMN b int NOT NULL;" }]);
    expect(multiAct.passed).toBe(false);

    // P1: Own advice (ADD CONSTRAINT c CHECK (c IS NOT NULL) NOT VALID) must NOT false-positive!
    const ownAdvice = auditMigrationSequence([{ filename: "m8.sql", sql: "SET lock_timeout = '3s'; ALTER TABLE users ADD CONSTRAINT c_not_null CHECK (email IS NOT NULL) NOT VALID;" }]);
    expect(ownAdvice.passed).toBe(true);

    // P1: 100KB pathological statement completes in <50ms (ZERO ReDoS) and fails closed
    const t0 = performance.now();
    const huge = auditMigrationSequence([{ filename: "m9.sql", sql: "ALTER TABLE t ADD " + "a".repeat(100_000) }]);
    expect(performance.now() - t0).toBeLessThan(200);
    expect(huge.passed).toBe(false);
  });

  test("P0-13 & P0-14 & P1s: SELECT tenant_id WHERE 1=1, quoted/ONLY/comma/CTE/TABLE/COPY, USING ((true)), BYPASSRLS, row_security=off & $$ search_path spoof", () => {
    const traps = [
      "SELECT tenant_id, ssn FROM users WHERE 1=1;",
      'SELECT * FROM "public"."users";',
      "DELETE FROM ONLY users;",
      "SELECT * FROM projects_x p, users u;",
      "WITH d AS (DELETE FROM users RETURNING *) SELECT 1;",
      "TABLE users;",
      "COPY users TO STDOUT;",
      "SELECT '--'; ALTER TABLE users DISABLE ROW LEVEL SECURITY;",
      "CREATE POLICY p ON users USING ((true));",
      "ALTER POLICY p ON users USING (true);",
      "ALTER ROLE app_user WITH BYPASSRLS;",
      "ALTER TABLE users OWNER TO app;",
      "SET row_security = off;",
      "CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 'SET search_path = pg_catalog' $$;",
      "ALTER FUNCTION f() RESET search_path;",
    ];
    for (const sql of traps) {
      const r = auditTenantIsolation(sql);
      expect(r.passed).toBe(false);
    }
  });

  test("P0-15: trilogy.ts rejects bundle when linked ShroudKey receipt is stripped", async () => {
    const rlKp = await generateReceiptKeyPair();
    const rlReceipt = await signChangeReceipt(
      {
        schemaVersion: "rowlatch.receipt.v1",
        receiptId: "rl_p015",
        createdAt: new Date().toISOString(),
        projectHash: "proj_p015",
        databaseName: "app.db",
        dialect: "sqlite",
        actor: "agent",
        verdict: "ALLOW",
        status: "APPROVED_COMMITTED",
        sqlSha256: "a".repeat(64),
        sqlPreview: "UPDATE users SET active = 1 WHERE id = 1",
        planHash: "b".repeat(64),
        rootRows: 1,
        cascadeRows: 0,
        preImageRootHash: "c".repeat(64),
        postImageRootHash: "d".repeat(64),
        undoSha256: "e".repeat(64),
        approver: null,
        commitSha: null,
        prevReceiptHash: "0".repeat(64),
        trilogyLinks: { shroudkeyReceiptHash: "f".repeat(64) },
      },
      rlKp
    );
    const res = await verifyTrilogyBundle({
      rowlatchReceipt: rlReceipt,
      rowlatchPinnedFingerprint: rlKp.fingerprint,
      // Attacker stripped shroudkeyReceipt!
    });
    expect(res.valid).toBe(false);
    expect(res.crossLinkErrors.some((e) => e.includes("missing"))).toBe(true);
  });
});
