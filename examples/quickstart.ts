/**
 * RowLatch v1.4.0 — Runnable 30-Second SDK Quickstart (`bun run examples/quickstart.ts`).
 *
 * Demonstrates:
 *  1. Guarding SQL queries in-process via `createRowLatchQueryGuard` (SQL blast-radius + RLS + Expand-Contract)
 *  2. Auditing application code for SQL injection via `auditSqlSourceCode`.
 */

import {
  auditSqlSourceCode,
  createRowLatchQueryGuard,
  RowLatchBlockedError,
} from "../packages/core/src/index.ts";

const guard = createRowLatchQueryGuard({
  dialect: "postgres",
  blockOnHold: true,
  enforceTenantIsolation: true,
});

const safe = await guard.guard("SELECT id, email FROM users WHERE tenant_id = 'org_1' AND id = 7;", async (sql) => ({
  executed: sql,
}));
console.log("Safe tenant-scoped query executed:", safe.executed);

try {
  await guard.guard("DELETE FROM users;", async () => ({ executed: "never" }));
} catch (err) {
  if (err instanceof RowLatchBlockedError) {
    console.log("Blocked unbounded DELETE before DB wire:", err.evaluation.verdict);
  }
}

const sqli = auditSqlSourceCode([{ filename: "repo.ts", content: "db.query(`SELECT * FROM users WHERE id = ${id}`);" }]);
console.log("Static SQLi caught:", !sqli.passed, sqli.findings[0]?.code);
