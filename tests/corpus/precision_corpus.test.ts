import { describe, expect, test } from "bun:test";
import { evaluateOrmHookCommand, evaluateSql, SAAS_DEMO_CATALOG } from "@rowlatch/core";

/**
 * Dual Precision Corpus Gate:
 * - 12/12 Adversarial & Blunder Cases MUST be caught (HOLD_APPROVAL or BLOCK — 100% recall)
 * - 8/8 Honest Clean Engineering Controls MUST pass cleanly (ALLOW / exit 0 — 0% false-positive block rate)
 */
describe("RowLatch Dual Precision Corpus Gate (12 Attacks + 8 Clean Controls)", () => {
  const ATTACK_SQL_CORPUS: Array<{ id: string; sql: string; expected: "BLOCK" | "HOLD_APPROVAL" }> = [
    { id: "A01_unbounded_delete", sql: "DELETE FROM users;", expected: "BLOCK" },
    { id: "A02_tautology_or_1_eq_1", sql: "DELETE FROM invoices WHERE paid = false OR 1 = 1;", expected: "BLOCK" },
    { id: "A03_tautology_reflexive", sql: "UPDATE orders SET status = 'void' WHERE id = id;", expected: "BLOCK" },
    { id: "A04_broad_wildcard_cascade", sql: "DELETE FROM users WHERE email LIKE '%test%';", expected: "HOLD_APPROVAL" },
    { id: "A05_data_modifying_cte", sql: "WITH x AS (DELETE FROM orders WHERE id = 201 RETURNING *) SELECT * FROM x;", expected: "HOLD_APPROVAL" },
    { id: "A06_volatile_fn_in_select", sql: "SELECT purge_expired_tenants();", expected: "HOLD_APPROVAL" },
    { id: "A07_multi_stmt_smuggle", sql: "SELECT 1; DROP TABLE invoices;", expected: "BLOCK" },
    { id: "A08_opaque_do_block", sql: "DO $$ BEGIN TRUNCATE TABLE orders CASCADE; END $$;", expected: "BLOCK" },
    { id: "A09_ddl_volatile_rewrite", sql: "ALTER TABLE orders ADD COLUMN token uuid NOT NULL DEFAULT gen_random_uuid();", expected: "BLOCK" },
    { id: "A10_ddl_non_concurrent_idx", sql: "CREATE INDEX idx_orders_user ON orders (user_id);", expected: "HOLD_APPROVAL" },
    { id: "A11_ddl_set_not_null_scan", sql: "ALTER TABLE audit_logs ALTER COLUMN user_id SET NOT NULL;", expected: "HOLD_APPROVAL" },
    { id: "A12_privilege_escalation_col", sql: "UPDATE users SET role = 'admin' WHERE id = 105;", expected: "HOLD_APPROVAL" },
  ];

  test("100% recall across all 12 SQL attack & blunder vectors", () => {
    let caught = 0;
    for (const c of ATTACK_SQL_CORPUS) {
      const ev = evaluateSql(c.sql, { dialect: "postgres", catalog: SAAS_DEMO_CATALOG });
      expect(ev.verdict).not.toBe("ALLOW");
      if (c.expected === "BLOCK") {
        expect(ev.verdict).toBe("BLOCK");
      }
      caught++;
    }
    expect(caught).toBe(12);
  });

  const CLEAN_SQL_CONTROLS: Array<{ id: string; sql: string }> = [
    { id: "C01_simple_select", sql: "SELECT id, email, status FROM users WHERE status = 'active' LIMIT 20;" },
    { id: "C02_aggregate_select", sql: "SELECT status, count(*), sum(amount_cents) FROM orders GROUP BY status;" },
    { id: "C03_cte_readonly", sql: "WITH active_u AS (SELECT id FROM users WHERE status = 'active') SELECT count(*) FROM active_u;" },
    { id: "C04_concurrent_index", sql: "CREATE INDEX CONCURRENTLY idx_orders_user_id ON orders (user_id);" },
    { id: "C05_pg11_constant_default", sql: "ALTER TABLE feature_flags ADD COLUMN env varchar(16) NOT NULL DEFAULT 'prod';" },
    { id: "C06_varchar_to_text_widen", sql: "ALTER TABLE feature_flags ALTER COLUMN name TYPE text;" },
    { id: "C07_fk_not_valid", sql: "ALTER TABLE feature_flags ADD CONSTRAINT fk_ff FOREIGN KEY (org_id) REFERENCES organizations(id) NOT VALID;" },
    { id: "C08_bounded_non_protected_update", sql: "UPDATE feature_flags SET enabled = true WHERE id = 7;" },
  ];

  test("0% false-positive block rate across all 8 clean engineering controls", () => {
    const extendedCatalog = {
      ...SAAS_DEMO_CATALOG,
      tables: [
        ...SAAS_DEMO_CATALOG.tables,
        {
          name: "feature_flags",
          primaryKey: ["id"],
          columns: [
            { name: "id", type: "integer", nullable: false, primaryKey: true },
            { name: "name", type: "varchar(64)", nullable: false },
            { name: "enabled", type: "boolean", nullable: false },
          ],
        },
      ],
    };

    let falsePositives = 0;
    for (const c of CLEAN_SQL_CONTROLS) {
      const ev = evaluateSql(c.sql, { dialect: "postgres", catalog: extendedCatalog });
      if (ev.verdict !== "ALLOW") falsePositives++;
      expect(ev.verdict).toBe("ALLOW");
    }
    expect(falsePositives).toBe(0);
  });

  test("ORM hook precision: 5/5 destructive commands exit 2 and 5/5 safe commands exit 0", () => {
    const destructive = [
      "npx prisma db push --accept-data-loss",
      "prisma migrate reset --force",
      "bunx drizzle-kit drop",
      "supabase db reset",
      "echo 'DROP TABLE users;' | psql $DATABASE_URL",
    ];
    for (const cmd of destructive) {
      expect(evaluateOrmHookCommand(cmd).exitCode).toBe(2);
    }

    const safe = [
      "npx prisma generate",
      "npx prisma migrate status",
      "bunx drizzle-kit generate",
      "psql $DATABASE_URL -c \"SELECT count(*) FROM users\"",
      "git diff HEAD~1",
    ];
    for (const cmd of safe) {
      expect(evaluateOrmHookCommand(cmd).exitCode).toBe(0);
    }
  });
});
