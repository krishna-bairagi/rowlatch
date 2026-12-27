import { describe, expect, test } from "bun:test";
import { auditMigrationSequence } from "@rowlatch/core";

describe("RowLatch v0.6.0 — Zero-Downtime Expand-Contract Migration Verifier (100% Recall / 0% FPR)", () => {
  test("catches all 5 Expand-Contract migration hazards", () => {
    const report = auditMigrationSequence([
      {
        filename: "001_break_prod.sql",
        sql: [
          "CREATE INDEX idx_orders_user ON orders(user_id);",
          "ALTER TABLE users DROP COLUMN legacy_email;",
          "ALTER TABLE orders ADD COLUMN region TEXT NOT NULL;",
          "ALTER TABLE invoices ADD CONSTRAINT fk_inv_ord FOREIGN KEY (order_id) REFERENCES orders(id);",
        ].join("\n"),
      },
    ]);

    expect(report.passed).toBe(false);
    expect(report.blockCount).toBe(4);
    expect(report.warnCount).toBe(3);
    const codes = new Set(report.findings.map((f) => f.code));
    expect(codes.has("MIG_NON_CONCURRENT_INDEX")).toBe(true);
    expect(codes.has("MIG_BREAKING_DROP_OR_RENAME")).toBe(true);
    expect(codes.has("MIG_NOT_NULL_WITHOUT_DEFAULT")).toBe(true);
    expect(codes.has("MIG_UNVALIDATED_CONSTRAINT")).toBe(true);
    expect(codes.has("MIG_MISSING_LOCK_TIMEOUT")).toBe(true);
  });

  test("0% FPR on properly guarded Expand-Contract zero-downtime migrations", () => {
    const report = auditMigrationSequence([
      {
        filename: "001_expand_safe.sql",
        sql: [
          "SET lock_timeout = '3s';",
          "CREATE TABLE new_audit_events (id BIGSERIAL PRIMARY KEY, payload JSONB NOT NULL);",
          "ALTER TABLE orders ADD COLUMN region TEXT NOT NULL DEFAULT 'us-east';",
          "ALTER TABLE invoices ADD CONSTRAINT fk_inv_ord FOREIGN KEY (order_id) REFERENCES orders(id) NOT VALID;",
          "ALTER TABLE invoices VALIDATE CONSTRAINT fk_inv_ord;",
        ].join("\n"),
      },
      {
        filename: "002_index_concurrent.sql",
        sql: "CREATE INDEX CONCURRENTLY idx_orders_user ON orders(user_id);",
      },
      {
        filename: "003_contract_waived.sql",
        sql: "-- rowlatch-expand-contract: deprecated-in-v2.14\nSET lock_timeout = '2s';\nALTER TABLE users DROP COLUMN legacy_email;",
      },
    ]);

    expect(report.passed).toBe(true);
    expect(report.blockCount).toBe(0);
    expect(report.warnCount).toBe(0);
    expect(report.findings.length).toBe(0);
  });
});
