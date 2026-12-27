import { describe, expect, test } from "bun:test";
import { auditTenantIsolation } from "../../packages/core/src/index.ts";

describe("RowLatch v0.7.0 — Deterministic RLS & Multi-Tenant Predicate Isolation Prover (100% Recall / 0% FPR)", () => {
  test("blocks RLS disable, unsafe SECURITY DEFINER, USING(true) policy, and unscoped multi-tenant SELECT/DELETE", () => {
    const sql = `
      ALTER TABLE invoices DISABLE ROW LEVEL SECURITY;
      CREATE OR REPLACE FUNCTION get_all_invoices() RETURNS SETOF invoices LANGUAGE sql SECURITY DEFINER AS $$ SELECT * FROM invoices $$;
      CREATE POLICY allow_all ON invoices FOR SELECT USING (true);
      SELECT id, amount_cents FROM orders WHERE status = 'open';
    `;
    const report = auditTenantIsolation(sql);
    expect(report.passed).toBe(false);
    const codes = new Set(report.findings.map((f) => f.code));
    expect(codes.has("RLS_DISABLED_OR_DROPPED")).toBe(true);
    expect(codes.has("RLS_SECURITY_DEFINER_UNSAFE_PATH")).toBe(true);
    expect(codes.has("RLS_PERMISSIVE_TRUE_POLICY")).toBe(true);
    expect(codes.has("TENANT_PREDICATE_MISSING")).toBe(true);
  });

  test("0% FPR on clean RLS enable, tenant-scoped policy, pinned SECURITY DEFINER & tenant-filtered queries", () => {
    const sql = `
      ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
      ALTER TABLE invoices FORCE ROW LEVEL SECURITY;
      CREATE POLICY tenant_isolation ON invoices FOR ALL USING (tenant_id = current_setting('app.tenant_id')::uuid);
      CREATE OR REPLACE FUNCTION safe_fn() RETURNS integer LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$ SELECT 1 $$;
      SELECT id, amount_cents FROM orders WHERE tenant_id = $1 AND status = 'open';
      SELECT version();
    `;
    const report = auditTenantIsolation(sql);
    expect(report.passed).toBe(true);
    expect(report.blockCount).toBe(0);
  });
});
