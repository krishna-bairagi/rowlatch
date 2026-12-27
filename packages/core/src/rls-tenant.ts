/**
 * RowLatch v0.7.0 — Deterministic Row-Level Security (RLS) & Multi-Tenant Predicate Isolation Prover.
 *
 * Catches cross-tenant data leak & PostgreSQL RLS privilege-escalation hazards in AI-generated SQL:
 *   1. RLS_DISABLED_OR_DROPPED           — `DISABLE ROW LEVEL SECURITY`, `NO FORCE ROW LEVEL SECURITY`, `DROP POLICY`
 *   2. RLS_SECURITY_DEFINER_UNSAFE_PATH  — `SECURITY DEFINER` function without pinned `SET search_path`
 *   3. RLS_PERMISSIVE_TRUE_POLICY        — `CREATE POLICY ... USING (true)` / `WITH CHECK (true)` on tenant tables
 *   4. TENANT_PREDICATE_MISSING          — SELECT/UPDATE/DELETE on configured multi-tenant tables missing tenant predicate
 *
 * 100% deterministic, zero-dependency, runs identically in Bun, Node, and Browser.
 */

export type TenantIsolationRuleCode =
  | "RLS_DISABLED_OR_DROPPED"
  | "RLS_SECURITY_DEFINER_UNSAFE_PATH"
  | "RLS_PERMISSIVE_TRUE_POLICY"
  | "TENANT_PREDICATE_MISSING";

export interface TenantIsolationFinding {
  code: TenantIsolationRuleCode;
  severity: "block" | "warn";
  statementSnippet: string;
  remediation: string;
}

export interface TenantIsolationReport {
  schemaVersion: "rowlatch.rls_audit.v1";
  passed: boolean;
  statementsScanned: number;
  blockCount: number;
  findings: TenantIsolationFinding[];
}

export interface TenantIsolationOptions {
  tenantTables?: string[];
  tenantColumns?: string[];
}

const DEFAULT_TENANT_TABLES = ["users", "orders", "invoices", "projects", "documents", "api_keys", "audit_logs"];
const DEFAULT_TENANT_COLUMNS = ["tenant_id", "org_id", "organization_id", "account_id", "workspace_id"];

function stripComments(sql: string): string {
  return sql.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/--[^\n]*/g, " ");
}

/**
 * Deterministically audits SQL queries & DDL migrations for RLS & multi-tenant isolation bugs.
 */
export function auditTenantIsolation(sql: string, opts: TenantIsolationOptions = {}): TenantIsolationReport {
  const tenantTables = new Set((opts.tenantTables ?? DEFAULT_TENANT_TABLES).map((t) => t.toLowerCase()));
  const tenantCols = (opts.tenantColumns ?? DEFAULT_TENANT_COLUMNS).map((c) => c.toLowerCase());
  const clean = stripComments(sql);
  const statements = clean
    .split(";")
    .map((s) => s.replace(/\s+/g, " ").trim())
    .filter((s) => s.length > 0);

  const findings: TenantIsolationFinding[] = [];

  for (const stmt of statements) {
    const snippet = stmt.slice(0, 120);

    // 1. Disabling RLS or dropping an RLS policy
    if (
      /\bALTER\s+TABLE\b[\s\S]*\b(?:DISABLE|NO\s+FORCE)\s+ROW\s+LEVEL\s+SECURITY\b/i.test(stmt) ||
      /^DROP\s+POLICY\b/i.test(stmt)
    ) {
      findings.push({
        code: "RLS_DISABLED_OR_DROPPED",
        severity: "block",
        statementSnippet: snippet,
        remediation: "Keep ROW LEVEL SECURITY enabled and forced; replace policies atomically inside a transaction instead of dropping or disabling RLS.",
      });
    }

    // 2. SECURITY DEFINER function missing pinned SET search_path
    if (/\bSECURITY\s+DEFINER\b/i.test(stmt) && !/\bSET\s+search_path\s*(?:=|TO\b)/i.test(stmt)) {
      findings.push({
        code: "RLS_SECURITY_DEFINER_UNSAFE_PATH",
        severity: "block",
        statementSnippet: snippet,
        remediation: "Pin `SET search_path = pg_catalog, public` on every SECURITY DEFINER function to prevent search_path hijacking & RLS bypass.",
      });
    }

    // 3. Over-permissive CREATE POLICY ... USING (true) / WITH CHECK (true)
    if (
      /^CREATE\s+POLICY\b/i.test(stmt) &&
      /\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i.test(stmt)
    ) {
      findings.push({
        code: "RLS_PERMISSIVE_TRUE_POLICY",
        severity: "block",
        statementSnippet: snippet,
        remediation: "Scope RLS policy predicates to the authenticated tenant claim (e.g. `USING (tenant_id = current_setting('app.tenant_id')::uuid)`).",
      });
    }

    // 4. DML / SELECT against a multi-tenant table missing tenant_id/org_id filter
    if (/^(?:SELECT|UPDATE|DELETE)\b/i.test(stmt)) {
      const tableMatches = [...stmt.matchAll(/\b(?:FROM|UPDATE|INTO|JOIN)\s+(?:[a-z_][a-z0-9_]*\.)?"?([a-z_][a-z0-9_]*)"?/gi)];
      const touchedTenantTables = tableMatches
        .map((m) => m[1]!.toLowerCase())
        .filter((t) => tenantTables.has(t));

      if (touchedTenantTables.length > 0) {
        const hasWhereOrOn = /\b(?:WHERE|ON)\b/i.test(stmt);
        const lower = stmt.toLowerCase();
        const hasTenantCol = tenantCols.some((col) => new RegExp(`\\b${col}\\b`, "i").test(lower));
        if (!hasWhereOrOn || !hasTenantCol) {
          findings.push({
            code: "TENANT_PREDICATE_MISSING",
            severity: "block",
            statementSnippet: snippet,
            remediation: `Scope query on multi-tenant table '${touchedTenantTables[0]}' with an explicit tenant predicate (${tenantCols.slice(0, 3).join(" / ")}).`,
          });
        }
      }
    }
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  return {
    schemaVersion: "rowlatch.rls_audit.v1",
    passed: blockCount === 0,
    statementsScanned: statements.length,
    blockCount,
    findings,
  };
}
