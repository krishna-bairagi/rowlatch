/**
 * RowLatch v0.7.0 / hardened v0.8.0 — Deterministic Row-Level Security (RLS) & Multi-Tenant Predicate Isolation Prover.
 *
 * Hardened against ALL Claude Opus audit findings (P0-13, P0-14 & P1s):
 *   - Uses real SQL lexer (`lexSqlStatements`) so `'--'` / `'/*'` literals never smuggle statements
 *   - Checks `codeWithoutLiterals` so `'SET search_path = x'` inside `$$ ... $$` never satisfies `SECURITY DEFINER`
 *   - Blocks `ALTER ROLE ... BYPASSRLS`, `OWNER TO`, `SET row_security = off`, `ALTER FUNCTION ... RESET search_path`,
 *     `ALTER POLICY ... USING (true)` and nested-paren `USING ((true))` / `USING (1 = 1)`
 *   - Scans EVERY DML/read/CTE/COPY/TABLE/EXPLAIN statement for quoted/schema-qualified/ONLY/comma-joined tenant tables
 *   - Requires tenant predicate strictly inside `WHERE` (never fooled by `SELECT tenant_id ... WHERE 1=1` or `OR`)!
 */

import { lexSqlStatements } from "./sql-lexer.ts";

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

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function unwrapParens(expr: string): string {
  let cur = expr.trim();
  while (cur.startsWith("(") && cur.endsWith(")")) {
    let depth = 0;
    let wrapsAll = true;
    for (let i = 0; i < cur.length; i++) {
      if (cur[i] === "(") depth++;
      else if (cur[i] === ")") depth--;
      if (depth === 0 && i < cur.length - 1) {
        wrapsAll = false;
        break;
      }
    }
    if (!wrapsAll) break;
    cur = cur.slice(1, -1).trim();
  }
  return cur;
}

function isTriviallyTruePredicate(rawExpr: string): boolean {
  const inner = unwrapParens(rawExpr).replace(/\s+/g, " ").trim().toLowerCase();
  return inner === "true" || inner === "'t'" || inner === "1 = 1" || inner === "1=1";
}

function extractParenthesizedClause(stmt: string, keywordRe: RegExp): string | null {
  const m = keywordRe.exec(stmt);
  if (!m) return null;
  const openIdx = stmt.indexOf("(", m.index + m[0].length - 1);
  if (openIdx === -1) return null;
  let depth = 0;
  for (let i = openIdx; i < stmt.length; i++) {
    if (stmt[i] === "(") depth++;
    else if (stmt[i] === ")") {
      depth--;
      if (depth === 0) return stmt.slice(openIdx, i + 1);
    }
  }
  return null;
}

function extractReferencedTables(stmt: string): string[] {
  const tables = new Set<string>();
  const addIdent = (raw: string) => {
    const cleaned = raw.trim().replace(/^"(.*)"$/, "$1").toLowerCase();
    if (cleaned && cleaned !== "only") tables.add(cleaned);
  };

  // Direct table references after FROM / UPDATE / INTO / JOIN / TABLE / COPY
  const directRe =
    /\b(?:FROM|UPDATE|INTO|JOIN|TABLE|COPY)\s+(?:ONLY\s+)?(?:(?:"[^"]+"|[a-z_][a-z0-9_$]*)\s*\.\s*)?("[^"]+"|[a-z_][a-z0-9_$]*)/gi;
  for (const m of stmt.matchAll(directRe)) {
    addIdent(m[1]!);
  }

  // Comma-separated tables in FROM clause: `FROM a alias1, "public"."users" u`
  const fromBlocks = stmt.matchAll(/\bFROM\s+([^;]+?)(?=\b(?:WHERE|GROUP|ORDER|LIMIT|HAVING|UNION|EXCEPT|INTERSECT|RETURNING|SET)\b|$)/gi);
  for (const fb of fromBlocks) {
    const parts = fb[1]!.split(",");
    for (const part of parts) {
      const m = part.trim().match(/^(?:ONLY\s+)?(?:(?:"[^"]+"|[a-z_][a-z0-9_$]*)\s*\.\s*)?("[^"]+"|[a-z_][a-z0-9_$]*)/i);
      if (m) addIdent(m[1]!);
    }
  }
  return Array.from(tables);
}

function hasScopedTenantWhere(stmt: string, tenantCols: string[]): boolean {
  const whereMatch = stmt.match(/\bWHERE\b([\s\S]+?)(?=\b(?:GROUP\s+BY|ORDER\s+BY|LIMIT|OFFSET|HAVING|RETURNING|UNION|EXCEPT|INTERSECT)\b|$)/i);
  if (!whereMatch) return false;
  const whereBody = whereMatch[1]!;
  // Reject top-level OR tautologies like `WHERE tenant_id = $1 OR 1=1`
  if (/\bOR\b/i.test(whereBody)) return false;
  return tenantCols.some((col) => {
    const re = new RegExp(`(?:\\b[a-z_][a-z0-9_$]*\\.)?\\b${escapeRegex(col)}\\b\\s*=\\s*(?:\\$\\d+|:[a-z_][a-z0-9_]*|\\?|'_'|current_setting\\s*\\(|[a-z_][a-z0-9_$.]*)`, "i");
    return re.test(whereBody);
  });
}

/**
 * Deterministically audits SQL queries & DDL migrations for RLS & multi-tenant isolation bugs.
 */
export function auditTenantIsolation(sql: string, opts: TenantIsolationOptions = {}): TenantIsolationReport {
  const tenantTables = new Set((opts.tenantTables ?? DEFAULT_TENANT_TABLES).map((t) => t.toLowerCase()));
  const tenantCols = (opts.tenantColumns ?? DEFAULT_TENANT_COLUMNS).map((c) => c.toLowerCase());
  const statements = lexSqlStatements(sql);
  const findings: TenantIsolationFinding[] = [];

  for (const stmtObj of statements) {
    const stmt = stmtObj.codeWithoutLiterals.replace(/\s+/g, " ").trim();
    const snippet = stmtObj.code.replace(/\s+/g, " ").trim().slice(0, 120);

    // 1. Disabling RLS, dropping policies, BYPASSRLS, row_security=off, or changing tenant table OWNER
    if (
      /\bALTER\s+TABLE\b[\s\S]*\b(?:DISABLE|NO\s+FORCE)\s+ROW\s+LEVEL\s+SECURITY\b/i.test(stmt) ||
      /^DROP\s+POLICY\b/i.test(stmt) ||
      /\bBYPASSRLS\b/i.test(stmt) ||
      /\bSET\s+(?:LOCAL\s+|SESSION\s+)?row_security\s*(?:=|TO\b)\s*off\b/i.test(stmt) ||
      (/\bALTER\s+TABLE\b[\s\S]*\bOWNER\s+TO\b/i.test(stmt) &&
        extractReferencedTables(stmt).some((t) => tenantTables.has(t)))
    ) {
      findings.push({
        code: "RLS_DISABLED_OR_DROPPED",
        severity: "block",
        statementSnippet: snippet,
        remediation: "Keep ROW LEVEL SECURITY enabled and forced, never grant BYPASSRLS / disable row_security, and do not reassign tenant table owners.",
      });
    }

    // 2. SECURITY DEFINER function missing header-level SET search_path (checked on codeWithoutLiterals!) or RESET search_path
    if (
      (/\bSECURITY\s+DEFINER\b/i.test(stmt) && !/\bSET\s+search_path\s*(?:=|TO\b)/i.test(stmt)) ||
      /^ALTER\s+(?:FUNCTION|PROCEDURE)\b[\s\S]*\bRESET\s+(?:search_path|ALL)\b/i.test(stmt)
    ) {
      findings.push({
        code: "RLS_SECURITY_DEFINER_UNSAFE_PATH",
        severity: "block",
        statementSnippet: snippet,
        remediation: "Pin `SET search_path = pg_catalog, public, pg_temp` in the SECURITY DEFINER function header and never RESET search_path.",
      });
    }

    // 3. Over-permissive CREATE / ALTER POLICY ... USING ((true)) / WITH CHECK ((true))
    if (/^(?:CREATE|ALTER)\s+POLICY\b/i.test(stmt)) {
      const usingClause = extractParenthesizedClause(stmt, /\bUSING\s*\(/i);
      const checkClause = extractParenthesizedClause(stmt, /\bWITH\s+CHECK\s*\(/i);
      if ((usingClause && isTriviallyTruePredicate(usingClause)) || (checkClause && isTriviallyTruePredicate(checkClause))) {
        findings.push({
          code: "RLS_PERMISSIVE_TRUE_POLICY",
          severity: "block",
          statementSnippet: snippet,
          remediation: "Scope RLS policy predicates to the authenticated tenant claim (e.g. `USING (tenant_id = current_setting('app.tenant_id')::uuid)`).",
        });
      }
      continue;
    }

    // 4. Data-access statements touching tenant tables (SELECT, UPDATE, DELETE, WITH CTEs, TABLE, COPY, EXPLAIN ANALYZE, MERGE, INSERT..SELECT)
    if (
      /^(?:SELECT|UPDATE|DELETE|WITH|TABLE|COPY|MERGE|EXPLAIN|INSERT)\b/i.test(stmt) &&
      !/^ALTER\s+TABLE\b/i.test(stmt)
    ) {
      const touchedTenantTables = extractReferencedTables(stmt).filter((t) => tenantTables.has(t));
      if (touchedTenantTables.length > 0 && !hasScopedTenantWhere(stmt, tenantCols)) {
        findings.push({
          code: "TENANT_PREDICATE_MISSING",
          severity: "block",
          statementSnippet: snippet,
          remediation: `Scope access to multi-tenant table '${touchedTenantTables[0]}' with an explicit WHERE conjunct on (${tenantCols.slice(0, 3).join(" / ")}) without OR bypass.`,
        });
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

/**
 * Formats a RowLatch RLS & Multi-Tenant Isolation Audit Report into OASIS SARIF 2.1.0
 * for native GitHub PR Code Scanning annotations.
 */
export function buildRlsAuditSarif(
  report: TenantIsolationReport,
  artifactUri = "query.sql",
  version = "0.9.0"
): Record<string, unknown> {
  const ruleMap = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    const id = `ROWLATCH.${f.code}`;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        shortDescription: { text: `RowLatch RLS & tenant isolation rule: ${f.code}` },
        help: { text: f.remediation },
        defaultConfiguration: { level: f.severity === "block" ? "error" : "warning" },
      });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "RowLatch",
            version,
            informationUri: "https://github.com/krishna-bairagi/rowlatch",
            rules: Array.from(ruleMap.values()),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: `ROWLATCH.${f.code}`,
          level: f.severity === "block" ? "error" : "warning",
          message: { text: `${f.remediation} [SQL: ${f.statementSnippet}]` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: artifactUri },
                region: { startLine: 1 },
              },
            },
          ],
          properties: { code: f.code, statementSnippet: f.statementSnippet },
        })),
      },
    ],
  };
}
