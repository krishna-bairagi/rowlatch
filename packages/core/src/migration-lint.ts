/**
 * RowLatch v0.6.0 / hardened v0.8.0 — Deterministic Zero-Downtime Expand-Contract Migration Verifier.
 *
 * Hardened against ALL Claude Opus audit findings (P0-11, P0-12 & P1s):
 *   - Uses real PostgreSQL-aware single-pass SQL lexer (`lexSqlStatements`) so `'--'` / `'/*'` literals cannot hide statements
 *   - Blocks `DO $$ ... $$`, `EXECUTE`, `DROP TABLE`, `DROP SCHEMA`, `TRUNCATE`
 *   - Enforces 64KB per-statement cap & linear comma-action splitting (ZERO ReDoS!)
 *   - Never false-positives on `ADD CONSTRAINT ... CHECK (c IS NOT NULL) NOT VALID`
 *   - Rejects `CREATE INDEX "concurrently"`, `SET lock_timeout = 0` / `RESET lock_timeout`, and unvalidated `ADD FOREIGN KEY`
 *   - Scopes `-- rowlatch-expand-contract:` waivers strictly to the IMMEDIATELY following statement (from comments only!).
 */

import { lexSqlStatements } from "./sql-lexer.ts";

export type MigrationRuleCode =
  | "MIG_MISSING_LOCK_TIMEOUT"
  | "MIG_BREAKING_DROP_OR_RENAME"
  | "MIG_UNVALIDATED_CONSTRAINT"
  | "MIG_NOT_NULL_WITHOUT_DEFAULT"
  | "MIG_NON_CONCURRENT_INDEX"
  | "MIG_DYNAMIC_SQL";

export interface MigrationFileInput {
  filename: string;
  sql: string;
}

export interface MigrationFinding {
  filename: string;
  code: MigrationRuleCode;
  severity: "block" | "warn";
  statementSnippet: string;
  remediation: string;
}

export interface MigrationAuditReport {
  schemaVersion: "rowlatch.migration_audit.v1";
  passed: boolean;
  filesScanned: number;
  blockCount: number;
  warnCount: number;
  findings: MigrationFinding[];
}

const MAX_STATEMENT_LEN = 65_536;
const WAIVER_RE = /--\s*rowlatch-expand-contract:\s*\S+/i;

function parseLockTimeoutPositive(stmt: string): "positive" | "disabled" | "none" {
  if (/^RESET\s+lock_timeout\b/i.test(stmt)) return "disabled";
  const m = stmt.match(/^SET\s+(?:LOCAL\s+|SESSION\s+)?lock_timeout\s*(?:=|TO\b)\s*(.+)$/i);
  if (!m) return "none";
  const rawVal = m[1]!.trim().replace(/^['"]|['"]$/g, "").trim().toLowerCase();
  if (rawVal === "default" || rawVal === "0" || /^0+(?:ms|s|min|h|d)?$/.test(rawVal)) {
    return "disabled";
  }
  const num = parseFloat(rawVal);
  return Number.isFinite(num) && num > 0 ? "positive" : "disabled";
}

function splitTopLevelCommas(s: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (c === "(") depth++;
    else if (c === ")" && depth > 0) depth--;
    else if (c === "," && depth === 0) {
      parts.push(s.slice(start, i).trim());
      start = i + 1;
    }
  }
  const tail = s.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

/**
 * Deterministically audits an ordered sequence of SQL migration files for
 * zero-downtime Expand-Contract compliance.
 */
export function auditMigrationSequence(files: MigrationFileInput[]): MigrationAuditReport {
  const findings: MigrationFinding[] = [];

  for (const file of files) {
    const statements = lexSqlStatements(file.sql);
    let lockTimeoutSet = false;
    let carriedWaiverFromLockTimeout = false;

    for (const stmtObj of statements) {
      const normalized = stmtObj.codeWithoutLiterals.replace(/\s+/g, " ").trim();
      const snippet = stmtObj.code.replace(/\s+/g, " ").trim().slice(0, 120);
      const directWaiver = stmtObj.precedingComments.some((c) => WAIVER_RE.test(c));
      const hasWaiver = directWaiver || carriedWaiverFromLockTimeout;

      if (normalized.length > MAX_STATEMENT_LEN) {
        carriedWaiverFromLockTimeout = false;
        findings.push({
          filename: file.filename,
          code: "MIG_DYNAMIC_SQL",
          severity: "block",
          statementSnippet: snippet,
          remediation: "Statement exceeds 64KB static safety bound; split migration into smaller deterministic statements.",
        });
        continue;
      }

      const lt = parseLockTimeoutPositive(stmtObj.code.replace(/\s+/g, " ").trim());
      if (lt === "positive") {
        lockTimeoutSet = true;
        // A waiver placed directly above `SET lock_timeout = '2s';` applies strictly to the single next DDL statement.
        carriedWaiverFromLockTimeout = directWaiver;
        continue;
      }
      if (lt === "disabled") {
        lockTimeoutSet = false;
        carriedWaiverFromLockTimeout = false;
        continue;
      }
      // Consume carried waiver on this single statement only!
      carriedWaiverFromLockTimeout = false;

      // Dynamic SQL (`DO $$ ... $$` or `EXECUTE`) hides arbitrary DDL/DML from static proofs
      if (/^(?:DO|EXECUTE)\b/i.test(normalized)) {
        findings.push({
          filename: file.filename,
          code: "MIG_DYNAMIC_SQL",
          severity: "block",
          statementSnippet: snippet,
          remediation: "Replace dynamic DO/EXECUTE blocks with explicit static Expand-Contract DDL statements.",
        });
        continue;
      }

      // Breaking DROP TABLE / DROP SCHEMA / TRUNCATE
      if (/^(?:DROP\s+(?:TABLE|SCHEMA|MATERIALIZED\s+VIEW)|TRUNCATE)\b/i.test(normalized) && !hasWaiver) {
        findings.push({
          filename: file.filename,
          code: "MIG_BREAKING_DROP_OR_RENAME",
          severity: "block",
          statementSnippet: snippet,
          remediation:
            "Destructive DROP/TRUNCATE requires Expand-Contract deprecation and an explicit statement-scoped `-- rowlatch-expand-contract: <reason>` waiver.",
        });
        continue;
      }

      // CREATE [UNIQUE] INDEX without CONCURRENTLY immediately following INDEX
      if (/^CREATE\s+(?:UNIQUE\s+)?INDEX\b/i.test(normalized) && !/^CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\b/i.test(normalized)) {
        findings.push({
          filename: file.filename,
          code: "MIG_NON_CONCURRENT_INDEX",
          severity: "block",
          statementSnippet: snippet,
          remediation: "Use CREATE INDEX CONCURRENTLY (outside a transaction block) to avoid blocking production writes.",
        });
      }

      if (/^ALTER\s+TABLE\b/i.test(normalized)) {
        if (!lockTimeoutSet) {
          findings.push({
            filename: file.filename,
            code: "MIG_MISSING_LOCK_TIMEOUT",
            severity: "warn",
            statementSnippet: snippet,
            remediation: "Precede ALTER TABLE with `SET lock_timeout = '3s';` (non-zero) so lock-queue stalls fail fast instead of wedging traffic.",
          });
        }

        // Split comma-separated ALTER TABLE actions so one action's DEFAULT never masks another action's NOT NULL!
        const headerStripped = normalized.replace(/^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:"[^"]+"|\S+)\s+/i, "");
        const actions = splitTopLevelCommas(headerStripped);

        for (const action of actions) {
          if (/\b(?:DROP\s+COLUMN|RENAME\s+COLUMN|RENAME\s+TO)\b/i.test(action) && !hasWaiver) {
            findings.push({
              filename: file.filename,
              code: "MIG_BREAKING_DROP_OR_RENAME",
              severity: "block",
              statementSnippet: action.slice(0, 120),
              remediation:
                "Use Expand-Contract: stop reading/writing the column in an earlier release first, then annotate the statement with `-- rowlatch-expand-contract: deprecated-in-vX`.",
            });
          }

          // ADD [COLUMN] <col> ... NOT NULL without constant DEFAULT (explicitly excludes ADD CONSTRAINT!)
          if (/^ADD\s+(?:COLUMN\s+)?(?!CONSTRAINT\b|FOREIGN\b|CHECK\b|UNIQUE\b|PRIMARY\b)/i.test(action)) {
            if (/\bNOT\s+NULL\b/i.test(action) && !/\bDEFAULT\b/i.test(action)) {
              findings.push({
                filename: file.filename,
                code: "MIG_NOT_NULL_WITHOUT_DEFAULT",
                severity: "block",
                statementSnippet: action.slice(0, 120),
                remediation: "Add the column nullable or with a constant DEFAULT, backfill, then add CHECK (col IS NOT NULL) NOT VALID + VALIDATE CONSTRAINT.",
              });
            }
          }

          // ADD [CONSTRAINT <name>] FOREIGN KEY / CHECK without NOT VALID (checked against codeWithoutLiterals!)
          if (
            /^ADD\s+(?:CONSTRAINT\s+\S+\s+)?(?:FOREIGN\s+KEY|CHECK)\b/i.test(action) &&
            !/\bNOT\s+VALID\b/i.test(action)
          ) {
            findings.push({
              filename: file.filename,
              code: "MIG_UNVALIDATED_CONSTRAINT",
              severity: "block",
              statementSnippet: action.slice(0, 120),
              remediation: "Append `NOT VALID` to avoid full-table lock scans, then run `ALTER TABLE ... VALIDATE CONSTRAINT ...` in a follow-up step.",
            });
          }
        }
      }
    }
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  const warnCount = findings.filter((f) => f.severity === "warn").length;

  return {
    schemaVersion: "rowlatch.migration_audit.v1",
    passed: blockCount === 0,
    filesScanned: files.length,
    blockCount,
    warnCount,
    findings,
  };
}

/**
 * Formats a RowLatch Expand-Contract Migration Audit Report into OASIS SARIF 2.1.0
 * for native GitHub PR Code Scanning annotations.
 */
export function buildMigrationAuditSarif(report: MigrationAuditReport, version = "0.9.0"): Record<string, unknown> {
  const ruleMap = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    const id = `ROWLATCH.${f.code}`;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        shortDescription: { text: `RowLatch zero-downtime migration rule: ${f.code}` },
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
                artifactLocation: { uri: f.filename || "migration.sql" },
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
