/**
 * RowLatch v0.6.0 — Deterministic Zero-Downtime Expand-Contract Migration Verifier.
 *
 * Audits ordered SQL migration files (e.g. Prisma/Drizzle/Flyway/Goose/Sqitch) for
 * blue-green & rolling-deploy hazards that pass single-statement syntax checks:
 *   1. MIG_MISSING_LOCK_TIMEOUT      — ALTER TABLE without preceding SET lock_timeout
 *   2. MIG_BREAKING_DROP_OR_RENAME   — DROP/RENAME COLUMN or TABLE without expand-contract waiver
 *   3. MIG_UNVALIDATED_CONSTRAINT    — ADD CONSTRAINT FOREIGN KEY / CHECK without NOT VALID
 *   4. MIG_NOT_NULL_WITHOUT_DEFAULT  — ALTER TABLE ADD COLUMN ... NOT NULL without DEFAULT
 *   5. MIG_NON_CONCURRENT_INDEX      — CREATE [UNIQUE] INDEX without CONCURRENTLY
 *
 * 100% deterministic, zero-LLM-judge, runs identically in Bun, Node, and Browser.
 */

export type MigrationRuleCode =
  | "MIG_MISSING_LOCK_TIMEOUT"
  | "MIG_BREAKING_DROP_OR_RENAME"
  | "MIG_UNVALIDATED_CONSTRAINT"
  | "MIG_NOT_NULL_WITHOUT_DEFAULT"
  | "MIG_NON_CONCURRENT_INDEX";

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

const WAIVER_RE = /--\s*rowlatch-expand-contract:\s*\S+/i;
const LOCK_TIMEOUT_RE = /\bSET\s+(?:LOCAL\s+)?lock_timeout\s*(?:=|TO)\s*['"]?\d+/i;

function stripSqlCommentsKeepWaiver(sql: string): { clean: string; hasWaiver: boolean } {
  const hasWaiver = WAIVER_RE.test(sql);
  const clean = sql
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/--[^\n]*/g, " ");
  return { clean, hasWaiver };
}

function splitStatements(sql: string): string[] {
  return sql
    .split(";")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

/**
 * Deterministically audits an ordered sequence of SQL migration files for
 * zero-downtime Expand-Contract compliance.
 */
export function auditMigrationSequence(files: MigrationFileInput[]): MigrationAuditReport {
  const findings: MigrationFinding[] = [];

  for (const file of files) {
    const { clean, hasWaiver } = stripSqlCommentsKeepWaiver(file.sql);
    const statements = splitStatements(clean);
    let lockTimeoutSet = false;

    for (const stmt of statements) {
      const normalized = stmt.replace(/\s+/g, " ").trim();
      const snippet = normalized.slice(0, 120);

      if (LOCK_TIMEOUT_RE.test(normalized)) {
        lockTimeoutSet = true;
        continue;
      }

      // CREATE INDEX without CONCURRENTLY (on existing table)
      if (/^CREATE\s+(?:UNIQUE\s+)?INDEX\b/i.test(normalized) && !/\bCONCURRENTLY\b/i.test(normalized)) {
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
            remediation: "Precede ALTER TABLE with `SET lock_timeout = '3s';` so lock-queue stalls fail fast instead of wedging traffic.",
          });
        }

        // Breaking DROP COLUMN / RENAME COLUMN / RENAME TO without expand-contract waiver
        if (
          /\b(?:DROP\s+COLUMN|RENAME\s+COLUMN|RENAME\s+TO)\b/i.test(normalized) &&
          !hasWaiver
        ) {
          findings.push({
            filename: file.filename,
            code: "MIG_BREAKING_DROP_OR_RENAME",
            severity: "block",
            statementSnippet: snippet,
            remediation:
              "Use Expand-Contract: stop reading/writing the column in an earlier release first, then annotate with `-- rowlatch-expand-contract: deprecated-in-vX`.",
          });
        }

        // ADD COLUMN ... NOT NULL without DEFAULT
        if (/\bADD\s+(?:COLUMN\s+)?\S+[\s\S]*\bNOT\s+NULL\b/i.test(normalized) && !/\bDEFAULT\b/i.test(normalized)) {
          findings.push({
            filename: file.filename,
            code: "MIG_NOT_NULL_WITHOUT_DEFAULT",
            severity: "block",
            statementSnippet: snippet,
            remediation: "Add the column nullable or with a constant DEFAULT, backfill, then add a CHECK (col IS NOT NULL) NOT VALID + VALIDATE CONSTRAINT.",
          });
        }

        // ADD CONSTRAINT FOREIGN KEY / CHECK without NOT VALID
        if (
          /\bADD\s+CONSTRAINT\b[\s\S]*\b(?:FOREIGN\s+KEY|CHECK)\b/i.test(normalized) &&
          !/\bNOT\s+VALID\b/i.test(normalized)
        ) {
          findings.push({
            filename: file.filename,
            code: "MIG_UNVALIDATED_CONSTRAINT",
            severity: "block",
            statementSnippet: snippet,
            remediation: "Append `NOT VALID` to avoid full-table lock scans, then run `ALTER TABLE ... VALIDATE CONSTRAINT ...` in a follow-up step.",
          });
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
