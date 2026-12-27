/**
 * RowLatch v1.1.0 — Drop-In SQL Query Airlock Middleware (`createRowLatchQueryGuard`).
 *
 * Wraps any async SQL driver (`pg.Pool`, `postgres.js`, Drizzle, Prisma `$queryRawUnsafe`,
 * `bun:sqlite`) and deterministically runs `evaluateSql`, `auditTenantIsolation`, and
 * `auditMigrationSequence` BEFORE a single SQL byte hits the database wire.
 */

import { auditMigrationSequence, type MigrationAuditReport } from "./migration-lint.ts";
import { evaluateSql } from "./policy.ts";
import { auditTenantIsolation, type TenantIsolationOptions, type TenantIsolationReport } from "./rls-tenant.ts";
import type { Dialect, EvaluationResult, RowLatchPolicy, SchemaCatalog } from "./types.ts";

export class RowLatchBlockedError extends Error {
  readonly reason: string;
  readonly evaluation: EvaluationResult;
  readonly rlsReport?: TenantIsolationReport;
  readonly migrationReport?: MigrationAuditReport;

  constructor(
    reason: string,
    evaluation: EvaluationResult,
    rlsReport?: TenantIsolationReport,
    migrationReport?: MigrationAuditReport
  ) {
    super(`[RowLatch:${evaluation.verdict}] ${reason}`);
    this.name = "RowLatchBlockedError";
    this.reason = reason;
    this.evaluation = evaluation;
    this.rlsReport = rlsReport;
    this.migrationReport = migrationReport;
  }
}

export interface RowLatchQueryGuardOptions {
  dialect?: Dialect;
  catalog?: SchemaCatalog;
  policy?: Partial<RowLatchPolicy>;
  /** Block HOLD_APPROVAL verdicts as well as BLOCK (default: true, fail-closed for unattended agents). */
  blockOnHold?: boolean;
  /** Also enforce multi-tenant RLS & WHERE tenant_id predicate isolation (default: false). */
  enforceTenantIsolation?: boolean;
  tenantIsolationOptions?: TenantIsolationOptions;
  /** Also enforce zero-downtime Expand-Contract DDL migration linting (default: false). */
  enforceExpandContract?: boolean;
  /** Optional audit hook called before throwing or executing. */
  onDecision?: (decision: {
    allowed: boolean;
    sql: string;
    evaluation: EvaluationResult;
    rlsReport?: TenantIsolationReport;
    migrationReport?: MigrationAuditReport;
  }) => void;
}

export interface RowLatchQueryGuard {
  /** Inspect SQL deterministically without executing. Throws RowLatchBlockedError if denied. */
  assertSafe(sql: string): {
    evaluation: EvaluationResult;
    rlsReport?: TenantIsolationReport;
    migrationReport?: MigrationAuditReport;
  };
  /** Guard an async SQL execution callback; executor is NEVER called if SQL fails policy/RLS/migration checks. */
  guard<T>(sql: string, executor: (sql: string) => Promise<T> | T): Promise<T>;
}

export function createRowLatchQueryGuard(opts: RowLatchQueryGuardOptions = {}): RowLatchQueryGuard {
  const dialect: Dialect = opts.dialect ?? "postgres";
  const blockOnHold = opts.blockOnHold !== false;

  const assertSafe = (sql: string) => {
    const evaluation = evaluateSql(sql, {
      dialect,
      catalog: opts.catalog,
      policy: opts.policy,
    });
    const rlsReport = opts.enforceTenantIsolation
      ? auditTenantIsolation(sql, opts.tenantIsolationOptions)
      : undefined;
    const migrationReport = opts.enforceExpandContract
      ? auditMigrationSequence([{ filename: "inline-query.sql", sql }])
      : undefined;

    const sqlBlocked =
      evaluation.verdict === "BLOCK" || (blockOnHold && evaluation.verdict === "HOLD_APPROVAL");
    const rlsBlocked = Boolean(rlsReport && !rlsReport.passed);
    const migBlocked = Boolean(migrationReport && !migrationReport.passed);
    const allowed = !sqlBlocked && !rlsBlocked && !migBlocked;

    opts.onDecision?.({ allowed, sql, evaluation, rlsReport, migrationReport });

    if (!allowed) {
      const reasons: string[] = [];
      if (sqlBlocked) {
        reasons.push(
          evaluation.findings[0]?.message ??
            `SQL verdict ${evaluation.verdict} (risk=${evaluation.riskScore}/100)`
        );
      }
      if (rlsBlocked && rlsReport) {
        reasons.push(rlsReport.findings[0]?.remediation ?? "RLS/tenant isolation check failed");
      }
      if (migBlocked && migrationReport) {
        reasons.push(migrationReport.findings[0]?.remediation ?? "Expand-Contract migration check failed");
      }
      throw new RowLatchBlockedError(reasons.join(" | "), evaluation, rlsReport, migrationReport);
    }

    return { evaluation, rlsReport, migrationReport };
  };

  return {
    assertSafe,
    async guard<T>(sql: string, executor: (sql: string) => Promise<T> | T): Promise<T> {
      assertSafe(sql);
      return await executor(sql);
    },
  };
}
