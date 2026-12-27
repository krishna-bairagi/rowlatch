/**
 * RowLatch v1.2.0 — Hardened Drop-In SQL Query Airlock Middleware (`createRowLatchQueryGuard`).
 *
 * Hardened against Claude Opus v1.1.0 audit P1s (0 P0s found!):
 *   - P1-RL1: Strictly validates `dialect` ("postgres" | "sqlite") failing closed on unknown/unsupported dialects
 *   - P1-RL2: Maintains a bounded session migration sequence buffer when `enforceExpandContract: true` so multi-call migrations are audited together.
 */

import { auditMigrationSequence, type MigrationAuditReport, type MigrationFileInput } from "./migration-lint.ts";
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
  /** Also enforce zero-downtime Expand-Contract DDL migration linting across the session sequence (default: false). */
  enforceExpandContract?: boolean;
  /** Maximum migration statements retained in session sequence buffer (default: 200). */
  maxMigrationHistory?: number;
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
  readonly dialect: Dialect;
  assertSafe(sql: string): {
    evaluation: EvaluationResult;
    rlsReport?: TenantIsolationReport;
    migrationReport?: MigrationAuditReport;
  };
  guard<T>(sql: string, executor: (sql: string) => Promise<T> | T): Promise<T>;
  resetMigrationHistory(): void;
}

export function createRowLatchQueryGuard(opts: RowLatchQueryGuardOptions = {}): RowLatchQueryGuard {
  const dialect: Dialect = opts.dialect ?? "postgres";
  if (dialect !== "postgres" && dialect !== "sqlite") {
    throw new Error(`[RowLatch] Unsupported SQL dialect '${String(dialect)}' (expected 'postgres' or 'sqlite').`);
  }
  const blockOnHold = opts.blockOnHold !== false;
  const maxMigrationHistory =
    Number.isInteger(opts.maxMigrationHistory) && (opts.maxMigrationHistory ?? 0) > 0 ? opts.maxMigrationHistory! : 200;
  const migrationSeq: MigrationFileInput[] = [];
  let migStep = 0;

  const assertSafe = (sql: string) => {
    const evaluation = evaluateSql(sql, {
      dialect,
      catalog: opts.catalog,
      policy: opts.policy,
    });
    const rlsReport = opts.enforceTenantIsolation
      ? auditTenantIsolation(sql, opts.tenantIsolationOptions)
      : undefined;

    let migrationReport: MigrationAuditReport | undefined;
    if (opts.enforceExpandContract) {
      const candidate: MigrationFileInput = { filename: `step_${++migStep}.sql`, sql };
      const combined = [...migrationSeq, candidate];
      migrationReport = auditMigrationSequence(combined);
      if (migrationReport.passed) {
        migrationSeq.push(candidate);
        if (migrationSeq.length > maxMigrationHistory) migrationSeq.shift();
      }
    }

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
    dialect,
    assertSafe,
    async guard<T>(sql: string, executor: (sql: string) => Promise<T> | T): Promise<T> {
      assertSafe(sql);
      return await executor(sql);
    },
    resetMigrationHistory() {
      migrationSeq.length = 0;
      migStep = 0;
    },
  };
}
