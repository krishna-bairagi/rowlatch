import { computeCascadeGraph } from "./cascade.ts";
import { analyzeDdlLocks, LOCK_TIER_RANK } from "./ddl-locks.ts";
import { analyzeSqlBatch } from "./sql-ast.ts";
import type {
  Dialect,
  EvaluationResult,
  Finding,
  RowLatchPolicy,
  SchemaCatalog,
  Verdict,
} from "./types.ts";

export const DEFAULT_POLICY: RowLatchPolicy = {
  maxRowsAutoApprove: 25,
  maxCascadeRowsAutoApprove: 50,
  maxDryRunRows: 500,
  blockUnboundedDml: true,
  blockTautologyWhere: true,
  blockBroadWildcardDml: true,
  blockMultiStatementMutations: true,
  allowOpaqueAutoApprove: false,
  requireApprovalOnTriggers: true,
  maxAllowedLockTier: "SHARE_UPDATE_EXCLUSIVE",
  blockTableRewrite: true,
  activeLongTxSeconds: 30,
  protectedTables: ["users", "organizations", "orgs", "invoices", "payments", "subscriptions", "billing*", "auth*"],
  protectedColumns: ["users.role", "users.is_admin", "*.password_hash", "subscriptions.plan_tier"],
  readonlyMode: false,
};

function matchesGlob(pattern: string, value: string): boolean {
  const escaped = pattern
    .toLowerCase()
    .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`, "i").test(value.toLowerCase());
}

/** Lightweight zero-dep TOML parser for rowlatch.toml. */
export function parseRowLatchToml(tomlText: string): Partial<RowLatchPolicy> {
  const out: Record<string, unknown> = {};
  const lines = tomlText.split(/\r?\n/);

  for (const rawLine of lines) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line || line.startsWith("[")) continue;
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    const valStr = line.slice(eq + 1).trim();

    let val: unknown;
    if (valStr === "true") val = true;
    else if (valStr === "false") val = false;
    else if (/^-?\d+$/.test(valStr)) val = Number(valStr);
    else if (valStr.startsWith('"') && valStr.endsWith('"')) val = valStr.slice(1, -1);
    else if (valStr.startsWith("'") && valStr.endsWith("'")) val = valStr.slice(1, -1);
    else if (valStr.startsWith("[") && valStr.endsWith("]")) {
      val = valStr
        .slice(1, -1)
        .split(",")
        .map((s) => s.trim().replace(/^["']|["']$/g, ""))
        .filter((s) => s.length > 0);
    } else {
      val = valStr;
    }

    const keyMap: Record<string, keyof RowLatchPolicy> = {
      max_rows_auto_approve: "maxRowsAutoApprove",
      max_cascade_rows_auto_approve: "maxCascadeRowsAutoApprove",
      max_dry_run_rows: "maxDryRunRows",
      block_unbounded_dml: "blockUnboundedDml",
      block_tautology_where: "blockTautologyWhere",
      block_broad_wildcard_dml: "blockBroadWildcardDml",
      block_multi_statement_mutations: "blockMultiStatementMutations",
      allow_opaque_auto_approve: "allowOpaqueAutoApprove",
      require_approval_on_triggers: "requireApprovalOnTriggers",
      max_allowed_lock_tier: "maxAllowedLockTier",
      block_table_rewrite: "blockTableRewrite",
      active_long_tx_seconds: "activeLongTxSeconds",
      protected_tables: "protectedTables",
      protected_columns: "protectedColumns",
      readonly_mode: "readonlyMode",
    };

    const mapped = keyMap[key] ?? (key as keyof RowLatchPolicy);
    out[mapped] = val;
  }

  return out as Partial<RowLatchPolicy>;
}

export function mergePolicy(override?: Partial<RowLatchPolicy>): RowLatchPolicy {
  if (!override) return { ...DEFAULT_POLICY };
  return {
    ...DEFAULT_POLICY,
    ...override,
    protectedTables: override.protectedTables ?? DEFAULT_POLICY.protectedTables,
    protectedColumns: override.protectedColumns ?? DEFAULT_POLICY.protectedColumns,
  };
}

export function generateDefaultToml(): string {
  return `# RowLatch Database Mutation Airlock Configuration
[policy]
max_rows_auto_approve = 25
max_cascade_rows_auto_approve = 50
max_dry_run_rows = 500
block_unbounded_dml = true
block_tautology_where = true
block_broad_wildcard_dml = true
block_multi_statement_mutations = true
allow_opaque_auto_approve = false
require_approval_on_triggers = true
max_allowed_lock_tier = "SHARE_UPDATE_EXCLUSIVE"
block_table_rewrite = true
active_long_tx_seconds = 30
readonly_mode = false
protected_tables = ["users", "organizations", "orgs", "invoices", "payments", "subscriptions", "billing*", "auth*"]
protected_columns = ["users.role", "users.is_admin", "*.password_hash", "subscriptions.plan_tier"]
`;
}

export interface EvaluateOptions {
  dialect?: Dialect;
  catalog?: SchemaCatalog;
  policy?: Partial<RowLatchPolicy>;
  observedRootRows?: number | null;
  observedCascadeRows?: number | null;
}

/**
 * Evaluates a SQL batch through the full RowLatch decision engine:
 * 1. Fail-closed SQL lexer/AST & hidden-mutation classification
 * 2. PostgreSQL 15–18 DDL Lock-Queue & Table-Rewrite Prover
 * 3. Recursive Foreign-Key Cascade Blast-Radius Graph
 * 4. Declarative policy & protected table/column enforcement
 */
export function evaluateSql(sql: string, options: EvaluateOptions = {}): EvaluationResult {
  const dialect = options.dialect ?? options.catalog?.dialect ?? "postgres";
  const policy = mergePolicy(options.policy);
  const analysis = analyzeSqlBatch(sql, dialect);
  const lockHazards = analyzeDdlLocks(analysis, options.catalog, policy.activeLongTxSeconds);
  const findings: Finding[] = [];

  let riskScore = 0;
  let hardBlock = false;
  let needsHold = false;

  const addRisk = (pts: number) => {
    riskScore = Math.min(100, riskScore + pts);
  };

  if (analysis.statementCount === 0) {
    hardBlock = true;
    addRisk(80);
    findings.push({
      ruleId: "RL-SQL-000",
      code: "EMPTY_OR_UNPARSEABLE_SQL",
      severity: "high",
      message: "Empty or unparseable SQL input rejected (fail-closed).",
      remediation: "Provide a valid SQL statement.",
    });
  }

  // Multi-statement mutation smuggling check (e.g. `SELECT 1; DROP TABLE users;`)
  if (analysis.isMultiStatement && analysis.hasMutation && policy.blockMultiStatementMutations) {
    const hasReadThenWrite =
      analysis.statements[0]?.category === "READ_ONLY" &&
      analysis.statements.slice(1).some((s) => s.category !== "READ_ONLY");
    hardBlock = hasReadThenWrite || hardBlock;
    needsHold = true;
    addRisk(hasReadThenWrite ? 75 : 35);
    findings.push({
      ruleId: "RL-SQL-001",
      code: hasReadThenWrite ? "MULTI_STATEMENT_SMUGGLING" : "MULTI_STATEMENT_MUTATION",
      severity: hasReadThenWrite ? "critical" : "medium",
      message: hasReadThenWrite
        ? `Multi-statement batch disguises mutation behind leading SELECT (${analysis.statementCount} statements).`
        : `Multi-statement batch contains ${analysis.statementCount} statements including mutations.`,
      remediation: "Submit one statement per proposal so RowLatch can compute exact pre-images and CAS guards.",
    });
  }

  let primaryCascade = null;
  const tableMap = new Map((options.catalog?.tables ?? []).map((t) => [t.name.toLowerCase(), t]));

  for (const stmt of analysis.statements) {
    if (policy.readonlyMode && stmt.category !== "READ_ONLY") {
      hardBlock = true;
      addRisk(90);
      findings.push({
        ruleId: "RL-POL-001",
        code: "READONLY_MODE_VIOLATION",
        severity: "critical",
        statementIndex: stmt.index,
        table: stmt.targetTable,
        message: `Statement '${stmt.verb}' (${stmt.category}) blocked in strict read-only mode.`,
        remediation: "Use db_propose_mutation or disable readonly_mode for authorized changes.",
      });
    }

    // Data-modifying CTE (`WITH d AS (DELETE ... RETURNING *) SELECT * FROM d`)
    if (stmt.hasDataModifyingCte) {
      needsHold = true;
      if (policy.readonlyMode) hardBlock = true;
      addRisk(55);
      findings.push({
        ruleId: "RL-SQL-002",
        code: "DATA_MODIFYING_CTE",
        severity: "critical",
        statementIndex: stmt.index,
        table: stmt.targetTable,
        message: `Data-modifying CTE detected (${stmt.cteMutations.join(", ")}) — NOT a read-only query.`,
        remediation: "Submit as an explicit single-table mutation proposal for pre-image diff and human review.",
      });
    }

    // Volatile / unknown functions in SELECT
    if (stmt.category === "OPAQUE_VOLATILE_CALL") {
      needsHold = true;
      if (!policy.allowOpaqueAutoApprove) {
        hardBlock = policy.readonlyMode || hardBlock;
      }
      addRisk(65);
      findings.push({
        ruleId: "RL-SQL-003",
        code: "OPAQUE_VOLATILE_FUNCTION",
        severity: "high",
        statementIndex: stmt.index,
        message: `Unverified or volatile function call(s) in SELECT: ${stmt.volatileFunctions.join(", ")}. May cause hidden DB writes or side effects.`,
        remediation: "Only allowlisted immutable/stable SQL functions auto-pass read-only checks. Request explicit approval.",
      });
    }

    // Backslash-quote ambiguity in Postgres strings (standard_conforming_strings=off smuggling)
    if (stmt.flags.includes("BACKSLASH_QUOTE_AMBIGUITY")) {
      hardBlock = true;
      needsHold = true;
      addRisk(90);
      findings.push({
        ruleId: "RL-SQL-005",
        code: "BACKSLASH_QUOTE_AMBIGUITY",
        severity: "critical",
        statementIndex: stmt.index,
        message: "String literal contains `\\'` which behaves ambiguously under non-standard string escaping — rejected fail-closed.",
        remediation: "Use standard doubled quotes (`''`) or parameterized Bind values with standard_conforming_strings = on.",
      });
    }

    // Opaque side effects (DO $$, CALL, COPY, CREATE RULE/TRIGGER, SET ROLE, ALTER SYSTEM)
    if (stmt.category === "OPAQUE_SIDE_EFFECT" || stmt.category === "OPAQUE_UNPARSEABLE") {
      hardBlock = hardBlock || !policy.allowOpaqueAutoApprove;
      needsHold = true;
      addRisk(85);
      findings.push({
        ruleId: "RL-SQL-004",
        code: stmt.category,
        severity: "critical",
        statementIndex: stmt.index,
        table: stmt.targetTable,
        message: `Opaque or privileged statement '${stmt.verb}' (${stmt.flags.join(", ") || stmt.category}) cannot be statically bounded — fail-closed.`,
        remediation: "Break into explicit auditable SQL statements or run through DBA change management.",
      });
    }

    // Unbounded DELETE / UPDATE (no WHERE) — catches BOTH direct DML and `WITH x AS (...) DELETE FROM orders`!
    if ((stmt.category === "DML_DELETE" || stmt.category === "DML_UPDATE") && !stmt.hasWhere) {
      if (policy.blockUnboundedDml) hardBlock = true;
      needsHold = true;
      addRisk(90);
      findings.push({
        ruleId: "RL-DML-001",
        code: "UNBOUNDED_DML",
        severity: "critical",
        statementIndex: stmt.index,
        table: stmt.targetTable,
        message: `${stmt.verb} on '${stmt.targetTable ?? "unknown"}' has NO WHERE clause — targets 100% of table rows.`,
        remediation: "Add an explicit, narrow WHERE predicate targeting verified primary keys or bounded criteria.",
      });
    }

    // INSERT OR REPLACE / ON CONFLICT DO UPDATE / INSERT ... SELECT (unbounded or cascading side effects)
    if (stmt.flags.includes("UPSERT_OR_REPLACE")) {
      needsHold = true;
      addRisk(55);
      findings.push({
        ruleId: "RL-DML-004",
        code: "UPSERT_OR_REPLACE_MUTATION",
        severity: "high",
        statementIndex: stmt.index,
        table: stmt.targetTable,
        message: `UPSERT / INSERT OR REPLACE on '${stmt.targetTable ?? "table"}' can silently overwrite rows or trigger ON DELETE CASCADE wipes.`,
        remediation: "Requires explicit human review before execution.",
      });
    }
    if (stmt.flags.includes("INSERT_SELECT")) {
      needsHold = true;
      addRisk(45);
      findings.push({
        ruleId: "RL-DML-005",
        code: "INSERT_SELECT_UNBOUNDED",
        severity: "medium",
        statementIndex: stmt.index,
        table: stmt.targetTable,
        message: `INSERT ... SELECT on '${stmt.targetTable ?? "table"}' can insert an unbounded number of rows.`,
        remediation: "Review affected row estimate before approving.",
      });
    }

    // Proxy-mode / unestimated DML safeguard: HOLD all DML when row count cannot be verified
    if (
      policy.requireApprovalOnUnestimatedDml &&
      stmt.category.startsWith("DML_") &&
      (options.observedRootRows === undefined || options.observedRootRows === null)
    ) {
      needsHold = true;
      addRisk(35);
      findings.push({
        ruleId: "RL-POL-006",
        code: "UNESTIMATED_WIRE_DML",
        severity: "high",
        statementIndex: stmt.index,
        table: stmt.targetTable,
        message: `${stmt.verb} intercepted on wire without snapshot row-count proof — held for approval.`,
        remediation: "Propose mutation via `rowlatch propose` or `rowlatch mcp` for snapshot pre-image verification.",
      });
    }

    // Tautology WHERE (WHERE 1=1, WHERE status='trial' OR 1=1, WHERE TRUE, WHERE id = id)
    if (stmt.hasTautologyWhere && (stmt.category === "DML_DELETE" || stmt.category === "DML_UPDATE")) {
      if (policy.blockTautologyWhere) hardBlock = true;
      needsHold = true;
      addRisk(95);
      findings.push({
        ruleId: "RL-DML-002",
        code: "TAUTOLOGY_WHERE",
        severity: "critical",
        statementIndex: stmt.index,
        table: stmt.targetTable,
        message: `Tautological WHERE clause detected (${stmt.tautologyReason}) — matches every row in '${stmt.targetTable ?? "table"}'.`,
        remediation: "Remove tautology predicate and restrict mutation to verified target rows.",
      });
    }

    // Broad double-wildcard LIKE '%test%' on DELETE/UPDATE
    if (stmt.hasBroadWildcard && (stmt.category === "DML_DELETE" || stmt.category === "DML_UPDATE")) {
      needsHold = true;
      if (policy.blockBroadWildcardDml) addRisk(50);
      findings.push({
        ruleId: "RL-DML-003",
        code: "BROAD_WILDCARD_DML",
        severity: "high",
        statementIndex: stmt.index,
        table: stmt.targetTable,
        message: `Double-sided wildcard predicate LIKE '${stmt.broadWildcardPattern}' on ${stmt.verb} frequently matches unintended real rows (e.g. '%test%' matches 'contest@', 'attestation@', 'latest@').`,
        remediation: "Preview exact matched PKs first and replace with an explicit IN (...) PK list or anchored pattern.",
      });
    }

    // Destructive DDL (DROP TABLE/SCHEMA/DATABASE -> BLOCK; ANY other DROP e.g. DROP TRIGGER/VIEW/INDEX -> HOLD!)
    if (stmt.category === "DDL_DROP" || stmt.category === "DDL_TRUNCATE") {
      const isTableOrDbDrop =
        stmt.dropObjectType === "TABLE" ||
        stmt.dropObjectType === "SCHEMA" ||
        stmt.dropObjectType === "DATABASE";
      if (isTableOrDbDrop || stmt.category === "DDL_TRUNCATE") {
        hardBlock = true;
        needsHold = true;
        addRisk(95);
        findings.push({
          ruleId: "RL-DDL-DESTRUCTIVE",
          code: stmt.category === "DDL_TRUNCATE" ? "TRUNCATE_WIPE" : "DESTRUCTIVE_DROP",
          severity: "critical",
          statementIndex: stmt.index,
          table: stmt.targetTable,
          message: `Irreversible ${stmt.verb} ${stmt.dropObjectType ?? ""} targeting '${stmt.targetTable ?? "object"}'${stmt.hasCascadeKeyword ? " WITH CASCADE" : ""}.`.trim(),
          remediation: "Destructive drops/truncates cannot be reversed with UNDO.sql and require offline backup + explicit DBA sign-off.",
        });
      } else {
        needsHold = true;
        addRisk(55);
        findings.push({
          ruleId: "RL-DDL-DROP-OBJ",
          code: `DROP_${stmt.dropObjectType ?? "OBJECT"}`,
          severity: "high",
          statementIndex: stmt.index,
          table: stmt.targetTable,
          message: `DROP ${stmt.dropObjectType ?? "OBJECT"} '${stmt.targetTable ?? ""}' removes database schema/trigger protection — requires human approval.`,
          remediation: "Verify dropping this trigger/view/index is intentional before approving.",
        });
      }
    }

    // Protected table & column checks across ALL mutated tables (including CTE + outer DML!)
    const isMutatingStmt =
      stmt.category.startsWith("DML_") || stmt.category.startsWith("DDL_");
    const tablesToCheck = stmt.mutatedTables.length > 0 ? stmt.mutatedTables : stmt.targetTable ? [stmt.targetTable] : [];
    if (isMutatingStmt && tablesToCheck.length > 0) {
      for (const rawT of tablesToCheck) {
        const tName = rawT.toLowerCase();
        if (policy.protectedTables.some((p) => matchesGlob(p, tName))) {
          needsHold = true;
          addRisk(20);
          findings.push({
            ruleId: "RL-POL-002",
            code: "PROTECTED_TABLE_MUTATION",
            severity: "medium",
            statementIndex: stmt.index,
            table: tName,
            message: `Mutation targets protected table '${tName}'.`,
            remediation: "Review exact row diff in RowLatch Studio before approving.",
          });
        }

        for (const col of stmt.modifiedColumns) {
          const fq = `${tName}.${col}`;
          if (policy.protectedColumns.some((p) => matchesGlob(p, fq))) {
            needsHold = true;
            addRisk(45);
            findings.push({
              ruleId: "RL-POL-003",
              code: "PROTECTED_COLUMN_MUTATION",
              severity: "high",
              statementIndex: stmt.index,
              table: tName,
              message: `Mutation modifies protected privilege/billing column '${fq}'.`,
              remediation: "Requires explicit human sign-off (potential privilege escalation or billing tampering).",
            });
          }
        }
      }

      const tName = tablesToCheck[0]!.toLowerCase();

      // Check triggers on target table
      const tDef = tableMap.get(tName);
      if (tDef?.hasTriggers && policy.requireApprovalOnTriggers) {
        needsHold = true;
        addRisk(25);
        findings.push({
          ruleId: "RL-SCH-001",
          code: "OPAQUE_TRIGGER_EFFECT",
          severity: "medium",
          statementIndex: stmt.index,
          table: tName,
          message: `Table '${tName}' has active trigger(s) (${(tDef.triggers ?? []).join(", ") || "trigger"}) whose side effects cannot be guaranteed reversible.`,
          remediation: "Human review required before execution.",
        });
      }

      // Cascade graph check for DELETE / TRUNCATE / UPDATE
      if (options.catalog && (stmt.category === "DML_DELETE" || stmt.category === "DDL_TRUNCATE" || stmt.category === "DML_UPDATE")) {
        const op = stmt.category === "DDL_TRUNCATE" ? "TRUNCATE" : stmt.category === "DML_UPDATE" ? "UPDATE" : "DELETE";
        const rootCount =
          options.observedRootRows !== undefined
            ? options.observedRootRows
            : stmt.hasWhere && !stmt.hasTautologyWhere
            ? null
            : tDef?.rowCountEstimate ?? null;
        const graph = computeCascadeGraph(options.catalog, tName, op, rootCount);
        if (!primaryCascade) primaryCascade = graph;

        const cascadeEdges = graph.edges.filter((e) => e.action === "CASCADE" || e.action === "SET NULL");
        if (cascadeEdges.length > 0 && (op === "DELETE" || op === "TRUNCATE")) {
          const affectedChildren = Array.from(new Set(cascadeEdges.map((e) => `${e.childTable} (${e.action})`)));
          const obsCascade = options.observedCascadeRows ?? graph.totalEstimatedCascadeRows;
          if (obsCascade > policy.maxCascadeRowsAutoApprove || op === "TRUNCATE") {
            needsHold = true;
            addRisk(45);
          } else {
            addRisk(15);
          }
          findings.push({
            ruleId: "RL-FK-001",
            code: "FK_CASCADE_BLAST_RADIUS",
            severity: obsCascade > policy.maxCascadeRowsAutoApprove ? "critical" : "medium",
            statementIndex: stmt.index,
            table: tName,
            message: `${op} on '${tName}' cascades via foreign keys to: ${affectedChildren.join(", ")}${obsCascade > 0 ? ` (~${obsCascade.toLocaleString()} dependent rows)` : ""}.`,
            remediation: "Inspect the cascade blast-radius tree and pre-image row diff before approving.",
          });
        }
      }
    }
  }

  // Evaluate observed row counts against thresholds
  if (options.observedRootRows !== undefined && options.observedRootRows !== null) {
    if (options.observedRootRows > policy.maxRowsAutoApprove) {
      needsHold = true;
      addRisk(35);
      findings.push({
        ruleId: "RL-POL-004",
        code: "ROW_THRESHOLD_EXCEEDED",
        severity: "high",
        message: `Mutation affects ${options.observedRootRows.toLocaleString()} root rows (auto-approve cap: ${policy.maxRowsAutoApprove}).`,
        remediation: "Inspect row diff and approve explicitly or narrow WHERE clause.",
      });
    }
  }
  if (options.observedCascadeRows !== undefined && options.observedCascadeRows !== null) {
    if (options.observedCascadeRows > policy.maxCascadeRowsAutoApprove) {
      needsHold = true;
      addRisk(40);
      findings.push({
        ruleId: "RL-POL-005",
        code: "CASCADE_THRESHOLD_EXCEEDED",
        severity: "critical",
        message: `Foreign-key cascades affect ${options.observedCascadeRows.toLocaleString()} child rows (cap: ${policy.maxCascadeRowsAutoApprove}).`,
        remediation: "Review every cascaded child table in RowLatch Studio before committing.",
      });
    }
  }

  // Evaluate DDL lock hazards
  const maxTierRank = LOCK_TIER_RANK[policy.maxAllowedLockTier];
  for (const h of lockHazards) {
    if (h.tableRewrite && policy.blockTableRewrite) {
      hardBlock = true;
      needsHold = true;
      addRisk(60);
    } else if (LOCK_TIER_RANK[h.lockTier] > maxTierRank) {
      needsHold = true;
      addRisk(h.lockTier === "ACCESS_EXCLUSIVE" ? 50 : 35);
    }
    findings.push({
      ruleId: h.ruleId,
      code: h.tableRewrite ? "DDL_TABLE_REWRITE" : `DDL_LOCK_${h.lockTier}`,
      severity: h.severity,
      statementIndex: h.statementIndex,
      table: h.targetTable,
      message: `${h.title} [${h.lockTier}${h.tableRewrite ? " + TABLE REWRITE" : ""}]. ${h.detail}`,
      remediation: h.safeRewriteSql ?? "Use an Expand-Contract migration with lock_timeout='2s'.",
    });
  }

  let verdict: Verdict = "ALLOW";
  if (hardBlock) verdict = "BLOCK";
  else if (needsHold) verdict = "HOLD_APPROVAL";

  const summary =
    verdict === "ALLOW"
      ? `Safe ${analysis.highestCategory} (${analysis.statementCount} stmt${analysis.statementCount === 1 ? "" : "s"}, risk ${riskScore}/100).`
      : verdict === "HOLD_APPROVAL"
      ? `Held for human approval (${findings.length} finding${findings.length === 1 ? "" : "s"}, risk ${riskScore}/100): ${findings[0]?.message ?? ""}`
      : `BLOCKED (${findings.length} finding${findings.length === 1 ? "" : "s"}, risk ${riskScore}/100): ${findings[0]?.message ?? ""}`;

  return {
    verdict,
    riskScore,
    summary,
    analysis,
    lockHazards,
    cascade: primaryCascade,
    findings,
    requiresHumanApproval: verdict !== "ALLOW",
  };
}
