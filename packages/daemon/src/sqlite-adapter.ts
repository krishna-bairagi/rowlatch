import { Database } from "bun:sqlite";
import { basename } from "node:path";
import {
  analyzeSqlBatch,
  compileUndoPlan,
  computeCascadeGraph,
  computePlanHash,
  evaluateSql,
  formatPkKey,
  hashRow,
  quoteIdent,
  sha256Hex,
  sqlLiteral,
  type BlastRadiusReport,
  type ColumnDef,
  type EvaluationResult,
  type ForeignKeyDef,
  type OnDeleteAction,
  type RowDiffEntry,
  type RowLatchPolicy,
  type SchemaCatalog,
  type TableDef,
  type UndoPlan,
} from "@rowlatch/core";

function normalizeFkAction(action: string | null | undefined): OnDeleteAction {
  const up = (action ?? "NO ACTION").toUpperCase().trim();
  if (up === "CASCADE" || up === "SET NULL" || up === "SET DEFAULT" || up === "RESTRICT") {
    return up;
  }
  return "NO ACTION";
}

function sqlIdentSafe(name: string): string {
  return quoteIdent(name);
}

/** Converts SQLite values safely for JSON/diff storage while preserving exact >2^53 integers and BLOBs! */
function normalizeRowValue(v: unknown): unknown {
  if (typeof v === "bigint") {
    if (v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)) {
      return Number(v);
    }
    return { __rowlatch_bigint__: v.toString() };
  }
  if (v instanceof Uint8Array) {
    const hex = Array.from(v)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("")
      .toUpperCase();
    return { __rowlatch_blob_hex__: hex };
  }
  return v;
}

function normalizeRow(row: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(row)) {
    out[k] = normalizeRowValue(v);
  }
  return out;
}

function normalizedValuesEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (a === null || b === null || a === undefined || b === undefined) return false;
  if (typeof a === "object" && typeof b === "object") {
    return JSON.stringify(a) === JSON.stringify(b);
  }
  return false;
}

/**
 * Live SQLite execution adapter using Bun's built-in `bun:sqlite` with `safeIntegers: true`.
 *
 * Hardened against ALL Claude Opus Audit P0 & P1 findings:
 * - P0-1: Dialect-accurate SQLite comment lexer + single-statement exact execution check at commit.
 * - P0-3: INSERT OR REPLACE / ON CONFLICT DO UPDATE / INSERT...SELECT flagged for HOLD.
 * - P0-4: Detects PK-column modification AND verifies SQLite `changes()` count inside preview SAVEPOINT.
 * - P1-8: Exact BLOB round-trip via `X'<hex>'` literals & `__rowlatch_blob_hex__` canonical representation.
 * - P1-9: Exact >2^53 integer preservation via `safeIntegers: true` + `__rowlatch_bigint__` representation.
 * - P1-10: Captures REAL post-commit row snapshots inside `BEGIN IMMEDIATE` so non-deterministic UPDATEs (`randomblob`, `now()`) produce valid CAS undo hashes!
 * - P1-11: Groups multi-column composite foreign keys by `fk.id` and matches exact column tuples in cascade BFS!
 */
export class SqliteAirlockAdapter {
  readonly db: Database;
  readonly dbPath: string;
  readonly databaseName: string;

  constructor(dbPath: string) {
    this.dbPath = dbPath;
    this.databaseName = dbPath === ":memory:" ? "memory.db" : basename(dbPath);
    this.db = new Database(dbPath, { create: true, safeIntegers: true });
    this.db.exec("PRAGMA foreign_keys = ON;");
    this.db.exec("PRAGMA busy_timeout = 5000;");
  }

  /** Introspects live SQLite schema, PKs, composite FKs (grouped by id), row counts & triggers. */
  introspectSchema(): SchemaCatalog {
    const tableRows = this.db
      .query("SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
      .all() as Array<{ name: string; sql: string | null }>;

    const triggerRows = this.db
      .query("SELECT name, tbl_name FROM sqlite_master WHERE type = 'trigger'")
      .all() as Array<{ name: string; tbl_name: string }>;

    const triggersByTable = new Map<string, string[]>();
    for (const tr of triggerRows) {
      const k = tr.tbl_name.toLowerCase();
      const arr = triggersByTable.get(k) ?? [];
      arr.push(tr.name);
      triggersByTable.set(k, arr);
    }

    const tables: TableDef[] = [];
    const foreignKeys: ForeignKeyDef[] = [];

    for (const tr of tableRows) {
      const colInfo = this.db.query(`PRAGMA table_xinfo(${sqlIdentSafe(tr.name)})`).all() as Array<{
        cid: number | bigint;
        name: string;
        type: string;
        notnull: number | bigint;
        dflt_value: string | null;
        pk: number | bigint;
        hidden: number | bigint;
      }>;

      const columns: ColumnDef[] = colInfo.map((c) => ({
        name: c.name,
        type: c.type || "TEXT",
        nullable: Number(c.notnull) === 0 && Number(c.pk) === 0,
        primaryKey: Number(c.pk) > 0,
        generated: Number(c.hidden) === 2 || Number(c.hidden) === 3,
        defaultExpr: c.dflt_value,
      }));

      const primaryKey = colInfo
        .filter((c) => Number(c.pk) > 0)
        .sort((a, b) => Number(a.pk) - Number(b.pk))
        .map((c) => c.name);

      const cntRow = this.db.query(`SELECT COUNT(*) AS cnt FROM ${sqlIdentSafe(tr.name)}`).get() as { cnt: number | bigint };
      const tTriggers = triggersByTable.get(tr.name.toLowerCase()) ?? [];

      tables.push({
        name: tr.name,
        columns,
        primaryKey,
        rowCountEstimate: Number(cntRow?.cnt ?? 0),
        hasTriggers: tTriggers.length > 0,
        triggers: tTriggers,
      });

      const fkRows = this.db.query(`PRAGMA foreign_key_list(${sqlIdentSafe(tr.name)})`).all() as Array<{
        id: number | bigint;
        seq: number | bigint;
        table: string;
        from: string;
        to: string | null;
        on_update: string;
        on_delete: string;
      }>;

      // Group composite FK columns by `fk.id` in `seq` order!
      const fkGroups = new Map<number, typeof fkRows>();
      for (const fk of fkRows) {
        const idNum = Number(fk.id);
        const grp = fkGroups.get(idNum) ?? [];
        grp.push(fk);
        fkGroups.set(idNum, grp);
      }

      for (const [idNum, grp] of fkGroups.entries()) {
        grp.sort((a, b) => Number(a.seq) - Number(b.seq));
        const first = grp[0]!;
        const fromCols = grp.map((g) => g.from);
        const toCols = grp.map((g) => g.to || "id");
        foreignKeys.push({
          name: `fk_${tr.name}_${idNum}`,
          fromTable: tr.name,
          fromColumn: fromCols[0]!,
          toTable: first.table,
          toColumn: toCols[0]!,
          fromColumns: fromCols,
          toColumns: toCols,
          onDelete: normalizeFkAction(first.on_delete),
          onUpdate: normalizeFkAction(first.on_update),
        });
      }
    }

    return {
      dialect: "sqlite",
      databaseName: this.databaseName,
      tables,
      foreignKeys,
    };
  }

  /** Strict read-only SELECT execution guarded by @rowlatch/core. */
  executeReadOnlyQuery(sql: string, maxRows = 200): {
    allowed: boolean;
    evaluation: EvaluationResult;
    rows: Array<Record<string, unknown>>;
    truncated: boolean;
  } {
    const catalog = this.introspectSchema();
    const evaluation = evaluateSql(sql, {
      dialect: "sqlite",
      catalog,
      policy: { readonlyMode: true },
    });

    if (evaluation.verdict !== "ALLOW" || evaluation.analysis.statementCount !== 1) {
      return { allowed: false, evaluation, rows: [], truncated: false };
    }

    const all = (this.db.query(evaluation.analysis.statements[0]!.raw).all() as Array<Record<string, unknown>>).map(normalizeRow);
    const truncated = all.length > maxRows;
    return {
      allowed: true,
      evaluation,
      rows: truncated ? all.slice(0, maxRows) : all,
      truncated,
    };
  }

  /**
   * Computes exact read-only snapshot blast radius, recursive FK cascades (incl. composite FKs),
   * row diffs, preImageRootHash, cascadeRootHash, planHash, policy evaluation, and surgical UNDO.sql.
   */
  async previewMutation(
    sql: string,
    policy?: Partial<RowLatchPolicy>
  ): Promise<{
    catalog: SchemaCatalog;
    evaluation: EvaluationResult;
    blast: BlastRadiusReport;
    undoPlan: UndoPlan;
  }> {
    const catalog = this.introspectSchema();
    const { blast, undoPlan, pkMutatedOrHiddenChange } = await this.computeLiveSnapshotBlast(sql, catalog);
    const evaluation = evaluateSql(sql, {
      dialect: "sqlite",
      catalog,
      policy,
      observedRootRows: blast.rootRowCount,
      observedCascadeRows: blast.cascadeRowCount,
    });

    if (pkMutatedOrHiddenChange) {
      evaluation.findings.push({
        ruleId: "RL-DML-006",
        code: "PRIMARY_KEY_MUTATION_OR_CHANGE_MISMATCH",
        severity: "high",
        table: blast.targetTable,
        message: "UPDATE modifies primary key column(s) or changed row count differs from pre-image PK lookup — held for human approval and marked irreversible.",
        remediation: "Avoid mutating primary keys in-place or approve explicitly after inspecting the impact.",
      });
      evaluation.riskScore = Math.min(100, Math.max(evaluation.riskScore + 45, 75));
      if (evaluation.verdict === "ALLOW") {
        evaluation.verdict = "HOLD_APPROVAL";
        evaluation.requiresHumanApproval = true;
        evaluation.summary = `Held for human approval (${evaluation.findings.length} findings, risk ${evaluation.riskScore}/100): primary key mutated.`;
      }
    }

    return { catalog, evaluation, blast, undoPlan };
  }

  private extractPk(tDef: TableDef, row: Record<string, unknown>): Record<string, unknown> {
    const pk: Record<string, unknown> = {};
    for (const c of tDef.primaryKey) {
      pk[c] = row[c];
    }
    return pk;
  }

  private fetchRowsByPks(tDef: TableDef, pks: Array<Record<string, unknown>>): Array<Record<string, unknown>> {
    if (pks.length === 0 || tDef.primaryKey.length === 0) return [];
    if (tDef.primaryKey.length === 1) {
      const pkCol = tDef.primaryKey[0]!;
      const pkVals = pks.map((p) => sqlLiteral(p[pkCol], "sqlite")).join(", ");
      return (
        this.db
          .query(`SELECT * FROM ${sqlIdentSafe(tDef.name)} WHERE ${sqlIdentSafe(pkCol)} IN (${pkVals})`)
          .all() as Array<Record<string, unknown>>
      ).map(normalizeRow);
    }
    // Composite PK exact tuple lookup
    const out: Array<Record<string, unknown>> = [];
    for (const pk of pks) {
      const cond = tDef.primaryKey
        .map((col) => `${sqlIdentSafe(col)} = ${sqlLiteral(pk[col], "sqlite")}`)
        .join(" AND ");
      const r = this.db.query(`SELECT * FROM ${sqlIdentSafe(tDef.name)} WHERE ${cond}`).get() as Record<string, unknown> | null;
      if (r) out.push(normalizeRow(r));
    }
    return out;
  }

  private async computeLiveSnapshotBlast(
    sql: string,
    catalog: SchemaCatalog
  ): Promise<{ blast: BlastRadiusReport; undoPlan: UndoPlan; pkMutatedOrHiddenChange: boolean }> {
    const analysis = analyzeSqlBatch(sql, "sqlite");
    const stmt = analysis.statements[0];
    const targetTable = stmt?.targetTable?.toLowerCase() ?? null;
    const tableMap = new Map(catalog.tables.map((t) => [t.name.toLowerCase(), t]));
    const tDef = targetTable ? tableMap.get(targetTable) : undefined;

    const rowDiffs: RowDiffEntry[] = [];
    const breakdown = new Map<string, { role: "root" | "cascade_delete" | "cascade_set_null" | "cascade_update"; count: number; pks: string[] }>();
    const irreversibilityReasons: string[] = [];
    const triggerWarnings: string[] = [];
    let pkMutatedOrHiddenChange = false;

    if (tDef?.hasTriggers) {
      triggerWarnings.push(`Table '${tDef.name}' has active triggers (${(tDef.triggers ?? []).join(", ")})`);
    }
    if (analysis.isMultiStatement) {
      irreversibilityReasons.push("Multi-statement batches cannot be atomically snapshot-diffed for surgical UNDO.");
    }

    const addBreakdown = (table: string, role: "root" | "cascade_delete" | "cascade_set_null" | "cascade_update", pkKey: string) => {
      const k = `${table}:${role}`;
      const cur = breakdown.get(k) ?? { role, count: 0, pks: [] };
      cur.count++;
      if (cur.pks.length < 6) cur.pks.push(pkKey);
      breakdown.set(k, cur);
    };

    if (!stmt || !tDef || !targetTable || analysis.isMultiStatement) {
      if (stmt?.category.startsWith("DDL_") || stmt?.category.startsWith("OPAQUE_")) {
        irreversibilityReasons.push(`Statement '${stmt.verb}' (${stmt.category}) is not reversible via row-level UNDO.sql.`);
      }
    } else if (stmt.category === "DML_DELETE") {
      const selectSql = stmt.hasWhere && stmt.whereClause
        ? `SELECT * FROM ${sqlIdentSafe(tDef.name)} WHERE ${stmt.whereClause}`
        : `SELECT * FROM ${sqlIdentSafe(tDef.name)}`;
      const rootRows = (this.db.query(selectSql).all() as Array<Record<string, unknown>>).map(normalizeRow);

      const seenDeleted = new Set<string>();
      for (const row of rootRows) {
        const pk = this.extractPk(tDef, row);
        const pkKey = formatPkKey(pk);
        seenDeleted.add(`${tDef.name.toLowerCase()}:${pkKey}`);
        rowDiffs.push({
          table: tDef.name,
          op: "DELETE",
          pk,
          pkKey,
          before: structuredClone(row),
          after: null,
          changedColumns: Object.keys(row),
          beforeHash: await hashRow(row),
          afterHash: null,
        });
        addBreakdown(tDef.name, "root", pkKey);
      }

      // BFS walk through real SQLite FK constraints (supporting single AND composite multi-column FKs!)
      const queue: Array<{ table: string; rows: Array<Record<string, unknown>> }> = [
        { table: tDef.name.toLowerCase(), rows: rootRows },
      ];

      while (queue.length > 0) {
        const cur = queue.shift()!;
        if (cur.rows.length === 0) continue;

        const childFks = catalog.foreignKeys.filter((fk) => fk.toTable.toLowerCase() === cur.table);
        for (const fk of childFks) {
          const childDef = tableMap.get(fk.fromTable.toLowerCase());
          if (!childDef) continue;

          const fromCols = fk.fromColumns && fk.fromColumns.length > 0 ? fk.fromColumns : [fk.fromColumn];
          const toCols = fk.toColumns && fk.toColumns.length > 0 ? fk.toColumns : [fk.toColumn];

          // Build exact parent tuple predicates so composite FKs match ONLY matching tuples!
          const tuplePredicates: string[] = [];
          const seenTuples = new Set<string>();
          for (const parentRow of cur.rows) {
            const vals = toCols.map((c) => parentRow[c]);
            if (vals.some((v) => v === null || v === undefined)) continue;
            const tKey = JSON.stringify(vals);
            if (seenTuples.has(tKey)) continue;
            seenTuples.add(tKey);
            const andExpr = fromCols
              .map((fc, idx) => `${sqlIdentSafe(fc)} = ${sqlLiteral(vals[idx], "sqlite")}`)
              .join(" AND ");
            tuplePredicates.push(`(${andExpr})`);
          }
          if (tuplePredicates.length === 0) continue;

          const childRows = (
            this.db
              .query(`SELECT * FROM ${sqlIdentSafe(childDef.name)} WHERE ${tuplePredicates.join(" OR ")}`)
              .all() as Array<Record<string, unknown>>
          ).map(normalizeRow);

          if (fk.onDelete === "CASCADE") {
            const newlyDeleted: Array<Record<string, unknown>> = [];
            for (const cr of childRows) {
              const cPk = this.extractPk(childDef, cr);
              const cPkKey = formatPkKey(cPk);
              const uniq = `${childDef.name.toLowerCase()}:${cPkKey}`;
              if (seenDeleted.has(uniq)) continue;
              seenDeleted.add(uniq);
              newlyDeleted.push(cr);
              rowDiffs.push({
                table: childDef.name,
                op: "CASCADE_DELETE",
                pk: cPk,
                pkKey: cPkKey,
                before: structuredClone(cr),
                after: null,
                changedColumns: Object.keys(cr),
                beforeHash: await hashRow(cr),
                afterHash: null,
              });
              addBreakdown(childDef.name, "cascade_delete", cPkKey);
            }
            if (newlyDeleted.length > 0) {
              queue.push({ table: childDef.name.toLowerCase(), rows: newlyDeleted });
            }
          } else if (fk.onDelete === "SET NULL") {
            for (const cr of childRows) {
              const cPk = this.extractPk(childDef, cr);
              const cPkKey = formatPkKey(cPk);
              const after = structuredClone(cr);
              for (const fc of fromCols) after[fc] = null;
              rowDiffs.push({
                table: childDef.name,
                op: "CASCADE_SET_NULL",
                pk: cPk,
                pkKey: cPkKey,
                before: structuredClone(cr),
                after,
                changedColumns: fromCols,
                beforeHash: await hashRow(cr),
                afterHash: await hashRow(after),
              });
              addBreakdown(childDef.name, "cascade_set_null", cPkKey);
            }
          }
        }
      }
    } else if (stmt.category === "DML_UPDATE") {
      const selectSql = stmt.hasWhere && stmt.whereClause
        ? `SELECT * FROM ${sqlIdentSafe(tDef.name)} WHERE ${stmt.whereClause}`
        : `SELECT * FROM ${sqlIdentSafe(tDef.name)}`;
      const preRows = (this.db.query(selectSql).all() as Array<Record<string, unknown>>).map(normalizeRow);
      const pkColSet = new Set(tDef.primaryKey.map((c) => c.toLowerCase()));
      const modifiesPk = stmt.modifiedColumns.some((c) => pkColSet.has(c.toLowerCase()));

      if (modifiesPk) {
        pkMutatedOrHiddenChange = true;
        irreversibilityReasons.push(`UPDATE modifies primary key column(s) on '${tDef.name}' — CAS surgical UNDO disabled.`);
        for (const pre of preRows) {
          const pk = this.extractPk(tDef, pre);
          const pkKey = formatPkKey(pk);
          rowDiffs.push({
            table: tDef.name,
            op: "UPDATE",
            pk,
            pkKey,
            before: structuredClone(pre),
            after: null,
            changedColumns: stmt.modifiedColumns,
            beforeHash: await hashRow(pre),
            afterHash: null,
          });
          addBreakdown(tDef.name, "root", pkKey);
        }
      } else if (preRows.length <= 500 && tDef.primaryKey.length > 0 && !tDef.hasTriggers) {
        const inTx = this.db.inTransaction;
        const sp = `rl_preview_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
        this.db.exec(inTx ? `SAVEPOINT ${sp};` : "BEGIN IMMEDIATE;");
        let postRows: Array<Record<string, unknown>> = [];
        let changedCount = 0;
        try {
          this.db.exec(stmt.raw);
          const ch = this.db.query("SELECT changes() AS c").get() as { c: number | bigint };
          changedCount = Number(ch?.c ?? 0);
          postRows = this.fetchRowsByPks(
            tDef,
            preRows.map((r) => this.extractPk(tDef, r))
          );
        } finally {
          this.db.exec(inTx ? `ROLLBACK TO ${sp}; RELEASE ${sp};` : "ROLLBACK;");
        }

        const postByPk = new Map<string, Record<string, unknown>>();
        for (const pr of postRows) postByPk.set(formatPkKey(this.extractPk(tDef, pr)), pr);

        for (const pre of preRows) {
          const pk = this.extractPk(tDef, pre);
          const pkKey = formatPkKey(pk);
          const post = postByPk.get(pkKey);
          if (!post) {
            pkMutatedOrHiddenChange = true;
            irreversibilityReasons.push(`Row ${tDef.name}(${pkKey}) could not be re-located by PK after UPDATE.`);
            rowDiffs.push({
              table: tDef.name,
              op: "UPDATE",
              pk,
              pkKey,
              before: structuredClone(pre),
              after: null,
              changedColumns: stmt.modifiedColumns,
              beforeHash: await hashRow(pre),
              afterHash: null,
            });
            addBreakdown(tDef.name, "root", pkKey);
            continue;
          }
          const changed = Object.keys(pre).filter((c) => !normalizedValuesEqual(pre[c], post[c]));
          if (changed.length === 0) continue;
          rowDiffs.push({
            table: tDef.name,
            op: "UPDATE",
            pk,
            pkKey,
            before: structuredClone(pre),
            after: structuredClone(post),
            changedColumns: changed,
            beforeHash: await hashRow(pre),
            afterHash: await hashRow(post),
          });
          addBreakdown(tDef.name, "root", pkKey);
        }

        if (changedCount > 0 && rowDiffs.length === 0 && changedCount !== preRows.length) {
          pkMutatedOrHiddenChange = true;
          irreversibilityReasons.push(`SQLite reported ${changedCount} changed rows, mismatching pre-image lookup.`);
        }
      } else {
        for (const pre of preRows) {
          const pk = this.extractPk(tDef, pre);
          const pkKey = formatPkKey(pk);
          rowDiffs.push({
            table: tDef.name,
            op: "UPDATE",
            pk,
            pkKey,
            before: structuredClone(pre),
            after: null,
            changedColumns: stmt.modifiedColumns,
            beforeHash: await hashRow(pre),
            afterHash: null,
          });
          addBreakdown(tDef.name, "root", pkKey);
        }
        if (preRows.length > 500) {
          irreversibilityReasons.push(`UPDATE touches ${preRows.length} rows (>500 preview cap).`);
        }
      }
    } else if (stmt.category.startsWith("DDL_") || stmt.category.startsWith("OPAQUE_")) {
      irreversibilityReasons.push(`Statement '${stmt.verb}' (${stmt.category}) cannot be reversed via row-level UNDO.sql.`);
    }

    const rootDiffs = rowDiffs.filter((d) => d.op === "DELETE" || d.op === "UPDATE" || d.op === "INSERT");
    const cascadeDiffs = rowDiffs.filter((d) => d.op === "CASCADE_DELETE" || d.op === "CASCADE_SET_NULL");

    const preImageRootHash = await sha256Hex(
      rootDiffs.map((d) => `${d.table}:${d.pkKey}:${d.beforeHash ?? "NEW"}`).sort().join("|")
    );
    const cascadeRootHash = await sha256Hex(
      cascadeDiffs.map((d) => `${d.table}:${d.pkKey}:${d.beforeHash ?? "NEW"}`).sort().join("|")
    );
    const orderedPkKeys = rowDiffs.map((d) => `${d.table}:${d.pkKey}`).sort();
    const planHash = await computePlanHash({
      normalizedSql: stmt?.normalized ?? sql,
      targetTable,
      preImageRootHash,
      cascadeRootHash,
      orderedPkKeys,
    });

    const graph = targetTable
      ? computeCascadeGraph(catalog, targetTable, stmt?.category === "DML_UPDATE" ? "UPDATE" : "DELETE", rootDiffs.length)
      : null;

    const undoPlan = await compileUndoPlan({
      dialect: "sqlite",
      catalog,
      diffs: rowDiffs,
      topologicalOrder: graph?.topologicalRestoreOrder ?? (targetTable ? [targetTable] : []),
      planHash,
      preImageRootHash,
      postImageRootHash: await sha256Hex(
        rowDiffs.map((d) => `${d.table}:${d.pkKey}:${d.afterHash ?? "DEL"}`).sort().join("|")
      ),
      forceIrreversibleReasons: irreversibilityReasons,
    });

    const tableBreakdown = Array.from(breakdown.entries()).map(([k, v]) => ({
      table: k.split(":")[0]!,
      role: v.role,
      rowCount: v.count,
      samplePks: v.pks,
    }));

    return {
      blast: {
        targetTable,
        operation: stmt?.verb ?? "UNKNOWN",
        rootRowCount: rootDiffs.length,
        cascadeRowCount: cascadeDiffs.length,
        totalAffectedRows: rowDiffs.length,
        tableBreakdown,
        rowDiffs,
        preImageRootHash,
        cascadeRootHash,
        planHash,
        reversible: undoPlan.reversible,
        irreversibilityReasons: undoPlan.irreversibilityReasons,
        triggerWarnings,
      },
      undoPlan,
      pkMutatedOrHiddenChange,
    };
  }

  /**
   * Executes an approved SQL mutation INSIDE `BEGIN IMMEDIATE` with ATOMIC dependency-set ToCToU CAS verification,
   * refuses multi-statement payloads (executing ONLY the single verified statement), AND captures REAL
   * post-commit row snapshots inside the same transaction so non-deterministic UPDATEs (`randomblob`, `now()`)
   * always produce exact CAS undo hashes!
   */
  async commitApprovedMutation(
    sql: string,
    expectedPlanHash: string
  ): Promise<{
    committed: boolean;
    abortedReason?: string;
    blast: BlastRadiusReport;
    undoPlan: UndoPlan;
  }> {
    const preAnalysis = analyzeSqlBatch(sql, "sqlite");
    if (preAnalysis.statementCount !== 1) {
      const catalog = this.introspectSchema();
      const fresh = await this.computeLiveSnapshotBlast(sql, catalog);
      return {
        committed: false,
        abortedReason: `MULTI_STATEMENT_COMMIT_REFUSED: Expected exactly 1 SQL statement, found ${preAnalysis.statementCount}. Zero rows modified.`,
        blast: fresh.blast,
        undoPlan: fresh.undoPlan,
      };
    }

    const singleStmt = preAnalysis.statements[0]!;

    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const catalog = this.introspectSchema();
      const fresh = await this.computeLiveSnapshotBlast(singleStmt.raw, catalog);

      if (fresh.blast.planHash !== expectedPlanHash) {
        this.db.exec("ROLLBACK;");
        return {
          committed: false,
          abortedReason: `TOCTOU_DRIFT_ABORT: Live root or cascaded dependency rows changed between preview (${expectedPlanHash.slice(0, 12)}) and commit (${fresh.blast.planHash.slice(0, 12)}). Transaction rolled back cleanly with 0 rows modified.`,
          blast: fresh.blast,
          undoPlan: fresh.undoPlan,
        };
      }

      // Execute ONLY the exact analyzed single statement
      this.db.exec(singleStmt.raw);

      // Re-fetch REAL post-commit row images inside the same transaction for UPDATEs so
      // non-deterministic expressions (`randomblob()`, `datetime('now')`) have exact CAS hashes!
      let finalDiffs = fresh.blast.rowDiffs;
      let finalUndoPlan = fresh.undoPlan;
      if (singleStmt.category === "DML_UPDATE" && fresh.blast.targetTable && fresh.undoPlan.reversible) {
        const tDef = catalog.tables.find((t) => t.name.toLowerCase() === fresh.blast.targetTable!.toLowerCase());
        if (tDef && tDef.primaryKey.length > 0) {
          const actualPostRows = this.fetchRowsByPks(
            tDef,
            fresh.blast.rowDiffs.filter((d) => d.op === "UPDATE").map((d) => d.pk)
          );
          const postByPk = new Map<string, Record<string, unknown>>();
          for (const pr of actualPostRows) postByPk.set(formatPkKey(this.extractPk(tDef, pr)), pr);

          const updatedDiffs: RowDiffEntry[] = [];
          for (const d of fresh.blast.rowDiffs) {
            if (d.op === "UPDATE" && d.before) {
              const actualAfter = postByPk.get(d.pkKey) ?? d.after;
              if (actualAfter) {
                const changed = Object.keys(d.before).filter((c) => !normalizedValuesEqual(d.before![c], actualAfter[c]));
                updatedDiffs.push({
                  ...d,
                  after: structuredClone(actualAfter),
                  changedColumns: changed.length > 0 ? changed : d.changedColumns,
                  afterHash: await hashRow(actualAfter),
                });
                continue;
              }
            }
            updatedDiffs.push(d);
          }

          finalDiffs = updatedDiffs;
          const postImageRootHash = await sha256Hex(
            finalDiffs.map((d) => `${d.table}:${d.pkKey}:${d.afterHash ?? "DEL"}`).sort().join("|")
          );
          finalUndoPlan = await compileUndoPlan({
            dialect: "sqlite",
            catalog,
            diffs: finalDiffs,
            topologicalOrder: fresh.undoPlan.topologicalOrder,
            planHash: fresh.blast.planHash,
            preImageRootHash: fresh.blast.preImageRootHash,
            postImageRootHash,
          });
        }
      }

      this.db.exec("COMMIT;");
      return {
        committed: true,
        blast: { ...fresh.blast, rowDiffs: finalDiffs },
        undoPlan: finalUndoPlan,
      };
    } catch (err) {
      if (this.db.inTransaction) {
        this.db.exec("ROLLBACK;");
      }
      throw err;
    }
  }

  /**
   * Executes CAS-guarded surgical UNDO atomically inside `BEGIN IMMEDIATE`.
   */
  async executeSurgicalUndo(
    diffs: RowDiffEntry[],
    undoPlan: UndoPlan
  ): Promise<{
    undone: boolean;
    restoredRows: number;
    abortedReason?: string;
  }> {
    if (!undoPlan.reversible || undoPlan.statements.length === 0) {
      return {
        undone: false,
        restoredRows: 0,
        abortedReason: `IRREVERSIBLE: ${undoPlan.irreversibilityReasons.join(" ")}`,
      };
    }

    const catalog = this.introspectSchema();
    const tableMap = new Map(catalog.tables.map((t) => [t.name.toLowerCase(), t]));

    this.db.exec("BEGIN IMMEDIATE;");
    try {
      for (const diff of diffs) {
        const tDef = tableMap.get(diff.table.toLowerCase());
        if (!tDef) {
          this.db.exec("ROLLBACK;");
          return { undone: false, restoredRows: 0, abortedReason: `Table '${diff.table}' no longer exists.` };
        }
        const wherePk = tDef.primaryKey
          .map((pk) => `${sqlIdentSafe(pk)} = ${sqlLiteral(diff.pk[pk], "sqlite")}`)
          .join(" AND ");
        const rawCur = this.db
          .query(`SELECT * FROM ${sqlIdentSafe(tDef.name)} WHERE ${wherePk}`)
          .get() as Record<string, unknown> | null;
        const current = rawCur ? normalizeRow(rawCur) : null;

        if (diff.op === "DELETE" || diff.op === "CASCADE_DELETE") {
          if (current) {
            this.db.exec("ROLLBACK;");
            return {
              undone: false,
              restoredRows: 0,
              abortedReason: `CAS_DRIFT_DETECTED: Row ${diff.table}(${diff.pkKey}) was re-created concurrently after delete.`,
            };
          }
        } else if (diff.op === "UPDATE" || diff.op === "CASCADE_SET_NULL" || diff.op === "INSERT") {
          if (!current) {
            this.db.exec("ROLLBACK;");
            return {
              undone: false,
              restoredRows: 0,
              abortedReason: `CAS_DRIFT_DETECTED: Row ${diff.table}(${diff.pkKey}) was deleted concurrently.`,
            };
          }
          const curHash = await hashRow(current);
          if (diff.afterHash && curHash !== diff.afterHash) {
            this.db.exec("ROLLBACK;");
            return {
              undone: false,
              restoredRows: 0,
              abortedReason: `CAS_DRIFT_DETECTED: Row ${diff.table}(${diff.pkKey}) was modified concurrently after commit. Undo aborted cleanly to protect live traffic.`,
            };
          }
        }
      }

      for (const st of undoPlan.statements) {
        this.db.exec(st.sql);
      }

      this.db.exec("COMMIT;");
      return { undone: true, restoredRows: undoPlan.statements.length };
    } catch (err) {
      if (this.db.inTransaction) {
        this.db.exec("ROLLBACK;");
      }
      throw err;
    }
  }

  close(): void {
    this.db.close();
  }
}

/** Seeds a realistic SaaS SQLite database with real FK ON DELETE CASCADE + SET NULL constraints. */
export function seedDemoSqliteDb(dbPath: string): SqliteAirlockAdapter {
  const adapter = new SqliteAirlockAdapter(dbPath);
  adapter.db.exec(`
    PRAGMA foreign_keys = ON;
    DROP TABLE IF EXISTS audit_logs;
    DROP TABLE IF EXISTS invoices;
    DROP TABLE IF EXISTS orders;
    DROP TABLE IF EXISTS users;
    DROP TABLE IF EXISTS organizations;

    CREATE TABLE organizations (
      id INTEGER PRIMARY KEY,
      slug TEXT NOT NULL,
      plan TEXT NOT NULL,
      mrr_cents INTEGER NOT NULL
    );

    CREATE TABLE users (
      id INTEGER PRIMARY KEY,
      org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      email TEXT NOT NULL,
      role TEXT NOT NULL,
      status TEXT NOT NULL
    );

    CREATE TABLE orders (
      id INTEGER PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      amount_cents INTEGER NOT NULL,
      status TEXT NOT NULL
    );

    CREATE TABLE invoices (
      id INTEGER PRIMARY KEY,
      order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
      invoice_no TEXT NOT NULL,
      paid INTEGER NOT NULL
    );

    CREATE TABLE audit_logs (
      id INTEGER PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
      action TEXT NOT NULL
    );

    INSERT INTO organizations (id, slug, plan, mrr_cents) VALUES
      (1, 'acme-enterprise', 'enterprise', 450000),
      (2, 'contest-media', 'pro', 120000),
      (3, 'attestation-labs', 'enterprise', 680000),
      (4, 'qa-sandbox', 'trial', 0);

    INSERT INTO users (id, org_id, email, role, status) VALUES
      (101, 1, 'cto@acme.io', 'admin', 'active'),
      (102, 2, 'billing@contest-media.com', 'owner', 'active'),
      (103, 3, 'finance@attestation.ai', 'owner', 'active'),
      (104, 1, 'latest-ops@acme.io', 'member', 'active'),
      (105, 4, 'qa-test-01@sandbox.local', 'member', 'trial'),
      (106, 4, 'qa-test-02@sandbox.local', 'member', 'trial');

    INSERT INTO orders (id, user_id, amount_cents, status) VALUES
      (201, 101, 150000, 'paid'),
      (202, 102, 120000, 'paid'),
      (203, 102, 85000, 'paid'),
      (204, 103, 340000, 'paid'),
      (205, 103, 340000, 'paid'),
      (206, 104, 49000, 'paid'),
      (207, 105, 0, 'trial'),
      (208, 106, 0, 'trial');

    INSERT INTO invoices (id, order_id, invoice_no, paid) VALUES
      (301, 201, 'INV-2026-001', 1),
      (302, 202, 'INV-2026-002', 1),
      (303, 203, 'INV-2026-003', 1),
      (304, 204, 'INV-2026-004', 1),
      (305, 205, 'INV-2026-005', 1),
      (306, 206, 'INV-2026-006', 1),
      (307, 207, 'INV-2026-007', 0),
      (308, 208, 'INV-2026-008', 0);

    INSERT INTO audit_logs (id, user_id, action) VALUES
      (401, 102, 'invoice.paid'),
      (402, 103, 'sso.configured'),
      (403, 104, 'deploy.prod'),
      (404, 105, 'trial.started'),
      (405, 101, 'org.created');
  `);
  return adapter;
}
