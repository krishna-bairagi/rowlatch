import { computeCascadeGraph } from "./cascade.ts";
import { analyzeSqlBatch } from "./sql-ast.ts";
import type { BlastRadiusReport, RowDiffEntry, SchemaCatalog, TableDef } from "./types.ts";
import { compileUndoPlan, computePlanHash, formatPkKey, hashRow, sha256Hex } from "./undo.ts";

/**
 * Pure-TypeScript Relational SQL Execution Engine (ZERO deps, runs in Browser, Bun & Node).
 * Supports real tables, PKs, recursive FK ON DELETE CASCADE & ON DELETE SET NULL,
 * snapshot pre-image diffing, CAS ToCToU commit checks, concurrent traffic injection,
 * and CAS-guarded surgical UNDO execution — powering our zero-mock Vercel Playground!
 */
export class MiniRelationalDb {
  readonly catalog: SchemaCatalog;
  private readonly tables = new Map<string, Array<Record<string, unknown>>>();

  constructor(catalog: SchemaCatalog, initialData: Record<string, Array<Record<string, unknown>>>) {
    this.catalog = structuredClone(catalog);
    for (const t of this.catalog.tables) {
      const rows = (initialData[t.name] ?? []).map((r) => structuredClone(r));
      this.tables.set(t.name.toLowerCase(), rows);
    }
    this.refreshRowCounts();
  }

  private refreshRowCounts(): void {
    for (const t of this.catalog.tables) {
      t.rowCountEstimate = this.tables.get(t.name.toLowerCase())?.length ?? 0;
    }
  }

  getRows(tableName: string): Array<Record<string, unknown>> {
    return (this.tables.get(tableName.toLowerCase()) ?? []).map((r) => structuredClone(r));
  }

  getAllData(): Record<string, Array<Record<string, unknown>>> {
    const out: Record<string, Array<Record<string, unknown>>> = {};
    for (const t of this.catalog.tables) {
      out[t.name] = this.getRows(t.name);
    }
    return out;
  }

  private getTableDef(name: string): TableDef | undefined {
    return this.catalog.tables.find((t) => t.name.toLowerCase() === name.toLowerCase());
  }

  private extractPk(tDef: TableDef, row: Record<string, unknown>): Record<string, unknown> {
    const pk: Record<string, unknown> = {};
    for (const col of tDef.primaryKey) {
      pk[col] = row[col];
    }
    return pk;
  }

  /** Evaluates SQL WHERE predicates (`=`, `!=`, `<>`, `<`, `>`, `<=`, `>=`, `LIKE`, `ILIKE`, `IN`, `IS NULL`, `IS NOT NULL`, `AND`, `OR`, `NOT`). */
  matchesWhere(row: Record<string, unknown>, whereClause: string | null): boolean {
    if (!whereClause || whereClause.trim() === "") return true;
    const expr = stripOuterParens(whereClause.trim());

    // Split top-level OR
    const orParts = splitTopLevelKeyword(expr, "OR");
    if (orParts.length > 1) {
      return orParts.some((part) => this.matchesWhere(row, part));
    }

    // Split top-level AND
    const andParts = splitTopLevelKeyword(expr, "AND");
    if (andParts.length > 1) {
      return andParts.every((part) => this.matchesWhere(row, part));
    }

    if (/^NOT\s+/i.test(expr)) {
      return !this.matchesWhere(row, expr.replace(/^NOT\s+/i, ""));
    }

    if (/^TRUE$/i.test(expr)) return true;
    if (/^FALSE$/i.test(expr)) return false;

    // col IS NOT NULL / col IS NULL
    const isNullM = /^"?([A-Za-z_][A-Za-z0-9_]*)"?\s+IS\s+(NOT\s+)?NULL$/i.exec(expr);
    if (isNullM) {
      const val = getRowValueCaseInsensitive(row, isNullM[1]!);
      return isNullM[2] ? val !== null && val !== undefined : val === null || val === undefined;
    }

    // col [NOT] IN (...)
    const inM = /^"?([A-Za-z_][A-Za-z0-9_]*)"?\s+(NOT\s+)?IN\s*\((.+)\)$/i.exec(expr);
    if (inM) {
      const val = getRowValueCaseInsensitive(row, inM[1]!);
      const list = splitCommaTopLevel(inM[3]!).map(parseLiteral);
      const found = list.some((item) => valuesEqual(val, item));
      return inM[2] ? !found : found;
    }

    // col [NOT] LIKE / ILIKE 'pat'
    const likeM = /^"?([A-Za-z_][A-Za-z0-9_]*)"?\s+(NOT\s+)?(I?LIKE)\s+'((?:''|[^'])*)'$/i.exec(expr);
    if (likeM) {
      const val = getRowValueCaseInsensitive(row, likeM[1]!);
      const pat = likeM[4]!.replaceAll("''", "'");
      const matched = val !== null && val !== undefined && matchSqlLike(String(val), pat, true);
      return likeM[2] ? !matched : matched;
    }

    // Binary comparisons: lhs (=|!=|<>|<=|>=|<|>) rhs
    const cmpM = /^(.+?)\s*(=|!=|<>|<=|>=|<|>)\s*(.+)$/.exec(expr);
    if (cmpM) {
      const lhs = resolveOperand(row, cmpM[1]!.trim());
      const op = cmpM[2]!;
      const rhs = resolveOperand(row, cmpM[3]!.trim());
      if (op === "=") return valuesEqual(lhs, rhs);
      if (op === "!=" || op === "<>") return !valuesEqual(lhs, rhs);
      if (lhs === null || rhs === null || lhs === undefined || rhs === undefined) return false;
      if (typeof lhs === "number" && typeof rhs === "number") {
        if (op === "<") return lhs < rhs;
        if (op === ">") return lhs > rhs;
        if (op === "<=") return lhs <= rhs;
        if (op === ">=") return lhs >= rhs;
      }
      const ls = String(lhs);
      const rs = String(rhs);
      if (op === "<") return ls < rs;
      if (op === ">") return ls > rs;
      if (op === "<=") return ls <= rs;
      if (op === ">=") return ls >= rs;
    }

    return false;
  }

  /** Executes a read-only SELECT preview without mutating data. */
  executeSelect(sql: string): { columns: string[]; rows: Array<Record<string, unknown>> } {
    const analysis = analyzeSqlBatch(sql, this.catalog.dialect);
    const stmt = analysis.statements[0];
    if (!stmt || stmt.category !== "READ_ONLY") {
      throw new Error(`Refused non-read-only query in executeSelect: ${stmt?.category ?? "UNKNOWN"}`);
    }
    const fromM = /\bFROM\s+"?([A-Za-z_][A-Za-z0-9_]*)"?/i.exec(stmt.raw);
    if (!fromM) return { columns: [], rows: [] };
    const tableName = fromM[1]!.toLowerCase();
    const allRows = this.tables.get(tableName) ?? [];
    let filtered = allRows.filter((r) => this.matchesWhere(r, stmt.whereClause));
    if (stmt.limitValue !== null && stmt.limitValue >= 0) {
      filtered = filtered.slice(0, stmt.limitValue);
    }
    const cols = filtered[0] ? Object.keys(filtered[0]) : (this.getTableDef(tableName)?.columns.map((c) => c.name) ?? []);
    return { columns: cols, rows: filtered.map((r) => structuredClone(r)) };
  }

  /**
   * Computes exact read-only snapshot blast radius, recursive FK cascades, row diffs,
   * preImageRootHash, planHash, and CAS-guarded surgical UNDO.sql WITHOUT mutating a single row.
   */
  async simulateBlastRadius(sql: string): Promise<{
    blast: BlastRadiusReport;
    undoPlan: Awaited<ReturnType<typeof compileUndoPlan>>;
  }> {
    const analysis = analyzeSqlBatch(sql, this.catalog.dialect);
    const stmt = analysis.statements[0];
    const targetTable = stmt?.targetTable?.toLowerCase() ?? null;
    const tDef = targetTable ? this.getTableDef(targetTable) : undefined;
    const rowDiffs: RowDiffEntry[] = [];
    const tableBreakdownMap = new Map<string, { role: "root" | "cascade_delete" | "cascade_set_null" | "cascade_update"; count: number; pks: string[] }>();
    const irreversibilityReasons: string[] = [];
    const triggerWarnings: string[] = [];

    if (tDef?.hasTriggers) {
      triggerWarnings.push(`Table '${tDef.name}' has active triggers (${(tDef.triggers ?? []).join(", ")})`);
    }

    const recordBreakdown = (table: string, role: "root" | "cascade_delete" | "cascade_set_null" | "cascade_update", pkKey: string) => {
      const key = `${table}:${role}`;
      const existing = tableBreakdownMap.get(key) ?? { role, count: 0, pks: [] };
      existing.count++;
      if (existing.pks.length < 6) existing.pks.push(pkKey);
      tableBreakdownMap.set(key, existing);
    };

    if (!stmt || !targetTable || !tDef) {
      if (stmt && stmt.category.startsWith("DDL_")) {
        irreversibilityReasons.push(`DDL operation (${stmt.verb}) is not reversible via row-level UNDO.sql.`);
      } else {
        irreversibilityReasons.push("Target table not found or statement is opaque.");
      }
    } else if (stmt.category === "DML_DELETE" || stmt.category === "DDL_TRUNCATE") {
      if (stmt.category === "DDL_TRUNCATE") {
        irreversibilityReasons.push("TRUNCATE bypasses row-level logging and requires backup/PITR to reverse.");
      }
      const rootRows = this.tables.get(targetTable) ?? [];
      const matched = stmt.category === "DDL_TRUNCATE" ? rootRows : rootRows.filter((r) => this.matchesWhere(r, stmt.whereClause));

      // Recursive BFS across FK ON DELETE CASCADE / SET NULL
      const deletedByTable = new Map<string, Array<Record<string, unknown>>>();
      deletedByTable.set(targetTable, matched);

      for (const row of matched) {
        const pk = this.extractPk(tDef, row);
        const pkKey = formatPkKey(pk);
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
        recordBreakdown(tDef.name, "root", pkKey);
      }

      const queue: Array<{ table: string; rows: Array<Record<string, unknown>> }> = [{ table: targetTable, rows: matched }];
      const seenDeletedKeys = new Set<string>(matched.map((r) => `${targetTable}:${formatPkKey(this.extractPk(tDef, r))}`));

      while (queue.length > 0) {
        const cur = queue.shift()!;
        if (cur.rows.length === 0) continue;

        const childFks = this.catalog.foreignKeys.filter((fk) => fk.toTable.toLowerCase() === cur.table);
        for (const fk of childFks) {
          const childDef = this.getTableDef(fk.fromTable);
          if (!childDef) continue;
          const parentVals = new Set(cur.rows.map((r) => r[fk.toColumn]));
          const childRows = this.tables.get(fk.fromTable.toLowerCase()) ?? [];
          const affectedChildren = childRows.filter((cr) => parentVals.has(cr[fk.fromColumn]));
          if (affectedChildren.length === 0) continue;

          if (fk.onDelete === "CASCADE" || stmt.category === "DDL_TRUNCATE") {
            const newlyDeleted: Array<Record<string, unknown>> = [];
            for (const cr of affectedChildren) {
              const cPk = this.extractPk(childDef, cr);
              const cPkKey = formatPkKey(cPk);
              const uniq = `${childDef.name.toLowerCase()}:${cPkKey}`;
              if (seenDeletedKeys.has(uniq)) continue;
              seenDeletedKeys.add(uniq);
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
              recordBreakdown(childDef.name, "cascade_delete", cPkKey);
            }
            if (newlyDeleted.length > 0) {
              queue.push({ table: childDef.name.toLowerCase(), rows: newlyDeleted });
            }
          } else if (fk.onDelete === "SET NULL") {
            for (const cr of affectedChildren) {
              const cPk = this.extractPk(childDef, cr);
              const cPkKey = formatPkKey(cPk);
              const after = { ...structuredClone(cr), [fk.fromColumn]: null };
              rowDiffs.push({
                table: childDef.name,
                op: "CASCADE_SET_NULL",
                pk: cPk,
                pkKey: cPkKey,
                before: structuredClone(cr),
                after,
                changedColumns: [fk.fromColumn],
                beforeHash: await hashRow(cr),
                afterHash: await hashRow(after),
              });
              recordBreakdown(childDef.name, "cascade_set_null", cPkKey);
            }
          }
        }
      }
    } else if (stmt.category === "DML_UPDATE") {
      const assignments = parseSetClause(stmt.raw);
      const rootRows = this.tables.get(targetTable) ?? [];
      const matched = rootRows.filter((r) => this.matchesWhere(r, stmt.whereClause));
      for (const row of matched) {
        const after = structuredClone(row);
        const changed: string[] = [];
        for (const [col, val] of Object.entries(assignments)) {
          if (!valuesEqual(row[col], val)) {
            after[col] = val;
            changed.push(col);
          }
        }
        if (changed.length === 0) continue;
        const pk = this.extractPk(tDef, row);
        const pkKey = formatPkKey(pk);
        rowDiffs.push({
          table: tDef.name,
          op: "UPDATE",
          pk,
          pkKey,
          before: structuredClone(row),
          after,
          changedColumns: changed,
          beforeHash: await hashRow(row),
          afterHash: await hashRow(after),
        });
        recordBreakdown(tDef.name, "root", pkKey);
      }
    } else if (stmt.category === "DML_INSERT") {
      const inserted = parseInsertValues(stmt.raw, tDef);
      for (const row of inserted) {
        const pk = this.extractPk(tDef, row);
        const pkKey = formatPkKey(pk);
        rowDiffs.push({
          table: tDef.name,
          op: "INSERT",
          pk,
          pkKey,
          before: null,
          after: structuredClone(row),
          changedColumns: Object.keys(row),
          beforeHash: null,
          afterHash: await hashRow(row),
        });
        recordBreakdown(tDef.name, "root", pkKey);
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
      ? computeCascadeGraph(this.catalog, targetTable, stmt?.category === "DML_UPDATE" ? "UPDATE" : "DELETE", rootDiffs.length)
      : null;

    const undoPlan = await compileUndoPlan({
      dialect: this.catalog.dialect,
      catalog: this.catalog,
      diffs: rowDiffs,
      topologicalOrder: graph?.topologicalRestoreOrder ?? (targetTable ? [targetTable] : []),
      planHash,
      preImageRootHash,
      postImageRootHash: await sha256Hex(
        rowDiffs.map((d) => `${d.table}:${d.pkKey}:${d.afterHash ?? "DEL"}`).sort().join("|")
      ),
      forceIrreversibleReasons: irreversibilityReasons,
    });

    const tableBreakdown = Array.from(tableBreakdownMap.entries()).map(([k, v]) => ({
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
    };
  }

  /**
   * Commits a previously simulated SQL mutation WITH strict Compare-And-Swap (ToCToU) check!
   * Re-simulates against current live rows: if `planHash` drifted because concurrent traffic
   * changed any affected row since preview, aborts with TOCTOU_DRIFT_ABORT and leaves DB untouched.
   */
  async commitWithCas(sql: string, expectedPlanHash: string): Promise<{
    committed: boolean;
    abortedReason?: string;
    blast: BlastRadiusReport;
    undoPlan: Awaited<ReturnType<typeof compileUndoPlan>>;
  }> {
    const fresh = await this.simulateBlastRadius(sql);
    if (fresh.blast.planHash !== expectedPlanHash) {
      return {
        committed: false,
        abortedReason: `TOCTOU_DRIFT_ABORT: Live rows changed between preview (${expectedPlanHash.slice(0, 12)}) and commit (${fresh.blast.planHash.slice(0, 12)}). Zero rows mutated.`,
        blast: fresh.blast,
        undoPlan: fresh.undoPlan,
      };
    }

    for (const diff of fresh.blast.rowDiffs) {
      const tKey = diff.table.toLowerCase();
      const rows = this.tables.get(tKey) ?? [];
      const tDef = this.getTableDef(diff.table)!;
      if (diff.op === "DELETE" || diff.op === "CASCADE_DELETE") {
        this.tables.set(
          tKey,
          rows.filter((r) => formatPkKey(this.extractPk(tDef, r)) !== diff.pkKey)
        );
      } else if ((diff.op === "UPDATE" || diff.op === "CASCADE_SET_NULL") && diff.after) {
        const idx = rows.findIndex((r) => formatPkKey(this.extractPk(tDef, r)) === diff.pkKey);
        if (idx !== -1) rows[idx] = structuredClone(diff.after);
      } else if (diff.op === "INSERT" && diff.after) {
        rows.push(structuredClone(diff.after));
      }
    }
    this.refreshRowCounts();
    return { committed: true, blast: fresh.blast, undoPlan: fresh.undoPlan };
  }

  /** Simulates a concurrent live production write (e.g., new customer signup or live row edit). */
  insertConcurrentRow(tableName: string, row: Record<string, unknown>): void {
    const rows = this.tables.get(tableName.toLowerCase());
    if (!rows) throw new Error(`Unknown table '${tableName}'`);
    rows.push(structuredClone(row));
    this.refreshRowCounts();
  }

  mutateConcurrentRow(tableName: string, pkCol: string, pkVal: unknown, patch: Record<string, unknown>): boolean {
    const rows = this.tables.get(tableName.toLowerCase());
    if (!rows) return false;
    const row = rows.find((r) => valuesEqual(r[pkCol], pkVal));
    if (!row) return false;
    Object.assign(row, patch);
    return true;
  }

  /**
   * Executes CAS-guarded surgical UNDO: verifies every affected row still matches its post-commit
   * state before restoring pre-images in FK topological order, leaving concurrent live rows untouched!
   */
  async executeUndoWithCas(diffs: RowDiffEntry[], topologicalOrder: string[]): Promise<{
    undone: boolean;
    restoredRows: number;
    abortedReason?: string;
  }> {
    // Phase 1: CAS verification BEFORE touching any row
    for (const diff of diffs) {
      const tKey = diff.table.toLowerCase();
      const tDef = this.getTableDef(diff.table)!;
      const rows = this.tables.get(tKey) ?? [];
      const cur = rows.find((r) => formatPkKey(this.extractPk(tDef, r)) === diff.pkKey);

      if (diff.op === "DELETE" || diff.op === "CASCADE_DELETE") {
        if (cur) {
          return {
            undone: false,
            restoredRows: 0,
            abortedReason: `CAS_DRIFT_DETECTED: Row ${diff.table}(${diff.pkKey}) was re-created by concurrent traffic after delete. Aborted undo cleanly.`,
          };
        }
      } else if (diff.op === "UPDATE" || diff.op === "CASCADE_SET_NULL" || diff.op === "INSERT") {
        if (!cur) {
          return {
            undone: false,
            restoredRows: 0,
            abortedReason: `CAS_DRIFT_DETECTED: Row ${diff.table}(${diff.pkKey}) was deleted concurrently. Aborted undo cleanly.`,
          };
        }
        const curHash = await hashRow(cur);
        if (curHash !== diff.afterHash) {
          return {
            undone: false,
            restoredRows: 0,
            abortedReason: `CAS_DRIFT_DETECTED: Row ${diff.table}(${diff.pkKey}) was modified concurrently after commit. Aborted undo cleanly so live traffic is never clobbered.`,
          };
        }
      }
    }

    // Phase 2: Restore in FK topological order (parent before child for deletes)
    const orderIdx = new Map<string, number>();
    topologicalOrder.forEach((t, i) => orderIdx.set(t.toLowerCase(), i));
    const sorted = [...diffs].sort((a, b) => {
      const oa = orderIdx.get(a.table.toLowerCase()) ?? 999;
      const ob = orderIdx.get(b.table.toLowerCase()) ?? 999;
      return oa - ob;
    });

    for (const diff of sorted) {
      const tKey = diff.table.toLowerCase();
      const tDef = this.getTableDef(diff.table)!;
      const rows = this.tables.get(tKey) ?? [];
      if ((diff.op === "DELETE" || diff.op === "CASCADE_DELETE") && diff.before) {
        rows.push(structuredClone(diff.before));
      } else if ((diff.op === "UPDATE" || diff.op === "CASCADE_SET_NULL") && diff.before) {
        const idx = rows.findIndex((r) => formatPkKey(this.extractPk(tDef, r)) === diff.pkKey);
        if (idx !== -1) rows[idx] = structuredClone(diff.before);
      } else if (diff.op === "INSERT") {
        this.tables.set(
          tKey,
          rows.filter((r) => formatPkKey(this.extractPk(tDef, r)) !== diff.pkKey)
        );
      }
    }
    this.refreshRowCounts();
    return { undone: true, restoredRows: sorted.length };
  }
}

// --- Helpers ---

function stripOuterParens(expr: string): string {
  let s = expr.trim();
  while (s.startsWith("(") && s.endsWith(")")) {
    let depth = 0;
    let wraps = true;
    let inStr = false;
    for (let i = 0; i < s.length - 1; i++) {
      const c = s[i]!;
      if (c === "'") inStr = !inStr;
      if (inStr) continue;
      if (c === "(") depth++;
      if (c === ")") depth--;
      if (depth === 0) {
        wraps = false;
        break;
      }
    }
    if (!wraps) break;
    s = s.slice(1, -1).trim();
  }
  return s;
}

function splitTopLevelKeyword(expr: string, kw: "AND" | "OR"): string[] {
  const parts: string[] = [];
  let depth = 0;
  let inStr = false;
  let start = 0;
  const rx = new RegExp(`^\\s+${kw}\\s+`, "i");

  for (let i = 0; i < expr.length; i++) {
    const c = expr[i]!;
    if (c === "'") {
      if (inStr && expr[i + 1] === "'") {
        i++;
        continue;
      }
      inStr = !inStr;
      continue;
    }
    if (inStr) continue;
    if (c === "(") depth++;
    else if (c === ")" && depth > 0) depth--;
    else if (depth === 0) {
      const m = rx.exec(expr.slice(i));
      if (m) {
        parts.push(expr.slice(start, i).trim());
        i += m[0].length - 1;
        start = i + 1;
      }
    }
  }
  parts.push(expr.slice(start).trim());
  return parts.filter((p) => p.length > 0);
}

function splitCommaTopLevel(str: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let inStr = false;
  let start = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str[i]!;
    if (c === "'") {
      if (inStr && str[i + 1] === "'") {
        i++;
        continue;
      }
      inStr = !inStr;
      continue;
    }
    if (inStr) continue;
    if (c === "(") depth++;
    else if (c === ")" && depth > 0) depth--;
    else if (c === "," && depth === 0) {
      out.push(str.slice(start, i).trim());
      start = i + 1;
    }
  }
  out.push(str.slice(start).trim());
  return out.filter((s) => s.length > 0);
}

function parseLiteral(raw: string): unknown {
  const s = raw.trim();
  if (/^NULL$/i.test(s)) return null;
  if (/^TRUE$/i.test(s)) return true;
  if (/^FALSE$/i.test(s)) return false;
  if (s.startsWith("'") && s.endsWith("'")) return s.slice(1, -1).replaceAll("''", "'");
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return Number(s);
  return s;
}

function getRowValueCaseInsensitive(row: Record<string, unknown>, col: string): unknown {
  if (col in row) return row[col];
  const lower = col.toLowerCase();
  for (const [k, v] of Object.entries(row)) {
    if (k.toLowerCase() === lower) return v;
  }
  return undefined;
}

function resolveOperand(row: Record<string, unknown>, raw: string): unknown {
  const s = raw.trim();
  if (s.startsWith("'") || /^NULL$/i.test(s) || /^TRUE$/i.test(s) || /^FALSE$/i.test(s) || /^-?\d+(?:\.\d+)?$/.test(s)) {
    return parseLiteral(s);
  }
  const cleanCol = s.replace(/^"|"$/g, "").split(".").pop()!;
  return getRowValueCaseInsensitive(row, cleanCol);
}

function valuesEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a === "number" && typeof b === "number") return a === b;
  if (a === null || b === null || a === undefined || b === undefined) return false;
  return String(a) === String(b);
}

function matchSqlLike(value: string, pattern: string, caseInsensitive: boolean): boolean {
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/%/g, ".*").replace(/_/g, ".");
  return new RegExp(`^${escaped}$`, caseInsensitive ? "i" : "").test(value);
}

function parseSetClause(sql: string): Record<string, unknown> {
  const m = /\bSET\s+([\s\S]+?)(?:\s+WHERE\b|\s+RETURNING\b|;|$)/i.exec(sql);
  if (!m) return {};
  const out: Record<string, unknown> = {};
  for (const part of splitCommaTopLevel(m[1]!)) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const col = part.slice(0, eq).trim().replace(/^"|"$/g, "");
    const val = parseLiteral(part.slice(eq + 1).trim());
    out[col] = val;
  }
  return out;
}

function parseInsertValues(sql: string, tDef: TableDef): Array<Record<string, unknown>> {
  const m = /\bINSERT\s+INTO\s+\S+\s*(?:\(([^)]+)\))?\s*VALUES\s*\(([^)]+)\)/i.exec(sql);
  if (!m) return [];
  const cols = m[1]
    ? m[1].split(",").map((c) => c.trim().replace(/^"|"$/g, ""))
    : tDef.columns.map((c) => c.name);
  const vals = splitCommaTopLevel(m[2]!).map(parseLiteral);
  const row: Record<string, unknown> = {};
  cols.forEach((c, idx) => {
    row[c] = vals[idx] ?? null;
  });
  return [row];
}
