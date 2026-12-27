import type { Dialect, RowDiffEntry, SchemaCatalog, UndoPlan, UndoStatement } from "./types.ts";

function bytesToHexUpper(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
}

/** Deterministic canonical JSON serialization (sorted object keys, safe bigint & Uint8Array BLOB support). */
export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "bigint") {
    return JSON.stringify({ __rowlatch_bigint__: value.toString() });
  }
  if (value instanceof Uint8Array) {
    return JSON.stringify({ __rowlatch_blob_hex__: bytesToHexUpper(value) });
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? JSON.stringify(value) : "null";
  }
  if (typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
  }
  return JSON.stringify(String(value));
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function hashRow(row: Record<string, unknown>): Promise<string> {
  return sha256Hex(canonicalJson(row));
}

export function formatPkKey(pk: Record<string, unknown>): string {
  const keys = Object.keys(pk).sort();
  return keys
    .map((k) => {
      const v = pk[k];
      if (typeof v === "bigint") return `${k}=${v.toString()}n`;
      if (v instanceof Uint8Array) return `${k}=X'${bytesToHexUpper(v)}'`;
      return `${k}=${JSON.stringify(v)}`;
    })
    .join("&");
}

export async function computePlanHash(params: {
  normalizedSql: string;
  targetTable: string | null;
  preImageRootHash: string;
  cascadeRootHash: string;
  orderedPkKeys: string[];
}): Promise<string> {
  return sha256Hex(canonicalJson(params));
}

export function sqlLiteral(value: unknown, dialect: Dialect): string {
  if (value === null || value === undefined) return "NULL";
  if (typeof value === "bigint") return value.toString();
  if (value instanceof Uint8Array) {
    const hex = bytesToHexUpper(value);
    return dialect === "postgres" ? `decode('${hex}', 'hex')` : `X'${hex}'`;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return "NULL";
    return String(value);
  }
  if (typeof value === "boolean") {
    return dialect === "postgres" ? (value ? "TRUE" : "FALSE") : (value ? "1" : "0");
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    if (typeof obj.__rowlatch_blob_hex__ === "string") {
      const hex = obj.__rowlatch_blob_hex__;
      return dialect === "postgres" ? `decode('${hex}', 'hex')` : `X'${hex}'`;
    }
    if (typeof obj.__rowlatch_bigint__ === "string" && /^-?\d+$/.test(obj.__rowlatch_bigint__)) {
      return obj.__rowlatch_bigint__;
    }
    return `'${JSON.stringify(value).replaceAll("'", "''")}'`;
  }
  return `'${String(value).replaceAll("'", "''")}'`;
}

export function quoteIdent(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

function casPredicate(col: string, val: unknown, dialect: Dialect): string {
  const qCol = quoteIdent(col);
  if (val === null || val === undefined) {
    return `${qCol} IS NULL`;
  }
  if (dialect === "postgres") {
    return `${qCol} IS NOT DISTINCT FROM ${sqlLiteral(val, dialect)}`;
  }
  return `${qCol} IS ${sqlLiteral(val, dialect)}`;
}

/**
 * Compiles an honest, fail-closed, Compare-And-Swap (CAS) guarded surgical UNDO.sql script
 * in exact FK topological restore order (parents restored before children on DELETE undo;
 * children removed before parents on INSERT undo).
 *
 * Refuses to fabricate broken SQL for PK-less tables, triggers, DDL, TRUNCATE, or oversized batches.
 */
export async function compileUndoPlan(params: {
  dialect: Dialect;
  catalog: SchemaCatalog;
  diffs: RowDiffEntry[];
  topologicalOrder: string[];
  planHash: string;
  preImageRootHash: string;
  postImageRootHash: string | null;
  maxUndoRows?: number;
  forceIrreversibleReasons?: string[];
}): Promise<UndoPlan> {
  const {
    dialect,
    catalog,
    diffs,
    topologicalOrder,
    planHash,
    preImageRootHash,
    postImageRootHash,
    maxUndoRows = 1000,
    forceIrreversibleReasons = [],
  } = params;

  const reasons = [...forceIrreversibleReasons];
  const tableMap = new Map(catalog.tables.map((t) => [t.name.toLowerCase(), t]));

  if (diffs.length === 0 && reasons.length === 0) {
    reasons.push("No affected rows captured for rollback.");
  }
  if (diffs.length > maxUndoRows) {
    reasons.push(`Affected row count (${diffs.length}) exceeds safe surgical undo cap (${maxUndoRows}). Use point-in-time snapshot restore.`);
  }

  for (const d of diffs) {
    const tDef = tableMap.get(d.table.toLowerCase());
    if (!tDef || tDef.primaryKey.length === 0) {
      reasons.push(`Table '${d.table}' has no verified primary key — cannot generate CAS-safe UNDO.sql.`);
    }
    if (tDef?.hasTriggers) {
      reasons.push(`Table '${d.table}' has active triggers (${(tDef.triggers ?? []).join(", ") || "unknown"}) — side effects cannot be guaranteed reversible by SQL.`);
    }
  }

  const uniqueReasons = Array.from(new Set(reasons));
  if (uniqueReasons.length > 0) {
    const comment =
      `-- RowLatch UNDO Plan: IRREVERSIBLE\n` +
      uniqueReasons.map((r) => `-- Reason: ${r}`).join("\n") +
      "\n";
    return {
      reversible: false,
      irreversibilityReasons: uniqueReasons,
      dialect,
      planHash,
      preImageRootHash,
      postImageRootHash,
      topologicalOrder,
      statements: [],
      undoSql: comment,
      undoSha256: await sha256Hex(comment),
    };
  }

  const orderIndex = new Map<string, number>();
  topologicalOrder.forEach((t, i) => orderIndex.set(t.toLowerCase(), i));

  // Order diffs so:
  // 1) DELETE / CASCADE_DELETE restored parent-first (lower topological index first)
  // 2) UPDATE / CASCADE_SET_NULL restored next
  // 3) INSERT deleted child-first (higher topological index first)
  const opWeight = (op: RowDiffEntry["op"]): number => {
    if (op === "DELETE" || op === "CASCADE_DELETE") return 0;
    if (op === "UPDATE" || op === "CASCADE_SET_NULL") return 1;
    return 2;
  };

  const sorted = [...diffs].sort((a, b) => {
    const wa = opWeight(a.op);
    const wb = opWeight(b.op);
    if (wa !== wb) return wa - wb;
    const oa = orderIndex.get(a.table.toLowerCase()) ?? 999;
    const ob = orderIndex.get(b.table.toLowerCase()) ?? 999;
    return wa === 2 ? ob - oa : oa - ob;
  });

  const statements: UndoStatement[] = [];

  for (const diff of sorted) {
    const tDef = tableMap.get(diff.table.toLowerCase())!;
    const generatedCols = new Set(tDef.columns.filter((c) => c.generated).map((c) => c.name.toLowerCase()));
    const hasIdentity = tDef.columns.some((c) => c.identity);
    const pkCols = tDef.primaryKey;

    if ((diff.op === "DELETE" || diff.op === "CASCADE_DELETE") && diff.before) {
      const writableCols = Object.keys(diff.before).filter((c) => !generatedCols.has(c.toLowerCase()));
      const colList = writableCols.map(quoteIdent).join(", ");
      const valList = writableCols.map((c) => sqlLiteral(diff.before![c], dialect)).join(", ");
      const overrideClause = dialect === "postgres" && hasIdentity ? " OVERRIDING SYSTEM VALUE" : "";
      const sql = `INSERT INTO ${quoteIdent(diff.table)} (${colList})${overrideClause} VALUES (${valList});`;
      statements.push({
        table: diff.table,
        op: "INSERT",
        sql,
        pkKey: diff.pkKey,
        expectedPostHash: null,
      });
    } else if ((diff.op === "UPDATE" || diff.op === "CASCADE_SET_NULL") && diff.before && diff.after) {
      const changed = diff.changedColumns.filter((c) => !generatedCols.has(c.toLowerCase()));
      if (changed.length === 0) continue;
      const setSql = changed.map((c) => `${quoteIdent(c)} = ${sqlLiteral(diff.before![c], dialect)}`).join(", ");
      const pkWhere = pkCols.map((pk) => casPredicate(pk, diff.pk[pk], dialect));
      // CAS guard: every changed column MUST still match its post-commit value so concurrent writes abort cleanly!
      const casWhere = changed.map((c) => casPredicate(c, diff.after![c], dialect));
      const sql = `UPDATE ${quoteIdent(diff.table)} SET ${setSql} WHERE ${[...pkWhere, ...casWhere].join(" AND ")};`;
      statements.push({
        table: diff.table,
        op: "UPDATE",
        sql,
        pkKey: diff.pkKey,
        expectedPostHash: diff.afterHash,
      });
    } else if (diff.op === "INSERT" && diff.after) {
      const pkWhere = pkCols.map((pk) => casPredicate(pk, diff.pk[pk], dialect));
      const allCols = Object.keys(diff.after).filter((c) => !generatedCols.has(c.toLowerCase()));
      const casWhere = allCols.filter((c) => !pkCols.includes(c)).map((c) => casPredicate(c, diff.after![c], dialect));
      const sql = `DELETE FROM ${quoteIdent(diff.table)} WHERE ${[...pkWhere, ...casWhere].join(" AND ")};`;
      statements.push({
        table: diff.table,
        op: "DELETE",
        sql,
        pkKey: diff.pkKey,
        expectedPostHash: diff.afterHash,
      });
    }
  }

  const header = [
    `-- RowLatch CAS-Guarded Surgical UNDO.sql`,
    `-- Plan Hash: ${planHash}`,
    `-- Pre-Image Root Hash: ${preImageRootHash}`,
    `-- Topological Restore Order: ${topologicalOrder.join(" -> ")}`,
    `-- Every UPDATE/DELETE includes Compare-And-Swap guards to prevent clobbering concurrent writes.`,
    `BEGIN;`,
  ];
  const body = statements.map((s) => s.sql);
  const footer = [`COMMIT;`];
  const undoSql = [...header, ...body, ...footer].join("\n") + "\n";

  return {
    reversible: true,
    irreversibilityReasons: [],
    dialect,
    planHash,
    preImageRootHash,
    postImageRootHash,
    topologicalOrder,
    statements,
    undoSql,
    undoSha256: await sha256Hex(undoSql),
  };
}
