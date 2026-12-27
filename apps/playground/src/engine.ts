import {
  analyzeMysqlInnoDbDdl, analyzeSqlBatch, computePlanHash, evaluateSql, evaluateOrmHookCommand, generateReceiptKeyPair, MiniRelationalDb,
  SAAS_DEMO_CATALOG, SAAS_DEMO_DATA, sha256Hex, signChangeReceipt, verifyChangeReceipt,
  type Dialect, type ChangeReceiptPayload, type MysqlInnoDbDdlFinding, type SignedChangeReceipt,
} from "@rowlatch/core";

export type PlaygroundDialect = Dialect | "mysql";

export type Input = {
  text: string;
  mode: "sql" | "orm_hook";
  actor: string;
  dialect: PlaygroundDialect;
  seconds: number;
};
export type Preview = Awaited<ReturnType<typeof evaluate>>;
export type Snapshot = Awaited<ReturnType<MiniRelationalDb["simulateBlastRadius"]>>;
export const freshDatabase = () => new MiniRelationalDb(SAAS_DEMO_CATALOG, SAAS_DEMO_DATA);

// A preview is immutable from the moment it is shown. Never recalculate its plan
// hash when a visitor injects a concurrent write.
export async function evaluate(db: MiniRelationalDb, input: Input) {
  const catalog = db.catalog;
  const policy = { activeLongTxSeconds: input.seconds };
  const hook = input.mode === "orm_hook" ? evaluateOrmHookCommand(input.text, { catalog, policy }) : null;
  const sql = hook ? hook.embeddedSqlEvaluation?.analysis.raw ?? "" : input.text;
  const coreDialect: Dialect = hook?.embeddedSqlEvaluation?.analysis.dialect
    ?? (input.dialect === "sqlite" ? "sqlite" : "postgres");
  const displayDialect: PlaygroundDialect = hook?.embeddedSqlEvaluation?.analysis.dialect ?? input.dialect;
  catalog.dialect = coreDialect;
  const analysis = analyzeSqlBatch(sql, coreDialect);
  const statement = analysis.statements[0];
  const supported = statement && ["DML_DELETE", "DML_UPDATE", "DML_INSERT", "DDL_TRUNCATE"].includes(statement.category)
    && statement.cteMutations.length <= 1 && !analysis.isMultiStatement
    && catalog.tables.some((t) => t.name === statement.targetTable?.toLowerCase());
  const snapshot = supported ? await db.simulateBlastRadius(sql) : null;
  const result = hook ?? evaluateSql(sql, {
    dialect: coreDialect, catalog, policy,
    observedRootRows: snapshot?.blast.rootRowCount,
    observedCascadeRows: snapshot?.blast.cascadeRowCount,
  });
  const hazards = "lockHazards" in result ? result.lockHazards : result.embeddedSqlEvaluation?.lockHazards ?? [];
  const mysqlDdl: MysqlInnoDbDdlFinding | null = displayDialect === "mysql" && sql ? analyzeMysqlInnoDbDdl(sql) : null;
  let unavailable = "";
  if (hook) unavailable = `ORM analysis only · Hook exit code ${hook.exitCode}. Shell commands never run.`;
  else if (result.verdict === "BLOCK") unavailable = "Policy blocked this input. Edit the statement to try again.";
  else if (!snapshot) unavailable = "Row simulation supports a single INSERT, UPDATE or DELETE on a sandbox table.";
  else if (!snapshot.blast.reversible) unavailable = snapshot.blast.irreversibilityReasons.join(" ");
  else unavailable = validateChanges(db, snapshot);
  return { input, dialect: coreDialect, displayDialect, sql, snapshot, hazards, mysqlDdl, hook, result, unavailable };
}

// MiniRelationalDb models row changes without a full SQL constraint engine.
// Prevent unsupported key edits or duplicate IDs from breaking later CAS undo.
export function validateChanges(db: MiniRelationalDb, snapshot: Snapshot) {
  for (const diff of snapshot.blast.rowDiffs) {
    if (!diff.after || diff.op === "CASCADE_SET_NULL") continue;
    const table = db.catalog.tables.find((t) => t.name === diff.table)!;
    if (diff.op === "UPDATE" && diff.changedColumns.includes("id")) return "Primary key changes are not supported.";
    if (diff.op === "INSERT" && db.getRows(diff.table).some((r) => r.id === diff.pk.id)) return "This primary key already exists.";
    if (diff.changedColumns.some((name) => !table.columns.some((c) => c.name === name))) return "Unknown column in the row preview.";
    for (const column of table.columns) {
      const value = diff.after[column.name];
      if (column.nullable && value == null) continue;
      const valid = column.type === "integer" ? Number.isSafeInteger(value)
        : column.type === "boolean" ? typeof value === "boolean" : typeof value === "string";
      if (!valid) return `Supply a literal ${column.type} value for ${column.name}.`;
    }
    for (const fk of db.catalog.foreignKeys.filter((key) => key.fromTable === diff.table)) {
      const value = diff.after[fk.fromColumn];
      if (value != null && !db.getRows(fk.toTable).some((row) => row[fk.toColumn] === value)) {
        return `No matching ${fk.toTable}.${fk.toColumn} for ${fk.fromColumn}.`;
      }
    }
  }
  return "";
}

export class ReceiptChain {
  private keys?: ReturnType<typeof generateReceiptKeyPair>;
  private head = "GENESIS";

  async issue(preview: Preview, status: ChangeReceiptPayload["status"], current: () => boolean) {
    const keys = await (this.keys ??= generateReceiptKeyPair());
    const { snapshot, result, input, dialect } = preview;
    const { blast, undoPlan } = snapshot ?? {};
    const committed = status === "APPROVED_COMMITTED" || status === "UNDONE";
    const sql = status === "UNDONE" ? undoPlan!.undoSql : input.text;
    const sqlSha256 = await sha256Hex(sql);
    const preImageRootHash = blast?.preImageRootHash ?? await sha256Hex("");
    const prevReceiptHash = this.head;
    const statement = "analysis" in result ? result.analysis.statements[0] : undefined;
    const planHash = blast?.planHash ?? await computePlanHash({
      normalizedSql: "analysis" in result && result.analysis.statementCount === 1 ? statement!.normalized : sql,
      targetTable: statement?.targetTable ?? null, preImageRootHash, cascadeRootHash: await sha256Hex(""), orderedPkKeys: [],
    });
    const payload: ChangeReceiptPayload = {
      schemaVersion: "rowlatch.receipt.v1",
      receiptId: "rcpt_" + crypto.randomUUID().slice(0, 12),
      createdAt: new Date().toISOString(),
      projectHash: (await sha256Hex("rowlatch-playground")).slice(0, 16),
      databaseName: SAAS_DEMO_CATALOG.databaseName,
      dialect, actor: input.actor, verdict: result.verdict, status,
      sqlSha256, sqlPreview: sql.slice(0, 160),
      planHash,
      rootRows: blast?.rootRowCount ?? 0, cascadeRows: blast?.cascadeRowCount ?? 0,
      preImageRootHash,
      postImageRootHash: committed ? undoPlan?.postImageRootHash ?? null : null,
      undoSha256: undoPlan?.reversible ? undoPlan.undoSha256 : null,
      approver: committed ? "playground-user" : null,
      commitSha: null, prevReceiptHash,
    };
    const signed = await signChangeReceipt(payload, keys);
    const check = (receipt: SignedChangeReceipt) => verifyChangeReceipt(receipt, {
      pinnedFingerprint: keys.fingerprint, expectedPrevReceiptHash: prevReceiptHash,
    });
    const verification = await check(signed);
    if (current() && verification.valid) this.head = signed.payloadSha256;
    return { signed, check, verification, sample: structuredClone(signed) };
  }
}

export function tamperByte(signed: SignedChangeReceipt) {
  const copy = structuredClone(signed);
  const hex = copy.payload.sqlSha256;
  // Change exactly one ASCII byte in the signed canonical payload.
  copy.payload.sqlSha256 = (hex[0] === "0" ? "1" : "0") + hex.slice(1);
  return copy;
}
