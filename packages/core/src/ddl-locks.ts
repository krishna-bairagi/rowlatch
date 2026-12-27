import type { LockHazard, LockTier, ParsedStatement, SchemaCatalog, SqlBatchAnalysis } from "./types.ts";

export const LOCK_TIER_RANK: Record<LockTier, number> = {
  NONE: 0,
  ACCESS_SHARE: 1,
  ROW_SHARE: 2,
  ROW_EXCLUSIVE: 3,
  SHARE_UPDATE_EXCLUSIVE: 4,
  SHARE: 5,
  SHARE_ROW_EXCLUSIVE: 6,
  EXCLUSIVE: 7,
  ACCESS_EXCLUSIVE: 8,
};

const VOLATILE_DEFAULT_PATTERNS = [
  /\bgen_random_uuid\s*\(/i,
  /\buuid_generate_v[14]\s*\(/i,
  /\brandom\s*\(/i,
  /\bclock_timestamp\s*\(/i,
  /\btimeofday\s*\(/i,
  /\bnextval\s*\(/i,
  /\btxid_current\s*\(/i,
  /\bpg_current_xact_id\s*\(/i,
];

function isWideningTypeChange(oldType: string | undefined, newTypeRaw: string): boolean {
  if (!oldType) return false;
  const oldNorm = oldType.trim().toLowerCase();
  const newNorm = newTypeRaw.trim().toLowerCase();
  if (oldNorm === newNorm) return true;

  // PG 9.2+: varchar(N) -> varchar(M) where M >= N, or varchar(N) -> text is metadata-only!
  const oldVarchar = /^varchar\s*\(\s*(\d+)\s*\)$|^character\s+varying\s*\(\s*(\d+)\s*\)$/.exec(oldNorm);
  const newVarchar = /^varchar\s*\(\s*(\d+)\s*\)$|^character\s+varying\s*\(\s*(\d+)\s*\)$/.exec(newNorm);
  if (oldVarchar) {
    if (newNorm === "text" || newNorm === "varchar" || newNorm === "character varying") return true;
    if (newVarchar) {
      const oldLen = Number(oldVarchar[1] ?? oldVarchar[2]);
      const newLen = Number(newVarchar[1] ?? newVarchar[2]);
      return newLen >= oldLen;
    }
  }
  return false;
}

function attachQueueAmplification(
  hazard: LockHazard,
  activeLongTxSeconds: number,
  tableRows: number | undefined
): LockHazard {
  if (hazard.lockTier !== "ACCESS_EXCLUSIVE" && hazard.lockTier !== "SHARE") {
    return hazard;
  }
  if (activeLongTxSeconds <= 0) return hazard;
  const qpsEstimate = tableRows && tableRows > 100_000 ? 120 : 25;
  const blocked = Math.round(activeLongTxSeconds * qpsEstimate);
  return {
    ...hazard,
    queueAmplificationRisk: {
      activeLongTxSeconds,
      estimatedBlockedQueries: blocked,
      summary:
        hazard.lockTier === "ACCESS_EXCLUSIVE"
          ? `With an active ${activeLongTxSeconds}s transaction ahead in pg_stat_activity, ACCESS EXCLUSIVE queues behind it and blocks ~${blocked.toLocaleString()} incoming SELECT/INSERT/UPDATE queries until acquired (lock-queue outage). Set lock_timeout='2s' with retry.`
          : `SHARE lock blocks all concurrent INSERT/UPDATE/DELETE writes (~${Math.round(blocked * 0.4).toLocaleString()} writes over ${activeLongTxSeconds}s).`,
    },
  };
}

/**
 * Deterministic PostgreSQL 15–18 DDL Lock-Queue & Table-Rewrite Prover.
 * Evaluates every DDL statement in a SQL batch and emits exact lock tiers,
 * full-table-rewrite proofs, queue amplification warnings, and safe Expand-Contract rewrites.
 */
export function analyzeDdlLocks(
  analysis: SqlBatchAnalysis,
  catalog?: SchemaCatalog,
  activeLongTxSeconds = 30
): LockHazard[] {
  const hazards: LockHazard[] = [];
  const tableMap = new Map((catalog?.tables ?? []).map((t) => [t.name.toLowerCase(), t]));

  for (const stmt of analysis.statements) {
    const tbl = stmt.targetTable ? tableMap.get(stmt.targetTable.toLowerCase()) : undefined;
    const rowCount = tbl?.rowCountEstimate;
    // Always evaluate lock rules against comment-stripped normalized SQL so `DROP /**/ TABLE` cannot evade!
    const raw = stmt.normalized;

    // 1. CREATE [UNIQUE] INDEX without CONCURRENTLY
    if (/^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\b/i.test(raw) && !/\bCONCURRENTLY\b/i.test(raw)) {
      const safeRewrite = raw.replace(
        /^(\s*CREATE\s+(?:UNIQUE\s+)?INDEX)\b/i,
        "$1 CONCURRENTLY"
      );
      hazards.push(
        attachQueueAmplification(
          {
            statementIndex: stmt.index,
            ruleId: "RL-DDL-001",
            severity: "high",
            lockTier: "SHARE",
            blocksReads: false,
            blocksWrites: true,
            tableRewrite: false,
            targetTable: stmt.targetTable,
            title: "CREATE INDEX without CONCURRENTLY acquires SHARE lock",
            detail:
              "Standard CREATE INDEX holds a SHARE lock for the entire build duration, blocking every INSERT, UPDATE, and DELETE on the target table.",
            safeRewriteSql: `${safeRewrite};`,
          },
          activeLongTxSeconds,
          rowCount
        )
      );
    }

    // 2. DROP INDEX without CONCURRENTLY
    if (/^\s*DROP\s+INDEX\b/i.test(raw) && !/\bCONCURRENTLY\b/i.test(raw)) {
      const safeRewrite = raw.replace(/^(\s*DROP\s+INDEX)\b/i, "$1 CONCURRENTLY");
      hazards.push(
        attachQueueAmplification(
          {
            statementIndex: stmt.index,
            ruleId: "RL-DDL-002",
            severity: "high",
            lockTier: "ACCESS_EXCLUSIVE",
            blocksReads: true,
            blocksWrites: true,
            tableRewrite: false,
            targetTable: stmt.targetTable,
            title: "DROP INDEX without CONCURRENTLY acquires ACCESS EXCLUSIVE lock",
            detail:
              "Dropping an index synchronously acquires ACCESS EXCLUSIVE, blocking both reads and writes while queued behind long-running queries.",
            safeRewriteSql: `${safeRewrite};`,
          },
          activeLongTxSeconds,
          rowCount
        )
      );
    }

    // 3. ALTER TABLE ... ADD COLUMN ... DEFAULT <volatile> (PG 11+ metadata fast-path bypassed!)
    if (/^\s*ALTER\s+TABLE\b/i.test(raw) && /\bADD\s+(?:COLUMN\s+)?/i.test(raw) && /\bDEFAULT\b/i.test(raw)) {
      const volatileMatch = VOLATILE_DEFAULT_PATTERNS.find((rx) => rx.test(raw));
      if (volatileMatch) {
        const colMatch = /\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?("?[A-Za-z_][A-Za-z0-9_]*"?)\s+([A-Za-z0-9_() ]+?)\s+(?:NOT\s+NULL\s+)?DEFAULT\s+([^,;]+)/i.exec(raw);
        const colName = colMatch?.[1] ?? "new_col";
        const colType = colMatch?.[2]?.trim() ?? "TEXT";
        const defExpr = (colMatch?.[3]?.trim() ?? "gen_random_uuid()").replace(/\s*\(\s*\)/g, "()");
        const tName = stmt.targetTable ?? "target_table";
        hazards.push(
          attachQueueAmplification(
            {
              statementIndex: stmt.index,
              ruleId: "RL-DDL-003",
              severity: "critical",
              lockTier: "ACCESS_EXCLUSIVE",
              blocksReads: true,
              blocksWrites: true,
              tableRewrite: true,
              targetTable: stmt.targetTable,
              title: "ADD COLUMN with volatile DEFAULT triggers FULL TABLE REWRITE",
              detail:
                "PostgreSQL 11+ fast-paths constant defaults, but volatile expressions (gen_random_uuid(), random(), clock_timestamp(), nextval()) force a full table rewrite under ACCESS EXCLUSIVE lock.",
              safeRewriteSql:
                `SET lock_timeout = '2s';\n` +
                `ALTER TABLE ${tName} ADD COLUMN ${colName} ${colType};\n` +
                `ALTER TABLE ${tName} ALTER COLUMN ${colName} SET DEFAULT ${defExpr};\n` +
                `-- Backfill existing rows in batches of 5,000, then add NOT VALID CHECK constraint.`,
            },
            activeLongTxSeconds,
            rowCount
          )
        );
      }
    }

    // 4. ALTER TABLE ... ALTER COLUMN ... TYPE ...
    const alterTypeMatch = /\bALTER\s+(?:COLUMN\s+)?("?[A-Za-z_][A-Za-z0-9_]*"?)\s+(?:SET\s+DATA\s+)?TYPE\s+([A-Za-z0-9_ ]+(?:\(\s*\d+(?:\s*,\s*\d+)?\s*\))?)/i.exec(raw);
    if (/^\s*ALTER\s+TABLE\b/i.test(raw) && alterTypeMatch) {
      const colName = alterTypeMatch[1]!.replaceAll('"', "").toLowerCase();
      const newType = alterTypeMatch[2]!.trim();
      const existingCol = tbl?.columns.find((c) => c.name.toLowerCase() === colName);
      if (!isWideningTypeChange(existingCol?.type, newType)) {
        const tName = stmt.targetTable ?? "target_table";
        hazards.push(
          attachQueueAmplification(
            {
              statementIndex: stmt.index,
              ruleId: "RL-DDL-004",
              severity: "critical",
              lockTier: "ACCESS_EXCLUSIVE",
              blocksReads: true,
              blocksWrites: true,
              tableRewrite: true,
              targetTable: stmt.targetTable,
              title: `ALTER COLUMN ${colName} TYPE ${newType} forces FULL TABLE REWRITE`,
              detail:
                `Changing column '${colName}'${existingCol ? ` from ${existingCol.type}` : ""} to ${newType} requires rewriting the entire heap and rebuilding all indexes under an ACCESS EXCLUSIVE lock.`,
              safeRewriteSql:
                `-- Expand-Contract migration (zero downtime):\n` +
                `ALTER TABLE ${tName} ADD COLUMN ${colName}_v2 ${newType};\n` +
                `-- Dual-write via trigger/app, backfill in batches, swap columns atomically with lock_timeout='2s'.`,
            },
            activeLongTxSeconds,
            rowCount
          )
        );
      }
    }

    // 5. ALTER TABLE ... ALTER COLUMN ... SET NOT NULL (full table scan under ACCESS EXCLUSIVE)
    const setNotNullMatch = /\bALTER\s+(?:COLUMN\s+)?("?[A-Za-z_][A-Za-z0-9_]*"?)\s+SET\s+NOT\s+NULL\b/i.exec(raw);
    if (/^\s*ALTER\s+TABLE\b/i.test(raw) && setNotNullMatch) {
      const colName = setNotNullMatch[1]!.replaceAll('"', "");
      const tName = stmt.targetTable ?? "target_table";
      hazards.push(
        attachQueueAmplification(
          {
            statementIndex: stmt.index,
            ruleId: "RL-DDL-005",
            severity: "high",
            lockTier: "ACCESS_EXCLUSIVE",
            blocksReads: true,
            blocksWrites: true,
            tableRewrite: false,
            targetTable: stmt.targetTable,
            title: `SET NOT NULL on ${tName}.${colName} scans entire table under ACCESS EXCLUSIVE`,
            detail:
              "Without a pre-validated CHECK (col IS NOT NULL) constraint, SET NOT NULL performs a full sequential scan while holding ACCESS EXCLUSIVE.",
            safeRewriteSql:
              `SET lock_timeout = '2s';\n` +
              `ALTER TABLE ${tName} ADD CONSTRAINT ${tName}_${colName}_nn CHECK (${colName} IS NOT NULL) NOT VALID;\n` +
              `ALTER TABLE ${tName} VALIDATE CONSTRAINT ${tName}_${colName}_nn;\n` +
              `ALTER TABLE ${tName} ALTER COLUMN ${colName} SET NOT NULL;\n` +
              `ALTER TABLE ${tName} DROP CONSTRAINT ${tName}_${colName}_nn;`,
          },
          activeLongTxSeconds,
          rowCount
        )
      );
    }

    // 6. ALTER TABLE ... ADD CONSTRAINT ... FOREIGN KEY without NOT VALID
    if (/^\s*ALTER\s+TABLE\b/i.test(raw) && /\bFOREIGN\s+KEY\b/i.test(raw) && !/\bNOT\s+VALID\b/i.test(raw)) {
      const tName = stmt.targetTable ?? "target_table";
      hazards.push(
        attachQueueAmplification(
          {
            statementIndex: stmt.index,
            ruleId: "RL-DDL-006",
            severity: "high",
            lockTier: "SHARE_ROW_EXCLUSIVE",
            blocksReads: false,
            blocksWrites: true,
            tableRewrite: false,
            targetTable: stmt.targetTable,
            title: "ADD FOREIGN KEY without NOT VALID blocks writes on BOTH child & parent tables",
            detail:
              "Adding a validated foreign key acquires SHARE ROW EXCLUSIVE on both referenced and referencing tables while scanning all rows.",
            safeRewriteSql:
              `${raw.replace(/;\s*$/, "")} NOT VALID;\n` +
              `-- Then validate without blocking writes:\n` +
              `ALTER TABLE ${tName} VALIDATE CONSTRAINT <constraint_name>;`,
          },
          activeLongTxSeconds,
          rowCount
        )
      );
    }

    // 7. ALTER TABLE ... ADD CONSTRAINT ... UNIQUE without USING INDEX
    if (/^\s*ALTER\s+TABLE\b/i.test(raw) && /\bADD\s+(?:CONSTRAINT\s+\S+\s+)?UNIQUE\s*\(/i.test(raw) && !/\bUSING\s+INDEX\b/i.test(raw)) {
      const tName = stmt.targetTable ?? "target_table";
      hazards.push(
        attachQueueAmplification(
          {
            statementIndex: stmt.index,
            ruleId: "RL-DDL-007",
            severity: "high",
            lockTier: "ACCESS_EXCLUSIVE",
            blocksReads: true,
            blocksWrites: true,
            tableRewrite: false,
            targetTable: stmt.targetTable,
            title: "ADD UNIQUE constraint builds index synchronously under ACCESS EXCLUSIVE",
            detail:
              "Build the unique index CONCURRENTLY first, then attach it instantaneously via ADD CONSTRAINT ... UNIQUE USING INDEX.",
            safeRewriteSql:
              `CREATE UNIQUE INDEX CONCURRENTLY idx_${tName}_uniq ON ${tName} (<cols>);\n` +
              `ALTER TABLE ${tName} ADD CONSTRAINT uq_${tName} UNIQUE USING INDEX idx_${tName}_uniq;`,
          },
          activeLongTxSeconds,
          rowCount
        )
      );
    }

    // 8. DROP TABLE / TRUNCATE / VACUUM FULL / CLUSTER / DROP COLUMN
    if (stmt.category === "DDL_DROP" && (stmt.dropObjectType === "TABLE" || stmt.dropObjectType === "SCHEMA" || stmt.dropObjectType === "DATABASE")) {
      hazards.push(
        attachQueueAmplification(
          {
            statementIndex: stmt.index,
            ruleId: "RL-DDL-008",
            severity: "critical",
            lockTier: "ACCESS_EXCLUSIVE",
            blocksReads: true,
            blocksWrites: true,
            tableRewrite: false,
            targetTable: stmt.targetTable,
            title: "Destructive DROP acquires ACCESS EXCLUSIVE and permanently destroys data",
            detail: "DROP TABLE/SCHEMA/DATABASE is irreversible without external backups and blocks all concurrent table access.",
            safeRewriteSql: null,
          },
          activeLongTxSeconds,
          rowCount
        )
      );
    } else if (stmt.category === "DDL_TRUNCATE") {
      hazards.push(
        attachQueueAmplification(
          {
            statementIndex: stmt.index,
            ruleId: "RL-DDL-009",
            severity: "critical",
            lockTier: "ACCESS_EXCLUSIVE",
            blocksReads: true,
            blocksWrites: true,
            tableRewrite: true,
            targetTable: stmt.targetTable,
            title: `TRUNCATE${stmt.hasCascadeKeyword ? " CASCADE" : ""} wipes table instantly under ACCESS EXCLUSIVE`,
            detail:
              "TRUNCATE bypasses row-level triggers and cannot be reversed via row-level UNDO.sql. TRUNCATE CASCADE also empties every referencing table.",
            safeRewriteSql: null,
          },
          activeLongTxSeconds,
          rowCount
        )
      );
    } else if (stmt.flags.includes("VACUUM_FULL_TABLE_REWRITE") || stmt.flags.includes("CLUSTER_TABLE_REWRITE")) {
      hazards.push(
        attachQueueAmplification(
          {
            statementIndex: stmt.index,
            ruleId: "RL-DDL-010",
            severity: "critical",
            lockTier: "ACCESS_EXCLUSIVE",
            blocksReads: true,
            blocksWrites: true,
            tableRewrite: true,
            targetTable: stmt.targetTable,
            title: `${stmt.verb} forces full table rewrite under ACCESS EXCLUSIVE lock`,
            detail: "Rewrites the entire table file while blocking all reads and writes. Use pg_repack or regular VACUUM instead.",
            safeRewriteSql: stmt.verb === "VACUUM" ? `VACUUM (ANALYZE) ${stmt.targetTable ?? ""};`.trim() : null,
          },
          activeLongTxSeconds,
          rowCount
        )
      );
    } else if (/^\s*ALTER\s+TABLE\b/i.test(raw) && /\bDROP\s+COLUMN\b/i.test(raw)) {
      hazards.push(
        attachQueueAmplification(
          {
            statementIndex: stmt.index,
            ruleId: "RL-DDL-011",
            severity: "high",
            lockTier: "ACCESS_EXCLUSIVE",
            blocksReads: true,
            blocksWrites: true,
            tableRewrite: false,
            targetTable: stmt.targetTable,
            title: "ALTER TABLE ... DROP COLUMN acquires ACCESS EXCLUSIVE and breaks live queries",
            detail:
              "Dropping a column breaks running application versions still selecting it and acquires ACCESS EXCLUSIVE. Stop reading the column in code before dropping.",
            safeRewriteSql: null,
          },
          activeLongTxSeconds,
          rowCount
        )
      );
    }
  }

  return hazards;
}
