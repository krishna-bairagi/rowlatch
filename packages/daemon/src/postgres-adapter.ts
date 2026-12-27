import { spawnSync } from "node:child_process";
import {
  evaluateSql,
  type ColumnDef,
  type EvaluationResult,
  type ForeignKeyDef,
  type OnDeleteAction,
  type RowLatchPolicy,
  type SchemaCatalog,
  type TableDef,
} from "@rowlatch/core";

function mapPgConfAction(code: string): OnDeleteAction {
  if (code === "c") return "CASCADE";
  if (code === "n") return "SET NULL";
  if (code === "d") return "SET DEFAULT";
  if (code === "r") return "RESTRICT";
  return "NO ACTION";
}

function runPsqlJson(connectionUrl: string, sql: string): string {
  const proc = spawnSync(
    "psql",
    [connectionUrl, "-v", "ON_ERROR_STOP=1", "-X", "-q", "-t", "-A", "-c", sql],
    { encoding: "utf8", timeout: 15_000 }
  );
  if (proc.error) {
    throw new Error(`Failed to invoke psql: ${proc.error.message}`);
  }
  if (proc.status !== 0) {
    throw new Error(`psql exited with code ${proc.status}: ${(proc.stderr || proc.stdout).trim()}`);
  }
  return (proc.stdout ?? "").trim();
}

export interface PostgresLiveContext {
  catalog: SchemaCatalog;
  activeLongTxSeconds: number;
  serverVersion: string;
}

/**
 * Live PostgreSQL 15–18 Introspector & Zero-Write EXPLAIN (FORMAT JSON) Evaluator.
 * Uses read-only system catalog queries (`pg_class`, `pg_attribute`, `pg_constraint`,
 * `pg_trigger`, `pg_stat_activity`) without holding any table write locks!
 */
export function introspectLivePostgres(connectionUrl: string, schema = "public"): PostgresLiveContext {
  const safeSchema = schema.replaceAll("'", "''");

  const metaQuery = `
    SELECT json_build_object(
      'database', current_database(),
      'version', current_setting('server_version'),
      'max_tx_age_sec', COALESCE((
        SELECT FLOOR(EXTRACT(EPOCH FROM MAX(now() - xact_start)))::int
        FROM pg_stat_activity
        WHERE pid <> pg_backend_pid() AND xact_start IS NOT NULL AND state <> 'idle'
      ), 0),
      'tables', COALESCE((
        SELECT json_agg(json_build_object(
          'name', c.relname,
          'schema', n.nspname,
          'rowCountEstimate', GREATEST(0, c.reltuples::bigint),
          'primaryKey', COALESCE((
            SELECT json_agg(a2.attname ORDER BY u.ord)
            FROM pg_index i
            CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS u(attnum, ord)
            JOIN pg_attribute a2 ON a2.attrelid = c.oid AND a2.attnum = u.attnum
            WHERE i.indrelid = c.oid AND i.indisprimary
          ), '[]'::json),
          'triggers', COALESCE((
            SELECT json_agg(t.tgname)
            FROM pg_trigger t
            WHERE t.tgrelid = c.oid AND NOT t.tgisinternal
          ), '[]'::json),
          'columns', COALESCE((
            SELECT json_agg(json_build_object(
              'name', a.attname,
              'type', format_type(a.atttypid, a.atttypmod),
              'nullable', NOT a.attnotnull,
              'generated', a.attgenerated <> '',
              'identity', a.attidentity <> ''
            ) ORDER BY a.attnum)
            FROM pg_attribute a
            WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
          ), '[]'::json)
        ) ORDER BY c.relname)
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = '${safeSchema}' AND c.relkind IN ('r', 'p')
      ), '[]'::json),
      'foreignKeys', COALESCE((
        SELECT json_agg(json_build_object(
          'name', con.conname,
          'fromTable', c_from.relname,
          'toTable', c_to.relname,
          'fromColumns', (
            SELECT json_agg(a.attname ORDER BY u.ord)
            FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
            JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = u.attnum
          ),
          'toColumns', (
            SELECT json_agg(a.attname ORDER BY u.ord)
            FROM unnest(con.confkey) WITH ORDINALITY AS u(attnum, ord)
            JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = u.attnum
          ),
          'onDeleteCode', con.confdeltype::text,
          'onUpdateCode', con.confupdtype::text
        ))
        FROM pg_constraint con
        JOIN pg_class c_from ON c_from.oid = con.conrelid
        JOIN pg_namespace n_from ON n_from.oid = c_from.relnamespace
        JOIN pg_class c_to ON c_to.oid = con.confrelid
        WHERE con.contype = 'f' AND n_from.nspname = '${safeSchema}'
      ), '[]'::json)
    )::text;
  `;

  const raw = runPsqlJson(connectionUrl, metaQuery);
  const parsed = JSON.parse(raw) as {
    database: string;
    version: string;
    max_tx_age_sec: number;
    tables: Array<{
      name: string;
      schema: string;
      rowCountEstimate: number;
      primaryKey: string[];
      triggers: string[];
      columns: ColumnDef[];
    }>;
    foreignKeys: Array<{
      name: string;
      fromTable: string;
      toTable: string;
      fromColumns: string[];
      toColumns: string[];
      onDeleteCode: string;
      onUpdateCode: string;
    }>;
  };

  const tables: TableDef[] = parsed.tables.map((t) => ({
    name: t.name,
    schema: t.schema,
    rowCountEstimate: Number(t.rowCountEstimate ?? 0),
    primaryKey: t.primaryKey ?? [],
    hasTriggers: (t.triggers ?? []).length > 0,
    triggers: t.triggers ?? [],
    columns: (t.columns ?? []).map((c) => ({
      ...c,
      primaryKey: (t.primaryKey ?? []).includes(c.name),
    })),
  }));

  const foreignKeys: ForeignKeyDef[] = parsed.foreignKeys.map((fk) => ({
    name: fk.name,
    fromTable: fk.fromTable,
    fromColumn: fk.fromColumns[0] ?? "id",
    toTable: fk.toTable,
    toColumn: fk.toColumns[0] ?? "id",
    fromColumns: fk.fromColumns,
    toColumns: fk.toColumns,
    onDelete: mapPgConfAction(fk.onDeleteCode),
    onUpdate: mapPgConfAction(fk.onUpdateCode),
  }));

  return {
    catalog: {
      dialect: "postgres",
      databaseName: parsed.database,
      searchPath: [schema],
      tables,
      foreignKeys,
    },
    activeLongTxSeconds: Number(parsed.max_tx_age_sec ?? 0),
    serverVersion: parsed.version,
  };
}

/** Runs read-only `EXPLAIN (FORMAT JSON)` on a live PostgreSQL server (NEVER uses ANALYZE!). */
export function explainLivePostgresPlanRows(connectionUrl: string, sql: string): number | null {
  const cleanSql = sql.trim().replace(/;\s*$/, "");
  if (!cleanSql) return null;
  // Strictly non-executing EXPLAIN (FORMAT JSON) inside READ ONLY transaction
  const raw = runPsqlJson(
    connectionUrl,
    `BEGIN TRANSACTION READ ONLY; EXPLAIN (FORMAT JSON) ${cleanSql}; ROLLBACK;`
  );
  const jsonStart = raw.indexOf("[");
  if (jsonStart === -1) return null;
  const parsed = JSON.parse(raw.slice(jsonStart)) as Array<{ Plan?: { "Plan Rows"?: number } }>;
  const rows = parsed[0]?.Plan?.["Plan Rows"];
  return typeof rows === "number" && Number.isFinite(rows) ? rows : null;
}

/** Evaluates SQL against a live PostgreSQL 15–18 database using real catalog + pg_stat_activity + optional EXPLAIN. */
export function evaluateAgainstLivePostgres(
  connectionUrl: string,
  sql: string,
  policy?: Partial<RowLatchPolicy>
): {
  liveContext: PostgresLiveContext;
  explainPlanRows: number | null;
  evaluation: EvaluationResult;
} {
  const liveContext = introspectLivePostgres(connectionUrl);
  let explainPlanRows: number | null = null;
  try {
    explainPlanRows = explainLivePostgresPlanRows(connectionUrl, sql);
  } catch {
    // DDL or syntax not supported by EXPLAIN -> continue with live catalog & lock prover
  }

  const evaluation = evaluateSql(sql, {
    dialect: "postgres",
    catalog: liveContext.catalog,
    policy: {
      activeLongTxSeconds: Math.max(liveContext.activeLongTxSeconds, policy?.activeLongTxSeconds ?? 30),
      ...policy,
    },
    observedRootRows: explainPlanRows,
  });

  return { liveContext, explainPlanRows, evaluation };
}
