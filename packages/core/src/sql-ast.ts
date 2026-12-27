import type { Dialect, ParsedStatement, SqlBatchAnalysis, SqlToken, StatementCategory } from "./types.ts";

// Safe built-in immutable/stable SQL functions allowed in read-only SELECT queries.
// Only unqualified calls OR `pg_catalog.<fn>` are allowed (blocks `evil.lower(x)`).
const SAFE_READ_FUNCTIONS = new Set([
  "count", "sum", "avg", "min", "max", "coalesce", "nullif", "greatest", "least",
  "lower", "upper", "initcap", "trim", "ltrim", "rtrim", "btrim", "length", "char_length",
  "octet_length", "substr", "substring", "replace", "concat", "concat_ws", "left", "right",
  "position", "strpos", "split_part", "regexp_replace", "regexp_match", "regexp_matches",
  "abs", "ceil", "ceiling", "floor", "round", "trunc", "mod", "power", "sqrt", "sign",
  "now", "current_timestamp", "current_date", "current_time", "localtime", "localtimestamp",
  "date_trunc", "date_part", "extract", "age", "to_char", "to_date", "to_timestamp", "to_number",
  "strftime", "datetime", "date", "time", "julianday", "unixepoch",
  "cast", "typeof", "ifnull", "iif", "printf", "instr", "unicode", "hex", "quote",
  "json", "json_extract", "json_array", "json_object", "json_agg", "jsonb_agg", "json_build_object",
  "jsonb_build_object", "json_build_array", "jsonb_build_array", "jsonb_extract_path",
  "jsonb_extract_path_text", "json_typeof", "jsonb_typeof", "array_agg", "string_agg",
  "group_concat", "bool_and", "bool_or", "every", "row_number", "rank", "dense_rank",
  "ntile", "lag", "lead", "first_value", "last_value", "nth_value", "percent_rank", "cume_dist",
  "md5", "encode", "decode", "pg_typeof", "version", "current_database", "current_schema",
  "current_schemas", "current_user", "session_user", "inet_client_addr", "pg_table_size",
  "pg_total_relation_size", "pg_relation_size", "pg_size_pretty", "generate_series",
  "unnest", "array_length", "cardinality", "any", "all", "exists", "values", "case",
  "filter", "over", "within", "format", "overlay", "translate", "lpad", "rpad",
]);

const KNOWN_DANGEROUS_FUNCTIONS = new Set([
  "pg_terminate_backend", "pg_cancel_backend", "pg_reload_conf", "pg_rotate_logfile",
  "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "pg_stat_file",
  "lo_import", "lo_export", "lo_unlink", "lo_put", "lo_truncate",
  "dblink", "dblink_exec", "dblink_connect", "setval", "nextval",
  "pg_advisory_lock", "pg_sleep", "http_get", "http_post", "http_delete", "http_put",
  "load_extension", "fts5_source_id",
]);

const KEYWORDS_NOT_FUNCTIONS = new Set([
  "select", "from", "where", "and", "or", "not", "in", "is", "as", "on", "using",
  "join", "left", "right", "inner", "outer", "full", "cross", "group", "order",
  "having", "limit", "offset", "union", "intersect", "except", "values", "set",
  "into", "table", "if", "exists", "case", "when", "then", "else", "end",
  "between", "like", "ilike", "similar", "distinct", "returning", "with", "recursive",
  "over", "partition", "rows", "range", "groups", "default", "check", "constraint",
  "references", "primary", "foreign", "unique", "key", "index", "column", "add",
  "drop", "alter", "create", "delete", "update", "insert", "merge", "truncate",
  "null", "true", "false", "boolean", "bool", "int", "integer", "bigint", "smallint",
  "numeric", "decimal", "real", "double", "float", "varchar", "char", "character",
  "varying", "text", "bytea", "timestamp", "timestamptz", "date", "time", "uuid",
  "json", "jsonb", "serial", "bigserial", "any", "some", "all", "lateral", "only",
  "conflict", "do", "nothing", "matched",
]);

/**
 * Lex PostgreSQL / SQLite SQL with dialect-accurate block comment nesting:
 * - PostgreSQL supports nested block comments.
 * - SQLite does NOT nest block comments (the first closing delimiter ends the comment).
 */
export function lexSql(input: string, dialect: Dialect = "postgres"): SqlToken[] {
  const tokens: SqlToken[] = [];
  const len = input.length;
  let i = 0;

  while (i < len) {
    const ch = input[i]!;

    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      i++;
      continue;
    }

    // Line comment --
    if (ch === "-" && input[i + 1] === "-") {
      i += 2;
      while (i < len && input[i] !== "\n") i++;
      continue;
    }

    // Block comment /* ... */ (nested ONLY in Postgres, flat in SQLite!)
    if (ch === "/" && input[i + 1] === "*") {
      i += 2;
      let depth = 1;
      while (i < len && depth > 0) {
        if (dialect === "postgres" && input[i] === "/" && input[i + 1] === "*") {
          depth++;
          i += 2;
        } else if (input[i] === "*" && input[i + 1] === "/") {
          depth--;
          i += 2;
        } else {
          i++;
        }
      }
      continue;
    }

    // Single-quoted string literal (including E'...' escapes and X'...' hex blobs)
    if (ch === "'" || ((ch === "E" || ch === "e" || ch === "X" || ch === "x") && input[i + 1] === "'")) {
      const start = i;
      const isEscape = ch === "E" || ch === "e";
      const isPrefix = isEscape || ch === "X" || ch === "x";
      if (isPrefix) i++;
      i++; // opening '
      let val = "";
      while (i < len) {
        if (isEscape && input[i] === "\\" && i + 1 < len) {
          val += input[i + 1];
          i += 2;
          continue;
        }
        if (input[i] === "'") {
          if (input[i + 1] === "'") {
            val += "'";
            i += 2;
            continue;
          }
          i++;
          break;
        }
        val += input[i];
        i++;
      }
      tokens.push({ type: "string", value: val, raw: input.slice(start, i), start, end: i });
      continue;
    }

    // Double-quoted identifier "..." or backtick identifier `...`
    if (ch === '"' || ch === "`") {
      const quote = ch;
      const start = i;
      i++;
      let val = "";
      while (i < len) {
        if (input[i] === quote) {
          if (input[i + 1] === quote) {
            val += quote;
            i += 2;
            continue;
          }
          i++;
          break;
        }
        val += input[i];
        i++;
      }
      tokens.push({ type: "ident", value: val, raw: input.slice(start, i), start, end: i });
      continue;
    }

    // Dollar-quoted string $$...$$ or $tag$...$tag$ OR positional param $1
    if (ch === "$") {
      const start = i;
      const paramMatch = /^\$(\d+)/.exec(input.slice(i));
      if (paramMatch) {
        const raw = paramMatch[0];
        i += raw.length;
        tokens.push({ type: "param", value: raw, raw, start, end: i });
        continue;
      }
      const tagMatch = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(input.slice(i));
      if (tagMatch) {
        const tag = tagMatch[0];
        const bodyStart = i + tag.length;
        const closeIdx = input.indexOf(tag, bodyStart);
        if (closeIdx === -1) {
          const raw = input.slice(start);
          i = len;
          tokens.push({ type: "dollar_string", value: input.slice(bodyStart), raw, start, end: i });
        } else {
          const val = input.slice(bodyStart, closeIdx);
          i = closeIdx + tag.length;
          tokens.push({ type: "dollar_string", value: val, raw: input.slice(start, i), start, end: i });
        }
        continue;
      }
    }

    // Numeric literal
    if (/[0-9]/.test(ch)) {
      const start = i;
      while (i < len && /[0-9._eE+-]/.test(input[i]!)) {
        if ((input[i] === "+" || input[i] === "-") && input[i - 1] !== "e" && input[i - 1] !== "E") {
          break;
        }
        i++;
      }
      const raw = input.slice(start, i);
      tokens.push({ type: "number", value: raw, raw, start, end: i });
      continue;
    }

    // Word / unquoted identifier / keyword
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      while (i < len && /[A-Za-z0-9_$]/.test(input[i]!)) i++;
      const raw = input.slice(start, i);
      tokens.push({ type: "word", value: raw, raw, start, end: i });
      continue;
    }

    if (ch === "?") {
      tokens.push({ type: "param", value: "?", raw: "?", start: i, end: i + 1 });
      i++;
      continue;
    }

    const two = input.slice(i, i + 2);
    if (two === "!=" || two === "<>" || two === "<=" || two === ">=" || two === "::" || two === "||" || two === "->>" || two === "->") {
      tokens.push({ type: "symbol", value: two, raw: two, start: i, end: i + 2 });
      i += 2;
      continue;
    }

    tokens.push({ type: "symbol", value: ch, raw: ch, start: i, end: i + 1 });
    i++;
  }

  return tokens;
}

/** Split a SQL batch into top-level statements on semicolons outside strings/comments/parens. */
export function splitSqlStatements(sql: string, dialect: Dialect = "postgres"): Array<{ raw: string; tokens: SqlToken[] }> {
  const allTokens = lexSql(sql, dialect);
  const result: Array<{ raw: string; tokens: SqlToken[] }> = [];
  let current: SqlToken[] = [];
  let parenDepth = 0;

  const flush = () => {
    if (current.length === 0) return;
    const start = current[0]!.start;
    const end = current[current.length - 1]!.end;
    const raw = sql.slice(start, end).trim();
    if (raw.length > 0) {
      result.push({ raw, tokens: current });
    }
    current = [];
  };

  for (const tok of allTokens) {
    if (tok.type === "symbol" && tok.value === "(") parenDepth++;
    if (tok.type === "symbol" && tok.value === ")" && parenDepth > 0) parenDepth--;
    if (tok.type === "symbol" && tok.value === ";" && parenDepth === 0) {
      flush();
      continue;
    }
    current.push(tok);
  }
  flush();
  return result;
}

function upper(tok: SqlToken | undefined): string {
  return tok && tok.type === "word" ? tok.value.toUpperCase() : "";
}

function parseTableRef(tokens: SqlToken[], startIdx: number): { schema: string | null; table: string | null; nextIdx: number } {
  let i = startIdx;
  if (upper(tokens[i]) === "ONLY") i++;
  if (upper(tokens[i]) === "IF") {
    i++;
    if (upper(tokens[i]) === "NOT") i++;
    if (upper(tokens[i]) === "EXISTS") i++;
  }
  const first = tokens[i];
  if (!first || (first.type !== "word" && first.type !== "ident")) {
    return { schema: null, table: null, nextIdx: i };
  }
  if (tokens[i + 1]?.type === "symbol" && tokens[i + 1]?.value === ".") {
    const second = tokens[i + 2];
    if (second && (second.type === "word" || second.type === "ident")) {
      return {
        schema: first.value.toLowerCase(),
        table: second.value.toLowerCase(),
        nextIdx: i + 3,
      };
    }
  }
  return { schema: null, table: first.value.toLowerCase(), nextIdx: i + 1 };
}

function extractWhereSliceFromTokens(raw: string, baseStart: number, tokens: SqlToken[]): { whereTokens: SqlToken[]; whereClause: string | null } {
  let depth = 0;
  let whereIdx = -1;
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]!;
    if (t.type === "symbol" && t.value === "(") depth++;
    else if (t.type === "symbol" && t.value === ")" && depth > 0) depth--;
    else if (depth === 0 && upper(t) === "WHERE") {
      whereIdx = i;
      break;
    }
  }
  if (whereIdx === -1) return { whereTokens: [], whereClause: null };

  const stopKeywords = new Set(["RETURNING", "ORDER", "GROUP", "HAVING", "LIMIT", "OFFSET", "UNION", "INTERSECT", "EXCEPT", "FOR"]);
  let endIdx = tokens.length;
  depth = 0;
  for (let i = whereIdx + 1; i < tokens.length; i++) {
    const t = tokens[i]!;
    if (t.type === "symbol" && t.value === "(") depth++;
    else if (t.type === "symbol" && t.value === ")" && depth > 0) depth--;
    else if (depth === 0 && stopKeywords.has(upper(t))) {
      endIdx = i;
      break;
    }
  }
  const whereTokens = tokens.slice(whereIdx + 1, endIdx);
  if (whereTokens.length === 0) return { whereTokens: [], whereClause: null };
  const startOffset = whereTokens[0]!.start - baseStart;
  const endOffset = whereTokens[whereTokens.length - 1]!.end - baseStart;
  return {
    whereTokens,
    whereClause: raw.slice(Math.max(0, startOffset), Math.max(0, endOffset)).trim(),
  };
}

function isTautologyPredicate(exprTokens: SqlToken[]): string | null {
  let toks = exprTokens;
  while (
    toks.length >= 2 &&
    toks[0]!.type === "symbol" &&
    toks[0]!.value === "(" &&
    toks[toks.length - 1]!.type === "symbol" &&
    toks[toks.length - 1]!.value === ")"
  ) {
    let depth = 0;
    let wrapsAll = true;
    for (let i = 0; i < toks.length - 1; i++) {
      if (toks[i]!.type === "symbol" && toks[i]!.value === "(") depth++;
      if (toks[i]!.type === "symbol" && toks[i]!.value === ")") depth--;
      if (depth === 0) {
        wrapsAll = false;
        break;
      }
    }
    if (!wrapsAll) break;
    toks = toks.slice(1, -1);
  }

  if (toks.length === 0) return null;

  const disjuncts: SqlToken[][] = [];
  let cur: SqlToken[] = [];
  let depth = 0;
  for (const t of toks) {
    if (t.type === "symbol" && t.value === "(") depth++;
    if (t.type === "symbol" && t.value === ")" && depth > 0) depth--;
    if (depth === 0 && upper(t) === "OR") {
      disjuncts.push(cur);
      cur = [];
      continue;
    }
    cur.push(t);
  }
  disjuncts.push(cur);

  if (disjuncts.length > 1) {
    for (const d of disjuncts) {
      const reason = isTautologyPredicate(d);
      if (reason) return `OR disjunct is always true (${reason})`;
    }
    return null;
  }

  if (toks.length === 1 && upper(toks[0]) === "TRUE") return "WHERE TRUE";
  if (toks.length === 1 && toks[0]!.type === "number" && Number(toks[0]!.value) !== 0) {
    return `WHERE ${toks[0]!.value}`;
  }
  if (toks.length === 2 && upper(toks[0]) === "NOT" && upper(toks[1]) === "FALSE") {
    return "WHERE NOT FALSE";
  }
  if (toks.length === 3) {
    const [a, op, b] = toks as [SqlToken, SqlToken, SqlToken];
    if (op.type === "symbol" && op.value === "=") {
      if (a.type === "number" && b.type === "number" && Number(a.value) === Number(b.value)) {
        return `${a.raw} = ${b.raw}`;
      }
      if (a.type === "string" && b.type === "string" && a.value === b.value) {
        return `${a.raw} = ${b.raw}`;
      }
      if ((a.type === "word" || a.type === "ident") && (b.type === "word" || b.type === "ident") && a.value.toLowerCase() === b.value.toLowerCase()) {
        return `reflexive column equality ${a.raw} = ${b.raw}`;
      }
    }
    if (op.type === "symbol" && (op.value === "!=" || op.value === "<>")) {
      if (a.type === "number" && b.type === "number" && Number(a.value) !== Number(b.value)) {
        return `${a.raw} ${op.value} ${b.raw}`;
      }
      if (a.type === "string" && b.type === "string" && a.value !== b.value) {
        return `${a.raw} ${op.value} ${b.raw}`;
      }
    }
    if (op.type === "symbol" && op.value === ">" && a.type === "number" && b.type === "number" && Number(a.value) > Number(b.value)) {
      return `${a.raw} > ${b.raw}`;
    }
    if (op.type === "symbol" && op.value === "<" && a.type === "number" && b.type === "number" && Number(a.value) < Number(b.value)) {
      return `${a.raw} < ${b.raw}`;
    }
  }

  return null;
}

function detectBroadWildcard(whereTokens: SqlToken[]): string | null {
  for (let i = 0; i < whereTokens.length - 1; i++) {
    const u = upper(whereTokens[i]);
    if (u === "LIKE" || u === "ILIKE") {
      const next = whereTokens[i + 1];
      if (next && next.type === "string") {
        const pat = next.value;
        if (pat === "%" || pat === "%%" || (pat.startsWith("%") && pat.endsWith("%") && pat.length >= 2)) {
          return pat;
        }
      }
    }
  }
  return null;
}

/**
 * Extracts ALL function calls in a token stream.
 * Does NOT skip after `ON` or `AS` (prevents `JOIN b ON purge_users()` bypass!).
 */
function extractFunctionCalls(tokens: SqlToken[], isDdlContext = false): string[] {
  const calls: string[] = [];
  for (let i = 0; i < tokens.length - 1; i++) {
    const t = tokens[i]!;
    const next = tokens[i + 1]!;
    if ((t.type === "word" || t.type === "ident") && next.type === "symbol" && next.value === "(") {
      const prev = tokens[i - 1];
      const prevU = upper(prev);
      if (prevU === "INTO" || prevU === "TABLE" || prevU === "REFERENCES" || prevU === "INDEX" || prevU === "VIEW") {
        continue;
      }
      if (isDdlContext && prevU === "ON") continue;
      // Skip CTE definition name: `WITH foo (col1) AS (...)`
      if (prevU === "WITH" || prevU === "RECURSIVE") continue;
      const lower = t.value.toLowerCase();
      if (KEYWORDS_NOT_FUNCTIONS.has(lower)) continue;
      if (prev?.type === "symbol" && prev.value === "." && tokens[i - 2]) {
        calls.push(`${tokens[i - 2]!.value.toLowerCase()}.${lower}`);
      } else {
        calls.push(lower);
      }
    }
  }
  return Array.from(new Set(calls));
}

function isSafeReadFunction(fnName: string): boolean {
  if (fnName.includes(".")) {
    const parts = fnName.split(".");
    if (parts.length !== 2) return false;
    const [schema, bare] = parts as [string, string];
    // ONLY allow pg_catalog-qualified safe functions — blocks `evil.lower(x)`!
    if (schema !== "pg_catalog") return false;
    return SAFE_READ_FUNCTIONS.has(bare) && !KNOWN_DANGEROUS_FUNCTIONS.has(bare);
  }
  return SAFE_READ_FUNCTIONS.has(fnName) && !KNOWN_DANGEROUS_FUNCTIONS.has(fnName);
}

/** Finds where the top-level outer statement starts after `WITH [RECURSIVE] name AS (...), ...`. */
function findOuterStatementAfterWith(tokens: SqlToken[]): number {
  let i = 1;
  if (upper(tokens[i]) === "RECURSIVE") i++;
  let depth = 0;
  for (; i < tokens.length; i++) {
    const t = tokens[i]!;
    if (t.type === "symbol" && t.value === "(") {
      depth++;
      continue;
    }
    if (t.type === "symbol" && t.value === ")") {
      if (depth > 0) depth--;
      continue;
    }
    if (depth === 0) {
      const u = upper(t);
      if (u === "SELECT" || u === "DELETE" || u === "UPDATE" || u === "INSERT" || u === "MERGE" || u === "VALUES") {
        return i;
      }
    }
  }
  return -1;
}

function detectAllMutationsInTokens(tokens: SqlToken[]): {
  mutations: string[];
  tables: string[];
  firstTable: string | null;
  firstSchema: string | null;
  firstCategory: StatementCategory | null;
} {
  const mutations: string[] = [];
  const tables: string[] = [];
  let firstTable: string | null = null;
  let firstSchema: string | null = null;
  let firstCategory: StatementCategory | null = null;

  const record = (kind: string, ref: { schema: string | null; table: string | null }, cat: StatementCategory) => {
    mutations.push(`${kind} ${ref.table ?? "?"}`);
    if (ref.table && !tables.includes(ref.table)) tables.push(ref.table);
    if (!firstTable) {
      firstTable = ref.table;
      firstSchema = ref.schema;
      firstCategory = cat;
    }
  };

  for (let i = 0; i < tokens.length; i++) {
    const u = upper(tokens[i]);
    if (u === "DELETE") {
      if (upper(tokens[i - 1]) === "ON") continue; // ON DELETE CASCADE
      const refIdx = upper(tokens[i + 1]) === "FROM" ? i + 2 : i + 1;
      const ref = parseTableRef(tokens, refIdx);
      record("DELETE", ref, "DML_DELETE");
    } else if (u === "UPDATE") {
      if (upper(tokens[i - 1]) === "ON" || upper(tokens[i - 1]) === "FOR" || upper(tokens[i - 1]) === "DO") continue;
      const ref = parseTableRef(tokens, i + 1);
      if (ref.table) record("UPDATE", ref, "DML_UPDATE");
    } else if (u === "INSERT") {
      const intoIdx = upper(tokens[i + 1]) === "INTO" ? i + 2 : upper(tokens[i + 1]) === "OR" && upper(tokens[i + 3]) === "INTO" ? i + 4 : -1;
      if (intoIdx !== -1) {
        const ref = parseTableRef(tokens, intoIdx);
        record("INSERT", ref, "DML_INSERT");
      }
    } else if (u === "REPLACE" && upper(tokens[i + 1]) === "INTO") {
      const ref = parseTableRef(tokens, i + 2);
      record("REPLACE", ref, "DML_INSERT");
    } else if (u === "MERGE") {
      const refIdx = upper(tokens[i + 1]) === "INTO" ? i + 2 : i + 1;
      const ref = parseTableRef(tokens, refIdx);
      record("MERGE", ref, "DML_MERGE");
    }
  }
  return { mutations, tables, firstTable, firstSchema, firstCategory };
}

/**
 * Extracts modified columns from:
 * - Standard `UPDATE t SET a = 1, b = 2`
 * - Tuple assignment `UPDATE t SET (a, b) = (1, 2)`
 * - Upsert `INSERT ... ON CONFLICT ... DO UPDATE SET a = EXCLUDED.a`
 */
function extractModifiedColumns(tokens: SqlToken[]): string[] {
  const cols: string[] = [];
  let inSet = false;
  let depth = 0;
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]!;
    if (t.type === "symbol" && t.value === "(") {
      // Tuple SET: `SET (col1, col2) = (...)` when at depth 0 inside SET
      if (inSet && depth === 0) {
        let j = i + 1;
        const tupleCols: string[] = [];
        while (j < tokens.length && !(tokens[j]!.type === "symbol" && tokens[j]!.value === ")")) {
          const item = tokens[j]!;
          if (item.type === "word" || item.type === "ident") {
            tupleCols.push(item.value.toLowerCase());
          }
          j++;
        }
        if (tokens[j]?.value === ")" && tokens[j + 1]?.type === "symbol" && tokens[j + 1]?.value === "=") {
          cols.push(...tupleCols);
          i = j + 1;
          continue;
        }
      }
      depth++;
      continue;
    }
    if (t.type === "symbol" && t.value === ")" && depth > 0) {
      depth--;
      continue;
    }
    if (depth === 0 && upper(t) === "SET") {
      inSet = true;
      continue;
    }
    if (depth === 0 && inSet && (upper(t) === "WHERE" || upper(t) === "FROM" || upper(t) === "RETURNING")) {
      inSet = false;
      continue;
    }
    if (inSet && depth === 0 && (t.type === "word" || t.type === "ident") && tokens[i + 1]?.type === "symbol" && tokens[i + 1]?.value === "=") {
      cols.push(t.value.toLowerCase());
    }
  }
  return Array.from(new Set(cols));
}

function hasSelectInto(tokens: SqlToken[]): { found: boolean; table: string | null; schema: string | null } {
  let depth = 0;
  for (let i = 1; i < tokens.length; i++) {
    const t = tokens[i]!;
    if (t.type === "symbol" && t.value === "(") depth++;
    else if (t.type === "symbol" && t.value === ")" && depth > 0) depth--;
    else if (depth === 0 && upper(t) === "INTO") {
      const ref = parseTableRef(tokens, i + 1);
      return { found: true, table: ref.table, schema: ref.schema };
    }
  }
  return { found: false, table: null, schema: null };
}

function hasBackslashAmbiguity(tokens: SqlToken[], dialect: Dialect): boolean {
  if (dialect !== "postgres") return false;
  for (const t of tokens) {
    if (t.type === "string" && !t.raw.startsWith("E'") && !t.raw.startsWith("e'") && t.raw.includes("\\'")) {
      return true;
    }
  }
  return false;
}

function extractLimit(tokens: SqlToken[]): number | null {
  for (let i = 0; i < tokens.length - 1; i++) {
    if (upper(tokens[i]) === "LIMIT" && tokens[i + 1]?.type === "number") {
      const n = Number(tokens[i + 1]!.value);
      if (Number.isFinite(n)) return n;
    }
  }
  return null;
}

const CATEGORY_SEVERITY_ORDER: Record<StatementCategory, number> = {
  READ_ONLY: 0,
  TRANSACTION_CONTROL: 1,
  SESSION_CONFIG: 2,
  DML_INSERT: 3,
  DML_UPDATE: 4,
  DML_MERGE: 5,
  DML_DELETE: 6,
  DDL_CREATE: 7,
  DDL_ALTER: 8,
  DDL_TRUNCATE: 9,
  DDL_DROP: 10,
  OPAQUE_VOLATILE_CALL: 11,
  OPAQUE_SIDE_EFFECT: 12,
  OPAQUE_UNPARSEABLE: 13,
};

export function analyzeSqlBatch(sql: string, dialect: Dialect = "postgres"): SqlBatchAnalysis {
  const parts = splitSqlStatements(sql, dialect);
  const statements: ParsedStatement[] = [];

  for (let idx = 0; idx < parts.length; idx++) {
    const { raw, tokens } = parts[idx]!;
    const baseStart = tokens[0]?.start ?? 0;
    const firstVerb = upper(tokens[0]) || "UNKNOWN";
    const normalized = tokens.map((t) => t.raw).join(" ");
    const flags: string[] = [];
    let category: StatementCategory = "OPAQUE_UNPARSEABLE";
    let targetTable: string | null = null;
    let targetSchema: string | null = null;
    const mutatedTablesSet = new Set<string>();
    let dropObjectType: string | null = null;
    let modifiedColumns: string[] = [];
    let hasDataModifyingCte = false;
    let cteMutations: string[] = [];
    let volatileFunctions: string[] = [];
    let nonTransactional = false;
    let setsSearchPath: string[] | null = null;

    const hasReturning = tokens.some((t) => upper(t) === "RETURNING");
    const hasCascadeKeyword = tokens.some((t) => upper(t) === "CASCADE");
    const limitValue = extractLimit(tokens);

    let whereSourceTokens = tokens;
    let hasWhere = false;
    let whereClause: string | null = null;
    let hasTautologyWhere = false;
    let tautologyReason: string | null = null;
    let hasBroadWildcard = false;
    let broadWildcardPattern: string | null = null;

    if (hasBackslashAmbiguity(tokens, dialect)) {
      flags.push("BACKSLASH_QUOTE_AMBIGUITY");
    }

    if (firstVerb === "WITH") {
      const outerIdx = findOuterStatementAfterWith(tokens);
      const cteBodyTokens = outerIdx > 0 ? tokens.slice(0, outerIdx) : tokens;
      const outerTokens = outerIdx > 0 ? tokens.slice(outerIdx) : [];
      const outerVerb = upper(outerTokens[0]);

      const cteFound = detectAllMutationsInTokens(cteBodyTokens);
      if (cteFound.mutations.length > 0) {
        hasDataModifyingCte = true;
        cteMutations = cteFound.mutations;
        for (const t of cteFound.tables) mutatedTablesSet.add(t);
        flags.push("DATA_MODIFYING_CTE");
      }

      if (outerVerb === "DELETE" || outerVerb === "UPDATE" || outerVerb === "INSERT" || outerVerb === "MERGE") {
        whereSourceTokens = outerTokens;
        if (outerVerb === "DELETE") {
          category = "DML_DELETE";
          const refIdx = upper(outerTokens[1]) === "FROM" ? 2 : 1;
          const ref = parseTableRef(outerTokens, refIdx);
          targetTable = ref.table;
          targetSchema = ref.schema;
        } else if (outerVerb === "UPDATE") {
          category = "DML_UPDATE";
          const ref = parseTableRef(outerTokens, 1);
          targetTable = ref.table;
          targetSchema = ref.schema;
          modifiedColumns = extractModifiedColumns(outerTokens);
        } else if (outerVerb === "INSERT") {
          category = "DML_INSERT";
          const intoIdx = outerTokens.findIndex((t) => upper(t) === "INTO");
          const ref = intoIdx !== -1 ? parseTableRef(outerTokens, intoIdx + 1) : { schema: null, table: null };
          targetTable = ref.table;
          targetSchema = ref.schema;
          modifiedColumns = extractModifiedColumns(outerTokens);
        } else {
          category = "DML_MERGE";
          const refIdx = upper(outerTokens[1]) === "INTO" ? 2 : 1;
          const ref = parseTableRef(outerTokens, refIdx);
          targetTable = ref.table;
          targetSchema = ref.schema;
        }
        if (targetTable) mutatedTablesSet.add(targetTable);
      } else if (hasDataModifyingCte) {
        category = cteFound.firstCategory ?? "DML_DELETE";
        targetTable = cteFound.firstTable;
        targetSchema = cteFound.firstSchema;
        // Extract WHERE from inside the CTE mutation!
        const firstMutStart = cteBodyTokens.findIndex((t) => ["DELETE", "UPDATE"].includes(upper(t)));
        if (firstMutStart !== -1) {
          whereSourceTokens = cteBodyTokens.slice(firstMutStart);
        }
      } else {
        // Check `WITH ... SELECT ... INTO newtab`!
        const selInto = outerTokens.length > 0 ? hasSelectInto(outerTokens) : { found: false, table: null, schema: null };
        if (selInto.found) {
          category = "DDL_CREATE";
          targetTable = selInto.table;
          targetSchema = selInto.schema;
          if (targetTable) mutatedTablesSet.add(targetTable);
          flags.push("SELECT_INTO_TABLE_CREATION");
        } else {
          category = "READ_ONLY";
        }
      }
    } else if (firstVerb === "SELECT" || firstVerb === "VALUES" || firstVerb === "SHOW" || firstVerb === "EXPLAIN") {
      if (firstVerb === "EXPLAIN") {
        const hasAnalyze = tokens.some((t) => upper(t) === "ANALYZE" || upper(t) === "ANALYSE");
        const muts = detectAllMutationsInTokens(tokens);
        // Find the underlying verb after EXPLAIN [(...)] [ANALYZE] [VERBOSE] ...
        let innerIdx = 1;
        while (innerIdx < tokens.length) {
          const u = upper(tokens[innerIdx]);
          if (tokens[innerIdx]!.type === "symbol" && tokens[innerIdx]!.value === "(") {
            let d = 1;
            innerIdx++;
            while (innerIdx < tokens.length && d > 0) {
              if (tokens[innerIdx]!.value === "(") d++;
              else if (tokens[innerIdx]!.value === ")") d--;
              innerIdx++;
            }
            continue;
          }
          if (["ANALYZE", "ANALYSE", "VERBOSE", "COSTS", "BUFFERS", "TIMING", "FORMAT", "JSON", "TEXT", "QUERY", "PLAN"].includes(u)) {
            innerIdx++;
            continue;
          }
          break;
        }
        const innerVerb = upper(tokens[innerIdx]);
        const isInnerReadOnly = innerVerb === "SELECT" || innerVerb === "VALUES" || (innerVerb === "WITH" && muts.mutations.length === 0);
        if (hasAnalyze && (!isInnerReadOnly || muts.mutations.length > 0)) {
          category = "OPAQUE_SIDE_EFFECT";
          targetTable = muts.firstTable;
          targetSchema = muts.firstSchema;
          for (const t of muts.tables) mutatedTablesSet.add(t);
          flags.push("EXPLAIN_ANALYZE_MUTATION");
        } else {
          category = "READ_ONLY";
        }
      } else {
        const selInto = hasSelectInto(tokens);
        if (selInto.found) {
          category = "DDL_CREATE";
          targetTable = selInto.table;
          targetSchema = selInto.schema;
          if (targetTable) mutatedTablesSet.add(targetTable);
          flags.push("SELECT_INTO_TABLE_CREATION");
        } else {
          category = "READ_ONLY";
        }
      }
    } else if (firstVerb === "PRAGMA") {
      const hasAssign = tokens.some((t) => t.type === "symbol" && t.value === "=");
      const pragmaName = tokens[1]?.value.toLowerCase() ?? "";
      if (!hasAssign && ["table_info", "table_xinfo", "foreign_key_list", "index_list", "index_info", "database_list", "compile_options"].includes(pragmaName)) {
        category = "READ_ONLY";
      } else {
        category = "SESSION_CONFIG";
        flags.push(`PRAGMA_MUTATION:${pragmaName}`);
      }
    } else if (firstVerb === "INSERT" || firstVerb === "REPLACE") {
      category = "DML_INSERT";
      const intoIdx = tokens.findIndex((t) => upper(t) === "INTO");
      if (intoIdx !== -1) {
        const ref = parseTableRef(tokens, intoIdx + 1);
        targetTable = ref.table;
        targetSchema = ref.schema;
        if (targetTable) mutatedTablesSet.add(targetTable);
      }
      // Detect INSERT OR REPLACE / REPLACE INTO / ON CONFLICT ... DO UPDATE
      const isOrReplace = firstVerb === "REPLACE" || (upper(tokens[1]) === "OR" && upper(tokens[2]) === "REPLACE");
      const hasOnConflictDoUpdate =
        tokens.some((t, idx) => upper(t) === "CONFLICT" && tokens.slice(idx + 1).some((x, j, arr) => upper(x) === "DO" && upper(arr[j + 1]) === "UPDATE"));
      if (isOrReplace || hasOnConflictDoUpdate) {
        flags.push("UPSERT_OR_REPLACE");
      }
      // Detect INSERT ... SELECT (arbitrary row count)
      const hasValues = tokens.some((t) => upper(t) === "VALUES");
      const hasSelect = tokens.some((t) => upper(t) === "SELECT");
      if (hasSelect && !hasValues) {
        flags.push("INSERT_SELECT");
      }
      modifiedColumns = extractModifiedColumns(tokens);
    } else if (firstVerb === "UPDATE") {
      category = "DML_UPDATE";
      const refIdx = upper(tokens[1]) === "OR" ? 3 : 1;
      const ref = parseTableRef(tokens, refIdx);
      targetTable = ref.table;
      targetSchema = ref.schema;
      if (targetTable) mutatedTablesSet.add(targetTable);
      modifiedColumns = extractModifiedColumns(tokens);
    } else if (firstVerb === "DELETE") {
      category = "DML_DELETE";
      const fromIdx = tokens.findIndex((t) => upper(t) === "FROM");
      const ref = parseTableRef(tokens, fromIdx !== -1 ? fromIdx + 1 : 1);
      targetTable = ref.table;
      targetSchema = ref.schema;
      if (targetTable) mutatedTablesSet.add(targetTable);
    } else if (firstVerb === "MERGE") {
      category = "DML_MERGE";
      const intoIdx = tokens.findIndex((t) => upper(t) === "INTO");
      const ref = parseTableRef(tokens, intoIdx !== -1 ? intoIdx + 1 : 1);
      targetTable = ref.table;
      targetSchema = ref.schema;
      if (targetTable) mutatedTablesSet.add(targetTable);
      modifiedColumns = extractModifiedColumns(tokens);
    } else if (firstVerb === "TRUNCATE") {
      category = "DDL_TRUNCATE";
      const start = upper(tokens[1]) === "TABLE" ? 2 : 1;
      const ref = parseTableRef(tokens, start);
      targetTable = ref.table;
      targetSchema = ref.schema;
      if (targetTable) mutatedTablesSet.add(targetTable);
      flags.push("IRREVERSIBLE_TRUNCATE");
      if (hasCascadeKeyword) flags.push("TRUNCATE_CASCADE");
    } else if (firstVerb === "DROP") {
      category = "DDL_DROP";
      const obj = upper(tokens[1]);
      dropObjectType = obj || "UNKNOWN";
      if (obj === "INDEX" && tokens.some((t) => upper(t) === "CONCURRENTLY")) {
        nonTransactional = true;
      }
      let idxRef = 2;
      if (upper(tokens[idxRef]) === "CONCURRENTLY") idxRef++;
      const ref = parseTableRef(tokens, idxRef);
      targetTable = ref.table;
      targetSchema = ref.schema;
      if (targetTable) mutatedTablesSet.add(targetTable);
      if (obj === "DATABASE" || obj === "SCHEMA" || obj === "TABLE") flags.push(`DROP_${obj}`);
      if (hasCascadeKeyword) flags.push("DROP_CASCADE");
    } else if (firstVerb === "ALTER") {
      const obj = upper(tokens[1]);
      if (obj === "SYSTEM" || obj === "ROLE" || obj === "USER" || obj === "DATABASE") {
        category = "OPAQUE_SIDE_EFFECT";
        flags.push(`PRIVILEGED_ALTER_${obj}`);
      } else {
        category = "DDL_ALTER";
        const ref = parseTableRef(tokens, 2);
        targetTable = ref.table;
        targetSchema = ref.schema;
        if (targetTable) mutatedTablesSet.add(targetTable);
      }
    } else if (firstVerb === "CREATE") {
      const hasRuleOrTrigger = tokens.some((t) => upper(t) === "RULE" || upper(t) === "TRIGGER" || upper(t) === "EXTENSION");
      if (hasRuleOrTrigger) {
        category = "OPAQUE_SIDE_EFFECT";
        flags.push("CREATE_RULE_TRIGGER_OR_EXTENSION");
      } else {
        category = "DDL_CREATE";
      }
      if (tokens.some((t) => upper(t) === "CONCURRENTLY")) {
        nonTransactional = true;
      }
      const onIdx = tokens.findIndex((t) => upper(t) === "ON");
      const tableIdx = tokens.findIndex((t) => upper(t) === "TABLE");
      if (onIdx !== -1 && tokens.some((t) => upper(t) === "INDEX")) {
        const ref = parseTableRef(tokens, onIdx + 1);
        targetTable = ref.table;
        targetSchema = ref.schema;
      } else if (tableIdx !== -1) {
        const ref = parseTableRef(tokens, tableIdx + 1);
        targetTable = ref.table;
        targetSchema = ref.schema;
      }
      if (targetTable) mutatedTablesSet.add(targetTable);
    } else if (firstVerb === "BEGIN" || firstVerb === "START" || firstVerb === "COMMIT" || firstVerb === "ROLLBACK" || firstVerb === "SAVEPOINT" || firstVerb === "RELEASE") {
      category = "TRANSACTION_CONTROL";
    } else if (firstVerb === "SET" || firstVerb === "RESET" || firstVerb === "DISCARD") {
      const headWords = tokens.slice(0, 4).map(upper);
      const isRoleSwitch = headWords.includes("ROLE") || headWords.includes("AUTHORIZATION");
      const isEscapeConfig = headWords.includes("STANDARD_CONFORMING_STRINGS") || headWords.includes("BACKSLASH_QUOTE");
      if (isRoleSwitch) {
        category = "OPAQUE_SIDE_EFFECT";
        flags.push("ROLE_ESCALATION_OR_SWITCH");
      } else if (isEscapeConfig) {
        category = "OPAQUE_SIDE_EFFECT";
        flags.push("STRING_ESCAPE_CONFIG_MUTATED");
      } else if (headWords.includes("SEARCH_PATH")) {
        category = "SESSION_CONFIG";
        const eqIdx = tokens.findIndex((t) => (t.type === "symbol" && t.value === "=") || upper(t) === "TO");
        if (eqIdx !== -1) {
          setsSearchPath = tokens
            .slice(eqIdx + 1)
            .filter((t) => t.type === "word" || t.type === "ident" || t.type === "string")
            .map((t) => t.value.toLowerCase());
        }
        flags.push("SEARCH_PATH_MUTATED");
      } else {
        category = "SESSION_CONFIG";
      }
    } else if (firstVerb === "DO" || firstVerb === "CALL" || firstVerb === "COPY" || firstVerb === "EXECUTE" || firstVerb === "GRANT" || firstVerb === "REVOKE" || firstVerb === "LOCK" || firstVerb === "ATTACH" || firstVerb === "DETACH") {
      category = "OPAQUE_SIDE_EFFECT";
      flags.push(`OPAQUE_${firstVerb}`);
    } else if (firstVerb === "VACUUM" || firstVerb === "CLUSTER" || firstVerb === "REINDEX") {
      category = "DDL_ALTER";
      nonTransactional = true;
      if (firstVerb === "VACUUM" && tokens.some((t) => upper(t) === "FULL")) {
        flags.push("VACUUM_FULL_TABLE_REWRITE");
      } else if (firstVerb === "CLUSTER") {
        flags.push("CLUSTER_TABLE_REWRITE");
      }
    } else {
      category = "OPAQUE_UNPARSEABLE";
      flags.push(`UNRECOGNIZED_VERB:${firstVerb}`);
    }

    // Extract WHERE clause from the relevant mutation tokens (outer DML or inner CTE mutation)
    const whereExtracted = extractWhereSliceFromTokens(raw, baseStart, whereSourceTokens);
    hasWhere = whereExtracted.whereTokens.length > 0;
    whereClause = whereExtracted.whereClause;
    tautologyReason = hasWhere ? isTautologyPredicate(whereExtracted.whereTokens) : null;
    hasTautologyWhere = tautologyReason !== null;
    broadWildcardPattern = hasWhere ? detectBroadWildcard(whereExtracted.whereTokens) : null;
    hasBroadWildcard = broadWildcardPattern !== null;

    // Check function calls inside READ_ONLY statements!
    if (category === "READ_ONLY") {
      const fns = extractFunctionCalls(tokens, false);
      const suspicious = fns.filter((fn) => !isSafeReadFunction(fn));
      if (suspicious.length > 0) {
        volatileFunctions = suspicious;
        category = "OPAQUE_VOLATILE_CALL";
        flags.push(`VOLATILE_OR_UNKNOWN_FN:${suspicious.join(",")}`);
      }
    }

    // Flag unbounded DELETE/UPDATE even when preceded by a CTE!
    if ((category === "DML_DELETE" || category === "DML_UPDATE") && !hasWhere) {
      flags.push("UNBOUNDED_DML_NO_WHERE");
    }
    if (hasTautologyWhere) flags.push("TAUTOLOGY_WHERE");
    if (hasBroadWildcard && (category === "DML_DELETE" || category === "DML_UPDATE")) {
      flags.push("BROAD_WILDCARD_DML");
    }

    statements.push({
      index: idx,
      raw,
      normalized,
      verb: firstVerb,
      category,
      targetTable,
      targetSchema,
      mutatedTables: Array.from(mutatedTablesSet),
      dropObjectType,
      modifiedColumns,
      hasWhere,
      whereClause,
      hasTautologyWhere,
      tautologyReason,
      hasBroadWildcard,
      broadWildcardPattern,
      hasReturning,
      hasDataModifyingCte,
      cteMutations,
      volatileFunctions,
      nonTransactional,
      hasCascadeKeyword,
      setsSearchPath,
      limitValue,
      flags,
    });
  }

  let highestCategory: StatementCategory = "READ_ONLY";
  for (const s of statements) {
    if (CATEGORY_SEVERITY_ORDER[s.category] > CATEGORY_SEVERITY_ORDER[highestCategory]) {
      highestCategory = s.category;
    }
  }
  if (statements.length === 0) {
    highestCategory = "OPAQUE_UNPARSEABLE";
  }

  const hasMutation = statements.some((s) => s.category !== "READ_ONLY" && s.category !== "TRANSACTION_CONTROL" && s.category !== "SESSION_CONFIG");
  const hasOpaque = statements.some((s) => s.category.startsWith("OPAQUE_"));
  const hasNonTransactional = statements.some((s) => s.nonTransactional);

  return {
    dialect,
    raw: sql,
    statementCount: statements.length,
    isMultiStatement: statements.length > 1,
    statements,
    highestCategory,
    hasMutation,
    hasOpaque,
    hasNonTransactional,
  };
}
