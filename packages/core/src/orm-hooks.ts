import { evaluateSql } from "./policy.ts";
import type { EvaluationResult, Finding, OrmHookDecision, RowLatchPolicy, SchemaCatalog, Verdict } from "./types.ts";

interface OrmRule {
  ruleId: string;
  code: string;
  tool: string;
  pattern: RegExp;
  verdict: Verdict;
  risk: number;
  message: string;
  remediation: string;
}

// Explicit known-safe read-only / codegen ORM commands that auto-pass without false positives.
const SAFE_ORM_COMMANDS = [
  /^\s*(?:(?:npx|bunx|pnpm\s+dlx|yarn)\s+)?prisma(?:@[^\s]+)?\s+(?:generate|format|validate|version|-v|--version|migrate\s+status)\b/i,
  /^\s*(?:(?:npx|bunx|pnpm\s+dlx|yarn)\s+)?drizzle-kit(?:@[^\s]+)?\s+(?:generate|check|export|studio)\b/i,
  /^\s*(?:(?:npx|bunx|pnpm\s+dlx|yarn)\s+)?supabase(?:@[^\s]+)?\s+(?:status|projects\s+list|migration\s+list|gen\s+types)\b/i,
  /^\s*alembic\s+(?:current|heads|history|branches|show)\b/i,
];

const ORM_DESTRUCTIVE_RULES: OrmRule[] = [
  {
    ruleId: "RL-ORM-000",
    code: "SELF_APPROVAL_BLOCKED",
    tool: "rowlatch",
    pattern: /\browlatch(?:\.js)?\s+(?:approve|reject|undo)\b/i,
    verdict: "BLOCK",
    risk: 100,
    message: "Autonomous agent attempted to self-approve, reject, or undo a RowLatch proposal via shell.",
    remediation: "Human operator approval must happen outside the agent session via RowLatch Studio or CLI with the operator token.",
  },
  {
    ruleId: "RL-ORM-001",
    code: "PRISMA_ACCEPT_DATA_LOSS",
    tool: "prisma",
    pattern: /\bprisma(?:@[^\s]+)?\s+db\s+push\b[^\n;&|]*(?:--accept-data-loss|--force-reset)\b/i,
    verdict: "BLOCK",
    risk: 95,
    message: "`prisma db push --accept-data-loss / --force-reset` drops columns/tables to reconcile schema drift.",
    remediation: "Generate a reviewable migration with `prisma migrate dev --create-only` and run `rowlatch check`.",
  },
  {
    ruleId: "RL-ORM-002",
    code: "PRISMA_MIGRATE_RESET",
    tool: "prisma",
    pattern: /\bprisma(?:@[^\s]+)?\s+migrate\s+reset\b/i,
    verdict: "BLOCK",
    risk: 95,
    message: "`prisma migrate reset` drops and recreates the entire database, destroying all rows.",
    remediation: "Never allow autonomous agents to reset databases. Use an isolated test DB or explicit human approval.",
  },
  {
    ruleId: "RL-ORM-003",
    code: "PRISMA_DB_EXECUTE",
    tool: "prisma",
    pattern: /\bprisma(?:@[^\s]+)?\s+db\s+execute\b/i,
    verdict: "HOLD_APPROVAL",
    risk: 70,
    message: "`prisma db execute` runs arbitrary raw SQL directly against DATABASE_URL.",
    remediation: "Route SQL through `rowlatch propose` or `rowlatch mcp` for pre-image blast-radius verification.",
  },
  {
    ruleId: "RL-ORM-004",
    code: "DRIZZLE_DROP_OR_FORCE_PUSH",
    tool: "drizzle-kit",
    pattern: /\bdrizzle-kit(?:@[^\s]+)?\s+(?:drop\b|push\b[^\n;&|]*--force\b)/i,
    verdict: "BLOCK",
    risk: 90,
    message: "`drizzle-kit drop` / `push --force` applies destructive schema changes without human review.",
    remediation: "Run `drizzle-kit generate` and audit the generated SQL with `rowlatch check drizzle/*.sql`.",
  },
  {
    ruleId: "RL-ORM-005",
    code: "SUPABASE_DB_RESET",
    tool: "supabase",
    pattern: /\bsupabase(?:@[^\s]+)?\s+db\s+reset\b/i,
    verdict: "BLOCK",
    risk: 95,
    message: "`supabase db reset` wipes the database and replays migrations from scratch.",
    remediation: "Use a dedicated ephemeral branch or manual confirmation outside agent hooks.",
  },
  {
    ruleId: "RL-ORM-006",
    code: "ALEMBIC_DOWNGRADE",
    tool: "alembic",
    pattern: /\balembic\s+downgrade\b/i,
    verdict: "HOLD_APPROVAL",
    risk: 75,
    message: "`alembic downgrade` reverts schema migrations and may drop tables or columns with live data.",
    remediation: "Inspect the downgrade SQL (`alembic downgrade --sql`) with `rowlatch check` first.",
  },
  {
    ruleId: "RL-ORM-007",
    code: "RAILS_OR_DJANGO_DESTRUCTIVE_DB",
    tool: "orm-cli",
    pattern: /\b(?:rails|rake)\s+db:(?:drop|reset|purge|migrate:reset)\b|\bmanage\.py\s+flush\b|\bknex\s+migrate:rollback\b[^\n;&|]*--all\b/i,
    verdict: "BLOCK",
    risk: 95,
    message: "Destructive ORM database drop/reset/flush command intercepted.",
    remediation: "Block autonomous database wipes; run explicitly as a human operator if intended.",
  },
  {
    ruleId: "RL-ORM-008",
    code: "DROPDB_CLI_WIPE",
    tool: "dropdb",
    pattern: /(?:^|[;&|(\s])dropdb\b/i,
    verdict: "BLOCK",
    risk: 100,
    message: "`dropdb` permanently destroys an entire PostgreSQL database.",
    remediation: "Autonomous agents may never invoke `dropdb`.",
  },
  {
    ruleId: "RL-ORM-009",
    code: "DB_CLI_VAR_INDIRECTION",
    tool: "shell",
    pattern: /\b[A-Za-z_][A-Za-z0-9_]*\s*=\s*["']?(?:psql|sqlite3|mysql|dropdb|prisma|drizzle-kit|supabase|rowlatch)\b/i,
    verdict: "BLOCK",
    risk: 90,
    message: "Shell variable indirection referencing a database CLI detected — blocked fail-closed.",
    remediation: "Invoke verified read-only SQL or RowLatch MCP tools directly without shell variable aliasing.",
  },
];

/** Extracts inline SQL from psql/sqlite3/mysql including combined short flags like `psql -tAc "..."`. */
function extractInlineDbCliSql(command: string): Array<{ tool: string; dialect: "postgres" | "sqlite"; sql: string }> {
  const extracted: Array<{ tool: string; dialect: "postgres" | "sqlite"; sql: string }> = [];

  // psql ... -c / -tAc / --command="..."
  const psqlRx = /\bpsql\b[^;&|\n]*?(?:-[a-zA-Z]*c|--command)\s*=?\s*(?:"((?:\\.|[^"\\])*)"|'([^']*)')/gi;
  let m: RegExpExecArray | null;
  while ((m = psqlRx.exec(command)) !== null) {
    const sql = (m[1] ?? m[2] ?? "").replace(/\\"/g, '"').trim();
    if (sql) extracted.push({ tool: "psql", dialect: "postgres", sql });
  }

  // mysql ... -e / --execute="..."
  const mysqlRx = /\bmysql\b[^;&|\n]*?(?:-[a-zA-Z]*e|--execute)\s*=?\s*(?:"((?:\\.|[^"\\])*)"|'([^']*)')/gi;
  while ((m = mysqlRx.exec(command)) !== null) {
    const sql = (m[1] ?? m[2] ?? "").replace(/\\"/g, '"').trim();
    if (sql) extracted.push({ tool: "mysql", dialect: "postgres", sql });
  }

  // sqlite3 <dbfile> "SQL..."
  const sqliteRx = /\bsqlite3\b\s+(?:-\S+\s+)*\S+\s+(?:"((?:\\.|[^"\\])*)"|'([^']*)')/gi;
  while ((m = sqliteRx.exec(command)) !== null) {
    const sql = (m[1] ?? m[2] ?? "").replace(/\\"/g, '"').trim();
    if (sql) extracted.push({ tool: "sqlite3", dialect: "sqlite", sql });
  }

  // Piped stdin: echo/printf "SQL" | psql/sqlite3/mysql
  const pipeRx = /\b(?:echo|printf)\s+(?:"((?:\\.|[^"\\])*)"|'([^']*)')\s*\|\s*(psql|sqlite3|mysql)\b/gi;
  while ((m = pipeRx.exec(command)) !== null) {
    const sql = (m[1] ?? m[2] ?? "").replace(/\\"/g, '"').trim();
    const tool = (m[3] ?? "psql").toLowerCase();
    if (sql) {
      extracted.push({
        tool,
        dialect: tool === "sqlite3" ? "sqlite" : "postgres",
        sql,
      });
    }
  }

  return extracted;
}

function unwrapSubshells(command: string): string {
  let out = command;
  const subshellRx = /\b(?:bash|sh|zsh)\s+-[a-z]*c\s+(?:"((?:\\.|[^"\\])*)"|'([^']*)')/gi;
  let m: RegExpExecArray | null;
  while ((m = subshellRx.exec(command)) !== null) {
    const inner = (m[1] ?? m[2] ?? "").replace(/\\"/g, '"');
    if (inner) out += `\n${inner}`;
  }
  return out;
}

function splitShellSegments(command: string): string[] {
  // Split on top-level &&, ||, ;, newline (outside quotes)
  const segs: string[] = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      cur += ch;
      continue;
    }
    if (ch === '"' && !inSingle && command[i - 1] !== "\\") {
      inDouble = !inDouble;
      cur += ch;
      continue;
    }
    if (!inSingle && !inDouble) {
      const two = command.slice(i, i + 2);
      if (two === "&&" || two === "||") {
        if (cur.trim()) segs.push(cur.trim());
        cur = "";
        i++;
        continue;
      }
      if (ch === ";" || ch === "\n") {
        if (cur.trim()) segs.push(cur.trim());
        cur = "";
        continue;
      }
    }
    cur += ch;
  }
  if (cur.trim()) segs.push(cur.trim());
  return segs;
}

/**
 * Evaluates a coding-agent shell command (Claude Code / Codex / OpenCode PreToolUse hook).
 * Uses allowlist-first gating for DB CLIs (`psql`, `sqlite3`, `mysql`, `prisma`, `drizzle-kit`, `supabase`, `alembic`)
 * so evasions like `psql -f script.sql`, heredocs `psql <<EOF`, `prisma@latest`, or `rowlatch approve`
 * fail closed with exit code 2!
 */
export function evaluateOrmHookCommand(
  command: string,
  options: { catalog?: SchemaCatalog; policy?: Partial<RowLatchPolicy> } = {}
): OrmHookDecision {
  const expanded = unwrapSubshells(command);
  const findings: Finding[] = [];
  let verdict: Verdict = "ALLOW";
  let riskScore = 0;
  let matchedTool = "shell";
  let embeddedSqlEvaluation: EvaluationResult | undefined;

  for (const rule of ORM_DESTRUCTIVE_RULES) {
    if (rule.pattern.test(expanded)) {
      matchedTool = rule.tool;
      riskScore = Math.max(riskScore, rule.risk);
      if (rule.verdict === "BLOCK") verdict = "BLOCK";
      else if (rule.verdict === "HOLD_APPROVAL" && verdict === "ALLOW") verdict = "HOLD_APPROVAL";
      findings.push({
        ruleId: rule.ruleId,
        code: rule.code,
        severity: rule.verdict === "BLOCK" ? "critical" : "high",
        message: rule.message,
        remediation: rule.remediation,
      });
    }
  }

  // Evaluate inline SQL extracted from psql / sqlite3 / mysql / piped stdin
  const inlineSqls = extractInlineDbCliSql(expanded);
  for (const item of inlineSqls) {
    matchedTool = item.tool;
    const evalRes = evaluateSql(item.sql, {
      dialect: item.dialect,
      catalog: options.catalog,
      policy: options.policy,
    });
    embeddedSqlEvaluation = evalRes;
    riskScore = Math.max(riskScore, evalRes.riskScore);
    if (evalRes.verdict === "BLOCK") verdict = "BLOCK";
    else if (evalRes.verdict === "HOLD_APPROVAL" && verdict === "ALLOW") verdict = "HOLD_APPROVAL";
    findings.push(...evalRes.findings);
  }

  // Allowlist-first check for DB/ORM CLI invocations not covered by an explicit safe command or verified inline SQL!
  if (verdict === "ALLOW") {
    for (const seg of splitShellSegments(expanded)) {
      // Check raw DB CLIs invoked via -f file, heredoc <<, stdin redirection <, or unextracted args
      const dbCliMatch = /(?:^|[\s|])(psql|sqlite3|mysql)\b/i.exec(seg);
      if (dbCliMatch) {
        const tool = dbCliMatch[1]!.toLowerCase();
        const hasExtractedForSeg = extractInlineDbCliSql(seg).length > 0;
        const hasFileOrRedirect = /(?:-[a-zA-Z]*f\b|--file\b|<<|<)/.test(seg);
        if (hasFileOrRedirect || !hasExtractedForSeg) {
          matchedTool = tool;
          verdict = "HOLD_APPROVAL";
          riskScore = Math.max(riskScore, 75);
          findings.push({
            ruleId: "RL-ORM-010",
            code: "OPAQUE_DB_CLI_INVOCATION",
            severity: "high",
            message: `Unverified \`${tool}\` invocation (${hasFileOrRedirect ? "file/heredoc/stdin input" : "arbitrary interactive/CLI flags"}) held fail-closed.`,
            remediation: "Pass explicit read-only SQL via `-c \"SELECT ...\"` or route writes through `rowlatch mcp` / `rowlatch propose`.",
          });
        }
      }

      // Check ORM CLIs (`prisma`, `drizzle-kit`, `supabase`, `alembic`) against strict known-safe allowlist
      const ormMatch = /\b(prisma|drizzle-kit|supabase|alembic)(?:@[^\s]+)?\b/i.exec(seg);
      if (ormMatch) {
        const isExplicitlySafe = SAFE_ORM_COMMANDS.some((rx) => rx.test(seg));
        if (!isExplicitlySafe) {
          matchedTool = ormMatch[1]!.toLowerCase();
          verdict = "HOLD_APPROVAL";
          riskScore = Math.max(riskScore, 70);
          findings.push({
            ruleId: "RL-ORM-011",
            code: "UNVERIFIED_ORM_CLI_MUTATION",
            severity: "high",
            message: `ORM command \`${seg.slice(0, 100)}\` is not on the read-only/codegen allowlist — held fail-closed.`,
            remediation: "Use read-only/codegen commands (`prisma generate`, `prisma migrate status`, `drizzle-kit generate`) or run `rowlatch check`.",
          });
        }
      }
    }
  }

  const exitCode: 0 | 2 = verdict === "ALLOW" ? 0 : 2;
  const reason =
    verdict === "ALLOW"
      ? "No destructive database/ORM operations detected."
      : `RowLatch PreToolUse Airlock ${verdict} (${matchedTool}, risk ${riskScore}/100): ${findings[0]?.message ?? "Destructive database command blocked."}`;

  return {
    verdict,
    exitCode,
    riskScore,
    command,
    tool: matchedTool,
    findings,
    embeddedSqlEvaluation,
    reason,
  };
}
