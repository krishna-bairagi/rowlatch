#!/usr/bin/env bun
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import {
  auditMigrationSequence,
  auditSchemaDiff,
  auditSqlSourceCode,
  auditTenantIsolation,
  buildMigrationAuditSarif,
  buildRlsAuditSarif,
  buildSarifReport,
  buildSchemaDiffSarif,
  buildSqlCodeAuditSarif,
  compileUndoPlan,
  computeCascadeGraph,
  evaluateOrmHookCommand,
  evaluateSql,
  generateDefaultToml,
  parseRowLatchToml,
  PLAYGROUND_SCENARIOS,
  replayProposalsAgainstPolicy,
  sha256Hex,
  verifyChangeReceipt,
  verifyTrilogyBundle,
  type ExternalEd25519Envelope,
  type ProposalRecord,
  type RowLatchPolicy,
  type SchemaCatalog,
  type SignedChangeReceipt,
} from "@rowlatch/core";
import {
  getRowLatchHomeDir,
  introspectLivePostgres,
  PgWireAirlockProxy,
  RowLatchStore,
  RowLatchStudioServer,
  runMcpStdioServer,
  seedDemoSqliteDb,
  SqliteAirlockAdapter,
} from "@rowlatch/daemon";
import { evaluateHookInput, installAgentHook, type SupportedHarness } from "./hooks.ts";

const VERSION = "2.0.0";
const BOOLEAN_FLAGS = new Set(["strict", "json", "stdin", "force", "dry-run", "help", "version"]);

function parseArgs(argv: string[]): { positional: string[]; flags: Record<string, string | boolean> } {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  let afterDoubleDash = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (!afterDoubleDash && a === "--") {
      afterDoubleDash = true;
      continue;
    }
    if (!afterDoubleDash && a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq !== -1) {
        flags[a.slice(2, eq)] = a.slice(eq + 1);
      } else {
        const key = a.slice(2);
        if (BOOLEAN_FLAGS.has(key)) {
          flags[key] = true;
        } else {
          const next = argv[i + 1];
          if (next !== undefined && !next.startsWith("--")) {
            flags[key] = next;
            i++;
          } else {
            flags[key] = true;
          }
        }
      }
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

async function loadSafePolicy(cwd: string, store?: RowLatchStore, explicitPolicyFile?: string): Promise<Partial<RowLatchPolicy> | undefined> {
  if (explicitPolicyFile && existsSync(explicitPolicyFile)) {
    return parseRowLatchToml(readFileSync(explicitPolicyFile, "utf8"));
  }
  const activeStore = store ?? (await RowLatchStore.open(cwd));
  try {
    return await activeStore.loadIsolatedPolicy(cwd, explicitPolicyFile);
  } finally {
    if (!store) activeStore.close();
  }
}

function printHelp(): void {
  console.log(`RowLatch v${VERSION} — Zero-Docker Database Mutation Airlock for AI Agents

Usage:
  rowlatch demo                                Run live offline SQLite disaster & CAS-UNDO demo (<1s)
  rowlatch init                                Create rowlatch.toml in the current directory
  rowlatch propose --db <file> --sql "<sql>"   Snapshot blast-radius & cascade preview (zero locks)
  rowlatch approve <proposal-id> --db <file>   Approve & commit with atomic dependency-set ToCToU CAS
  rowlatch reject <proposal-id> [--reason ...] Reject a pending proposal
  rowlatch undo <proposal-id> --db <file>      Execute CAS-guarded surgical UNDO.sql
  rowlatch check <file.sql...> [options]       CI migration DDL lock & destructive-SQL gate (--sarif <out>, --catalog <json>)
  rowlatch migrate-lint <file.sql...> [--sarif <f>] [--json]
                                               Audit SQL migrations for zero-downtime Expand-Contract compliance
  rowlatch rls-audit <file.sql> [--tables t1,t2] [--sarif <f>] [--json]
                                               Audit PostgreSQL RLS & multi-tenant WHERE predicate isolation
  rowlatch mcp --db <file>                     Start JSON-RPC 2.0 MCP Database Airlock server (stdio)
  rowlatch proxy --listen <host:port> --upstream <host:port>
                                               Start Postgres v3 binary wire-protocol airlock proxy
  rowlatch hook install <claude|codex|opencode>
                                               Install PreToolUse ORM/CLI database airlock hook
  rowlatch hook check (--cmd "<cmd>" | --stdin)
                                               Evaluate shell command (exit 2 fail-closed on danger)
  rowlatch receipt export <id> [--out <file>]  Export signed Ed25519 Database Change Receipt
  rowlatch receipt verify <file> (--pubkey <hex> | --fingerprint <64hex>) [--commit-sha <sha>]
                                               Verify pinned Ed25519 receipt (fail-closed)
  rowlatch trilogy verify --rowlatch <f> --rowlatch-fp <64hex> [--shroudkey <f> --shroudkey-fp <64hex>] [--alibilock <f> --alibilock-fp <64hex>]
                                               Verify cross-flagship Ed25519 Trilogy Proof Bundle
  rowlatch replay --policy-file <candidate.toml> [--json]
                                               Replay historical SQLite WAL proposals against a candidate policy
  rowlatch introspect-pg --url <postgres://...> [--out catalog.json]
                                               Introspect live PostgreSQL 15-18 catalog, FKs & pg_stat_activity
  rowlatch studio --db <file> [--port 7551]    Launch authenticated Local Web Studio + SSE
  rowlatch doctor                              Run 7-point RowLatch environment & security diagnostics
  rowlatch --version                           Print RowLatch version (${VERSION})
`);
}

async function cmdDemo(): Promise<number> {
  const demoDir = join(tmpdir(), `rowlatch-demo-${Date.now()}`);
  mkdirSync(demoDir, { recursive: true });
  const dbPath = join(demoDir, "acme_saas.db");
  const prevHome = process.env.ROWLATCH_HOME;
  process.env.ROWLATCH_HOME = join(demoDir, "home");

  const adapter = seedDemoSqliteDb(dbPath);
  const store = await RowLatchStore.open(demoDir);

  console.log(`\n=== RowLatch v${VERSION} — Live Zero-Docker Database Mutation Airlock Demo ===\n`);

  // Scenario 1: The '%test%' FK Cascade Wipe
  const s1 = PLAYGROUND_SCENARIOS[0]!;
  const p1 = await adapter.previewMutation(s1.input);
  console.log(`[1] ${s1.title}`);
  console.log(`    SQL:     ${s1.input}`);
  console.log(`    Verdict: ${p1.evaluation.verdict} (risk ${p1.evaluation.riskScore}/100)`);
  console.log(`    Impact:  ${p1.blast.rootRowCount} users + ${p1.blast.cascadeRowCount} cascaded rows across [${p1.blast.tableBreakdown.map((b) => `${b.table}:${b.rowCount}`).join(", ")}]`);
  console.log(`    Plan:    ${p1.blast.planHash.slice(0, 16)}... (0 rows committed)\n`);

  // Scenario 2: Sneaky Data-Modifying CTE
  const s2 = PLAYGROUND_SCENARIOS[1]!;
  const p2 = evaluateSql(s2.input, { dialect: "postgres", catalog: p1.catalog });
  console.log(`[2] ${s2.title}`);
  console.log(`    SQL:     ${s2.input}`);
  console.log(`    Verdict: ${p2.verdict} (risk ${p2.riskScore}/100) — ${p2.findings[0]?.code}\n`);

  // Scenario 3: PG 16 ACCESS EXCLUSIVE Volatile-Default Table Rewrite
  const s3 = PLAYGROUND_SCENARIOS[2]!;
  const p3 = evaluateSql(s3.input, { dialect: "postgres", catalog: p1.catalog });
  console.log(`[3] ${s3.title}`);
  console.log(`    SQL:     ${s3.input}`);
  console.log(`    Verdict: ${p3.verdict} (risk ${p3.riskScore}/100) — ${p3.lockHazards[0]?.lockTier} + TABLE REWRITE\n`);

  // Scenario 4: Prisma --accept-data-loss PreToolUse Hook
  const s5 = PLAYGROUND_SCENARIOS[4]!;
  const h5 = evaluateOrmHookCommand(s5.input, { catalog: p1.catalog });
  console.log(`[4] ${s5.title}`);
  console.log(`    Cmd:     ${s5.input}`);
  console.log(`    Verdict: ${h5.verdict} (exit ${h5.exitCode}, risk ${h5.riskScore}/100)\n`);

  // Scenario 5: Approved UPDATE -> Concurrent Customer Signup -> CAS-Guarded Surgical UNDO
  const s6 = PLAYGROUND_SCENARIOS[5]!;
  const p6 = await adapter.previewMutation(s6.input);
  const c6 = await adapter.commitApprovedMutation(s6.input, p6.blast.planHash);
  // Concurrent live customer signup arrives AFTER agent commit!
  adapter.db.exec(`INSERT INTO users (id, org_id, email, role, status) VALUES (199, 1, 'new-enterprise@acme.io', 'member', 'active');`);
  const u6 = await adapter.executeSurgicalUndo(c6.blast.rowDiffs, c6.undoPlan);
  const restored = adapter.db.query("SELECT status FROM users WHERE id = 105").get() as { status: string };
  const concurrent = adapter.db.query("SELECT email FROM users WHERE id = 199").get() as { email: string };

  const receipt = await store.issueReceipt({
    receiptId: `rcpt_${randomUUID().slice(0, 12)}`,
    createdAt: new Date().toISOString(),
    databaseName: adapter.databaseName,
    dialect: "sqlite",
    actor: "claude-code",
    verdict: p6.evaluation.verdict,
    status: "UNDONE",
    sqlSha256: await sha256Hex(s6.input),
    sqlPreview: s6.input,
    planHash: p6.blast.planHash,
    rootRows: c6.blast.rootRowCount,
    cascadeRows: c6.blast.cascadeRowCount,
    preImageRootHash: c6.blast.preImageRootHash,
    postImageRootHash: c6.undoPlan.postImageRootHash,
    undoSha256: c6.undoPlan.undoSha256,
    approver: "demo-operator",
    commitSha: null,
  });
  const verified = await verifyChangeReceipt(receipt, { pinnedFingerprint: receipt.keyFingerprint });

  console.log(`[5] ${s6.title}`);
  console.log(`    Committed: ${c6.committed} | Surgical UNDO: ${u6.undone} (${u6.restoredRows} row restored)`);
  console.log(`    Proof:     user #105 status='${restored.status}' (restored), concurrent signup #199='${concurrent.email}' (UNTOUCHED!)`);
  console.log(`    Receipt:   ${receipt.payload.receiptId} | Ed25519 Verified: ${verified.valid} | Key: ${receipt.keyFingerprint.slice(0, 16)}...\n`);

  store.close();
  adapter.close();
  if (prevHome === undefined) delete process.env.ROWLATCH_HOME;
  else process.env.ROWLATCH_HOME = prevHome;
  return 0;
}

async function cmdCheck(files: string[], flags: Record<string, string | boolean>): Promise<number> {
  if (files.length === 0) {
    console.error("Usage: rowlatch check <migration.sql...> [--catalog schema.json] [--sarif report.sarif] [--dialect postgres|sqlite]");
    return 2;
  }
  const cwd = process.cwd();
  const policy = await loadSafePolicy(cwd, undefined, typeof flags["policy-file"] === "string" ? flags["policy-file"] : undefined);
  const dialect = flags.dialect === "sqlite" ? "sqlite" : "postgres";
  let catalog: SchemaCatalog | undefined;
  if (typeof flags.catalog === "string" && existsSync(flags.catalog)) {
    catalog = JSON.parse(readFileSync(flags.catalog, "utf8")) as SchemaCatalog;
  }

  const auditItems: Array<{ filePath: string; evaluation: ReturnType<typeof evaluateSql> }> = [];
  let failed = false;

  for (const file of files) {
    const abs = resolve(cwd, file);
    if (!existsSync(abs)) {
      console.error(`File not found: ${file}`);
      return 2;
    }
    const sql = readFileSync(abs, "utf8");
    const evaluation = evaluateSql(sql, { dialect, catalog, policy });
    auditItems.push({ filePath: file, evaluation });

    console.log(`${evaluation.verdict.padEnd(13)} ${file} (risk=${evaluation.riskScore}/100, findings=${evaluation.findings.length})`);
    for (const f of evaluation.findings) {
      console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId} ${f.code}: ${f.message}`);
    }
    if (evaluation.verdict === "BLOCK" || (flags.strict && evaluation.verdict !== "ALLOW")) {
      failed = true;
    }
  }

  if (typeof flags.sarif === "string") {
    const sarif = buildSarifReport(auditItems);
    mkdirSync(dirname(resolve(cwd, flags.sarif)), { recursive: true });
    writeFileSync(resolve(cwd, flags.sarif), JSON.stringify(sarif, null, 2) + "\n", "utf8");
    console.log(`Wrote SARIF 2.1.0 report to ${flags.sarif}`);
  }

  return failed ? 1 : 0;
}

async function cmdDoctor(): Promise<number> {
  const cwd = process.cwd();
  const checks: Array<{ name: string; ok: boolean; detail: string }> = [];

  checks.push({ name: "Runtime", ok: true, detail: `Bun ${Bun.version} / Node ${process.version}` });

  const tomlPath = join(cwd, "rowlatch.toml");
  if (existsSync(tomlPath)) {
    try {
      parseRowLatchToml(readFileSync(tomlPath, "utf8"));
      checks.push({ name: "Policy (rowlatch.toml)", ok: true, detail: tomlPath });
    } catch (err) {
      checks.push({ name: "Policy (rowlatch.toml)", ok: false, detail: (err as Error).message });
    }
  } else {
    checks.push({ name: "Policy (rowlatch.toml)", ok: true, detail: "Using built-in fail-closed defaults (run `rowlatch init` to customize)" });
  }

  const store = await RowLatchStore.open(cwd);
  const kp = await store.getOrCreateKeyPair();
  const mode = statSync(store.keyPath).mode & 0o777;
  checks.push({ name: "External SQLite WAL Store", ok: existsSync(store.dbPath), detail: store.dbPath });
  checks.push({
    name: "Ed25519 Key Isolation",
    ok: !store.stateDir.startsWith(resolve(cwd)) && mode <= 0o600,
    detail: `Outside workspace, mode 0${mode.toString(8)}, fp=${kp.fingerprint.slice(0, 16)}...`,
  });

  const claudeHook = join(cwd, ".claude", "settings.json");
  const hasClaudeHook = existsSync(claudeHook) && readFileSync(claudeHook, "utf8").includes("rowlatch hook check");
  checks.push({
    name: "Claude Code PreToolUse Hook",
    ok: true,
    detail: hasClaudeHook ? "Installed (.claude/settings.json)" : "Not installed (run `rowlatch hook install claude`)",
  });

  const psqlPath = Bun.which("psql");
  checks.push({ name: "psql Client", ok: true, detail: psqlPath ?? "Not found (optional for PGv3 proxy)" });

  checks.push({
    name: "Home Directory",
    ok: existsSync(getRowLatchHomeDir()),
    detail: getRowLatchHomeDir(),
  });

  store.close();

  console.log("\nRowLatch Doctor — 7-Point Diagnostics\n");
  let allOk = true;
  for (const c of checks) {
    console.log(`  [${c.ok ? "PASS" : "FAIL"}] ${c.name}: ${c.detail}`);
    if (!c.ok) allOk = false;
  }
  console.log();
  return allOk ? 0 : 1;
}

export async function main(argv = process.argv.slice(2)): Promise<number> {
  const { positional, flags } = parseArgs(argv);
  const cmd = positional[0];
  const cwd = process.cwd();

  if (flags.version === true || cmd === "-v" || cmd === "--version") {
    console.log(VERSION);
    return 0;
  }

  if (!cmd || cmd === "help" || flags.help) {
    printHelp();
    return 0;
  }

  if (cmd === "demo") {
    return cmdDemo();
  }

  if (cmd === "init") {
    const outPath = join(cwd, "rowlatch.toml");
    const store = await RowLatchStore.open(cwd);
    const defaultToml = generateDefaultToml();
    if (!existsSync(outPath) || flags.force) {
      writeFileSync(outPath, defaultToml, "utf8");
    }
    const content = readFileSync(outPath, "utf8");
    const pin = await store.pinPolicyToml(content);
    const opTok = store.getOrCreateOperatorToken();
    store.close();
    console.log(`Initialized ${outPath} & pinned policy outside workspace (sha256=${pin.slice(0, 16)}...).`);
    console.log(`Operator approval token stored at ${store.operatorTokenPath} (0600, len=${opTok.length}).`);
    return 0;
  }

  if (cmd === "doctor") {
    return cmdDoctor();
  }

  if (cmd === "check") {
    return cmdCheck(positional.slice(1), flags);
  }

  if (cmd === "audit-code") {
    const files = positional.slice(1);
    if (files.length === 0) {
      console.error("Usage: rowlatch audit-code <source.ts|py...> [--sarif sql-code.sarif] [--json]");
      return 2;
    }
    const inputs = files.map((file) => {
      const abs = resolve(cwd, file);
      if (!existsSync(abs)) throw new Error(`Source file not found: ${file}`);
      return { filename: file, content: readFileSync(abs, "utf8") };
    });
    const report = auditSqlSourceCode(inputs);
    if (typeof flags.sarif === "string") {
      const sarifOut = resolve(cwd, flags.sarif);
      mkdirSync(dirname(sarifOut), { recursive: true });
      writeFileSync(sarifOut, JSON.stringify(buildSqlCodeAuditSarif(report, VERSION), null, 2) + "\n", "utf8");
      console.log(`Wrote SARIF 2.1.0 report to ${flags.sarif}`);
    }
    if (flags.json === true) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`RowLatch SQL Code Audit: ${report.passed ? "PASSED" : "BLOCKED"} (${report.filesScanned} file(s), ${report.blockCount} blocks)`);
      for (const f of report.findings) {
        console.log(`  [${f.severity.toUpperCase()}] ${f.code} (${f.file}:${f.lineNumber}): ${f.remediation}`);
      }
    }
    return report.passed ? 0 : 2;
  }

  if (cmd === "rls-audit") {
    const file = positional[1];
    if (!file) {
      console.error("Usage: rowlatch rls-audit <file.sql> [--tables t1,t2] [--sarif rls.sarif] [--json]");
      return 2;
    }
    const sqlText = readFileSync(resolve(cwd, file), "utf8");
    const tenantTables = typeof flags.tables === "string" ? flags.tables.split(",").map((s) => s.trim()).filter(Boolean) : undefined;
    const report = auditTenantIsolation(sqlText, tenantTables ? { tenantTables } : {});
    if (typeof flags.sarif === "string") {
      const sarifOut = resolve(cwd, flags.sarif);
      mkdirSync(dirname(sarifOut), { recursive: true });
      writeFileSync(sarifOut, JSON.stringify(buildRlsAuditSarif(report, file, VERSION), null, 2) + "\n", "utf8");
      console.log(`Wrote SARIF 2.1.0 report to ${flags.sarif}`);
    }
    if (flags.json === true) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`RowLatch RLS & Multi-Tenant Audit: ${report.passed ? "PASSED" : "BLOCKED"} (${report.statementsScanned} statements, ${report.blockCount} blocks)`);
      for (const f of report.findings) {
        console.log(`  [${f.severity.toUpperCase()}] ${f.code}: ${f.remediation}`);
      }
    }
    return report.passed ? 0 : 2;
  }

  if (cmd === "migrate-lint") {
    const files = positional.slice(1);
    if (files.length === 0) {
      console.error("Usage: rowlatch migrate-lint <migration.sql...> [--sarif migration.sarif] [--json]");
      return 2;
    }
    const inputs = files.map((file) => {
      const abs = resolve(cwd, file);
      if (!existsSync(abs)) {
        throw new Error(`Migration file not found: ${file}`);
      }
      return { filename: file, sql: readFileSync(abs, "utf8") };
    });
    const report = auditMigrationSequence(inputs);
    if (typeof flags.sarif === "string") {
      const sarifOut = resolve(cwd, flags.sarif);
      mkdirSync(dirname(sarifOut), { recursive: true });
      writeFileSync(sarifOut, JSON.stringify(buildMigrationAuditSarif(report, VERSION), null, 2) + "\n", "utf8");
      console.log(`Wrote SARIF 2.1.0 report to ${flags.sarif}`);
    }
    if (flags.json === true) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`RowLatch Expand-Contract Lint: ${report.passed ? "PASSED" : "BLOCKED"} (${report.filesScanned} file(s), ${report.blockCount} blocks, ${report.warnCount} warns)`);
      for (const f of report.findings) {
        console.log(`  [${f.severity.toUpperCase()}] ${f.code} (${f.filename}): ${f.remediation}`);
      }
    }
    return report.passed ? 0 : 2;
  }

  if (cmd === "propose") {
    const dbFile = typeof flags.db === "string" ? flags.db : "";
    const sql = typeof flags.sql === "string" ? flags.sql : "";
    if (!dbFile || !sql) {
      console.error("Usage: rowlatch propose --db <sqlite.db> --sql \"<SQL>\"");
      return 2;
    }
    const adapter = new SqliteAirlockAdapter(resolve(cwd, dbFile));
    const store = await RowLatchStore.open(cwd);
    const policy = await loadSafePolicy(cwd, store, typeof flags["policy-file"] === "string" ? flags["policy-file"] : undefined);
    const { evaluation, blast, undoPlan } = await adapter.previewMutation(sql, policy);
    const now = new Date().toISOString();
    const id = `prop_${randomUUID().slice(0, 12)}`;
    const status: ProposalRecord["status"] =
      evaluation.verdict === "ALLOW" ? "AUTO_APPROVED" : evaluation.verdict === "BLOCK" ? "BLOCKED" : "PENDING";
    const proposal: ProposalRecord = {
      id,
      createdAt: now,
      updatedAt: now,
      actor: typeof flags.actor === "string" ? flags.actor : "cli-user",
      source: "cli",
      databaseName: adapter.databaseName,
      dialect: "sqlite",
      sql,
      sqlSha256: await sha256Hex(sql),
      verdict: evaluation.verdict,
      riskScore: evaluation.riskScore,
      status,
      planHash: blast.planHash,
      preImageRootHash: blast.preImageRootHash,
      postImageRootHash: undoPlan.postImageRootHash,
      rootRows: blast.rootRowCount,
      cascadeRows: blast.cascadeRowCount,
      reversible: blast.reversible,
      irreversibilityReasons: blast.irreversibilityReasons,
      findings: evaluation.findings,
      lockHazards: evaluation.lockHazards,
      rowDiffs: blast.rowDiffs,
      undoSql: undoPlan.undoSql,
      undoSha256: undoPlan.undoSha256,
      approver: evaluation.verdict === "ALLOW" ? "policy:auto" : null,
      rejectionReason: null,
      receiptId: null,
    };
    store.saveProposal(proposal);
    if (flags.json) {
      console.log(JSON.stringify({ proposal, blast, evaluation }, null, 2));
    } else {
      console.log(`Proposal: ${id} | Verdict: ${proposal.verdict} (risk ${proposal.riskScore}/100)`);
      console.log(`PlanHash: ${proposal.planHash}`);
      console.log(`Impact:   ${proposal.rootRows} root rows + ${proposal.cascadeRows} cascaded rows | Reversible: ${proposal.reversible}`);
    }
    store.close();
    adapter.close();
    return proposal.verdict === "BLOCK" ? 2 : 0;
  }

  if (cmd === "approve") {
    const id = positional[1];
    const dbFile = typeof flags.db === "string" ? flags.db : "";
    if (!id || !dbFile) {
      console.error("Usage: rowlatch approve <proposal-id> --db <sqlite.db> --token <operator-token> [--approver name]");
      return 2;
    }
    const store = await RowLatchStore.open(cwd);
    const suppliedToken = typeof flags.token === "string" ? flags.token : process.env.ROWLATCH_APPROVAL_TOKEN;
    if (!store.verifyOperatorToken(suppliedToken)) {
      console.error(`Unauthorized: valid operator approval token required (--token or ROWLATCH_APPROVAL_TOKEN from ${store.operatorTokenPath}). Agents cannot self-approve.`);
      store.close();
      return 2;
    }
    const proposal = store.getProposal(id);
    if (!proposal) {
      console.error(`Proposal '${id}' not found.`);
      store.close();
      return 1;
    }
    if (proposal.status === "BLOCKED") {
      if (!flags.force) {
        console.error(`Proposal '${id}' is hard-BLOCKED. Pass --force for explicit operator override.`);
        store.close();
        return 2;
      }
    } else if (proposal.status !== "PENDING" && proposal.status !== "AUTO_APPROVED") {
      console.error(`Proposal '${id}' is in terminal/non-pending state '${proposal.status}' and cannot be re-approved or replayed.`);
      store.close();
      return 2;
    }
    const adapter = new SqliteAirlockAdapter(resolve(cwd, dbFile));
    const res = await adapter.commitApprovedMutation(proposal.sql, proposal.planHash);
    const now = new Date().toISOString();
    if (!res.committed) {
      proposal.status = "TOCTOU_ABORTED";
      proposal.updatedAt = now;
      store.saveProposal(proposal);
      console.error(res.abortedReason);
      store.close();
      adapter.close();
      return 3;
    }
    const approver = typeof flags.approver === "string" ? flags.approver : "cli-operator";
    const receipt = await store.issueReceipt({
      receiptId: `rcpt_${randomUUID().slice(0, 12)}`,
      createdAt: now,
      databaseName: proposal.databaseName,
      dialect: proposal.dialect,
      actor: proposal.actor,
      verdict: proposal.verdict,
      status: "APPROVED_COMMITTED",
      sqlSha256: proposal.sqlSha256,
      sqlPreview: proposal.sql.slice(0, 160),
      planHash: proposal.planHash,
      rootRows: res.blast.rootRowCount,
      cascadeRows: res.blast.cascadeRowCount,
      preImageRootHash: res.blast.preImageRootHash,
      postImageRootHash: res.undoPlan.postImageRootHash,
      undoSha256: res.undoPlan.undoSha256,
      approver,
      commitSha: typeof flags["commit-sha"] === "string" ? flags["commit-sha"] : null,
      trilogyLinks:
        typeof flags["shroudkey-receipt"] === "string" || typeof flags["alibilock-dossier"] === "string"
          ? {
              shroudkeyReceiptHash: typeof flags["shroudkey-receipt"] === "string" ? flags["shroudkey-receipt"] : undefined,
              alibilockDossierHash: typeof flags["alibilock-dossier"] === "string" ? flags["alibilock-dossier"] : undefined,
            }
          : undefined,
    });
    proposal.status = "APPROVED_COMMITTED";
    proposal.updatedAt = now;
    proposal.approver = approver;
    proposal.rowDiffs = res.blast.rowDiffs;
    proposal.postImageRootHash = res.undoPlan.postImageRootHash;
    proposal.undoSql = res.undoPlan.undoSql;
    proposal.undoSha256 = res.undoPlan.undoSha256;
    proposal.receiptId = receipt.payload.receiptId;
    store.saveProposal(proposal);
    console.log(`Committed ${id} (${res.blast.rootRowCount} root + ${res.blast.cascadeRowCount} cascade). Receipt: ${receipt.payload.receiptId}`);
    store.close();
    adapter.close();
    return 0;
  }

  if (cmd === "reject") {
    const id = positional[1];
    if (!id) {
      console.error("Usage: rowlatch reject <proposal-id> --token <operator-token> [--reason text]");
      return 2;
    }
    const store = await RowLatchStore.open(cwd);
    const suppliedToken = typeof flags.token === "string" ? flags.token : process.env.ROWLATCH_APPROVAL_TOKEN;
    if (!store.verifyOperatorToken(suppliedToken)) {
      console.error("Unauthorized: valid operator approval token required.");
      store.close();
      return 2;
    }
    const proposal = store.getProposal(id);
    if (!proposal) {
      console.error(`Proposal '${id}' not found.`);
      store.close();
      return 1;
    }
    if (proposal.status !== "PENDING" && proposal.status !== "AUTO_APPROVED") {
      console.error(`Cannot reject proposal '${id}' in state '${proposal.status}'.`);
      store.close();
      return 2;
    }
    proposal.status = "REJECTED";
    proposal.updatedAt = new Date().toISOString();
    proposal.rejectionReason = typeof flags.reason === "string" ? flags.reason : "Rejected via CLI";
    store.saveProposal(proposal);
    console.log(`Rejected ${id}`);
    store.close();
    return 0;
  }

  if (cmd === "undo") {
    const id = positional[1];
    const dbFile = typeof flags.db === "string" ? flags.db : "";
    if (!id || !dbFile) {
      console.error("Usage: rowlatch undo <proposal-id> --db <sqlite.db> --token <operator-token> [--dry-run]");
      return 2;
    }
    const store = await RowLatchStore.open(cwd);
    if (!flags["dry-run"]) {
      const suppliedToken = typeof flags.token === "string" ? flags.token : process.env.ROWLATCH_APPROVAL_TOKEN;
      if (!store.verifyOperatorToken(suppliedToken)) {
        console.error("Unauthorized: valid operator approval token required for surgical UNDO.");
        store.close();
        return 2;
      }
    }
    const proposal = store.getProposal(id);
    if (!proposal) {
      console.error(`Proposal '${id}' not found.`);
      store.close();
      return 1;
    }
    if (proposal.status !== "APPROVED_COMMITTED" && !flags["dry-run"]) {
      console.error(`Cannot undo proposal '${id}' in state '${proposal.status}'.`);
      store.close();
      return 2;
    }
    if (flags["dry-run"]) {
      console.log(proposal.undoSql ?? "-- No UNDO.sql available");
      store.close();
      return 0;
    }
    const adapter = new SqliteAirlockAdapter(resolve(cwd, dbFile));
    const catalog = adapter.introspectSchema();
    const rootTable = proposal.rowDiffs[0]?.table ?? "";
    const graph = rootTable ? computeCascadeGraph(catalog, rootTable, "DELETE", proposal.rootRows) : null;
    const undoPlan = await compileUndoPlan({
      dialect: "sqlite",
      catalog,
      diffs: proposal.rowDiffs,
      topologicalOrder: graph?.topologicalRestoreOrder ?? [rootTable],
      planHash: proposal.planHash,
      preImageRootHash: proposal.preImageRootHash,
      postImageRootHash: proposal.postImageRootHash,
    });
    const res = await adapter.executeSurgicalUndo(proposal.rowDiffs, undoPlan);
    if (!res.undone) {
      console.error(res.abortedReason);
      store.close();
      adapter.close();
      return 3;
    }
    proposal.status = "UNDONE";
    proposal.updatedAt = new Date().toISOString();
    store.saveProposal(proposal);
    console.log(`Surgical UNDO succeeded for ${id}: restored ${res.restoredRows} rows cleanly.`);
    store.close();
    adapter.close();
    return 0;
  }

  if (cmd === "mcp") {
    const dbFile = typeof flags.db === "string" ? flags.db : "";
    if (!dbFile) {
      console.error("Usage: rowlatch mcp --db <sqlite.db>");
      return 2;
    }
    const adapter = new SqliteAirlockAdapter(resolve(cwd, dbFile));
    const store = await RowLatchStore.open(cwd);
    const policy = await loadSafePolicy(cwd, store);
    await runMcpStdioServer(adapter, store, policy);
    store.close();
    adapter.close();
    return 0;
  }

  if (cmd === "proxy") {
    const listen = typeof flags.listen === "string" ? flags.listen : "127.0.0.1:5439";
    const upstream = typeof flags.upstream === "string" ? flags.upstream : "127.0.0.1:5432";
    const [lHost, lPortStr] = listen.split(":");
    const [uHost, uPortStr] = upstream.split(":");
    const store = await RowLatchStore.open(cwd);
    const policy = await loadSafePolicy(cwd, store);
    const proxy = new PgWireAirlockProxy({
      listenHost: lHost || "127.0.0.1",
      listenPort: Number(lPortStr || 5439),
      upstreamHost: uHost || "127.0.0.1",
      upstreamPort: Number(uPortStr || 5432),
      store,
      policy,
      onEvent: (ev) => {
        console.log(`[${ev.timestamp}] ${ev.mode.toUpperCase()} ${ev.verdict} (${ev.riskScore}/100) ${ev.sql.slice(0, 100)}`);
      },
    });
    const bound = await proxy.start();
    console.log(`RowLatch Postgres v3 Airlock listening on ${bound.host}:${bound.port} -> ${upstream}`);
    await new Promise(() => {});
    return 0;
  }

  if (cmd === "hook") {
    const sub = positional[1];
    if (sub === "install") {
      const harness = positional[2] as SupportedHarness | undefined;
      if (harness !== "claude" && harness !== "codex" && harness !== "opencode") {
        console.error("Usage: rowlatch hook install <claude|codex|opencode>");
        return 2;
      }
      const res = installAgentHook(cwd, harness);
      console.log(res.message);
      return 0;
    }
    if (sub === "check") {
      let input = "";
      if (typeof flags.cmd === "string") {
        input = flags.cmd;
      } else if (flags.stdin) {
        input = await new Response(Bun.stdin.stream()).text();
      } else {
        input = positional.slice(2).join(" ");
      }
      const policy = await loadSafePolicy(cwd);
      const { exitCode, decision } = evaluateHookInput(input, { policy });
      if (exitCode !== 0) {
        console.error(decision.reason);
      } else if (flags.json) {
        console.log(JSON.stringify(decision, null, 2));
      }
      return exitCode;
    }
    console.error("Usage: rowlatch hook <install|check>");
    return 2;
  }

  if (cmd === "receipt") {
    const sub = positional[1];
    if (sub === "export") {
      const id = positional[2];
      const store = await RowLatchStore.open(cwd);
      const rcpt = id ? store.getReceipt(id) : store.listReceipts(1)[0] ?? null;
      store.close();
      if (!rcpt) {
        console.error("No matching receipt found.");
        return 1;
      }
      const outJson = JSON.stringify(rcpt, null, 2) + "\n";
      if (typeof flags.out === "string") {
        writeFileSync(resolve(cwd, flags.out), outJson, "utf8");
        console.log(`Exported receipt ${rcpt.payload.receiptId} to ${flags.out}`);
      } else {
        console.log(outJson);
      }
      return 0;
    }
    if (sub === "verify") {
      const file = positional[2];
      if (!file || !existsSync(resolve(cwd, file))) {
        console.error("Usage: rowlatch receipt verify <receipt.json> (--pubkey <hex> | --fingerprint <64hex>) [--commit-sha <sha>]");
        return 2;
      }
      const pinnedPub = typeof flags.pubkey === "string" ? flags.pubkey : undefined;
      const pinnedFp = typeof flags.fingerprint === "string" ? flags.fingerprint : undefined;
      // Fail-closed: require explicit key or fingerprint pin!
      if (!pinnedPub && !pinnedFp) {
        console.error("Refusing unpinned verification (fail-closed): supply --pubkey <hex> or --fingerprint <64-hex>.");
        return 2;
      }
      const rcpt = JSON.parse(readFileSync(resolve(cwd, file), "utf8")) as SignedChangeReceipt;
      const res = await verifyChangeReceipt(rcpt, {
        pinnedPublicKeyHex: pinnedPub,
        pinnedFingerprint: pinnedFp,
        expectedCommitSha: typeof flags["commit-sha"] === "string" ? flags["commit-sha"] : undefined,
      });
      if (!res.valid) {
        console.error(`RECEIPT INVALID:\n  - ${res.errors.join("\n  - ")}`);
        return 1;
      }
      console.log(`RECEIPT VERIFIED (${rcpt.payload.receiptId}, fp=${res.computedFingerprint.slice(0, 16)}...)`);
      return 0;
    }
  }

  if (cmd === "replay") {
    const candidateFile = typeof flags["policy-file"] === "string" ? flags["policy-file"] : "";
    if (!candidateFile || !existsSync(resolve(cwd, candidateFile))) {
      console.error("Usage: rowlatch replay --policy-file <candidate.toml> [--catalog schema.json] [--json]");
      return 2;
    }
    const candidatePolicy = parseRowLatchToml(readFileSync(resolve(cwd, candidateFile), "utf8"));
    let catalog: SchemaCatalog | undefined;
    if (typeof flags.catalog === "string" && existsSync(resolve(cwd, flags.catalog))) {
      catalog = JSON.parse(readFileSync(resolve(cwd, flags.catalog), "utf8")) as SchemaCatalog;
    }
    const store = await RowLatchStore.open(cwd);
    const proposals = store.listProposals(200);
    store.close();
    const report = replayProposalsAgainstPolicy(proposals, candidatePolicy, catalog);
    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(
        `Replayed ${report.totalReplayed} proposals: ${report.changedCount} changed (${report.stricterCount} stricter, ${report.relaxedCount} relaxed).`
      );
      for (const d of report.deltas.filter((x) => x.changed)) {
        console.log(`  [${d.direction}] ${d.proposalId}: ${d.originalVerdict} -> ${d.newVerdict} (${d.sqlPreview})`);
      }
    }
    return 0;
  }

  if (cmd === "trilogy" && positional[1] === "verify") {
    const rlFile = typeof flags.rowlatch === "string" ? flags.rowlatch : "";
    const rlFp = typeof flags["rowlatch-fp"] === "string" ? flags["rowlatch-fp"] : "";
    if (!rlFile || !rlFp || !existsSync(resolve(cwd, rlFile))) {
      console.error("Usage: rowlatch trilogy verify --rowlatch <receipt.json> --rowlatch-fp <64hex> [--shroudkey <f> --shroudkey-fp <64hex>] [--alibilock <f> --alibilock-fp <64hex>] [--commit-sha <sha>]");
      return 2;
    }
    const rowlatchReceipt = JSON.parse(readFileSync(resolve(cwd, rlFile), "utf8")) as SignedChangeReceipt;
    const shroudkeyReceipt =
      typeof flags.shroudkey === "string" && existsSync(resolve(cwd, flags.shroudkey))
        ? (JSON.parse(readFileSync(resolve(cwd, flags.shroudkey), "utf8")) as ExternalEd25519Envelope)
        : undefined;
    const alibilockDossier =
      typeof flags.alibilock === "string" && existsSync(resolve(cwd, flags.alibilock))
        ? (JSON.parse(readFileSync(resolve(cwd, flags.alibilock), "utf8")) as ExternalEd25519Envelope)
        : undefined;

    const report = await verifyTrilogyBundle({
      rowlatchReceipt,
      rowlatchPinnedFingerprint: rlFp,
      shroudkeyReceipt,
      shroudkeyPinnedFingerprint: typeof flags["shroudkey-fp"] === "string" ? flags["shroudkey-fp"] : undefined,
      alibilockDossier,
      alibilockPinnedFingerprint: typeof flags["alibilock-fp"] === "string" ? flags["alibilock-fp"] : undefined,
      expectedCommitSha: typeof flags["commit-sha"] === "string" ? flags["commit-sha"] : undefined,
    });
    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`TRILOGY VERIFICATION: ${report.valid ? "VALID" : "INVALID"} (root=${report.trilogyRootHash.slice(0, 16)}...)`);
      for (const p of [report.planes.shroudkey, report.planes.alibilock, report.planes.rowlatch]) {
        console.log(`  ${p.plane.padEnd(10)} present=${p.present} valid=${p.valid}${p.errors.length ? " errors=" + p.errors.join("; ") : ""}`);
      }
      if (report.crossLinkErrors.length > 0) {
        console.error(`  Cross-link errors: ${report.crossLinkErrors.join("; ")}`);
      }
    }
    return report.valid ? 0 : 1;
  }

  if (cmd === "introspect-pg") {
    const url = typeof flags.url === "string" ? flags.url : process.env.DATABASE_URL ?? "";
    if (!url) {
      console.error("Usage: rowlatch introspect-pg --url postgres://... [--schema public] [--out catalog.json]");
      return 2;
    }
    const schema = typeof flags.schema === "string" ? flags.schema : "public";
    const ctx = introspectLivePostgres(url, schema);
    const out = JSON.stringify(ctx.catalog, null, 2) + "\n";
    if (typeof flags.out === "string") {
      writeFileSync(resolve(cwd, flags.out), out, "utf8");
      console.log(`Introspected PostgreSQL ${ctx.serverVersion} (${ctx.catalog.tables.length} tables, ${ctx.catalog.foreignKeys.length} FKs, maxTxAge=${ctx.activeLongTxSeconds}s) -> ${flags.out}`);
    } else {
      console.log(out);
    }
    return 0;
  }

  if (cmd === "audit-schema-diff") {
    const beforeFile = positional[1];
    const afterFile = positional[2];
    if (!beforeFile || !afterFile || !existsSync(resolve(cwd, beforeFile)) || !existsSync(resolve(cwd, afterFile))) {
      console.error("Usage: rowlatch audit-schema-diff <before-schema> <after-schema> [--sarif schema-diff.sarif] [--json]");
      return 2;
    }
    const report = auditSchemaDiff(
      readFileSync(resolve(cwd, beforeFile), "utf8"),
      readFileSync(resolve(cwd, afterFile), "utf8")
    );
    if (typeof flags.sarif === "string") {
      const sarifOut = resolve(cwd, flags.sarif);
      mkdirSync(dirname(sarifOut), { recursive: true });
      writeFileSync(sarifOut, JSON.stringify(buildSchemaDiffSarif(report, afterFile, VERSION), null, 2) + "\n", "utf8");
      console.log(`Wrote SARIF 2.1.0 report to ${flags.sarif}`);
    }
    if (flags.json === true) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`RowLatch Schema-Drift Audit: ${report.passed ? "PASSED" : "BLOCKED"} (${report.modelsBefore}->${report.modelsAfter} models, ${report.blockCount} blocks)`);
      for (const f of report.findings) {
        console.log(`  [${f.severity.toUpperCase()}] ${f.code} (${f.model}${f.field ? "." + f.field : ""}): ${f.reason}`);
      }
    }
    return report.passed ? 0 : 2;
  }

  if (cmd === "studio") {
    const dbFile = typeof flags.db === "string" ? flags.db : join(tmpdir(), "rowlatch-studio-demo.db");
    const adapter = existsSync(resolve(cwd, dbFile))
      ? new SqliteAirlockAdapter(resolve(cwd, dbFile))
      : seedDemoSqliteDb(dbFile);
    const store = await RowLatchStore.open(cwd);
    const policy = await loadSafePolicy(cwd, store);
    const port = typeof flags.port === "string" ? Number(flags.port) : 7551;
    // Support both packages/cli/src/index.ts and the dist/rowlatch.js bundle.
    const root = basename(import.meta.dir) === "dist" ? ".." : "../../..";
    const staticDir = resolve(import.meta.dir, root, "apps/studio/public");
    const hasUI = existsSync(join(staticDir, "main.js"));
    if (!hasUI) console.warn("Studio assets missing. Run `bun run build:studio` to enable the web UI.");
    const srv = new RowLatchStudioServer(adapter, store, {
      port,
      staticDir: hasUI ? staticDir : undefined,
      policy,
    });
    const info = srv.start();
    console.log(`RowLatch Local Web Studio: ${info.url}`);
    console.log(`Studio Bearer Token:      ${info.token}`);
    await new Promise(() => {});
    return 0;
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  return 2;
}

if (import.meta.main) {
  const code = await main();
  process.exit(code);
}
