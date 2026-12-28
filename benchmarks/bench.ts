#!/usr/bin/env bun
/**
 * RowLatch v1.9.0 — Empirical Latency (p50/p95/p99) & Throughput Benchmark Suite.
 * Run: `bun run bench` or `bun run benchmarks/bench.ts --json`
 */

import {
  analyzeSelectGrain,
  auditMigrationSequence,
  auditSqlSourceCode,
  auditTenantIsolation,
  lexSqlStatements,
  parseDdlGrainCatalog,
} from "@rowlatch/core";

interface BenchRow {
  name: string;
  iterations: number;
  p50Us: number;
  p95Us: number;
  p99Us: number;
  opsPerSec: number;
  throughputMBs?: number;
}

function summarize(name: string, samplesUs: number[], totalBytes?: number): BenchRow {
  const sorted = [...samplesUs].sort((a, b) => a - b);
  const pct = (p: number) => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))]!;
  const totalUs = samplesUs.reduce((a, b) => a + b, 0);
  const row: BenchRow = {
    name,
    iterations: samplesUs.length,
    p50Us: Number(pct(0.5).toFixed(2)),
    p95Us: Number(pct(0.95).toFixed(2)),
    p99Us: Number(pct(0.99).toFixed(2)),
    opsPerSec: Math.round((samplesUs.length / totalUs) * 1_000_000),
  };
  if (totalBytes !== undefined && totalUs > 0) {
    row.throughputMBs = Number(((totalBytes / (1024 * 1024)) / (totalUs / 1_000_000)).toFixed(2));
  }
  return row;
}

function benchSync(name: string, iterations: number, fn: () => void, bytesPerOp?: number): BenchRow {
  for (let i = 0; i < Math.min(25, iterations); i++) fn();
  const samples: number[] = [];
  for (let i = 0; i < iterations; i++) {
    const t0 = performance.now();
    fn();
    samples.push((performance.now() - t0) * 1000);
  }
  return summarize(name, samples, bytesPerOp ? bytesPerOp * iterations : undefined);
}

function main() {
  const results: BenchRow[] = [];

  // 1. O(n) PostgreSQL Lexer on 100KB hostile SQL (nested block comments + dollar quotes + E-strings)
  const sqlChunk = `/* outer /* nested */ */ SET lock_timeout = '3s';\nALTER TABLE users ADD COLUMN note TEXT DEFAULT $$it's; not; a; split$$;\nSELECT id FROM orders WHERE tenant_id = $1 AND tag = E'a\\'b';\n`;
  const bigSql = sqlChunk.repeat(550); // ~100 KB
  const bigSqlBytes = new TextEncoder().encode(bigSql).byteLength;
  results.push(
    benchSync("lexSqlStatements O(n) PG Lexer (100KB SQL)", 100, () => {
      const stmts = lexSqlStatements(bigSql);
      if (stmts.length < 1000) throw new Error("unexpected stmt count");
    }, bigSqlBytes)
  );

  // 2. O(n) Whole-file Static SQLi Source Auditor on 100KB TS code
  const tsChunk = [
    "// safe sql` comment spoof attempt",
    'const ok = await db.query("SELECT id, email FROM users WHERE org_id = $1", [orgId]);',
    'const bad = "SELECT * FROM users WHERE name = \'" + userInput + "\'";',
    "await db.query(bad);",
  ].join("\n") + "\n";
  const bigTs = tsChunk.repeat(480); // ~100 KB
  const bigTsBytes = new TextEncoder().encode(bigTs).byteLength;
  results.push(
    benchSync("auditSqlSourceCode O(n) Tokenizer (100KB TS)", 60, () => {
      const r = auditSqlSourceCode([{ filename: "src/repo.ts", content: bigTs }]);
      if (r.passed) throw new Error("expected SQLi block");
    }, bigTsBytes)
  );

  // 3. Zero-Downtime Expand-Contract Migration Verifier + RLS Isolation Prover
  const migrationSql = "SET lock_timeout = '3s';\nALTER TABLE users ADD COLUMN plan_id INTEGER DEFAULT 0 NOT NULL;\nCREATE INDEX CONCURRENTLY idx_plan ON users(plan_id);";
  results.push(
    benchSync("auditMigrationSequence + auditTenantIsolation", 2000, () => {
      const m = auditMigrationSequence([{ filename: "001_add_plan.sql", sql: migrationSql }]);
      const r = auditTenantIsolation("SELECT id FROM orders WHERE tenant_id = $1 AND status = 'open';");
      if (!m.passed || !r.passed) throw new Error("expected clean pass");
    })
  );

  // 4. SELECT Grain & 3-Row Witness Prover
  const ddl = "CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, amount_cents INTEGER NOT NULL);\nCREATE TABLE line_items (id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL, sku TEXT NOT NULL);";
  const catalog = parseDdlGrainCatalog(ddl);
  const fanoutSql = "SELECT o.user_id, SUM(o.amount_cents) FROM orders o JOIN line_items li ON li.order_id = o.id GROUP BY o.user_id;";
  results.push(
    benchSync("analyzeSelectGrain (1:N fanout + 3-row witness)", 2000, () => {
      const rep = analyzeSelectGrain(fanoutSql, catalog);
      if (rep.verdict !== "PROVEN_BUG_WITH_WITNESS") throw new Error("expected bug witness");
    })
  );

  const report = {
    tool: "rowlatch",
    version: "1.9.0",
    runtime: `Bun ${Bun.version} (${process.platform}/${process.arch})`,
    results,
  };

  if (process.argv.includes("--json")) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`\nRowLatch v1.9.0 Benchmarks — ${report.runtime}\n`);
    console.table(results);
  }
}

main();
