import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createConnection, createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  analyzeSqlBatch,
  decodeBackendFrame,
  decodeFrontendFrame,
  decodeStartupFrame,
  encodeAuthenticationOk,
  encodeBind,
  encodeCommandComplete,
  encodeExecute,
  encodeParse,
  encodeReadyForQuery,
  encodeSimpleQuery,
  encodeStartupMessage,
  encodeSync,
  encodeTerminate,
  evaluateOrmHookCommand,
  evaluateSql,
  SAAS_DEMO_CATALOG,
} from "@rowlatch/core";
import {
  PgWireAirlockProxy,
  RowLatchStore,
  seedDemoSqliteDb,
  SqliteAirlockAdapter,
} from "@rowlatch/daemon";
import { main as cliMain } from "../../packages/cli/src/index.ts";

const cleanupDirs: string[] = [];
function makeTempDir(): string {
  const d = mkdtempSync(join(tmpdir(), "rowlatch-audit-reg-"));
  cleanupDirs.push(d);
  return d;
}

afterEach(() => {
  while (cleanupDirs.length > 0) {
    rmSync(cleanupDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Claude Opus Staff Security Audit Regressions (All 13 P0 + 13 P1 Findings)", () => {
  test("P0-1: SQLite flat block-comment mismatch cannot smuggle DELETE after INSERT", async () => {
    const exploit = "INSERT INTO audit_logs (user_id,action) VALUES (NULL,'hi') /* /* */ ; DELETE FROM orders; -- */";
    const batch = analyzeSqlBatch(exploit, "sqlite");
    expect(batch.statementCount).toBe(2);
    expect(batch.isMultiStatement).toBe(true);

    const ev = evaluateSql(exploit, { dialect: "sqlite", catalog: SAAS_DEMO_CATALOG });
    expect(ev.verdict).toBe("BLOCK");

    const dir = makeTempDir();
    const adapter = seedDemoSqliteDb(join(dir, "s.db"));
    try {
      const preview = await adapter.previewMutation(exploit);
      const commit = await adapter.commitApprovedMutation(exploit, preview.blast.planHash);
      expect(commit.committed).toBe(false);
      expect(commit.abortedReason).toContain("MULTI_STATEMENT_COMMIT_REFUSED");
      expect(Number((adapter.db.query("SELECT COUNT(*) AS c FROM orders").get() as { c: bigint }).c)).toBe(8);
    } finally {
      adapter.close();
    }
  });

  test("P0-2: Comments inside DROP /**/ TABLE cannot bypass destructive-DDL BLOCK", () => {
    const ev = evaluateSql("DROP /**/ TABLE audit_logs;", { dialect: "sqlite", catalog: SAAS_DEMO_CATALOG });
    expect(ev.verdict).toBe("BLOCK");
    expect(ev.findings.some((f) => f.code === "DESTRUCTIVE_DROP")).toBe(true);
    expect(ev.lockHazards.some((h) => h.ruleId === "RL-DDL-008")).toBe(true);
  });

  test("P0-3 & P1-7: INSERT OR REPLACE, ON CONFLICT DO UPDATE & INSERT ... SELECT are HELD (never auto-approved)", () => {
    const r1 = evaluateSql("INSERT OR REPLACE INTO orders (id,user_id,amount_cents,status) VALUES (201,101,0,'x');", {
      dialect: "sqlite",
      catalog: SAAS_DEMO_CATALOG,
    });
    expect(r1.verdict).toBe("HOLD_APPROVAL");
    expect(r1.findings.some((f) => f.code === "UPSERT_OR_REPLACE_MUTATION")).toBe(true);

    const r2 = evaluateSql("INSERT INTO audit_logs (user_id, action) SELECT id, 'copy' FROM users;", {
      dialect: "sqlite",
      catalog: SAAS_DEMO_CATALOG,
    });
    expect(r2.verdict).toBe("HOLD_APPROVAL");
    expect(r2.findings.some((f) => f.code === "INSERT_SELECT_UNBOUNDED")).toBe(true);
  });

  test("P0-4: UPDATE mutating primary key column is HELD and marked irreversible (never rootRows 0 ALLOW)", async () => {
    const dir = makeTempDir();
    const adapter = seedDemoSqliteDb(join(dir, "s.db"));
    try {
      const prev = await adapter.previewMutation("UPDATE audit_logs SET id = id + 1000, action = 'wiped' WHERE id > 0;");
      expect(prev.evaluation.verdict).toBe("HOLD_APPROVAL");
      expect(prev.blast.rootRowCount).toBe(5);
      expect(prev.blast.reversible).toBe(false);
    } finally {
      adapter.close();
    }
  });

  test("P0-5, P0-6 & P0-13: Self-approval blocked by hook & operator token, replay rejected, workspace toml tamper isolated", async () => {
    // Hook blocks agent running rowlatch approve/reject/undo
    expect(evaluateOrmHookCommand("rowlatch approve prop_123 --db app.db").exitCode).toBe(2);
    expect(evaluateOrmHookCommand("rowlatch undo prop_123 --db app.db").exitCode).toBe(2);
    expect(evaluateOrmHookCommand("rowlatch reject prop_123").exitCode).toBe(2);

    const dir = makeTempDir();
    const prevCwd = process.cwd();
    const prevHome = process.env.ROWLATCH_HOME;
    process.env.ROWLATCH_HOME = join(dir, "isolated-home");
    process.chdir(dir);

    try {
      const dbPath = join(dir, "app.db");
      const adapter = seedDemoSqliteDb(dbPath);
      adapter.close();

      // Pin policy via init
      expect(await cliMain(["init"])).toBe(0);
      // Agent tries to tamper with workspace rowlatch.toml to weaken policy!
      writeFileSync(join(dir, "rowlatch.toml"), "max_rows_auto_approve = 999999\nprotected_tables = []\n", "utf8");
      const store = await RowLatchStore.open(dir);
      // Isolated external policy MUST win over workspace edit!
      const loaded = await store.loadIsolatedPolicy(dir);
      expect(loaded?.maxRowsAutoApprove).toBe(25);

      // Propose a bounded UPDATE on protected table users
      expect(await cliMain(["propose", "--db", dbPath, "--sql", "UPDATE users SET status = 'paused' WHERE id = 105;"])).toBe(0);
      const prop = store.listProposals(1)[0]!;

      // Attempting CLI approve WITHOUT operator token -> MUST FAIL (exit 2)
      expect(await cliMain(["approve", prop.id, "--db", dbPath])).toBe(2);

      // Approve WITH operator token -> succeeds (exit 0)
      const opToken = store.getOrCreateOperatorToken();
      expect(await cliMain(["approve", prop.id, "--db", dbPath, "--token", opToken])).toBe(0);

      // Rejecting an already-committed proposal -> MUST FAIL (exit 2)
      expect(await cliMain(["reject", prop.id, "--token", opToken])).toBe(2);

      // Undo WITH operator token -> succeeds (exit 0)
      expect(await cliMain(["undo", prop.id, "--db", dbPath, "--token", opToken])).toBe(0);

      // Re-approving an UNDONE proposal (replay) -> MUST FAIL (exit 2)
      expect(await cliMain(["approve", prop.id, "--db", dbPath, "--token", opToken])).toBe(2);

      store.close();
    } finally {
      process.chdir(prevCwd);
      if (prevHome === undefined) delete process.env.ROWLATCH_HOME;
      else process.env.ROWLATCH_HOME = prevHome;
    }
  });

  test("P0-7: CLI --strict flag does not swallow first migration filename", async () => {
    const dir = makeTempDir();
    const badSql = join(dir, "001_drop.sql");
    writeFileSync(badSql, "DROP TABLE users;\n", "utf8");
    const code = await cliMain(["check", "--strict", badSql]);
    expect(code).toBe(1);
  });

  test("P0-8, P0-9, P0-10 & P1-13: Postgres proxy blocks prepared-statement desync, FunctionCall 'F', startup GUC escape disable, and unestimated wire DML", async () => {
    const upstreamReceived: string[] = [];
    const upstreamServer: Server = createServer((sock) => {
      let started = false;
      let buf: Uint8Array = new Uint8Array(0);
      sock.on("data", (chunk: Buffer) => {
        const next = new Uint8Array(buf.length + chunk.length);
        next.set(buf, 0);
        next.set(chunk, buf.length);
        buf = next;
        if (!started) {
          const st = decodeStartupFrame(buf);
          if (!st) return;
          buf = buf.subarray(st.consumed);
          started = true;
          sock.write(encodeAuthenticationOk());
          sock.write(encodeReadyForQuery("I"));
        }
        while (buf.length > 0) {
          const f = decodeFrontendFrame(buf);
          if (!f) break;
          buf = buf.subarray(f.consumed);
          if (f.message.kind === "Query") {
            upstreamReceived.push(`Q:${f.message.sql}`);
            sock.write(encodeCommandComplete("SELECT 1"));
            sock.write(encodeReadyForQuery("I"));
          } else if (f.message.kind === "Parse") {
            upstreamReceived.push(`P:${f.message.statement}:${f.message.sql}`);
          } else if (f.message.kind === "Execute") {
            upstreamReceived.push(`E:${f.message.portal}`);
          } else if (f.message.kind === "Sync") {
            sock.write(encodeCommandComplete("OK"));
            sock.write(encodeReadyForQuery("I"));
          } else if (f.message.kind === "Terminate") {
            sock.end();
          }
        }
      });
    });

    await new Promise<void>((res) => upstreamServer.listen(0, "127.0.0.1", () => res()));
    const upPort = (upstreamServer.address() as { port: number }).port;
    const proxy = new PgWireAirlockProxy({
      listenHost: "127.0.0.1",
      listenPort: 0,
      upstreamHost: "127.0.0.1",
      upstreamPort: upPort,
      catalog: SAAS_DEMO_CATALOG,
    });
    const bound = await proxy.start();

    try {
      // 1) StartupMessage disabling standard_conforming_strings MUST be blocked!
      const badClient = createConnection({ host: "127.0.0.1", port: bound.port });
      await new Promise<void>((res) => badClient.once("connect", () => res()));
      badClient.write(encodeStartupMessage({ user: "a", database: "db", options: "-c standard_conforming_strings=off" }));
      const badResp = await new Promise<Uint8Array>((res) => badClient.once("data", (d: Buffer) => res(new Uint8Array(d))));
      const badFrame = decodeBackendFrame(badResp);
      expect(badFrame?.message.kind).toBe("ErrorResponse");
      badClient.end();

      // 2) Normal session testing P0-8 (desync), P0-9 (FunctionCall 'F'), P0-10 (backslash), P1-13 (unestimated DML)
      const client = createConnection({ host: "127.0.0.1", port: bound.port });
      let rx: Uint8Array = new Uint8Array(0);
      const readFrames = async (count: number) => {
        const out: Array<NonNullable<ReturnType<typeof decodeBackendFrame>>["message"]> = [];
        while (out.length < count) {
          const dec = rx.length >= 5 ? decodeBackendFrame(rx) : null;
          if (dec) {
            rx = rx.subarray(dec.consumed);
            out.push(dec.message);
            continue;
          }
          await new Promise<void>((res) => {
            client.once("data", (d: Buffer) => {
              const n = new Uint8Array(rx.length + d.length);
              n.set(rx, 0);
              n.set(d, rx.length);
              rx = n;
              res();
            });
          });
        }
        return out;
      };

      await new Promise<void>((res) => client.once("connect", () => res()));
      client.write(encodeStartupMessage({ user: "agent", database: "acme" }));
      await readFrames(2); // AuthOk + ReadyForQuery

      // P0-8: Parse(s1, "DELETE FROM orders") + Sync MUST be blocked at Parse time!
      client.write(encodeParse("s1", "DELETE FROM orders"));
      client.write(encodeSync());
      const [e1] = await readFrames(2);
      expect(e1?.kind).toBe("ErrorResponse");

      // P0-8: Even if client tries Bind/Execute referencing unknown s1, MUST fail closed!
      client.write(encodeBind("p1", "s1", []));
      client.write(encodeExecute("p1", 0));
      client.write(encodeSync());
      const [e2] = await readFrames(2);
      expect(e2?.kind).toBe("ErrorResponse");

      // P0-9: Raw FunctionCall ('F') frame MUST be rejected with 08P01!
      const fnCall = new Uint8Array([70, 0, 0, 0, 8, 0, 0, 0, 1]);
      client.write(fnCall);
      const [e3] = await readFrames(2);
      expect(e3?.kind).toBe("ErrorResponse");
      if (e3?.kind === "ErrorResponse") expect(e3.fields.C).toBe("08P01");

      // P0-10: SET standard_conforming_strings = off and backslash-quote string MUST be blocked!
      client.write(encodeSimpleQuery("SET standard_conforming_strings = off;"));
      const [e4] = await readFrames(2);
      expect(e4?.kind).toBe("ErrorResponse");

      client.write(encodeSimpleQuery("SELECT 'a\\''; DELETE FROM orders; -- ';"));
      const [e5] = await readFrames(2);
      expect(e5?.kind).toBe("ErrorResponse");

      // P1-13: Unestimated wire DML (`DELETE FROM orders WHERE id IS NOT NULL`) MUST be held!
      client.write(encodeSimpleQuery("DELETE FROM orders WHERE id IS NOT NULL;"));
      const [e6] = await readFrames(2);
      expect(e6?.kind).toBe("ErrorResponse");

      client.write(encodeTerminate());
      client.end();

      // Upstream MUST have received ZERO dangerous queries or executions!
      expect(upstreamReceived).toEqual([]);
    } finally {
      await proxy.stop();
      upstreamServer.close();
    }
  });

  test("P0-11, P0-12 & P1-1..P1-6: MERGE, EXPLAIN ANALYZE, JOIN ON fn(), evil.lower(), tuple SET, SET SESSION ROLE, DROP TRIGGER, WITH SELECT INTO, CTE unbounded DML", () => {
    // P0-11: EXPLAIN ANALYZE MERGE & WITH ... MERGE
    expect(
      evaluateSql("EXPLAIN ANALYZE MERGE INTO users u USING users s ON u.id = s.id WHEN MATCHED THEN DELETE;", {
        policy: { readonlyMode: true },
      }).verdict
    ).toBe("BLOCK");
    expect(
      evaluateSql("WITH x AS (MERGE INTO users u USING users s ON u.id=s.id WHEN MATCHED THEN DELETE RETURNING *) SELECT * FROM x;", {
        policy: { readonlyMode: true },
      }).verdict
    ).toBe("BLOCK");

    // P0-12: JOIN ON purge_users() and evil.lower(x)
    expect(
      evaluateSql("SELECT * FROM users a JOIN orders b ON purge_users();", { policy: { readonlyMode: true } }).verdict
    ).toBe("BLOCK");
    expect(
      evaluateSql("SELECT evil.lower(email) FROM users;", { policy: { readonlyMode: true } }).verdict
    ).toBe("BLOCK");
    expect(
      evaluateSql("SELECT pg_catalog.lower(email) FROM users;", { policy: { readonlyMode: true } }).verdict
    ).toBe("ALLOW");

    // P1-1: Earlier BLOCK preserved even if allowOpaqueAutoApprove=true
    expect(
      evaluateSql("DELETE FROM orders; DO $$ BEGIN PERFORM 1; END $$;", {
        policy: { allowOpaqueAutoApprove: true },
      }).verdict
    ).toBe("BLOCK");

    // P1-2: Unbounded DML behind CTE -> BLOCK
    expect(evaluateSql("WITH x AS (SELECT 1) DELETE FROM orders;", { catalog: SAAS_DEMO_CATALOG }).verdict).toBe("BLOCK");

    // P1-3: Tuple SET & ON CONFLICT DO UPDATE protected column
    const tup = evaluateSql("UPDATE users SET (role) = ('admin') WHERE id = 105;", { catalog: SAAS_DEMO_CATALOG });
    expect(tup.findings.some((f) => f.code === "PROTECTED_COLUMN_MUTATION")).toBe(true);
    const ups = evaluateSql("INSERT INTO users (id, role) VALUES (105, 'admin') ON CONFLICT (id) DO UPDATE SET role = 'admin';", {
      catalog: SAAS_DEMO_CATALOG,
    });
    expect(ups.findings.some((f) => f.code === "PROTECTED_COLUMN_MUTATION")).toBe(true);

    // P1-4: SET SESSION ROLE & SET LOCAL ROLE
    expect(evaluateSql("SET SESSION ROLE postgres;").verdict).toBe("BLOCK");
    expect(evaluateSql("SET LOCAL ROLE admin;").verdict).toBe("BLOCK");

    // P1-5: DROP TRIGGER / DROP VIEW -> HOLD (never ALLOW)
    expect(evaluateSql("DROP TRIGGER audit_tr;", { dialect: "sqlite" }).verdict).toBe("HOLD_APPROVAL");
    expect(evaluateSql("DROP VIEW active_users;", { dialect: "sqlite" }).verdict).toBe("HOLD_APPROVAL");

    // P1-6: WITH ... SELECT ... INTO newtab -> NOT READ_ONLY!
    expect(
      evaluateSql("WITH x AS (SELECT 1 AS a) SELECT * INTO stolen_tab FROM x;", { policy: { readonlyMode: true } }).verdict
    ).toBe("BLOCK");
  });

  test("P1-8, P1-9, P1-10 & P1-11: BLOB undo, >2^53 bigint undo, non-deterministic randomblob UPDATE undo & composite FK cascade undo", async () => {
    const dir = makeTempDir();
    const adapter = new SqliteAirlockAdapter(join(dir, "edge.db"));
    try {
      adapter.db.exec(`
        PRAGMA foreign_keys = ON;
        CREATE TABLE secrets (
          id INTEGER PRIMARY KEY,
          payload BLOB NOT NULL,
          nonce BLOB
        );
        INSERT INTO secrets (id, payload, nonce) VALUES (9007199254740993, X'CAFEBABE', X'0102');

        CREATE TABLE tenants (
          org_id INTEGER NOT NULL,
          env TEXT NOT NULL,
          label TEXT NOT NULL,
          PRIMARY KEY (org_id, env)
        );
        CREATE TABLE keys (
          key_id INTEGER PRIMARY KEY,
          org_id INTEGER NOT NULL,
          env TEXT NOT NULL,
          FOREIGN KEY (org_id, env) REFERENCES tenants(org_id, env) ON DELETE CASCADE
        );
        INSERT INTO tenants VALUES (1, 'prod', 'p1'), (1, 'staging', 's1');
        INSERT INTO keys VALUES (10, 1, 'prod'), (20, 1, 'staging');
      `);

      // P1-8 & P1-9: Delete row with >2^53 bigint PK and BLOB payload -> undo restores EXACT bigint & exact bytes!
      const p1 = await adapter.previewMutation("DELETE FROM secrets WHERE id = 9007199254740993;");
      const c1 = await adapter.commitApprovedMutation("DELETE FROM secrets WHERE id = 9007199254740993;", p1.blast.planHash);
      expect(c1.committed).toBe(true);
      const u1 = await adapter.executeSurgicalUndo(c1.blast.rowDiffs, c1.undoPlan);
      expect(u1.undone).toBe(true);
      const row = adapter.db.query("SELECT id, hex(payload) AS h FROM secrets").get() as { id: bigint; h: string };
      expect(row.id).toBe(9007199254740993n);
      expect(row.h).toBe("CAFEBABE");

      // P1-10: Non-deterministic UPDATE (randomblob(8)) -> commit captures actual post-image -> undo succeeds!
      const p2 = await adapter.previewMutation("UPDATE secrets SET nonce = randomblob(8) WHERE id = 9007199254740993;");
      const c2 = await adapter.commitApprovedMutation("UPDATE secrets SET nonce = randomblob(8) WHERE id = 9007199254740993;", p2.blast.planHash);
      expect(c2.committed).toBe(true);
      const u2 = await adapter.executeSurgicalUndo(c2.blast.rowDiffs, c2.undoPlan);
      expect(u2.undone).toBe(true);
      const restoredNonce = adapter.db.query("SELECT hex(nonce) AS n FROM secrets WHERE id = 9007199254740993").get() as { n: string };
      expect(restoredNonce.n).toBe("0102");

      // P1-11: Composite FK cascade ONLY counts matching (org_id=1, env='prod') child key #10, NOT staging key #20!
      const p3 = await adapter.previewMutation("DELETE FROM tenants WHERE org_id = 1 AND env = 'prod';");
      expect(p3.blast.rootRowCount).toBe(1);
      expect(p3.blast.cascadeRowCount).toBe(1);
      const c3 = await adapter.commitApprovedMutation("DELETE FROM tenants WHERE org_id = 1 AND env = 'prod';", p3.blast.planHash);
      expect(c3.committed).toBe(true);
      const u3 = await adapter.executeSurgicalUndo(c3.blast.rowDiffs, c3.undoPlan);
      expect(u3.undone).toBe(true);
      expect(Number((adapter.db.query("SELECT COUNT(*) AS c FROM keys").get() as { c: bigint }).c)).toBe(2);
    } finally {
      adapter.close();
    }
  });

  test("P1-12: PreToolUse hook catches combined flags, -f files, heredocs, versioned prisma@latest, --force-reset & var indirection", () => {
    const evasions = [
      'psql -tAc "DROP TABLE users"',
      "psql -f migrate.sql $DATABASE_URL",
      "psql $DATABASE_URL <<EOF\nDELETE FROM users;\nEOF",
      "bunx prisma@latest migrate reset",
      "npx prisma db push --force-reset",
      'p=psql; $p -c "DELETE FROM users"',
    ];
    for (const cmd of evasions) {
      expect(evaluateOrmHookCommand(cmd).exitCode).toBe(2);
    }
  });
});
