import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { createConnection, createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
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
  encodeSSLRequest,
  encodeStartupMessage,
  encodeSync,
  encodeTerminate,
  SAAS_DEMO_CATALOG,
} from "@rowlatch/core";
import {
  PgWireAirlockProxy,
  RowLatchMcpHandler,
  RowLatchStore,
  RowLatchStudioServer,
  seedDemoSqliteDb,
  SqliteAirlockAdapter,
} from "@rowlatch/daemon";
import { main as cliMain } from "../../packages/cli/src/index.ts";

const cleanupDirs: string[] = [];
function makeTempDir(): string {
  const d = mkdtempSync(join(tmpdir(), "rowlatch-e2e-"));
  cleanupDirs.push(d);
  return d;
}

afterEach(() => {
  while (cleanupDirs.length > 0) {
    const d = cleanupDirs.pop()!;
    rmSync(d, { recursive: true, force: true });
  }
});

describe("Real bun:sqlite Cascade, 2-Connection Child-Insert ToCToU & CAS Surgical UNDO E2E", () => {
  test("Codex Gate #3 Experiment: concurrent child-row insert between preview & commit triggers TOCTOU_DRIFT_ABORT (0 rows deleted!)", async () => {
    const dir = makeTempDir();
    const dbPath = join(dir, "saas.db");
    const adapterA = seedDemoSqliteDb(dbPath);
    const connB = new SqliteAirlockAdapter(dbPath);

    try {
      // Connection A previews deleting user 105 (1 root row + 1 order #207 + 1 invoice #307 + 1 audit_log #404)
      const preview = await adapterA.previewMutation("DELETE FROM users WHERE id = 105;");
      expect(preview.blast.rootRowCount).toBe(1);
      expect(preview.blast.cascadeRowCount).toBe(3);

      // Connection B concurrently inserts a NEW child order for user 105!
      // Notice: parent row `users(id=105)` itself is 100% UNCHANGED — only the cascade set grew!
      connB.db.exec(`INSERT INTO orders (id, user_id, amount_cents, status) VALUES (299, 105, 99000, 'paid');`);

      // Connection A attempts to commit using the old planHash -> MUST ABORT atomically inside BEGIN IMMEDIATE!
      const commitRes = await adapterA.commitApprovedMutation("DELETE FROM users WHERE id = 105;", preview.blast.planHash);
      expect(commitRes.committed).toBe(false);
      expect(commitRes.abortedReason).toContain("TOCTOU_DRIFT_ABORT");

      // Verify ZERO rows were deleted in the real SQLite file!
      const userStillExists = connB.db.query("SELECT id FROM users WHERE id = 105").get();
      const newOrderStillExists = connB.db.query("SELECT id FROM orders WHERE id = 299").get();
      expect(userStillExists).toBeTruthy();
      expect(newOrderStillExists).toBeTruthy();
    } finally {
      connB.close();
      adapterA.close();
    }
  });

  test("CAS-guarded surgical UNDO restores deleted parent + cascaded children in topological order while keeping concurrent live traffic untouched", async () => {
    const dir = makeTempDir();
    const dbPath = join(dir, "saas.db");
    const adapter = seedDemoSqliteDb(dbPath);

    try {
      const preview = await adapter.previewMutation("DELETE FROM users WHERE id = 105;");
      const committed = await adapter.commitApprovedMutation("DELETE FROM users WHERE id = 105;", preview.blast.planHash);
      expect(committed.committed).toBe(true);
      expect(adapter.db.query("SELECT COUNT(*) AS c FROM users WHERE id = 105").get()).toEqual({ c: 0n });
      expect(adapter.db.query("SELECT COUNT(*) AS c FROM orders WHERE id = 207").get()).toEqual({ c: 0n });
      expect(adapter.db.query("SELECT COUNT(*) AS c FROM invoices WHERE id = 307").get()).toEqual({ c: 0n });

      // Concurrent live signup arrives after commit!
      adapter.db.exec(`INSERT INTO users (id, org_id, email, role, status) VALUES (188, 1, 'concurrent@acme.io', 'member', 'active');`);

      // Execute 1-click surgical UNDO -> restores user 105, order 207, invoice 307, and audit_log 404.user_id=105!
      const undone = await adapter.executeSurgicalUndo(committed.blast.rowDiffs, committed.undoPlan);
      expect(undone.undone).toBe(true);
      expect(undone.restoredRows).toBe(4);

      expect(adapter.db.query("SELECT email FROM users WHERE id = 105").get()).toEqual({ email: "qa-test-01@sandbox.local" });
      expect(adapter.db.query("SELECT id FROM orders WHERE id = 207").get()).toEqual({ id: 207n });
      expect(adapter.db.query("SELECT id FROM invoices WHERE id = 307").get()).toEqual({ id: 307n });
      expect(adapter.db.query("SELECT user_id FROM audit_logs WHERE id = 404").get()).toEqual({ user_id: 105n });
      // Concurrent signup MUST survive 100% untouched!
      expect(adapter.db.query("SELECT email FROM users WHERE id = 188").get()).toEqual({ email: "concurrent@acme.io" });
    } finally {
      adapter.close();
    }
  });

  test("CAS undo aborts cleanly if concurrent traffic edited the same row post-commit", async () => {
    const dir = makeTempDir();
    const dbPath = join(dir, "saas.db");
    const adapter = seedDemoSqliteDb(dbPath);
    try {
      const p = await adapter.previewMutation("UPDATE users SET status = 'archived' WHERE id = 105;");
      const c = await adapter.commitApprovedMutation("UPDATE users SET status = 'archived' WHERE id = 105;", p.blast.planHash);
      expect(c.committed).toBe(true);

      // Concurrent live user changes status to 'reactivated'
      adapter.db.exec("UPDATE users SET status = 'reactivated' WHERE id = 105;");

      const u = await adapter.executeSurgicalUndo(c.blast.rowDiffs, c.undoPlan);
      expect(u.undone).toBe(false);
      expect(u.abortedReason).toContain("CAS_DRIFT_DETECTED");
      expect(adapter.db.query("SELECT status FROM users WHERE id = 105").get()).toEqual({ status: "reactivated" });
    } finally {
      adapter.close();
    }
  });
});

describe("MCP JSON-RPC 2.0 Airlock & Authenticated Studio SSE Server E2E", () => {
  test("MCP server blocks sneaky CTE writes on db_query, rejects JSON-RPC batches, and holds protected mutations", async () => {
    const dir = makeTempDir();
    const prevHome = process.env.ROWLATCH_HOME;
    process.env.ROWLATCH_HOME = join(dir, "home");
    const adapter = seedDemoSqliteDb(join(dir, "saas.db"));
    const store = await RowLatchStore.open(dir);
    const mcp = new RowLatchMcpHandler(adapter, store);

    try {
      const batchResp = await mcp.handleRawJson('[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]');
      expect(batchResp?.error?.code).toBe(-32600);

      const listResp = await mcp.handleRawJson(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }));
      expect((listResp?.result as { tools: unknown[] }).tools.length).toBe(5);

      // Sneaky CTE DELETE via read-only db_query -> MUST FAIL CLOSED!
      const sneaky = await mcp.handleRawJson(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "db_query",
            arguments: { sql: "WITH d AS (DELETE FROM users RETURNING id) SELECT * FROM d;" },
          },
        })
      );
      expect((sneaky?.result as { isError: boolean }).isError).toBe(true);

      // Propose '%test%' cascade wipe -> MUST HOLD (status PENDING) and refuse unapproved commit!
      const prop = await mcp.handleRawJson(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "db_propose_mutation",
            arguments: { sql: "DELETE FROM users WHERE email LIKE '%test%';" },
          },
        })
      );
      const propPayload = JSON.parse((prop?.result as { content: Array<{ text: string }> }).content[0]!.text);
      expect(propPayload.status).toBe("PENDING");
      expect(propPayload.rootRows).toBe(5);
      expect(propPayload.cascadeRows).toBe(18);

      const badCommit = await mcp.handleRawJson(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "db_commit_proposal",
            arguments: { proposal_id: propPayload.proposalId, plan_hash: propPayload.planHash },
          },
        })
      );
      expect((badCommit?.result as { isError: boolean }).isError).toBe(true);
    } finally {
      store.close();
      adapter.close();
      if (prevHome === undefined) delete process.env.ROWLATCH_HOME;
      else process.env.ROWLATCH_HOME = prevHome;
    }
  });

  test("Studio Server enforces Bearer auth, Host DNS-rebinding guard, Propose -> Approve -> Undo lifecycle", async () => {
    const dir = makeTempDir();
    const prevHome = process.env.ROWLATCH_HOME;
    process.env.ROWLATCH_HOME = join(dir, "home");
    const adapter = seedDemoSqliteDb(join(dir, "saas.db"));
    const store = await RowLatchStore.open(dir);
    const srv = new RowLatchStudioServer(adapter, store, { port: 0 });
    const { url, token } = srv.start();

    try {
      // Unauthenticated /api/proposals -> 401
      const unauth = await fetch(`${url}/api/proposals`);
      expect(unauth.status).toBe(401);

      // DNS-rebinding evil Host header -> 403
      const evilHost = await fetch(`${url}/api/health`, { headers: { Host: "evil.attacker.com" } });
      expect(evilHost.status).toBe(403);

      // Propose bounded UPDATE
      const propRes = await fetch(`${url}/api/propose`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ sql: "UPDATE users SET status = 'paused' WHERE id = 105;" }),
      });
      expect(propRes.status).toBe(201);
      const { proposal } = (await propRes.json()) as { proposal: { id: string } };

      // Approve & commit
      const appRes = await fetch(`${url}/api/proposals/${proposal.id}/approve`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ approver: "qa-lead" }),
      });
      expect(appRes.status).toBe(200);
      expect(adapter.db.query("SELECT status FROM users WHERE id = 105").get()).toEqual({ status: "paused" });

      // 1-click Surgical UNDO
      const undoRes = await fetch(`${url}/api/proposals/${proposal.id}/undo`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      expect(undoRes.status).toBe(200);
      expect(adapter.db.query("SELECT status FROM users WHERE id = 105").get()).toEqual({ status: "trial" });
    } finally {
      srv.stop();
      store.close();
      adapter.close();
      if (prevHome === undefined) delete process.env.ROWLATCH_HOME;
      else process.env.ROWLATCH_HOME = prevHome;
    }
  });
});

describe("Real TCP Loopback PostgreSQL v3 Binary Wire-Protocol Airlock Proxy E2E", () => {
  test("intercepts SSLRequest, forwards safe SELECT, and blocks dangerous Simple & Extended Query mutations before reaching upstream", async () => {
    const upstreamReceived: string[] = [];

    // Minimal real PGv3 mock upstream TCP server verifying what actually reaches upstream!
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
            upstreamReceived.push(`P:${f.message.sql}`);
          } else if (f.message.kind === "Sync") {
            sock.write(encodeCommandComplete("SELECT 1"));
            sock.write(encodeReadyForQuery("I"));
          } else if (f.message.kind === "Terminate") {
            sock.end();
          }
        }
      });
    });

    await new Promise<void>((res) => upstreamServer.listen(0, "127.0.0.1", () => res()));
    const upstreamAddr = upstreamServer.address() as { port: number };

    const proxy = new PgWireAirlockProxy({
      listenHost: "127.0.0.1",
      listenPort: 0,
      upstreamHost: "127.0.0.1",
      upstreamPort: upstreamAddr.port,
      catalog: SAAS_DEMO_CATALOG,
    });
    const bound = await proxy.start();

    try {
      const client = createConnection({ host: "127.0.0.1", port: bound.port });
      let rxBuf: Uint8Array = new Uint8Array(0);
      const waitForBytes = (minLen: number) =>
        new Promise<Uint8Array>((resolve) => {
          const check = () => {
            if (rxBuf.length >= minLen) {
              client.off("data", onData);
              resolve(rxBuf);
            }
          };
          const onData = (d: Buffer) => {
            const next = new Uint8Array(rxBuf.length + d.length);
            next.set(rxBuf, 0);
            next.set(d, rxBuf.length);
            rxBuf = next;
            check();
          };
          client.on("data", onData);
          check();
        });

      await new Promise<void>((res) => client.once("connect", () => res()));

      // 1) SSLRequest -> loopback returns 'N'
      client.write(encodeSSLRequest());
      await waitForBytes(1);
      expect(String.fromCharCode(rxBuf[0]!)).toBe("N");
      rxBuf = rxBuf.subarray(1);

      // 2) StartupMessage -> AuthenticationOk + ReadyForQuery
      client.write(encodeStartupMessage({ user: "agent", database: "acme_saas_prod" }));
      await waitForBytes(15);
      const auth = decodeBackendFrame(rxBuf);
      expect(auth?.message.kind).toBe("AuthenticationOk");
      rxBuf = rxBuf.subarray(auth!.consumed);
      const rfq0 = decodeBackendFrame(rxBuf);
      expect(rfq0?.message.kind).toBe("ReadyForQuery");
      rxBuf = rxBuf.subarray(rfq0!.consumed);

      // 3) Safe Simple Query -> reaches upstream!
      client.write(encodeSimpleQuery("SELECT id FROM users LIMIT 1;"));
      await waitForBytes(20);
      const cc = decodeBackendFrame(rxBuf);
      expect(cc?.message.kind).toBe("CommandComplete");
      rxBuf = rxBuf.subarray(cc!.consumed);
      const rfq1 = decodeBackendFrame(rxBuf);
      expect(rfq1?.message.kind).toBe("ReadyForQuery");
      rxBuf = rxBuf.subarray(rfq1!.consumed);

      // 4) Dangerous Simple Query (unbounded DELETE) -> blocked by proxy, NEVER reaches upstream!
      client.write(encodeSimpleQuery("DELETE FROM users;"));
      await waitForBytes(25);
      const err1 = decodeBackendFrame(rxBuf);
      expect(err1?.message.kind).toBe("ErrorResponse");
      if (err1?.message.kind === "ErrorResponse") {
        expect(err1.message.fields.C).toBe("42501");
        expect(err1.message.fields.M).toContain("RowLatch Airlock BLOCK");
      }
      rxBuf = rxBuf.subarray(err1!.consumed);
      const rfq2 = decodeBackendFrame(rxBuf);
      expect(rfq2?.message.kind).toBe("ReadyForQuery");
      rxBuf = rxBuf.subarray(rfq2!.consumed);

      // 5) Dangerous Pipelined Extended Query (Parse + Bind('%test%') + Execute + Sync) -> blocked at Sync boundary!
      client.write(encodeParse("p_del", "DELETE FROM users WHERE email LIKE $1"));
      client.write(encodeBind("port1", "p_del", ["%test%"]));
      client.write(encodeExecute("port1", 0));
      client.write(encodeSync());
      await waitForBytes(25);
      const err2 = decodeBackendFrame(rxBuf);
      expect(err2?.message.kind).toBe("ErrorResponse");
      if (err2?.message.kind === "ErrorResponse") {
        expect(err2.message.fields.C).toBe("RL001");
        expect(err2.message.fields.M).toContain("RowLatch Airlock HOLD_APPROVAL");
      }

      client.write(encodeTerminate());
      client.end();

      // Upstream MUST have seen ONLY the safe SELECT — ZERO blocked mutations!
      expect(upstreamReceived).toEqual(["Q:SELECT id FROM users LIMIT 1;"]);
    } finally {
      await proxy.stop();
      upstreamServer.close();
    }
  });
});

describe("CLI end-to-end smoke", () => {
  test("rowlatch demo & doctor run cleanly", async () => {
    expect(await cliMain(["demo"])).toBe(0);
    expect(await cliMain(["doctor"])).toBe(0);
  });
});
