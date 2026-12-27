import { describe, expect, test } from "bun:test";
import { createConnection, createServer } from "node:net";
import {
  analyzeMysqlInnoDbDdl,
  decodeMysqlErrPacket,
  decodeMysqlPacket,
  encodeMysqlComQuery,
  encodeMysqlComStmtPrepare,
  encodeMysqlOkPacket,
  encodeMysqlPacket,
  parseMysqlClientCommand,
} from "@rowlatch/core";
import { MysqlWireAirlockProxy, type MysqlWireAuditEvent } from "@rowlatch/daemon";

describe("RowLatch v0.3.0 — MySQL 8 Binary Wire Airlock & InnoDB Online DDL Lock Prover", () => {
  test("analyzes MySQL 8.0/8.4 InnoDB Online DDL accurately (INSTANT vs COPY table rebuild)", () => {
    const instant = analyzeMysqlInnoDbDdl("ALTER TABLE orders ADD COLUMN notes VARCHAR(255) NULL");
    expect(instant?.algorithm).toBe("INSTANT");
    expect(instant?.blocksWrites).toBe(false);
    expect(instant?.severity).toBe("safe");

    const copyModify = analyzeMysqlInnoDbDdl("ALTER TABLE orders MODIFY COLUMN amount DECIMAL(18,2) NOT NULL");
    expect(copyModify?.algorithm).toBe("COPY");
    expect(copyModify?.blocksWrites).toBe(true);
    expect(copyModify?.severity).toBe("critical");

    const charset = analyzeMysqlInnoDbDdl("ALTER TABLE orders CONVERT TO CHARACTER SET utf8mb4");
    expect(charset?.algorithm).toBe("COPY");
    expect(charset?.severity).toBe("critical");

    const inplace = analyzeMysqlInnoDbDdl("ALTER TABLE orders ADD INDEX idx_created (created_at)");
    expect(inplace?.algorithm).toBe("INPLACE");
    expect(inplace?.blocksWrites).toBe(false);
  });

  test("MysqlWireAirlockProxy forwards safe SELECT, blocks DELETE & COPY DDL at byte 0 over real loopback TCP", async () => {
    const upstreamReceivedSql: string[] = [];

    // Minimal protocol-real MySQL 8 mock upstream over loopback TCP
    const upstream = createServer((sock) => {
      // Initial Handshake v10 greeting packet (seq=0)
      sock.write(encodeMysqlPacket(new Uint8Array([0x0a, 0x38, 0x2e, 0x30, 0x00]), 0));
      let authed = false;
      let buf = new Uint8Array(0);
      sock.on("data", (chunk: Buffer) => {
        const next = new Uint8Array(buf.length + chunk.length);
        next.set(buf, 0);
        next.set(chunk, buf.length);
        buf = next;
        while (true) {
          const dec = decodeMysqlPacket(buf);
          if (!dec) break;
          buf = buf.slice(dec.consumed);
          if (!authed) {
            authed = true;
            sock.write(encodeMysqlOkPacket(dec.packet.sequenceId + 1));
            continue;
          }
          const cmd = parseMysqlClientCommand(dec.packet);
          if (cmd.kind === "COM_QUERY" || cmd.kind === "COM_STMT_PREPARE") {
            upstreamReceivedSql.push(cmd.sql);
            sock.write(encodeMysqlOkPacket(dec.packet.sequenceId + 1));
          }
        }
      });
    });

    await new Promise<void>((res) => upstream.listen(0, "127.0.0.1", () => res()));
    const upAddr = upstream.address() as { port: number };

    const events: MysqlWireAuditEvent[] = [];
    const proxy = new MysqlWireAirlockProxy({
      listenPort: 0,
      upstreamHost: "127.0.0.1",
      upstreamPort: upAddr.port,
      onEvent: (ev) => events.push(ev),
    });
    const bound = await proxy.start();

    try {
      const client = createConnection({ host: "127.0.0.1", port: bound.port });
      let rxBuf = new Uint8Array(0);
      const nextPacket = () =>
        new Promise<ReturnType<typeof decodeMysqlPacket>>((resolve) => {
          const tryDecode = () => {
            const dec = decodeMysqlPacket(rxBuf);
            if (dec) {
              rxBuf = rxBuf.slice(dec.consumed);
              client.off("data", onData);
              resolve(dec);
            }
          };
          const onData = (chunk: Buffer) => {
            const merged = new Uint8Array(rxBuf.length + chunk.length);
            merged.set(rxBuf, 0);
            merged.set(chunk, rxBuf.length);
            rxBuf = merged;
            tryDecode();
          };
          client.on("data", onData);
          tryDecode();
        });

      // 1. Handshake greeting + auth OK
      const greeting = await nextPacket();
      expect(greeting?.packet.payload[0]).toBe(0x0a);
      client.write(encodeMysqlPacket(new Uint8Array([0x85, 0xa6, 0x03, 0x00]), 1));
      const authOk = await nextPacket();
      expect(authOk?.packet.payload[0]).toBe(0x00);

      // 2. Safe SELECT passes through to upstream MySQL!
      client.write(encodeMysqlComQuery("SELECT id, email FROM users LIMIT 5", 0));
      const selResp = await nextPacket();
      expect(selResp?.packet.payload[0]).toBe(0x00);
      expect(upstreamReceivedSql).toEqual(["SELECT id, email FROM users LIMIT 5"]);

      // 3. Unscoped DELETE FROM users -> BLOCKED at proxy with real MySQL ERR_Packet (0xFF, #42000), NEVER reaches upstream!
      client.write(encodeMysqlComQuery("DELETE FROM users", 0));
      const delResp = await nextPacket();
      const delErr = decodeMysqlErrPacket(delResp!.packet);
      expect(delErr).not.toBeNull();
      expect(delErr?.errorCode).toBe(1142);
      expect(delErr?.sqlState).toBe("42000");
      expect(delErr?.message).toContain("RowLatch MySQL Airlock");

      // 4. Write-blocking InnoDB ALTER TABLE MODIFY COLUMN via COM_STMT_PREPARE -> BLOCKED at byte 0!
      client.write(encodeMysqlComStmtPrepare("ALTER TABLE orders MODIFY COLUMN total DECIMAL(18,2) NOT NULL", 0));
      const ddlResp = await nextPacket();
      const ddlErr = decodeMysqlErrPacket(ddlResp!.packet);
      expect(ddlErr?.message).toContain("InnoDB DDL (COPY/SHARED)");

      // Upstream ONLY ever saw the single safe SELECT!
      expect(upstreamReceivedSql).toHaveLength(1);
      expect(events.map((e) => e.verdict)).toEqual(["ALLOW", "BLOCK", "BLOCK"]);
      client.destroy();
    } finally {
      await proxy.stop();
      await new Promise<void>((res) => upstream.close(() => res()));
    }
  });
});
