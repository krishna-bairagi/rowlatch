import { createConnection, createServer, type Server, type Socket } from "node:net";
import {
  analyzeMysqlInnoDbDdl,
  decodeMysqlPacket,
  encodeMysqlErrPacket,
  evaluateSql,
  parseMysqlClientCommand,
  type RowLatchPolicy,
  type SchemaCatalog,
} from "@rowlatch/core";

export interface MysqlWireProxyOptions {
  listenHost?: string;
  listenPort: number;
  upstreamHost: string;
  upstreamPort: number;
  catalog?: SchemaCatalog;
  policy?: Partial<RowLatchPolicy>;
  onEvent?: (ev: MysqlWireAuditEvent) => void;
}

export interface MysqlWireAuditEvent {
  timestamp: string;
  command: "COM_QUERY" | "COM_STMT_PREPARE";
  sql: string;
  verdict: "ALLOW" | "HOLD_APPROVAL" | "BLOCK";
  riskScore: number;
  reason: string;
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length === 0) return b;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

/**
 * Local-Listener MySQL 8.0 / 8.4 Binary Wire-Protocol Airlock Proxy (`RowLatch v0.3.0`).
 *
 * - Passes MySQL initial server greeting + client handshake response transparently to upstream
 * - Once authenticated (first server OK_Packet after client handshake), intercepts every
 *   `COM_QUERY` (0x03) and `COM_STMT_PREPARE` (0x16) packet at byte 0
 * - Runs RowLatch's fail-closed SQL AST evaluator + MySQL 8 InnoDB Online DDL analyzer
 * - Rejects blocked / held statements with a protocol-exact MySQL `ERR_Packet` (0xFF, #42000)
 *   before a single byte reaches upstream MySQL!
 */
export class MysqlWireAirlockProxy {
  private server: Server | null = null;
  private boundPort = 0;

  constructor(private readonly opts: MysqlWireProxyOptions) {}

  get port(): number {
    return this.boundPort;
  }

  async start(): Promise<{ host: string; port: number }> {
    const host = this.opts.listenHost ?? "127.0.0.1";
    return new Promise((resolvePromise, reject) => {
      const srv = createServer((client) => this.handleClient(client));
      srv.on("error", reject);
      srv.listen(this.opts.listenPort, host, () => {
        const addr = srv.address();
        this.server = srv;
        this.boundPort = typeof addr === "object" && addr ? addr.port : this.opts.listenPort;
        resolvePromise({ host, port: this.boundPort });
      });
    });
  }

  async stop(): Promise<void> {
    if (!this.server) return;
    const srv = this.server;
    this.server = null;
    await new Promise<void>((res) => srv.close(() => res()));
  }

  private handleClient(client: Socket): void {
    let phase: "handshake" | "command" = "handshake";
    let clientSentHandshake = false;
    let clientBuf: Uint8Array = new Uint8Array(0);
    let serverBuf: Uint8Array = new Uint8Array(0);

    const upstream = createConnection({ host: this.opts.upstreamHost, port: this.opts.upstreamPort });
    const proxyPolicy: Partial<RowLatchPolicy> = {
      requireApprovalOnUnestimatedDml: true,
      ...(this.opts.policy ?? {}),
    };

    upstream.on("data", (chunk: Buffer) => {
      const bytes = new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
      if (phase === "handshake") {
        serverBuf = concat(serverBuf, bytes);
        while (true) {
          const decoded = decodeMysqlPacket(serverBuf);
          if (!decoded) break;
          serverBuf = serverBuf.slice(decoded.consumed);
          client.write(decoded.packet.raw);
          if (clientSentHandshake && decoded.packet.payload.length > 0 && decoded.packet.payload[0] === 0x00) {
            phase = "command";
          }
        }
        return;
      }
      client.write(bytes);
    });

    client.on("data", (chunk: Buffer) => {
      const bytes = new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
      clientBuf = concat(clientBuf, bytes);

      while (true) {
        const decoded = decodeMysqlPacket(clientBuf);
        if (!decoded) break;
        clientBuf = clientBuf.slice(decoded.consumed);

        if (phase === "handshake") {
          clientSentHandshake = true;
          upstream.write(decoded.packet.raw);
          continue;
        }

        const cmd = parseMysqlClientCommand(decoded.packet);
        if (cmd.kind === "COM_QUERY" || cmd.kind === "COM_STMT_PREPARE") {
          const ddl = analyzeMysqlInnoDbDdl(cmd.sql);
          if (ddl && ddl.severity === "critical") {
            const msg = `[RowLatch MySQL Airlock] BLOCKED InnoDB DDL (${ddl.algorithm}/${ddl.lockLevel}): ${ddl.reason}`;
            this.opts.onEvent?.({
              timestamp: new Date().toISOString(),
              command: cmd.kind,
              sql: cmd.sql,
              verdict: "BLOCK",
              riskScore: 95,
              reason: msg,
            });
            client.write(encodeMysqlErrPacket(msg, { errorCode: 1142, sqlState: "42000", sequenceId: cmd.sequenceId + 1 }));
            continue;
          }

          const ev = evaluateSql(cmd.sql, {
            catalog: this.opts.catalog,
            policy: proxyPolicy,
          });
          if (ev.verdict !== "ALLOW") {
            const msg = `[RowLatch MySQL Airlock] ${ev.verdict}: ${ev.summary}`;
            this.opts.onEvent?.({
              timestamp: new Date().toISOString(),
              command: cmd.kind,
              sql: cmd.sql,
              verdict: ev.verdict,
              riskScore: ev.riskScore,
              reason: msg,
            });
            client.write(encodeMysqlErrPacket(msg, { errorCode: 1142, sqlState: "42000", sequenceId: cmd.sequenceId + 1 }));
            continue;
          }

          this.opts.onEvent?.({
            timestamp: new Date().toISOString(),
            command: cmd.kind,
            sql: cmd.sql,
            verdict: "ALLOW",
            riskScore: ev.riskScore,
            reason: ev.summary,
          });
        }

        upstream.write(decoded.packet.raw);
      }
    });

    client.on("close", () => upstream.destroy());
    upstream.on("close", () => client.destroy());
    client.on("error", () => upstream.destroy());
    upstream.on("error", () => client.destroy());
  }
}
