/**
 * Pure-TypeScript MySQL 8.0 / 8.4 Binary Wire Protocol Codec & InnoDB Online-DDL Lock Analyzer.
 * Zero runtime dependencies — runs identically in Bun, Node, and Browser Playgrounds!
 *
 * Implements:
 * - Standard MySQL 4-byte packet framing (`3-byte LE payload length + 1-byte sequence_id`)
 * - Client command packets: COM_QUIT (0x01), COM_INIT_DB (0x02), COM_QUERY (0x03),
 *   COM_PING (0x0e), COM_STMT_PREPARE (0x16), COM_STMT_CLOSE (0x19)
 * - Server packets: OK_Packet (0x00), ERR_Packet (0xFF with SQLSTATE marker '#' + 5-char SQLSTATE)
 * - MySQL 8.0/8.4 InnoDB Online DDL analyzer (`ALGORITHM=COPY | INPLACE | INSTANT`, `LOCK=EXCLUSIVE | SHARED | NONE`)
 */

export const MYSQL_COM_QUIT = 0x01;
export const MYSQL_COM_INIT_DB = 0x02;
export const MYSQL_COM_QUERY = 0x03;
export const MYSQL_COM_PING = 0x0e;
export const MYSQL_COM_STMT_PREPARE = 0x16;
export const MYSQL_COM_STMT_CLOSE = 0x19;

export interface MysqlPacket {
  sequenceId: number;
  payload: Uint8Array;
  raw: Uint8Array;
}

export type MysqlClientCommand =
  | { kind: "COM_QUIT"; sequenceId: number }
  | { kind: "COM_INIT_DB"; sequenceId: number; schema: string }
  | { kind: "COM_QUERY"; sequenceId: number; sql: string }
  | { kind: "COM_PING"; sequenceId: number }
  | { kind: "COM_STMT_PREPARE"; sequenceId: number; sql: string }
  | { kind: "COM_STMT_CLOSE"; sequenceId: number; stmtId: number }
  | { kind: "RAW_COMMAND"; sequenceId: number; commandByte: number; payload: Uint8Array };

export interface MysqlErrPacket {
  errorCode: number;
  sqlState: string;
  message: string;
  sequenceId: number;
}

export interface MysqlInnoDbDdlFinding {
  algorithm: "INSTANT" | "INPLACE" | "COPY";
  lockLevel: "NONE" | "SHARED" | "EXCLUSIVE";
  rebuildsTable: boolean;
  blocksWrites: boolean;
  severity: "safe" | "warn" | "critical";
  reason: string;
  remediation: string;
}

const enc = new TextEncoder();
const dec = new TextDecoder();

/** Decodes one MySQL wire packet from a streaming byte buffer. Returns null if incomplete. */
export function decodeMysqlPacket(buf: Uint8Array): { packet: MysqlPacket; consumed: number } | null {
  if (buf.length < 4) return null;
  const payloadLen = buf[0]! | (buf[1]! << 8) | (buf[2]! << 16);
  const totalLen = 4 + payloadLen;
  if (buf.length < totalLen) return null;
  const sequenceId = buf[3]!;
  const raw = buf.slice(0, totalLen);
  const payload = raw.slice(4);
  return { packet: { sequenceId, payload, raw }, consumed: totalLen };
}

/** Encodes a raw MySQL packet with 3-byte LE length + 1-byte sequenceId. */
export function encodeMysqlPacket(payload: Uint8Array, sequenceId: number): Uint8Array {
  const len = payload.length;
  if (len > 0xffffff) {
    throw new Error("MySQL single packet exceeds 16 MiB max payload.");
  }
  const out = new Uint8Array(4 + len);
  out[0] = len & 0xff;
  out[1] = (len >> 8) & 0xff;
  out[2] = (len >> 16) & 0xff;
  out[3] = sequenceId & 0xff;
  out.set(payload, 4);
  return out;
}

export function encodeMysqlComQuery(sql: string, sequenceId = 0): Uint8Array {
  const sqlBytes = enc.encode(sql);
  const payload = new Uint8Array(1 + sqlBytes.length);
  payload[0] = MYSQL_COM_QUERY;
  payload.set(sqlBytes, 1);
  return encodeMysqlPacket(payload, sequenceId);
}

export function encodeMysqlComStmtPrepare(sql: string, sequenceId = 0): Uint8Array {
  const sqlBytes = enc.encode(sql);
  const payload = new Uint8Array(1 + sqlBytes.length);
  payload[0] = MYSQL_COM_STMT_PREPARE;
  payload.set(sqlBytes, 1);
  return encodeMysqlPacket(payload, sequenceId);
}

export function encodeMysqlOkPacket(sequenceId = 1, affectedRows = 0): Uint8Array {
  // Minimal MySQL 4.1+ OK_Packet: 0x00, affected_rows(lenenc), last_insert_id(0), status_flags(0x0002), warnings(0x0000)
  const payload = new Uint8Array([0x00, affectedRows & 0x7f, 0x00, 0x02, 0x00, 0x00, 0x00]);
  return encodeMysqlPacket(payload, sequenceId);
}

/** Encodes a MySQL 4.1+ ERR_Packet (0xFF, 2-byte LE error_code, '#', 5-byte SQLSTATE, UTF-8 message). */
export function encodeMysqlErrPacket(
  message: string,
  opts: { errorCode?: number; sqlState?: string; sequenceId?: number } = {}
): Uint8Array {
  const errorCode = opts.errorCode ?? 1142; // ER_TABLEACCESS_DENIED_ERROR
  const sqlState = (opts.sqlState ?? "42000").padEnd(5, "0").slice(0, 5);
  const msgBytes = enc.encode(message);
  const payload = new Uint8Array(1 + 2 + 1 + 5 + msgBytes.length);
  payload[0] = 0xff;
  payload[1] = errorCode & 0xff;
  payload[2] = (errorCode >> 8) & 0xff;
  payload[3] = "#".charCodeAt(0);
  payload.set(enc.encode(sqlState), 4);
  payload.set(msgBytes, 9);
  return encodeMysqlPacket(payload, opts.sequenceId ?? 1);
}

export function decodeMysqlErrPacket(packet: MysqlPacket): MysqlErrPacket | null {
  if (packet.payload.length < 9 || packet.payload[0] !== 0xff) return null;
  const errorCode = packet.payload[1]! | (packet.payload[2]! << 8);
  const hasMarker = packet.payload[3] === "#".charCodeAt(0);
  const sqlState = hasMarker ? dec.decode(packet.payload.subarray(4, 9)) : "HY000";
  const message = dec.decode(packet.payload.subarray(hasMarker ? 9 : 3));
  return { errorCode, sqlState, message, sequenceId: packet.sequenceId };
}

export function parseMysqlClientCommand(packet: MysqlPacket): MysqlClientCommand {
  if (packet.payload.length === 0) {
    return { kind: "RAW_COMMAND", sequenceId: packet.sequenceId, commandByte: -1, payload: packet.payload };
  }
  const cmd = packet.payload[0]!;
  if (cmd === MYSQL_COM_QUIT) return { kind: "COM_QUIT", sequenceId: packet.sequenceId };
  if (cmd === MYSQL_COM_PING) return { kind: "COM_PING", sequenceId: packet.sequenceId };
  if (cmd === MYSQL_COM_INIT_DB) {
    return { kind: "COM_INIT_DB", sequenceId: packet.sequenceId, schema: dec.decode(packet.payload.subarray(1)) };
  }
  if (cmd === MYSQL_COM_QUERY) {
    return { kind: "COM_QUERY", sequenceId: packet.sequenceId, sql: dec.decode(packet.payload.subarray(1)) };
  }
  if (cmd === MYSQL_COM_STMT_PREPARE) {
    return { kind: "COM_STMT_PREPARE", sequenceId: packet.sequenceId, sql: dec.decode(packet.payload.subarray(1)) };
  }
  if (cmd === MYSQL_COM_STMT_CLOSE && packet.payload.length >= 5) {
    const view = new DataView(packet.payload.buffer, packet.payload.byteOffset, packet.payload.byteLength);
    return { kind: "COM_STMT_CLOSE", sequenceId: packet.sequenceId, stmtId: view.getUint32(1, true) };
  }
  return { kind: "RAW_COMMAND", sequenceId: packet.sequenceId, commandByte: cmd, payload: packet.payload };
}

/**
 * Deterministic MySQL 8.0 / 8.4 InnoDB Online DDL Lock & Table-Rebuild Analyzer.
 * Classifies `ALTER TABLE` statements into `INSTANT | INPLACE | COPY` and detects
 * write-blocking table rebuilds (`LOCK=SHARED` / `LOCK=EXCLUSIVE`).
 */
export function analyzeMysqlInnoDbDdl(sql: string): MysqlInnoDbDdlFinding | null {
  const norm = sql.replace(/\s+/g, " ").trim();
  if (!/^ALTER\s+TABLE\b/i.test(norm)) return null;

  if (/\bALGORITHM\s*=\s*COPY\b/i.test(norm) || /\bLOCK\s*=\s*EXCLUSIVE\b/i.test(norm)) {
    return {
      algorithm: "COPY",
      lockLevel: "EXCLUSIVE",
      rebuildsTable: true,
      blocksWrites: true,
      severity: "critical",
      reason: "Explicit ALGORITHM=COPY or LOCK=EXCLUSIVE forces full InnoDB table rebuild blocking concurrent DML.",
      remediation: "Use ALGORITHM=INPLACE, LOCK=NONE or an online migration tool (gh-ost / pt-online-schema-change).",
    };
  }

  if (/\bCONVERT\s+TO\s+CHARACTER\s+SET\b/i.test(norm) || /\bDROP\s+PRIMARY\s+KEY\b/i.test(norm)) {
    return {
      algorithm: "COPY",
      lockLevel: "SHARED",
      rebuildsTable: true,
      blocksWrites: true,
      severity: "critical",
      reason: "CONVERT TO CHARACTER SET or DROP PRIMARY KEY requires ALGORITHM=COPY table rebuild blocking concurrent writes.",
      remediation: "Perform online table shadow-copy via gh-ost or pt-online-schema-change.",
    };
  }

  if (/\b(MODIFY|CHANGE)\s+(COLUMN\s+)?\w+\s+/i.test(norm)) {
    return {
      algorithm: "COPY",
      lockLevel: "SHARED",
      rebuildsTable: true,
      blocksWrites: true,
      severity: "critical",
      reason: "MODIFY/CHANGE COLUMN type or nullability alteration triggers full InnoDB table copy & blocks concurrent writes unless proven safe.",
      remediation: "Expand-and-contract with a new nullable column, backfill in batches, and swap atomically.",
    };
  }

  if (/\bADD\s+(?:UNIQUE\s+)?(?:INDEX|KEY)\b/i.test(norm) || /\bADD\s+CONSTRAINT\b.*\bFOREIGN\s+KEY\b/i.test(norm)) {
    return {
      algorithm: "INPLACE",
      lockLevel: "NONE",
      rebuildsTable: false,
      blocksWrites: false,
      severity: "warn",
      reason: "InnoDB secondary index / FK creation runs INPLACE (concurrent DML allowed, brief metadata lock at start/commit).",
      remediation: "Specify explicit `ALGORITHM=INPLACE, LOCK=NONE` and set `lock_wait_timeout` to avoid metadata-lock pileups.",
    };
  }

  if (/\bADD\s+(?:COLUMN\s+)?\w+\s+/i.test(norm) && !/\bFIRST\b|\bAFTER\b/i.test(norm) && !/\bAUTO_INCREMENT\b/i.test(norm)) {
    return {
      algorithm: "INSTANT",
      lockLevel: "NONE",
      rebuildsTable: false,
      blocksWrites: false,
      severity: "safe",
      reason: "Trailing ADD COLUMN without AUTO_INCREMENT qualifies for MySQL 8.0+ ALGORITHM=INSTANT (metadata-only, zero table copy).",
      remediation: "Safe to execute with explicit `ALGORITHM=INSTANT`.",
    };
  }

  return {
    algorithm: "INPLACE",
    lockLevel: "SHARED",
    rebuildsTable: true,
    blocksWrites: true,
    severity: "warn",
    reason: "ALTER TABLE requires InnoDB INPLACE table rebuild or metadata lock; verify ALGORITHM=INPLACE, LOCK=NONE before running in prod.",
    remediation: "Add explicit `ALGORITHM=INPLACE, LOCK=NONE` or run via gh-ost.",
  };
}
