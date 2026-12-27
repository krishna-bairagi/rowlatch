/**
 * Pure-TypeScript PostgreSQL v3 Binary Wire Protocol Codec & Extended Query Session Tracker.
 * Zero runtime dependencies — runs identically in Bun, Node, and the Browser Playground!
 *
 * Implements:
 * - Frontend startup/special frames: StartupMessage (196608), SSLRequest (80877103),
 *   GSSENCRequest (80877104), CancelRequest (80877102)
 * - Frontend regular frames: Query ('Q'), Parse ('P'), Bind ('B'), Describe ('D'),
 *   Execute ('E'), Sync ('S'), Close ('C'), Flush ('H'), Terminate ('X')
 * - Backend frames: ErrorResponse ('E'), NoticeResponse ('N'), ReadyForQuery ('Z'),
 *   CommandComplete ('C'), ParseComplete ('1'), BindComplete ('2'), EmptyQueryResponse ('I'),
 *   RowDescription ('T'), DataRow ('D'), AuthenticationOk ('R')
 */

export const PG_PROTOCOL_V3 = 196608; // 3.0 (0x00030000)
export const PG_SSL_REQUEST_CODE = 80877103; // 0x04d2162f
export const PG_GSSENC_REQUEST_CODE = 80877104; // 0x04d21630
export const PG_CANCEL_REQUEST_CODE = 80877102; // 0x04d2162e

export type PgFrontendMessage =
  | { kind: "SSLRequest" }
  | { kind: "GSSENCRequest" }
  | { kind: "CancelRequest"; backendPid: number; secretKey: number }
  | { kind: "StartupMessage"; protocolVersion: number; params: Record<string, string> }
  | { kind: "Query"; sql: string }
  | { kind: "Parse"; statement: string; sql: string; paramOids: number[] }
  | { kind: "Bind"; portal: string; statement: string; params: Array<string | null> }
  | { kind: "Describe"; targetType: "S" | "P"; name: string }
  | { kind: "Execute"; portal: string; maxRows: number }
  | { kind: "Close"; targetType: "S" | "P"; name: string }
  | { kind: "Sync" }
  | { kind: "Flush" }
  | { kind: "Terminate" }
  | { kind: "RawFrontend"; typeByte: number; payload: Uint8Array };

export type PgBackendMessage =
  | { kind: "ErrorResponse"; fields: Record<string, string> }
  | { kind: "NoticeResponse"; fields: Record<string, string> }
  | { kind: "ReadyForQuery"; txStatus: "I" | "T" | "E" }
  | { kind: "CommandComplete"; tag: string }
  | { kind: "ParseComplete" }
  | { kind: "BindComplete" }
  | { kind: "AuthenticationOk" }
  | { kind: "RawBackend"; typeByte: number; payload: Uint8Array };

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function readCString(buf: Uint8Array, offset: number): { value: string; nextOffset: number } {
  let end = offset;
  while (end < buf.length && buf[end] !== 0) end++;
  const value = decoder.decode(buf.subarray(offset, end));
  return { value, nextOffset: Math.min(buf.length, end + 1) };
}

function writeInt32BE(buf: Uint8Array, offset: number, val: number): void {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  view.setInt32(offset, val, false);
}

function readInt32BE(buf: Uint8Array, offset: number): number {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  return view.getInt32(offset, false);
}

function readInt16BE(buf: Uint8Array, offset: number): number {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  return view.getInt16(offset, false);
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function cstr(s: string): Uint8Array {
  const encoded = encoder.encode(s);
  const out = new Uint8Array(encoded.length + 1);
  out.set(encoded, 0);
  out[encoded.length] = 0;
  return out;
}

/** Encodes a Frontend StartupMessage (no type byte). */
export function encodeStartupMessage(params: Record<string, string>): Uint8Array {
  const bodyParts: Uint8Array[] = [];
  for (const [k, v] of Object.entries(params)) {
    bodyParts.push(cstr(k), cstr(v));
  }
  bodyParts.push(new Uint8Array([0]));
  const body = concatBytes(bodyParts);
  const out = new Uint8Array(8 + body.length);
  writeInt32BE(out, 0, out.length);
  writeInt32BE(out, 4, PG_PROTOCOL_V3);
  out.set(body, 8);
  return out;
}

export function encodeSSLRequest(): Uint8Array {
  const out = new Uint8Array(8);
  writeInt32BE(out, 0, 8);
  writeInt32BE(out, 4, PG_SSL_REQUEST_CODE);
  return out;
}

export function encodeCancelRequest(backendPid: number, secretKey: number): Uint8Array {
  const out = new Uint8Array(16);
  writeInt32BE(out, 0, 16);
  writeInt32BE(out, 4, PG_CANCEL_REQUEST_CODE);
  writeInt32BE(out, 8, backendPid);
  writeInt32BE(out, 12, secretKey);
  return out;
}

function encodeTypedFrame(typeChar: string, body: Uint8Array): Uint8Array {
  const out = new Uint8Array(1 + 4 + body.length);
  out[0] = typeChar.charCodeAt(0);
  writeInt32BE(out, 1, 4 + body.length);
  out.set(body, 5);
  return out;
}

export function encodeSimpleQuery(sql: string): Uint8Array {
  return encodeTypedFrame("Q", cstr(sql));
}

export function encodeParse(statement: string, sql: string, paramOids: number[] = []): Uint8Array {
  const sBytes = cstr(statement);
  const qBytes = cstr(sql);
  const oidBuf = new Uint8Array(2 + paramOids.length * 4);
  const dv = new DataView(oidBuf.buffer);
  dv.setInt16(0, paramOids.length, false);
  paramOids.forEach((oid, idx) => dv.setInt32(2 + idx * 4, oid, false));
  return encodeTypedFrame("P", concatBytes([sBytes, qBytes, oidBuf]));
}

export function encodeBind(portal: string, statement: string, params: Array<string | null> = []): Uint8Array {
  const parts: Uint8Array[] = [cstr(portal), cstr(statement)];
  // 0 parameter format codes (all text)
  parts.push(new Uint8Array([0, 0]));
  const countBuf = new Uint8Array(2);
  new DataView(countBuf.buffer).setInt16(0, params.length, false);
  parts.push(countBuf);
  for (const p of params) {
    if (p === null) {
      const lenBuf = new Uint8Array(4);
      writeInt32BE(lenBuf, 0, -1);
      parts.push(lenBuf);
    } else {
      const pBytes = encoder.encode(p);
      const lenBuf = new Uint8Array(4);
      writeInt32BE(lenBuf, 0, pBytes.length);
      parts.push(lenBuf, pBytes);
    }
  }
  // 0 result format codes (all text)
  parts.push(new Uint8Array([0, 0]));
  return encodeTypedFrame("B", concatBytes(parts));
}

export function encodeExecute(portal = "", maxRows = 0): Uint8Array {
  const pBytes = cstr(portal);
  const maxBuf = new Uint8Array(4);
  writeInt32BE(maxBuf, 0, maxRows);
  return encodeTypedFrame("E", concatBytes([pBytes, maxBuf]));
}

export function encodeSync(): Uint8Array {
  return encodeTypedFrame("S", new Uint8Array(0));
}

export function encodeTerminate(): Uint8Array {
  return encodeTypedFrame("X", new Uint8Array(0));
}

/** Encodes a Backend ErrorResponse ('E') with standard SQLSTATE, Severity, Message, Detail & Hint. */
export function encodeErrorResponse(params: {
  severity?: string;
  code: string;
  message: string;
  detail?: string;
  hint?: string;
}): Uint8Array {
  const parts: Uint8Array[] = [
    new Uint8Array(["S".charCodeAt(0)]),
    cstr(params.severity ?? "ERROR"),
    new Uint8Array(["V".charCodeAt(0)]),
    cstr(params.severity ?? "ERROR"),
    new Uint8Array(["C".charCodeAt(0)]),
    cstr(params.code),
    new Uint8Array(["M".charCodeAt(0)]),
    cstr(params.message),
  ];
  if (params.detail) {
    parts.push(new Uint8Array(["D".charCodeAt(0)]), cstr(params.detail));
  }
  if (params.hint) {
    parts.push(new Uint8Array(["H".charCodeAt(0)]), cstr(params.hint));
  }
  parts.push(new Uint8Array([0]));
  return encodeTypedFrame("E", concatBytes(parts));
}

export function encodeReadyForQuery(txStatus: "I" | "T" | "E" = "I"): Uint8Array {
  return encodeTypedFrame("Z", new Uint8Array([txStatus.charCodeAt(0)]));
}

export function encodeCommandComplete(tag: string): Uint8Array {
  return encodeTypedFrame("C", cstr(tag));
}

export function encodeAuthenticationOk(): Uint8Array {
  const buf = new Uint8Array(4);
  writeInt32BE(buf, 0, 0);
  return encodeTypedFrame("R", buf);
}

/**
 * Decodes a single initial Startup/SSL/Cancel frame (before regular typed messages begin).
 * Returns null if buffer is incomplete.
 */
export function decodeStartupFrame(buf: Uint8Array): { message: PgFrontendMessage; consumed: number } | null {
  if (buf.length < 8) return null;
  const length = readInt32BE(buf, 0);
  if (length < 8 || length > 10 * 1024 * 1024) {
    throw new Error(`Invalid Postgres startup packet length: ${length}`);
  }
  if (buf.length < length) return null;

  const code = readInt32BE(buf, 4);
  if (code === PG_SSL_REQUEST_CODE && length === 8) {
    return { message: { kind: "SSLRequest" }, consumed: 8 };
  }
  if (code === PG_GSSENC_REQUEST_CODE && length === 8) {
    return { message: { kind: "GSSENCRequest" }, consumed: 8 };
  }
  if (code === PG_CANCEL_REQUEST_CODE && length >= 16) {
    return {
      message: {
        kind: "CancelRequest",
        backendPid: readInt32BE(buf, 8),
        secretKey: readInt32BE(buf, 12),
      },
      consumed: length,
    };
  }

  const params: Record<string, string> = {};
  let offset = 8;
  while (offset < length - 1) {
    if (buf[offset] === 0) break;
    const k = readCString(buf, offset);
    offset = k.nextOffset;
    if (offset >= length) break;
    const v = readCString(buf, offset);
    offset = v.nextOffset;
    if (k.value) params[k.value] = v.value;
  }

  return {
    message: { kind: "StartupMessage", protocolVersion: code, params },
    consumed: length,
  };
}

/**
 * Decodes one regular Frontend PGv3 message frame (1-byte type + 4-byte length + payload).
 * Returns null if more bytes are needed.
 */
export function decodeFrontendFrame(buf: Uint8Array): { message: PgFrontendMessage; rawFrame: Uint8Array; consumed: number } | null {
  if (buf.length < 5) return null;
  const typeByte = buf[0]!;
  const length = readInt32BE(buf, 1);
  if (length < 4 || length > 64 * 1024 * 1024) {
    throw new Error(`Invalid Postgres frontend frame length: ${length}`);
  }
  const total = 1 + length;
  if (buf.length < total) return null;

  const rawFrame = buf.subarray(0, total);
  const payload = buf.subarray(5, total);
  const typeChar = String.fromCharCode(typeByte);

  if (typeChar === "Q") {
    const sql = readCString(payload, 0).value;
    return { message: { kind: "Query", sql }, rawFrame, consumed: total };
  }
  if (typeChar === "P") {
    const stmt = readCString(payload, 0);
    const sql = readCString(payload, stmt.nextOffset);
    const paramOids: number[] = [];
    if (sql.nextOffset + 2 <= payload.length) {
      const count = readInt16BE(payload, sql.nextOffset);
      let off = sql.nextOffset + 2;
      for (let i = 0; i < count && off + 4 <= payload.length; i++) {
        paramOids.push(readInt32BE(payload, off));
        off += 4;
      }
    }
    return {
      message: { kind: "Parse", statement: stmt.value, sql: sql.value, paramOids },
      rawFrame,
      consumed: total,
    };
  }
  if (typeChar === "B") {
    const portal = readCString(payload, 0);
    const stmt = readCString(payload, portal.nextOffset);
    let off = stmt.nextOffset;
    const params: Array<string | null> = [];
    if (off + 2 <= payload.length) {
      const fmtCount = readInt16BE(payload, off);
      off += 2 + fmtCount * 2;
      if (off + 2 <= payload.length) {
        const paramCount = readInt16BE(payload, off);
        off += 2;
        for (let i = 0; i < paramCount && off + 4 <= payload.length; i++) {
          const pLen = readInt32BE(payload, off);
          off += 4;
          if (pLen < 0) {
            params.push(null);
          } else {
            params.push(decoder.decode(payload.subarray(off, off + pLen)));
            off += pLen;
          }
        }
      }
    }
    return {
      message: { kind: "Bind", portal: portal.value, statement: stmt.value, params },
      rawFrame,
      consumed: total,
    };
  }
  if (typeChar === "D" && payload.length >= 2) {
    const targetType = String.fromCharCode(payload[0]!) === "S" ? "S" : "P";
    const name = readCString(payload, 1).value;
    return { message: { kind: "Describe", targetType, name }, rawFrame, consumed: total };
  }
  if (typeChar === "E") {
    const portal = readCString(payload, 0);
    const maxRows = portal.nextOffset + 4 <= payload.length ? readInt32BE(payload, portal.nextOffset) : 0;
    return { message: { kind: "Execute", portal: portal.value, maxRows }, rawFrame, consumed: total };
  }
  if (typeChar === "C" && payload.length >= 2) {
    const targetType = String.fromCharCode(payload[0]!) === "S" ? "S" : "P";
    const name = readCString(payload, 1).value;
    return { message: { kind: "Close", targetType, name }, rawFrame, consumed: total };
  }
  if (typeChar === "S") {
    return { message: { kind: "Sync" }, rawFrame, consumed: total };
  }
  if (typeChar === "H") {
    return { message: { kind: "Flush" }, rawFrame, consumed: total };
  }
  if (typeChar === "X") {
    return { message: { kind: "Terminate" }, rawFrame, consumed: total };
  }

  return { message: { kind: "RawFrontend", typeByte, payload }, rawFrame, consumed: total };
}

/** Decodes a Backend PGv3 message frame (used in proxy tests & Playground packet inspector). */
export function decodeBackendFrame(buf: Uint8Array): { message: PgBackendMessage; consumed: number } | null {
  if (buf.length < 5) return null;
  const typeByte = buf[0]!;
  const length = readInt32BE(buf, 1);
  if (length < 4) throw new Error(`Invalid Postgres backend frame length: ${length}`);
  const total = 1 + length;
  if (buf.length < total) return null;

  const payload = buf.subarray(5, total);
  const typeChar = String.fromCharCode(typeByte);

  if (typeChar === "E" || typeChar === "N") {
    const fields: Record<string, string> = {};
    let off = 0;
    while (off < payload.length && payload[off] !== 0) {
      const code = String.fromCharCode(payload[off]!);
      const val = readCString(payload, off + 1);
      fields[code] = val.value;
      off = val.nextOffset;
    }
    return {
      message: typeChar === "E" ? { kind: "ErrorResponse", fields } : { kind: "NoticeResponse", fields },
      consumed: total,
    };
  }
  if (typeChar === "Z" && payload.length >= 1) {
    const st = String.fromCharCode(payload[0]!);
    const txStatus = st === "T" || st === "E" ? st : "I";
    return { message: { kind: "ReadyForQuery", txStatus }, consumed: total };
  }
  if (typeChar === "C") {
    return { message: { kind: "CommandComplete", tag: readCString(payload, 0).value }, consumed: total };
  }
  if (typeChar === "1") return { message: { kind: "ParseComplete" }, consumed: total };
  if (typeChar === "2") return { message: { kind: "BindComplete" }, consumed: total };
  if (typeChar === "R" && payload.length >= 4 && readInt32BE(payload, 0) === 0) {
    return { message: { kind: "AuthenticationOk" }, consumed: total };
  }
  return { message: { kind: "RawBackend", typeByte, payload }, consumed: total };
}

/**
 * Stateful PostgreSQL Extended Query Protocol Tracker.
 * Maintains named & unnamed prepared statements (`Parse`), active portals (`Bind`),
 * parameter interpolation for inspection, and session `search_path`.
 */
export class PgWireSessionTracker {
  readonly statements = new Map<string, string>();
  readonly portals = new Map<string, { statement: string; sql: string; params: Array<string | null> }>();
  searchPath: string[] = ["public"];
  txStatus: "I" | "T" | "E" = "I";

  clone(): PgWireSessionTracker {
    const copy = new PgWireSessionTracker();
    for (const [k, v] of this.statements.entries()) copy.statements.set(k, v);
    for (const [k, v] of this.portals.entries()) {
      copy.portals.set(k, { statement: v.statement, sql: v.sql, params: [...v.params] });
    }
    copy.searchPath = [...this.searchPath];
    copy.txStatus = this.txStatus;
    return copy;
  }

  /**
   * Applies a decoded frontend message and returns the effective SQL ready to inspect,
   * or an explicit unknownReference error so the proxy fails closed.
   */
  observeFrontend(msg: PgFrontendMessage): {
    sql: string;
    mode: "simple" | "extended";
    phase: "query" | "parse" | "execute";
    params: Array<string | null>;
    unknownReference?: string;
  } | null {
    if (msg.kind === "Query") {
      return { sql: msg.sql, mode: "simple", phase: "query", params: [] };
    }
    if (msg.kind === "Parse") {
      this.statements.set(msg.statement, msg.sql);
      return { sql: msg.sql, mode: "extended", phase: "parse", params: [] };
    }
    if (msg.kind === "Bind") {
      if (!this.statements.has(msg.statement)) {
        return {
          sql: "",
          mode: "extended",
          phase: "execute",
          params: msg.params,
          unknownReference: `Unknown prepared statement '${msg.statement}' referenced by Bind`,
        };
      }
      const sql = this.statements.get(msg.statement)!;
      this.portals.set(msg.portal, { statement: msg.statement, sql, params: msg.params });
      return null;
    }
    if (msg.kind === "Execute") {
      const portal = this.portals.get(msg.portal);
      if (!portal) {
        return {
          sql: "",
          mode: "extended",
          phase: "execute",
          params: [],
          unknownReference: `Unknown portal '${msg.portal}' referenced by Execute`,
        };
      }
      return {
        sql: interpolateParamsForAudit(portal.sql, portal.params),
        mode: "extended",
        phase: "execute",
        params: portal.params,
      };
    }
    if (msg.kind === "Close") {
      if (msg.targetType === "S") this.statements.delete(msg.name);
      else this.portals.delete(msg.name);
      return null;
    }
    return null;
  }
}

/** Substitutes bound $1, $2 parameters safely for AST/tautology/wildcard inspection. */
export function interpolateParamsForAudit(sql: string, params: Array<string | null>): string {
  if (params.length === 0) return sql;
  return sql.replace(/\$(\d+)/g, (match, idxStr) => {
    const idx = Number(idxStr) - 1;
    if (idx < 0 || idx >= params.length) return match;
    const val = params[idx];
    if (val === null || val === undefined) return "NULL";
    if (/^-?\d+(?:\.\d+)?$/.test(val)) return val;
    return `'${val.replaceAll("'", "''")}'`;
  });
}

export function toHexDump(bytes: Uint8Array, maxBytes = 96): string {
  const slice = bytes.subarray(0, maxBytes);
  const hex = Array.from(slice)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join(" ");
  return bytes.length > maxBytes ? `${hex} ... (+${bytes.length - maxBytes}B)` : hex;
}
