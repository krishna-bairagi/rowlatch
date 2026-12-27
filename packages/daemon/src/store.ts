import { Database } from "bun:sqlite";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import {
  generateReceiptKeyPair,
  parseRowLatchToml,
  sha256Hex,
  signChangeReceipt,
  type ChangeReceiptPayload,
  type Ed25519KeyPairHex,
  type ProposalRecord,
  type RowLatchPolicy,
  type SignedChangeReceipt,
} from "@rowlatch/core";

export function getRowLatchHomeDir(): string {
  return process.env.ROWLATCH_HOME ? resolve(process.env.ROWLATCH_HOME) : join(homedir(), ".rowlatch");
}

export async function getProjectStateDir(projectDir: string): Promise<{ stateDir: string; projectHash: string }> {
  const resolved = resolve(projectDir);
  const canonical = existsSync(resolved) ? realpathSync(resolved) : resolved;
  const fullHash = await sha256Hex(canonical);
  const projectHash = fullHash.slice(0, 16);
  const stateDir = join(getRowLatchHomeDir(), "projects", projectHash);
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(stateDir, 0o700);
  } catch {
    // Ignore on platforms where chmod is restricted
  }
  return { stateDir, projectHash };
}

/**
 * External SQLite WAL ledger stored OUTSIDE the workspace (`~/.rowlatch/projects/<hash>/state.db`)
 * so coding agents cannot read private Ed25519 keys, tamper with receipts, or self-approve proposals.
 */
export class RowLatchStore {
  readonly db: Database;
  readonly stateDir: string;
  readonly projectHash: string;
  readonly dbPath: string;
  readonly keyPath: string;
  readonly operatorTokenPath: string;
  readonly policyPath: string;
  readonly policyPinPath: string;

  private constructor(stateDir: string, projectHash: string) {
    this.stateDir = stateDir;
    this.projectHash = projectHash;
    this.dbPath = join(stateDir, "state.db");
    this.keyPath = join(stateDir, "ed25519.key.json");
    this.operatorTokenPath = join(stateDir, "operator.token");
    this.policyPath = join(stateDir, "policy.toml");
    this.policyPinPath = join(stateDir, "policy.sha256");
    this.db = new Database(this.dbPath, { create: true });
    try {
      chmodSync(this.dbPath, 0o600);
    } catch {
      // ignore
    }
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA synchronous = NORMAL;");
    this.db.exec("PRAGMA busy_timeout = 5000;");
    this.initSchema();
  }

  static async open(projectDir: string): Promise<RowLatchStore> {
    const { stateDir, projectHash } = await getProjectStateDir(projectDir);
    return new RowLatchStore(stateDir, projectHash);
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS proposals (
        id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        actor TEXT NOT NULL,
        source TEXT NOT NULL,
        database_name TEXT NOT NULL,
        dialect TEXT NOT NULL,
        sql TEXT NOT NULL,
        sql_sha256 TEXT NOT NULL,
        verdict TEXT NOT NULL,
        risk_score INTEGER NOT NULL,
        status TEXT NOT NULL,
        plan_hash TEXT NOT NULL,
        pre_image_root_hash TEXT NOT NULL,
        post_image_root_hash TEXT,
        root_rows INTEGER NOT NULL,
        cascade_rows INTEGER NOT NULL,
        reversible INTEGER NOT NULL,
        irreversibility_reasons_json TEXT NOT NULL,
        findings_json TEXT NOT NULL,
        lock_hazards_json TEXT NOT NULL,
        row_diffs_json TEXT NOT NULL,
        undo_sql TEXT,
        undo_sha256 TEXT,
        approver TEXT,
        rejection_reason TEXT,
        receipt_id TEXT
      );

      CREATE TABLE IF NOT EXISTS receipts (
        receipt_id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        prev_receipt_hash TEXT NOT NULL,
        receipt_json TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_proposals_created ON proposals(created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_receipts_created ON receipts(created_at DESC);
    `);
  }

  async getOrCreateKeyPair(): Promise<Ed25519KeyPairHex> {
    if (existsSync(this.keyPath)) {
      const parsed = JSON.parse(readFileSync(this.keyPath, "utf8")) as Ed25519KeyPairHex;
      if (parsed.publicKeyHex && parsed.privateKeyPkcs8Hex && parsed.fingerprint) {
        return parsed;
      }
    }
    const kp = await generateReceiptKeyPair();
    writeFileSync(this.keyPath, JSON.stringify(kp, null, 2), { mode: 0o600 });
    try {
      chmodSync(this.keyPath, 0o600);
    } catch {
      // ignore
    }
    return kp;
  }

  getOrCreateOperatorToken(): string {
    if (existsSync(this.operatorTokenPath)) {
      const existing = readFileSync(this.operatorTokenPath, "utf8").trim();
      if (existing.length >= 32) return existing;
    }
    const token = randomBytes(24).toString("hex");
    writeFileSync(this.operatorTokenPath, token + "\n", { mode: 0o600 });
    try {
      chmodSync(this.operatorTokenPath, 0o600);
    } catch {
      // ignore
    }
    return token;
  }

  verifyOperatorToken(candidate: string | undefined): boolean {
    if (!candidate) return false;
    const expected = this.getOrCreateOperatorToken();
    const a = Buffer.from(candidate.trim());
    const b = Buffer.from(expected);
    if (a.length !== b.length) return false;
    return timingSafeEqual(a, b);
  }

  /**
   * Pins a policy TOML inside the agent-isolated external stateDir so a coding agent
   * cannot weaken `rowlatch.toml` inside the workspace to auto-approve destructive SQL!
   */
  async pinPolicyToml(tomlText: string): Promise<string> {
    const hash = await sha256Hex(tomlText);
    writeFileSync(this.policyPath, tomlText, { mode: 0o600 });
    writeFileSync(this.policyPinPath, hash + "\n", { mode: 0o600 });
    return hash;
  }

  /**
   * Loads policy with strict isolation:
   * 1. If external `~/.rowlatch/projects/<hash>/policy.toml` exists, ALWAYS use it (ignores agent edits in repo!).
   * 2. If workspace `rowlatch.toml` exists and a pin exists in stateDir, verify SHA-256 or fail-closed!
   * 3. Never trust an unpinned repo-local `rowlatch.toml` to loosen defaults unless explicitly passed via `--policy-file`.
   */
  async loadIsolatedPolicy(projectDir: string, explicitPolicyFile?: string): Promise<Partial<RowLatchPolicy> | undefined> {
    if (explicitPolicyFile && existsSync(explicitPolicyFile)) {
      return parseRowLatchToml(readFileSync(explicitPolicyFile, "utf8"));
    }
    if (existsSync(this.policyPath)) {
      return parseRowLatchToml(readFileSync(this.policyPath, "utf8"));
    }
    const repoToml = join(resolve(projectDir), "rowlatch.toml");
    if (existsSync(repoToml) && existsSync(this.policyPinPath)) {
      const content = readFileSync(repoToml, "utf8");
      const actualHash = await sha256Hex(content);
      const pinnedHash = readFileSync(this.policyPinPath, "utf8").trim();
      if (actualHash !== pinnedHash) {
        throw new Error(
          `POLICY_TAMPER_DETECTED: Workspace rowlatch.toml hash (${actualHash.slice(0, 12)}) does not match pinned hash (${pinnedHash.slice(0, 12)}). Refusing to load untrusted policy.`
        );
      }
      return parseRowLatchToml(content);
    }
    return undefined;
  }

  saveProposal(p: ProposalRecord): void {
    const stmt = this.db.prepare(`
      INSERT INTO proposals (
        id, created_at, updated_at, actor, source, database_name, dialect, sql, sql_sha256,
        verdict, risk_score, status, plan_hash, pre_image_root_hash, post_image_root_hash,
        root_rows, cascade_rows, reversible, irreversibility_reasons_json, findings_json,
        lock_hazards_json, row_diffs_json, undo_sql, undo_sha256, approver, rejection_reason, receipt_id
      ) VALUES (
        ?, ?, ?, ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?, ?, ?
      )
      ON CONFLICT(id) DO UPDATE SET
        updated_at = excluded.updated_at,
        status = excluded.status,
        post_image_root_hash = excluded.post_image_root_hash,
        row_diffs_json = excluded.row_diffs_json,
        undo_sql = excluded.undo_sql,
        undo_sha256 = excluded.undo_sha256,
        approver = excluded.approver,
        rejection_reason = excluded.rejection_reason,
        receipt_id = excluded.receipt_id
    `);
    stmt.run(
      p.id,
      p.createdAt,
      p.updatedAt,
      p.actor,
      p.source,
      p.databaseName,
      p.dialect,
      p.sql,
      p.sqlSha256,
      p.verdict,
      p.riskScore,
      p.status,
      p.planHash,
      p.preImageRootHash,
      p.postImageRootHash,
      p.rootRows,
      p.cascadeRows,
      p.reversible ? 1 : 0,
      JSON.stringify(p.irreversibilityReasons),
      JSON.stringify(p.findings),
      JSON.stringify(p.lockHazards),
      JSON.stringify(p.rowDiffs),
      p.undoSql,
      p.undoSha256,
      p.approver,
      p.rejectionReason,
      p.receiptId
    );
  }

  getProposal(id: string): ProposalRecord | null {
    const row = this.db.query("SELECT * FROM proposals WHERE id = ?").get(id) as Record<string, unknown> | null;
    if (!row) return null;
    return this.mapProposalRow(row);
  }

  listProposals(limit = 100): ProposalRecord[] {
    const rows = this.db
      .query("SELECT * FROM proposals ORDER BY created_at DESC LIMIT ?")
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapProposalRow(r));
  }

  private mapProposalRow(r: Record<string, unknown>): ProposalRecord {
    return {
      id: String(r.id),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
      actor: String(r.actor),
      source: r.source as ProposalRecord["source"],
      databaseName: String(r.database_name),
      dialect: r.dialect as ProposalRecord["dialect"],
      sql: String(r.sql),
      sqlSha256: String(r.sql_sha256),
      verdict: r.verdict as ProposalRecord["verdict"],
      riskScore: Number(r.risk_score),
      status: r.status as ProposalRecord["status"],
      planHash: String(r.plan_hash),
      preImageRootHash: String(r.pre_image_root_hash),
      postImageRootHash: r.post_image_root_hash ? String(r.post_image_root_hash) : null,
      rootRows: Number(r.root_rows),
      cascadeRows: Number(r.cascade_rows),
      reversible: Number(r.reversible) === 1,
      irreversibilityReasons: JSON.parse(String(r.irreversibility_reasons_json)),
      findings: JSON.parse(String(r.findings_json)),
      lockHazards: JSON.parse(String(r.lock_hazards_json)),
      rowDiffs: JSON.parse(String(r.row_diffs_json)),
      undoSql: r.undo_sql ? String(r.undo_sql) : null,
      undoSha256: r.undo_sha256 ? String(r.undo_sha256) : null,
      approver: r.approver ? String(r.approver) : null,
      rejectionReason: r.rejection_reason ? String(r.rejection_reason) : null,
      receiptId: r.receipt_id ? String(r.receipt_id) : null,
    };
  }

  getLatestReceiptHash(): string {
    const row = this.db
      .query("SELECT payload_sha256 FROM receipts ORDER BY rowid DESC LIMIT 1")
      .get() as { payload_sha256: string } | null;
    return row?.payload_sha256 ?? "GENESIS";
  }

  async issueReceipt(
    payloadWithoutChain: Omit<ChangeReceiptPayload, "schemaVersion" | "projectHash" | "prevReceiptHash">
  ): Promise<SignedChangeReceipt> {
    const keyPair = await this.getOrCreateKeyPair();
    const prevReceiptHash = this.getLatestReceiptHash();
    const payload: ChangeReceiptPayload = {
      schemaVersion: "rowlatch.receipt.v1",
      projectHash: this.projectHash,
      prevReceiptHash,
      ...payloadWithoutChain,
    };
    const signed = await signChangeReceipt(payload, keyPair);
    this.db
      .prepare(
        `INSERT INTO receipts (receipt_id, created_at, payload_sha256, prev_receipt_hash, receipt_json)
         VALUES (?, ?, ?, ?, ?)`
      )
      .run(
        signed.payload.receiptId,
        signed.payload.createdAt,
        signed.payloadSha256,
        signed.payload.prevReceiptHash,
        JSON.stringify(signed)
      );
    return signed;
  }

  listReceipts(limit = 100): SignedChangeReceipt[] {
    const rows = this.db
      .query("SELECT receipt_json FROM receipts ORDER BY rowid DESC LIMIT ?")
      .all(limit) as Array<{ receipt_json: string }>;
    return rows.map((r) => JSON.parse(r.receipt_json) as SignedChangeReceipt);
  }

  getReceipt(receiptId: string): SignedChangeReceipt | null {
    const row = this.db
      .query("SELECT receipt_json FROM receipts WHERE receipt_id = ?")
      .get(receiptId) as { receipt_json: string } | null;
    return row ? (JSON.parse(row.receipt_json) as SignedChangeReceipt) : null;
  }

  close(): void {
    this.db.close();
  }
}
