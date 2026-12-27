export type Dialect = "postgres" | "sqlite";

export type StatementCategory =
  | "READ_ONLY"
  | "DML_INSERT"
  | "DML_UPDATE"
  | "DML_DELETE"
  | "DML_MERGE"
  | "DDL_CREATE"
  | "DDL_ALTER"
  | "DDL_DROP"
  | "DDL_TRUNCATE"
  | "TRANSACTION_CONTROL"
  | "SESSION_CONFIG"
  | "OPAQUE_SIDE_EFFECT"
  | "OPAQUE_VOLATILE_CALL"
  | "OPAQUE_UNPARSEABLE";

export type LockTier =
  | "NONE"
  | "ACCESS_SHARE"
  | "ROW_SHARE"
  | "ROW_EXCLUSIVE"
  | "SHARE_UPDATE_EXCLUSIVE"
  | "SHARE"
  | "SHARE_ROW_EXCLUSIVE"
  | "EXCLUSIVE"
  | "ACCESS_EXCLUSIVE";

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type Verdict = "ALLOW" | "HOLD_APPROVAL" | "BLOCK";

export type OnDeleteAction =
  | "NO ACTION"
  | "RESTRICT"
  | "CASCADE"
  | "SET NULL"
  | "SET DEFAULT";

export interface ColumnDef {
  name: string;
  type: string;
  nullable: boolean;
  primaryKey?: boolean;
  generated?: boolean;
  identity?: boolean;
  defaultExpr?: string | null;
}

export interface ForeignKeyDef {
  name?: string;
  fromTable: string;
  fromColumn: string;
  toTable: string;
  toColumn: string;
  fromColumns?: string[];
  toColumns?: string[];
  onDelete: OnDeleteAction;
  onUpdate: OnDeleteAction;
}

export interface TableDef {
  name: string;
  schema?: string;
  columns: ColumnDef[];
  primaryKey: string[];
  rowCountEstimate?: number;
  hasTriggers?: boolean;
  triggers?: string[];
  indexes?: Array<{ name: string; columns: string[]; unique?: boolean }>;
}

export interface SchemaCatalog {
  dialect: Dialect;
  databaseName: string;
  searchPath?: string[];
  tables: TableDef[];
  foreignKeys: ForeignKeyDef[];
}

export interface SqlToken {
  type: "word" | "string" | "ident" | "number" | "symbol" | "param" | "dollar_string";
  value: string;
  raw: string;
  start: number;
  end: number;
}

export interface ParsedStatement {
  index: number;
  raw: string;
  normalized: string;
  verb: string;
  category: StatementCategory;
  targetTable: string | null;
  targetSchema: string | null;
  mutatedTables: string[];
  dropObjectType: string | null;
  modifiedColumns: string[];
  hasWhere: boolean;
  whereClause: string | null;
  hasTautologyWhere: boolean;
  tautologyReason: string | null;
  hasBroadWildcard: boolean;
  broadWildcardPattern: string | null;
  hasReturning: boolean;
  hasDataModifyingCte: boolean;
  cteMutations: string[];
  volatileFunctions: string[];
  nonTransactional: boolean;
  hasCascadeKeyword: boolean;
  setsSearchPath: string[] | null;
  limitValue: number | null;
  flags: string[];
}

export interface SqlBatchAnalysis {
  dialect: Dialect;
  raw: string;
  statementCount: number;
  isMultiStatement: boolean;
  statements: ParsedStatement[];
  highestCategory: StatementCategory;
  hasMutation: boolean;
  hasOpaque: boolean;
  hasNonTransactional: boolean;
}

export interface CascadeEdgeImpact {
  depth: number;
  parentTable: string;
  parentColumn: string;
  childTable: string;
  childColumn: string;
  action: OnDeleteAction;
  estimatedRows: number | null;
  actualRows?: number;
  sampleRows?: Record<string, unknown>[];
}

export interface CascadeGraphResult {
  rootTable: string;
  operation: "DELETE" | "UPDATE" | "TRUNCATE";
  edges: CascadeEdgeImpact[];
  affectedTables: string[];
  totalEstimatedCascadeRows: number;
  hasRestrictBlocker: boolean;
  hasCycle: boolean;
  truncatedAtMaxDepth: boolean;
  topologicalRestoreOrder: string[];
}

export interface LockHazard {
  statementIndex: number;
  ruleId: string;
  severity: Severity;
  lockTier: LockTier;
  blocksReads: boolean;
  blocksWrites: boolean;
  tableRewrite: boolean;
  targetTable: string | null;
  title: string;
  detail: string;
  safeRewriteSql: string | null;
  queueAmplificationRisk?: {
    activeLongTxSeconds: number;
    estimatedBlockedQueries: number;
    summary: string;
  };
}

export interface RowRecord {
  pk: Record<string, unknown>;
  pkKey: string;
  row: Record<string, unknown>;
  hash: string;
}

export interface RowDiffEntry {
  table: string;
  op: "INSERT" | "UPDATE" | "DELETE" | "CASCADE_DELETE" | "CASCADE_SET_NULL";
  pk: Record<string, unknown>;
  pkKey: string;
  before: Record<string, unknown> | null;
  after: Record<string, unknown> | null;
  changedColumns: string[];
  beforeHash: string | null;
  afterHash: string | null;
}

export interface BlastRadiusReport {
  targetTable: string | null;
  operation: string;
  rootRowCount: number;
  cascadeRowCount: number;
  totalAffectedRows: number;
  tableBreakdown: Array<{
    table: string;
    role: "root" | "cascade_delete" | "cascade_set_null" | "cascade_update";
    rowCount: number;
    samplePks: string[];
  }>;
  rowDiffs: RowDiffEntry[];
  preImageRootHash: string;
  cascadeRootHash: string;
  planHash: string;
  reversible: boolean;
  irreversibilityReasons: string[];
  triggerWarnings: string[];
}

export interface UndoStatement {
  table: string;
  op: "INSERT" | "UPDATE" | "DELETE";
  sql: string;
  pkKey: string;
  expectedPostHash: string | null;
}

export interface UndoPlan {
  reversible: boolean;
  irreversibilityReasons: string[];
  dialect: Dialect;
  planHash: string;
  preImageRootHash: string;
  postImageRootHash: string | null;
  topologicalOrder: string[];
  statements: UndoStatement[];
  undoSql: string;
  undoSha256: string;
}

export interface Finding {
  ruleId: string;
  code: string;
  severity: Severity;
  message: string;
  remediation: string;
  table?: string | null;
  statementIndex?: number;
}

export interface RowLatchPolicy {
  maxRowsAutoApprove: number;
  maxCascadeRowsAutoApprove: number;
  maxDryRunRows: number;
  blockUnboundedDml: boolean;
  blockTautologyWhere: boolean;
  blockBroadWildcardDml: boolean;
  blockMultiStatementMutations: boolean;
  allowOpaqueAutoApprove: boolean;
  requireApprovalOnTriggers: boolean;
  maxAllowedLockTier: LockTier;
  blockTableRewrite: boolean;
  activeLongTxSeconds: number;
  protectedTables: string[];
  protectedColumns: string[];
  readonlyMode: boolean;
  requireApprovalOnUnestimatedDml?: boolean;
}

export interface EvaluationResult {
  verdict: Verdict;
  riskScore: number;
  summary: string;
  analysis: SqlBatchAnalysis;
  lockHazards: LockHazard[];
  cascade: CascadeGraphResult | null;
  findings: Finding[];
  requiresHumanApproval: boolean;
}

export interface OrmHookDecision {
  verdict: Verdict;
  exitCode: 0 | 2;
  riskScore: number;
  command: string;
  tool: string;
  findings: Finding[];
  embeddedSqlEvaluation?: EvaluationResult;
  reason: string;
}

export interface TrilogyLinks {
  shroudkeyReceiptHash?: string;
  alibilockDossierHash?: string;
}

export interface ChangeReceiptPayload {
  schemaVersion: "rowlatch.receipt.v1";
  receiptId: string;
  createdAt: string;
  projectHash: string;
  databaseName: string;
  dialect: Dialect;
  actor: string;
  verdict: Verdict;
  status: "APPROVED_COMMITTED" | "BLOCKED" | "HELD" | "REJECTED" | "UNDONE" | "TOCTOU_ABORTED";
  sqlSha256: string;
  sqlPreview: string;
  planHash: string;
  rootRows: number;
  cascadeRows: number;
  preImageRootHash: string;
  postImageRootHash: string | null;
  undoSha256: string | null;
  approver: string | null;
  commitSha: string | null;
  prevReceiptHash: string;
  trilogyLinks?: TrilogyLinks;
}

export interface SignedChangeReceipt {
  payload: ChangeReceiptPayload;
  payloadSha256: string;
  publicKeyHex: string;
  keyFingerprint: string;
  signatureHex: string;
}

export interface ProposalRecord {
  id: string;
  createdAt: string;
  updatedAt: string;
  actor: string;
  source: "mcp" | "cli" | "pgwire" | "studio" | "hook";
  databaseName: string;
  dialect: Dialect;
  sql: string;
  sqlSha256: string;
  verdict: Verdict;
  riskScore: number;
  status: "PENDING" | "AUTO_APPROVED" | "APPROVED_COMMITTED" | "REJECTED" | "BLOCKED" | "TOCTOU_ABORTED" | "UNDONE";
  planHash: string;
  preImageRootHash: string;
  postImageRootHash: string | null;
  rootRows: number;
  cascadeRows: number;
  reversible: boolean;
  irreversibilityReasons: string[];
  findings: Finding[];
  lockHazards: LockHazard[];
  rowDiffs: RowDiffEntry[];
  undoSql: string | null;
  undoSha256: string | null;
  approver: string | null;
  rejectionReason: string | null;
  receiptId: string | null;
}
