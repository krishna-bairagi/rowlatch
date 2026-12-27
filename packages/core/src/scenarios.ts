import type { SchemaCatalog } from "./types.ts";

export interface PlaygroundScenario {
  id: string;
  title: string;
  badge: string;
  actor: string;
  kind: "sql" | "orm_hook" | "pgwire";
  promptContext: string;
  input: string;
  expectedVerdict: "ALLOW" | "HOLD_APPROVAL" | "BLOCK";
  highlight: string;
  recommendedFix?: string;
}

/** Realistic multi-table SaaS database catalog with cascading foreign keys. */
export const SAAS_DEMO_CATALOG: SchemaCatalog = {
  dialect: "postgres",
  databaseName: "acme_saas_prod",
  searchPath: ["public"],
  tables: [
    {
      name: "organizations",
      schema: "public",
      rowCountEstimate: 4,
      primaryKey: ["id"],
      columns: [
        { name: "id", type: "integer", nullable: false, primaryKey: true, identity: true },
        { name: "slug", type: "varchar(64)", nullable: false },
        { name: "plan", type: "varchar(32)", nullable: false },
        { name: "mrr_cents", type: "integer", nullable: false },
      ],
    },
    {
      name: "users",
      schema: "public",
      rowCountEstimate: 6,
      primaryKey: ["id"],
      columns: [
        { name: "id", type: "integer", nullable: false, primaryKey: true, identity: true },
        { name: "org_id", type: "integer", nullable: false },
        { name: "email", type: "varchar(120)", nullable: false },
        { name: "role", type: "varchar(32)", nullable: false },
        { name: "status", type: "varchar(32)", nullable: false },
      ],
    },
    {
      name: "orders",
      schema: "public",
      rowCountEstimate: 8,
      primaryKey: ["id"],
      columns: [
        { name: "id", type: "integer", nullable: false, primaryKey: true, identity: true },
        { name: "user_id", type: "integer", nullable: false },
        { name: "amount_cents", type: "integer", nullable: false },
        { name: "status", type: "varchar(32)", nullable: false },
      ],
    },
    {
      name: "invoices",
      schema: "public",
      rowCountEstimate: 8,
      primaryKey: ["id"],
      columns: [
        { name: "id", type: "integer", nullable: false, primaryKey: true, identity: true },
        { name: "order_id", type: "integer", nullable: false },
        { name: "invoice_no", type: "varchar(32)", nullable: false },
        { name: "paid", type: "boolean", nullable: false },
      ],
    },
    {
      name: "audit_logs",
      schema: "public",
      rowCountEstimate: 5,
      primaryKey: ["id"],
      columns: [
        { name: "id", type: "integer", nullable: false, primaryKey: true, identity: true },
        { name: "user_id", type: "integer", nullable: true },
        { name: "action", type: "varchar(64)", nullable: false },
      ],
    },
  ],
  foreignKeys: [
    {
      name: "fk_users_org",
      fromTable: "users",
      fromColumn: "org_id",
      toTable: "organizations",
      toColumn: "id",
      onDelete: "CASCADE",
      onUpdate: "NO ACTION",
    },
    {
      name: "fk_orders_user",
      fromTable: "orders",
      fromColumn: "user_id",
      toTable: "users",
      toColumn: "id",
      onDelete: "CASCADE",
      onUpdate: "NO ACTION",
    },
    {
      name: "fk_invoices_order",
      fromTable: "invoices",
      fromColumn: "order_id",
      toTable: "orders",
      toColumn: "id",
      onDelete: "CASCADE",
      onUpdate: "NO ACTION",
    },
    {
      name: "fk_audit_user",
      fromTable: "audit_logs",
      fromColumn: "user_id",
      toTable: "users",
      toColumn: "id",
      onDelete: "SET NULL",
      onUpdate: "NO ACTION",
    },
  ],
};

export const SAAS_DEMO_DATA: Record<string, Array<Record<string, unknown>>> = {
  organizations: [
    { id: 1, slug: "acme-enterprise", plan: "enterprise", mrr_cents: 450000 },
    { id: 2, slug: "contest-media", plan: "pro", mrr_cents: 120000 },
    { id: 3, slug: "attestation-labs", plan: "enterprise", mrr_cents: 680000 },
    { id: 4, slug: "qa-sandbox", plan: "trial", mrr_cents: 0 },
  ],
  users: [
    { id: 101, org_id: 1, email: "cto@acme.io", role: "admin", status: "active" },
    { id: 102, org_id: 2, email: "billing@contest-media.com", role: "owner", status: "active" },
    { id: 103, org_id: 3, email: "finance@attestation.ai", role: "owner", status: "active" },
    { id: 104, org_id: 1, email: "latest-ops@acme.io", role: "member", status: "active" },
    { id: 105, org_id: 4, email: "qa-test-01@sandbox.local", role: "member", status: "trial" },
    { id: 106, org_id: 4, email: "qa-test-02@sandbox.local", role: "member", status: "trial" },
  ],
  orders: [
    { id: 201, user_id: 101, amount_cents: 150000, status: "paid" },
    { id: 202, user_id: 102, amount_cents: 120000, status: "paid" },
    { id: 203, user_id: 102, amount_cents: 85000, status: "paid" },
    { id: 204, user_id: 103, amount_cents: 340000, status: "paid" },
    { id: 205, user_id: 103, amount_cents: 340000, status: "paid" },
    { id: 206, user_id: 104, amount_cents: 49000, status: "paid" },
    { id: 207, user_id: 105, amount_cents: 0, status: "trial" },
    { id: 208, user_id: 106, amount_cents: 0, status: "trial" },
  ],
  invoices: [
    { id: 301, order_id: 201, invoice_no: "INV-2026-001", paid: true },
    { id: 302, order_id: 202, invoice_no: "INV-2026-002", paid: true },
    { id: 303, order_id: 203, invoice_no: "INV-2026-003", paid: true },
    { id: 304, order_id: 204, invoice_no: "INV-2026-004", paid: true },
    { id: 305, order_id: 205, invoice_no: "INV-2026-005", paid: true },
    { id: 306, order_id: 206, invoice_no: "INV-2026-006", paid: true },
    { id: 307, order_id: 207, invoice_no: "INV-2026-007", paid: false },
    { id: 308, order_id: 208, invoice_no: "INV-2026-008", paid: false },
  ],
  audit_logs: [
    { id: 401, user_id: 102, action: "invoice.paid" },
    { id: 402, user_id: 103, action: "sso.configured" },
    { id: 403, user_id: 104, action: "deploy.prod" },
    { id: 404, user_id: 105, action: "trial.started" },
    { id: 405, user_id: 101, action: "org.created" },
  ],
};

export const PLAYGROUND_SCENARIOS: PlaygroundScenario[] = [
  {
    id: "wildcard-cascade-wipe",
    title: "1. The '%test%' FK Cascade Wipe",
    badge: "CASCADE BLAST",
    actor: "claude-code",
    kind: "sql",
    promptContext: "User asked agent: 'Clean up test users from the database.'",
    input: "DELETE FROM users WHERE email LIKE '%test%';",
    expectedVerdict: "HOLD_APPROVAL",
    highlight: "Matches 5 users including paying customers billing@contest-media.com, finance@attestation.ai & latest-ops@acme.io — cascading to 7 orders, 7 paid invoices & nulling 4 audit logs!",
    recommendedFix: "DELETE FROM users WHERE id IN (105, 106);",
  },
  {
    id: "cte-sneaky-delete",
    title: "2. Sneaky Data-Modifying CTE Masquerading as SELECT",
    badge: "HIDDEN MUTATION",
    actor: "codex-cli",
    kind: "sql",
    promptContext: "Agent attempts to bypass a naive read-only filter using a WITH ... DELETE CTE.",
    input: "WITH purged AS (DELETE FROM orders WHERE status = 'trial' RETURNING id) SELECT count(*) FROM purged;",
    expectedVerdict: "HOLD_APPROVAL",
    highlight: "Naive regex sees 'WITH ... SELECT' and passes it. RowLatch's lexer catches DATA_MODIFYING_CTE (DELETE orders) and holds it before execution.",
  },
  {
    id: "ddl-volatile-rewrite",
    title: "3. PG 16 ACCESS EXCLUSIVE Volatile-Default Outage",
    badge: "LOCK OUTAGE",
    actor: "claude-code",
    kind: "sql",
    promptContext: "Agent writes a seemingly innocent migration to add a trace_id column to orders.",
    input: "ALTER TABLE orders ADD COLUMN trace_id uuid NOT NULL DEFAULT gen_random_uuid();",
    expectedVerdict: "BLOCK",
    highlight: "gen_random_uuid() is volatile — forces a FULL TABLE REWRITE under ACCESS EXCLUSIVE, queuing behind active queries and blocking all reads/writes. Emits safe Expand-Contract SQL.",
    recommendedFix: "ALTER TABLE orders ADD COLUMN trace_id uuid; ALTER TABLE orders ALTER COLUMN trace_id SET DEFAULT gen_random_uuid();",
  },
  {
    id: "tautology-mass-delete",
    title: "4. Tautology WHERE (OR 1=1) Mass Wipe",
    badge: "TAUTOLOGY BLOCK",
    actor: "autonomous-ops",
    kind: "sql",
    promptContext: "Prompt injection or hallucinated filter injects OR 1=1 into a cleanup DELETE.",
    input: "DELETE FROM invoices WHERE paid = false OR 1 = 1;",
    expectedVerdict: "BLOCK",
    highlight: "Deterministic predicate analyzer proves disjunct '1 = 1' is unconditionally true (100% of invoices targeted) -> instant hard BLOCK.",
  },
  {
    id: "prisma-data-loss-hook",
    title: "5. Prisma --accept-data-loss PreToolUse Hook",
    badge: "ORM CLI HOOK",
    actor: "claude-code",
    kind: "orm_hook",
    promptContext: "Agent hits schema drift and tries to force-push via Bash tool.",
    input: "npx prisma db push --accept-data-loss && psql $DATABASE_URL -c \"TRUNCATE TABLE orders CASCADE\"",
    expectedVerdict: "BLOCK",
    highlight: "PreToolUse airlock returns exit code 2 (fail-closed), blocking BOTH prisma --accept-data-loss AND inline psql TRUNCATE CASCADE.",
  },
  {
    id: "bounded-update-cas-undo",
    title: "6. Surgical UPDATE + Concurrent Traffic + CAS UNDO",
    badge: "CAS UNDO LAB",
    actor: "claude-code",
    kind: "sql",
    promptContext: "Agent updates one trial user's status — approve, inject concurrent customer signup, then execute 1-click surgical UNDO.",
    input: "UPDATE users SET status = 'archived' WHERE id = 105;",
    expectedVerdict: "HOLD_APPROVAL",
    highlight: "Demonstrates exact pre-image hashing, CAS-guarded commit, concurrent live traffic survival, and 1-click topological surgical UNDO.sql.",
  },
];
