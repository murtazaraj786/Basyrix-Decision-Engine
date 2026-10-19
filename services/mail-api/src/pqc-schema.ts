export const PQC_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS mail_pq_key (fingerprint TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, address TEXT NOT NULL, public_key TEXT NOT NULL, owner TEXT NOT NULL, previous TEXT, transition_signature TEXT, transition_payload TEXT, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS mail_pq_head (tenant_id TEXT NOT NULL, address TEXT NOT NULL, fingerprint TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(tenant_id, address))`,
  `CREATE TABLE IF NOT EXISTS mail_pq_challenge (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, owner TEXT NOT NULL, address TEXT NOT NULL, public_key TEXT NOT NULL, fingerprint TEXT NOT NULL, nonce_hash TEXT NOT NULL, expires INTEGER NOT NULL, commit_token TEXT, approval_hash TEXT, approval_expires INTEGER, purpose TEXT NOT NULL DEFAULT 'enroll')`,
  `CREATE INDEX IF NOT EXISTS mail_pq_challenge_owner ON mail_pq_challenge(owner, expires)`,
  `CREATE TABLE IF NOT EXISTS mail_pq_media (media_id TEXT PRIMARY KEY, message_id TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS mail_pq_migration (id TEXT PRIMARY KEY, message_id TEXT NOT NULL, tenant_id TEXT NOT NULL, owner TEXT NOT NULL, revision TEXT NOT NULL, expires INTEGER NOT NULL, committed TEXT)`,
  `CREATE TABLE IF NOT EXISTS mail_pq_stage (migration_id TEXT NOT NULL, media_id TEXT NOT NULL, r2_key TEXT NOT NULL, size INTEGER NOT NULL, PRIMARY KEY(migration_id, media_id))`,
  `CREATE TABLE IF NOT EXISTS mail_pq_cleanup (r2_key TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, owner TEXT NOT NULL, message_id TEXT NOT NULL, reason TEXT NOT NULL, created_at TEXT NOT NULL)`,
];
