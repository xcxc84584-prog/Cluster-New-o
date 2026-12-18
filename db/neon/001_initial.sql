-- Initial Neon / PostgreSQL schema. No existing account or file data is uploaded.
BEGIN;
CREATE SCHEMA IF NOT EXISTS cluster_new;
REVOKE ALL ON SCHEMA cluster_new FROM PUBLIC;
CREATE TABLE IF NOT EXISTS cluster_new.schema_migrations (
    version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS cluster_new.accounts (
    account_id text PRIMARY KEY,
    display_name text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('user','visitor')),
    last_login timestamptz NOT NULL,
    expired_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS accounts_name_unique ON cluster_new.accounts(lower(display_name));
CREATE TABLE IF NOT EXISTS cluster_new.devices (
    device_id uuid PRIMARY KEY, account_id text NOT NULL REFERENCES cluster_new.accounts(account_id),
    registered_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (account_id, device_id)
);
CREATE TABLE IF NOT EXISTS cluster_new.sessions (
    session_hash text PRIMARY KEY CHECK (length(session_hash)=64),
    account_id text NOT NULL REFERENCES cluster_new.accounts(account_id),
    expires_at timestamptz NOT NULL, revoked_at timestamptz
);
CREATE INDEX IF NOT EXISTS sessions_expiry ON cluster_new.sessions(expires_at);
CREATE TABLE IF NOT EXISTS cluster_new.mounts (
    account_id text NOT NULL, device_id uuid NOT NULL, alias text NOT NULL,
    mount_id uuid NOT NULL, state text NOT NULL CHECK (state IN ('active','revoked')),
    policy_version bigint NOT NULL DEFAULT 1,
    PRIMARY KEY (account_id,device_id,alias),
    FOREIGN KEY (account_id,device_id) REFERENCES cluster_new.devices(account_id,device_id)
);
CREATE TABLE IF NOT EXISTS cluster_new.permissions (
    account_id text NOT NULL, device_id uuid NOT NULL, alias text NOT NULL,
    resource_ref text NOT NULL, mask integer NOT NULL CHECK (mask BETWEEN 0 AND 255 AND (((mask >> 4) & mask & 15)=0)),
    PRIMARY KEY (account_id,device_id,alias,resource_ref),
    FOREIGN KEY (account_id,device_id,alias) REFERENCES cluster_new.mounts(account_id,device_id,alias) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS cluster_new.log_templates (
    template_hash text PRIMARY KEY CHECK(length(template_hash)=64), body jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS cluster_new.admin_log_events (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id text NOT NULL UNIQUE, chain_run_id text NOT NULL, actor_id text NOT NULL,
    visibility smallint NOT NULL CHECK(visibility IN (2,3)), event_at timestamptz NOT NULL,
    template_hash text NOT NULL REFERENCES cluster_new.log_templates(template_hash),
    occurrence jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS admin_log_actor_page ON cluster_new.admin_log_events(actor_id,sequence DESC);
CREATE INDEX IF NOT EXISTS admin_log_chain ON cluster_new.admin_log_events(chain_run_id,sequence);
CREATE INDEX IF NOT EXISTS admin_log_date ON cluster_new.admin_log_events(event_at);
CREATE TABLE IF NOT EXISTS cluster_new.audit_receipts (
    device_id uuid NOT NULL, event_id text NOT NULL REFERENCES cluster_new.admin_log_events(event_id),
    received_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (device_id,event_id)
);
REVOKE ALL ON ALL TABLES IN SCHEMA cluster_new FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA cluster_new FROM PUBLIC;
INSERT INTO cluster_new.schema_migrations(version) VALUES(1) ON CONFLICT DO NOTHING;
COMMIT;
