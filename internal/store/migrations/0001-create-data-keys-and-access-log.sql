CREATE TABLE data_keys (
    key_id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    wrapped_key BLOB NOT NULL,
    master_key_id TEXT NOT NULL,
    is_active INTEGER NOT NULL CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL
) STRICT;

CREATE UNIQUE INDEX data_keys_one_active_key_per_tenant ON data_keys (tenant) WHERE is_active = 1;

CREATE INDEX data_keys_by_tenant_and_creation ON data_keys (tenant, created_at);

CREATE TABLE access_log (
    entry_id INTEGER PRIMARY KEY,
    occurred_at TEXT NOT NULL,
    access_token_id TEXT NOT NULL,
    action TEXT NOT NULL,
    tenant TEXT NOT NULL,
    key_id TEXT NOT NULL,
    outcome TEXT NOT NULL
) STRICT;
