DROP TABLE data_keys;

CREATE TABLE tenant_keys (
    key_id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('index', 'encryption', 'quarantine')),
    generation INTEGER NOT NULL CHECK (generation >= 1),
    wrapped_key BLOB NOT NULL,
    master_key_id TEXT NOT NULL,
    wrap_format INTEGER NOT NULL,
    created_at TEXT NOT NULL
) STRICT;

CREATE UNIQUE INDEX tenant_keys_unique_generation_per_tenant_and_purpose ON tenant_keys (tenant, purpose, generation);
