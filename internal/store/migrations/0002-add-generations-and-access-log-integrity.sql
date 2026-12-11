ALTER TABLE data_keys ADD COLUMN generation INTEGER NOT NULL DEFAULT 0;

ALTER TABLE data_keys ADD COLUMN wrap_format INTEGER NOT NULL DEFAULT 1;

UPDATE data_keys SET generation = (
    SELECT COUNT(*) FROM data_keys AS earlier
    WHERE earlier.tenant = data_keys.tenant
      AND (earlier.created_at < data_keys.created_at
           OR (earlier.created_at = data_keys.created_at AND earlier.key_id <= data_keys.key_id))
);

CREATE UNIQUE INDEX data_keys_unique_generation_per_tenant ON data_keys (tenant, generation);

ALTER TABLE access_log ADD COLUMN remote_addr TEXT NOT NULL DEFAULT '';

ALTER TABLE access_log ADD COLUMN request_id TEXT NOT NULL DEFAULT '';

ALTER TABLE access_log ADD COLUMN mac_master_key_id TEXT NOT NULL DEFAULT '';

ALTER TABLE access_log ADD COLUMN entry_mac BLOB NOT NULL DEFAULT x'';

CREATE INDEX access_log_by_occurred_at ON access_log (occurred_at);

ALTER TABLE access_log RENAME COLUMN access_token_id TO client_key_id;
