package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	DatabaseFileName = "vault.db"
	timestampLayout  = "2006-01-02T15:04:05.000000000Z"
	busyTimeout      = 30 * time.Second
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

var ErrDataKeyNotFound = errors.New("data key not found")

type DataKeyRecord struct {
	KeyID       string
	Tenant      string
	WrappedKey  []byte
	MasterKeyID string
	IsActive    bool
	CreatedAt   time.Time
}

type AccessLogEntry struct {
	OccurredAt    time.Time
	AccessTokenID string
	Action        string
	Tenant        string
	KeyID         string
	Outcome       string
}

type Store struct {
	db *sql.DB
}

func Open(ctx context.Context, databasePath string) (*Store, error) {
	db, err := sql.Open("sqlite", dataSourceName(databasePath))
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}
	store := &Store{db: db}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}
	if err := store.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

func dataSourceName(databasePath string) string {
	query := url.Values{}
	query.Add("_pragma", "busy_timeout("+strconv.FormatInt(busyTimeout.Milliseconds(), 10)+")")
	query.Add("_pragma", "journal_mode(wal)")
	query.Add("_pragma", "synchronous(full)")
	query.Add("_pragma", "foreign_keys(1)")
	return "file:" + databasePath + "?" + query.Encode()
}

func FormatTimestamp(moment time.Time) string {
	return moment.UTC().Format(timestampLayout)
}

func ParseTimestamp(value string) (time.Time, error) {
	return time.Parse(timestampLayout, value)
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL) STRICT`); err != nil {
		return fmt.Errorf("create schema_migrations table: %w", err)
	}
	names, err := fs.Glob(migrationFiles, "migrations/*.sql")
	if err != nil {
		return fmt.Errorf("list embedded migrations: %w", err)
	}
	sort.Strings(names)
	for _, name := range names {
		version := strings.TrimSuffix(path.Base(name), ".sql")
		var applied int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, version).Scan(&applied); err != nil {
			return fmt.Errorf("read migration %s state: %w", version, err)
		}
		if applied > 0 {
			continue
		}
		statements, err := migrationFiles.ReadFile(name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", version, err)
		}
		if err := s.inTransaction(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, string(statements)); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, version, FormatTimestamp(time.Now()))
			return err
		}); err != nil {
			return fmt.Errorf("apply migration %s: %w", version, err)
		}
	}
	return nil
}

func (s *Store) inTransaction(ctx context.Context, work func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := work(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

const dataKeyColumns = `key_id, tenant, wrapped_key, master_key_id, is_active, created_at`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanDataKey(row rowScanner) (DataKeyRecord, error) {
	var record DataKeyRecord
	var isActive int
	var createdAt string
	if err := row.Scan(&record.KeyID, &record.Tenant, &record.WrappedKey, &record.MasterKeyID, &isActive, &createdAt); err != nil {
		return DataKeyRecord{}, err
	}
	parsed, err := ParseTimestamp(createdAt)
	if err != nil {
		return DataKeyRecord{}, fmt.Errorf("data key %q has an invalid created_at: %w", record.KeyID, err)
	}
	record.IsActive = isActive == 1
	record.CreatedAt = parsed
	return record, nil
}

func (s *Store) ActiveDataKey(ctx context.Context, tenant string) (DataKeyRecord, error) {
	record, err := scanDataKey(s.db.QueryRowContext(ctx, `SELECT `+dataKeyColumns+` FROM data_keys WHERE tenant = ? AND is_active = 1`, tenant))
	if errors.Is(err, sql.ErrNoRows) {
		return DataKeyRecord{}, ErrDataKeyNotFound
	}
	if err != nil {
		return DataKeyRecord{}, fmt.Errorf("read active data key: %w", err)
	}
	return record, nil
}

func (s *Store) DataKey(ctx context.Context, keyID string) (DataKeyRecord, error) {
	record, err := scanDataKey(s.db.QueryRowContext(ctx, `SELECT `+dataKeyColumns+` FROM data_keys WHERE key_id = ?`, keyID))
	if errors.Is(err, sql.ErrNoRows) {
		return DataKeyRecord{}, ErrDataKeyNotFound
	}
	if err != nil {
		return DataKeyRecord{}, fmt.Errorf("read data key: %w", err)
	}
	return record, nil
}

func (s *Store) DataKeysByID(ctx context.Context, keyIDs []string) (map[string]DataKeyRecord, error) {
	records := make(map[string]DataKeyRecord, len(keyIDs))
	if len(keyIDs) == 0 {
		return records, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(keyIDs)), ",")
	arguments := make([]any, len(keyIDs))
	for index, keyID := range keyIDs {
		arguments[index] = keyID
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+dataKeyColumns+` FROM data_keys WHERE key_id IN (`+placeholders+`)`, arguments...)
	if err != nil {
		return nil, fmt.Errorf("read data keys: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		record, err := scanDataKey(rows)
		if err != nil {
			return nil, fmt.Errorf("read data keys: %w", err)
		}
		records[record.KeyID] = record
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read data keys: %w", err)
	}
	return records, nil
}

func (s *Store) AllDataKeys(ctx context.Context) ([]DataKeyRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+dataKeyColumns+` FROM data_keys ORDER BY tenant, created_at, key_id`)
	if err != nil {
		return nil, fmt.Errorf("read all data keys: %w", err)
	}
	defer rows.Close()
	var records []DataKeyRecord
	for rows.Next() {
		record, err := scanDataKey(rows)
		if err != nil {
			return nil, fmt.Errorf("read all data keys: %w", err)
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read all data keys: %w", err)
	}
	return records, nil
}

func (s *Store) InsertActiveDataKey(ctx context.Context, record DataKeyRecord, accessLogEntry AccessLogEntry, beforeCommit func() error) error {
	return s.inTransaction(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE data_keys SET is_active = 0 WHERE tenant = ? AND is_active = 1`, record.Tenant); err != nil {
			return fmt.Errorf("deactivate previous data key: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO data_keys (`+dataKeyColumns+`) VALUES (?, ?, ?, ?, 1, ?)`,
			record.KeyID, record.Tenant, record.WrappedKey, record.MasterKeyID, FormatTimestamp(record.CreatedAt)); err != nil {
			return fmt.Errorf("insert data key: %w", err)
		}
		if err := insertAccessLogEntries(ctx, tx, []AccessLogEntry{accessLogEntry}); err != nil {
			return err
		}
		return beforeCommit()
	})
}

func (s *Store) ReplaceWrappedKey(ctx context.Context, keyID, previousMasterKeyID string, wrappedKey []byte, masterKeyID string, accessLogEntry AccessLogEntry, beforeCommit func() error) error {
	return s.inTransaction(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE data_keys SET wrapped_key = ?, master_key_id = ? WHERE key_id = ? AND master_key_id = ?`,
			wrappedKey, masterKeyID, keyID, previousMasterKeyID)
		if err != nil {
			return fmt.Errorf("replace wrapped key: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("replace wrapped key: %w", err)
		}
		if changed != 1 {
			return fmt.Errorf("data key %q is no longer wrapped by master key %q: %w", keyID, previousMasterKeyID, ErrDataKeyNotFound)
		}
		if err := insertAccessLogEntries(ctx, tx, []AccessLogEntry{accessLogEntry}); err != nil {
			return err
		}
		return beforeCommit()
	})
}

func (s *Store) ImportDataKeys(ctx context.Context, records []DataKeyRecord) error {
	if len(records) == 0 {
		return nil
	}
	return s.inTransaction(ctx, func(tx *sql.Tx) error {
		tenants := map[string]bool{}
		for _, record := range records {
			if _, err := tx.ExecContext(ctx, `INSERT INTO data_keys (`+dataKeyColumns+`) VALUES (?, ?, ?, ?, 0, ?)`,
				record.KeyID, record.Tenant, record.WrappedKey, record.MasterKeyID, FormatTimestamp(record.CreatedAt)); err != nil {
				return fmt.Errorf("import data key %q: %w", record.KeyID, err)
			}
			tenants[record.Tenant] = true
		}
		for tenant := range tenants {
			if err := activateNewestDataKey(ctx, tx, tenant); err != nil {
				return err
			}
		}
		return nil
	})
}

func activateNewestDataKey(ctx context.Context, tx *sql.Tx, tenant string) error {
	var newestKeyID string
	var newestIsActive int
	err := tx.QueryRowContext(ctx, `SELECT key_id, is_active FROM data_keys WHERE tenant = ? ORDER BY created_at DESC, key_id DESC LIMIT 1`, tenant).Scan(&newestKeyID, &newestIsActive)
	if err != nil {
		return fmt.Errorf("find newest data key of tenant %q: %w", tenant, err)
	}
	if newestIsActive == 1 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE data_keys SET is_active = 0 WHERE tenant = ? AND is_active = 1`, tenant); err != nil {
		return fmt.Errorf("deactivate data keys of tenant %q: %w", tenant, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE data_keys SET is_active = 1 WHERE key_id = ?`, newestKeyID); err != nil {
		return fmt.Errorf("activate newest data key of tenant %q: %w", tenant, err)
	}
	return nil
}

func (s *Store) AppendAccessLog(ctx context.Context, entries []AccessLogEntry) error {
	if len(entries) == 0 {
		return nil
	}
	return s.inTransaction(ctx, func(tx *sql.Tx) error {
		return insertAccessLogEntries(ctx, tx, entries)
	})
}

func insertAccessLogEntries(ctx context.Context, tx *sql.Tx, entries []AccessLogEntry) error {
	statement, err := tx.PrepareContext(ctx, `INSERT INTO access_log (occurred_at, access_token_id, action, tenant, key_id, outcome) VALUES (?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare access log insert: %w", err)
	}
	defer statement.Close()
	for _, entry := range entries {
		if _, err := statement.ExecContext(ctx, FormatTimestamp(entry.OccurredAt), entry.AccessTokenID, entry.Action, entry.Tenant, entry.KeyID, entry.Outcome); err != nil {
			return fmt.Errorf("insert access log entry: %w", err)
		}
	}
	return nil
}

func (s *Store) AccessLog(ctx context.Context) ([]AccessLogEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT occurred_at, access_token_id, action, tenant, key_id, outcome FROM access_log ORDER BY entry_id`)
	if err != nil {
		return nil, fmt.Errorf("read access log: %w", err)
	}
	defer rows.Close()
	var entries []AccessLogEntry
	for rows.Next() {
		var entry AccessLogEntry
		var occurredAt string
		if err := rows.Scan(&occurredAt, &entry.AccessTokenID, &entry.Action, &entry.Tenant, &entry.KeyID, &entry.Outcome); err != nil {
			return nil, fmt.Errorf("read access log: %w", err)
		}
		if entry.OccurredAt, err = ParseTimestamp(occurredAt); err != nil {
			return nil, fmt.Errorf("read access log: %w", err)
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read access log: %w", err)
	}
	return entries, nil
}
