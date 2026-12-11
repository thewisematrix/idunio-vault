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
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/thewisematrix/idunio-vault/internal/keywrap"
)

const (
	DatabaseFileName = "vault.db"
	timestampLayout  = "2006-01-02T15:04:05.000000000Z"
	busyTimeout      = 30 * time.Second
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

var (
	ErrDataKeyNotFound         = errors.New("data key not found")
	ErrActiveFlagsInconsistent = errors.New("the active data key of some tenants is not their newest generation")
)

type AccessLogKeys interface {
	CurrentMasterKeyID() string
	AccessLogMACKey(masterKeyID string) ([]byte, error)
}

type DataKeyRecord struct {
	KeyID       string
	Tenant      string
	Generation  int64
	WrappedKey  []byte
	MasterKeyID string
	WrapFormat  int
	IsActive    bool
	CreatedAt   time.Time
}

func (r DataKeyRecord) WrapContext() keywrap.WrapContext {
	return keywrap.WrapContext{
		KeyID:      r.KeyID,
		Tenant:     r.Tenant,
		Generation: r.Generation,
		CreatedAt:  FormatTimestamp(r.CreatedAt),
		Format:     r.WrapFormat,
	}
}

type AccessLogEntry struct {
	OccurredAt  time.Time
	ClientKeyID string
	Action      string
	Tenant      string
	KeyID       string
	Outcome     string
	RemoteAddr  string
	RequestID   string
}

type AccessLogRecord struct {
	EntryID        int64
	Entry          AccessLogEntry
	MACMasterKeyID string
	EntryMAC       []byte
}

type Store struct {
	db         *sql.DB
	keys       AccessLogKeys
	writeMutex sync.Mutex
}

func Open(ctx context.Context, databasePath string, keys AccessLogKeys) (*Store, error) {
	db, err := sql.Open("sqlite", dataSourceName(databasePath))
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}
	store := &Store{db: db, keys: keys}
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
	pragmas := []string{
		"busy_timeout(" + strconv.FormatInt(busyTimeout.Milliseconds(), 10) + ")",
		"journal_mode(wal)",
		"synchronous(full)",
		"foreign_keys(1)",
		"wal_autocheckpoint(0)",
	}
	return "file:" + url.PathEscape(databasePath) + "?_pragma=" + strings.Join(pragmas, "&_pragma=") + "&_txlock=immediate"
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
		if err := s.write(ctx, func(tx *sql.Tx) error {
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

func (s *Store) write(ctx context.Context, work func(tx *sql.Tx) error) error {
	s.writeMutex.Lock()
	defer s.writeMutex.Unlock()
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

const dataKeyColumns = `key_id, tenant, generation, wrapped_key, master_key_id, wrap_format, created_at,
	(generation = (SELECT MAX(newest.generation) FROM data_keys AS newest WHERE newest.tenant = data_keys.tenant)) AS is_newest`

const dataKeyInsertColumns = `key_id, tenant, generation, wrapped_key, master_key_id, wrap_format, is_active, created_at`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanDataKey(row rowScanner) (DataKeyRecord, error) {
	var record DataKeyRecord
	var isNewest int
	var createdAt string
	if err := row.Scan(&record.KeyID, &record.Tenant, &record.Generation, &record.WrappedKey, &record.MasterKeyID, &record.WrapFormat, &createdAt, &isNewest); err != nil {
		return DataKeyRecord{}, err
	}
	parsed, err := ParseTimestamp(createdAt)
	if err != nil {
		return DataKeyRecord{}, fmt.Errorf("data key %q has an invalid created_at: %w", record.KeyID, err)
	}
	record.IsActive = isNewest == 1
	record.CreatedAt = parsed
	return record, nil
}

func (s *Store) ActiveDataKey(ctx context.Context, tenant string) (DataKeyRecord, error) {
	record, err := scanDataKey(s.db.QueryRowContext(ctx, `SELECT `+dataKeyColumns+` FROM data_keys WHERE tenant = ? ORDER BY generation DESC LIMIT 1`, tenant))
	if errors.Is(err, sql.ErrNoRows) {
		return DataKeyRecord{}, ErrDataKeyNotFound
	}
	if err != nil {
		return DataKeyRecord{}, fmt.Errorf("read active data key: %w", err)
	}
	return record, nil
}

func (s *Store) MaxGeneration(ctx context.Context, tenant string) (int64, error) {
	var generation int64
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(generation), 0) FROM data_keys WHERE tenant = ?`, tenant).Scan(&generation); err != nil {
		return 0, fmt.Errorf("read newest generation: %w", err)
	}
	return generation, nil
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
	found, err := s.queryDataKeys(ctx, `SELECT `+dataKeyColumns+` FROM data_keys WHERE key_id IN (`+placeholders+`)`, arguments...)
	if err != nil {
		return nil, err
	}
	for _, record := range found {
		records[record.KeyID] = record
	}
	return records, nil
}

func (s *Store) AllDataKeys(ctx context.Context) ([]DataKeyRecord, error) {
	return s.queryDataKeys(ctx, `SELECT `+dataKeyColumns+` FROM data_keys ORDER BY tenant, generation`)
}

func (s *Store) queryDataKeys(ctx context.Context, query string, arguments ...any) ([]DataKeyRecord, error) {
	rows, err := s.db.QueryContext(ctx, query, arguments...)
	if err != nil {
		return nil, fmt.Errorf("read data keys: %w", err)
	}
	defer rows.Close()
	var records []DataKeyRecord
	for rows.Next() {
		record, err := scanDataKey(rows)
		if err != nil {
			return nil, fmt.Errorf("read data keys: %w", err)
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read data keys: %w", err)
	}
	return records, nil
}

func (s *Store) InsertActiveDataKey(ctx context.Context, record DataKeyRecord, accessLogEntry AccessLogEntry) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE data_keys SET is_active = 0 WHERE tenant = ? AND is_active = 1`, record.Tenant); err != nil {
			return fmt.Errorf("deactivate previous data key: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO data_keys (`+dataKeyInsertColumns+`) VALUES (?, ?, ?, ?, ?, ?, 1, ?)`,
			record.KeyID, record.Tenant, record.Generation, record.WrappedKey, record.MasterKeyID, record.WrapFormat, FormatTimestamp(record.CreatedAt)); err != nil {
			return fmt.Errorf("insert data key: %w", err)
		}
		return s.insertAccessLogEntries(ctx, tx, []AccessLogEntry{accessLogEntry})
	})
}

func (s *Store) ReplaceWrappedKey(ctx context.Context, previous DataKeyRecord, rewrapped DataKeyRecord, accessLogEntry AccessLogEntry) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE data_keys SET wrapped_key = ?, master_key_id = ?, wrap_format = ? WHERE key_id = ? AND master_key_id = ? AND wrap_format = ?`,
			rewrapped.WrappedKey, rewrapped.MasterKeyID, rewrapped.WrapFormat, previous.KeyID, previous.MasterKeyID, previous.WrapFormat)
		if err != nil {
			return fmt.Errorf("replace wrapped key: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("replace wrapped key: %w", err)
		}
		if changed != 1 {
			return fmt.Errorf("data key %q is no longer wrapped by master key %q in format %d: %w", previous.KeyID, previous.MasterKeyID, previous.WrapFormat, ErrDataKeyNotFound)
		}
		return s.insertAccessLogEntries(ctx, tx, []AccessLogEntry{accessLogEntry})
	})
}

func (s *Store) ImportDataKeys(ctx context.Context, records []DataKeyRecord) error {
	if len(records) == 0 {
		return nil
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		tenants := map[string]bool{}
		for _, record := range records {
			if _, err := tx.ExecContext(ctx, `INSERT INTO data_keys (`+dataKeyInsertColumns+`) VALUES (?, ?, ?, ?, ?, ?, 0, ?)`,
				record.KeyID, record.Tenant, record.Generation, record.WrappedKey, record.MasterKeyID, record.WrapFormat, FormatTimestamp(record.CreatedAt)); err != nil {
				return fmt.Errorf("import data key %q: %w", record.KeyID, err)
			}
			tenants[record.Tenant] = true
		}
		for tenant := range tenants {
			if err := activateNewestGeneration(ctx, tx, tenant); err != nil {
				return err
			}
		}
		return nil
	})
}

func activateNewestGeneration(ctx context.Context, tx *sql.Tx, tenant string) error {
	var newestKeyID string
	var newestIsActive int
	err := tx.QueryRowContext(ctx, `SELECT key_id, is_active FROM data_keys WHERE tenant = ? ORDER BY generation DESC LIMIT 1`, tenant).Scan(&newestKeyID, &newestIsActive)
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

func (s *Store) VerifyActiveFlags(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT tenant FROM data_keys GROUP BY tenant
		HAVING SUM(is_active) != 1 OR MAX(CASE WHEN is_active = 1 THEN generation END) != MAX(generation) ORDER BY tenant LIMIT 20`)
	if err != nil {
		return fmt.Errorf("check active data keys: %w", err)
	}
	defer rows.Close()
	var tenants []string
	for rows.Next() {
		var tenant string
		if err := rows.Scan(&tenant); err != nil {
			return fmt.Errorf("check active data keys: %w", err)
		}
		tenants = append(tenants, tenant)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("check active data keys: %w", err)
	}
	if len(tenants) > 0 {
		return fmt.Errorf("%w: tenants %s", ErrActiveFlagsInconsistent, strings.Join(tenants, ", "))
	}
	return nil
}

func (s *Store) AppendAccessLog(ctx context.Context, entries []AccessLogEntry) error {
	if len(entries) == 0 {
		return nil
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		return s.insertAccessLogEntries(ctx, tx, entries)
	})
}

func (s *Store) insertAccessLogEntries(ctx context.Context, tx *sql.Tx, entries []AccessLogEntry) error {
	masterKeyID := s.keys.CurrentMasterKeyID()
	macKey, err := s.keys.AccessLogMACKey(masterKeyID)
	if err != nil {
		return fmt.Errorf("access log key: %w", err)
	}
	var previousMAC []byte
	err = tx.QueryRowContext(ctx, `SELECT entry_mac FROM access_log ORDER BY entry_id DESC LIMIT 1`).Scan(&previousMAC)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read the last access log entry: %w", err)
	}
	statement, err := tx.PrepareContext(ctx, `INSERT INTO access_log (occurred_at, client_key_id, action, tenant, key_id, outcome, remote_addr, request_id, mac_master_key_id, entry_mac) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare access log insert: %w", err)
	}
	defer statement.Close()
	for _, entry := range entries {
		mac := accessLogEntryMAC(macKey, previousMAC, entry)
		if _, err := statement.ExecContext(ctx, FormatTimestamp(entry.OccurredAt), entry.ClientKeyID, entry.Action, entry.Tenant, entry.KeyID, entry.Outcome, entry.RemoteAddr, entry.RequestID, masterKeyID, mac); err != nil {
			return fmt.Errorf("insert access log entry: %w", err)
		}
		previousMAC = mac
	}
	return nil
}

func (s *Store) DeleteAccessLogBefore(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	var deleted int64
	err := s.write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM access_log WHERE entry_id IN (SELECT entry_id FROM access_log WHERE occurred_at < ? ORDER BY entry_id LIMIT ?)`, FormatTimestamp(cutoff), batchSize)
		if err != nil {
			return fmt.Errorf("delete expired access log entries: %w", err)
		}
		deleted, err = result.RowsAffected()
		return err
	})
	return deleted, err
}

func (s *Store) AccessLog(ctx context.Context) ([]AccessLogRecord, error) {
	return s.readAccessLog(ctx, `SELECT entry_id, occurred_at, client_key_id, action, tenant, key_id, outcome, remote_addr, request_id, mac_master_key_id, entry_mac FROM access_log ORDER BY entry_id`)
}

func (s *Store) readAccessLog(ctx context.Context, query string, arguments ...any) ([]AccessLogRecord, error) {
	rows, err := s.db.QueryContext(ctx, query, arguments...)
	if err != nil {
		return nil, fmt.Errorf("read access log: %w", err)
	}
	defer rows.Close()
	var records []AccessLogRecord
	for rows.Next() {
		var record AccessLogRecord
		var occurredAt string
		entry := &record.Entry
		if err := rows.Scan(&record.EntryID, &occurredAt, &entry.ClientKeyID, &entry.Action, &entry.Tenant, &entry.KeyID, &entry.Outcome, &entry.RemoteAddr, &entry.RequestID, &record.MACMasterKeyID, &record.EntryMAC); err != nil {
			return nil, fmt.Errorf("read access log: %w", err)
		}
		if entry.OccurredAt, err = ParseTimestamp(occurredAt); err != nil {
			return nil, fmt.Errorf("read access log: %w", err)
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read access log: %w", err)
	}
	return records, nil
}
