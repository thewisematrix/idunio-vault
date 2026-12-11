package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thewisematrix/idunio-vault/internal/keywrap"
)

func testKeyring(t *testing.T, ids ...string) *keywrap.Keyring {
	t.Helper()
	var masterKeys []keywrap.MasterKey
	for index, id := range ids {
		masterKeys = append(masterKeys, keywrap.MasterKey{ID: id, Material: bytes.Repeat([]byte{byte(index + 1)}, keywrap.MasterKeySize)})
	}
	keyring, err := keywrap.NewKeyring(masterKeys)
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	return keyring
}

func openTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	databasePath := filepath.Join(t.TempDir(), "data?dir#1", DatabaseFileName)
	if err := os.MkdirAll(filepath.Dir(databasePath), 0o700); err != nil {
		t.Fatalf("create data dir: %v", err)
	}
	store, err := Open(context.Background(), databasePath, testKeyring(t, "current"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, databasePath
}

func record(keyID, tenant string, generation int64) DataKeyRecord {
	return DataKeyRecord{
		KeyID:       keyID,
		Tenant:      tenant,
		Generation:  generation,
		WrappedKey:  []byte("wrapped-" + keyID),
		MasterKeyID: "current",
		WrapFormat:  keywrap.WrapFormatCurrent,
		CreatedAt:   time.Date(2026, 12, 11, 10, 0, int(generation), 0, time.UTC),
	}
}

func entry(keyID, tenant string) AccessLogEntry {
	return AccessLogEntry{OccurredAt: time.Now(), ClientKeyID: "app", Action: "create_data_key", Tenant: tenant, KeyID: keyID, Outcome: "created", RemoteAddr: "192.0.2.10", RequestID: "request-" + keyID}
}

func TestOpenIsIdempotentAndHandlesSpecialCharactersInThePath(t *testing.T) {
	store, databasePath := openTestStore(t)
	_ = store.Close()
	if _, err := os.Stat(databasePath); err != nil {
		t.Fatalf("database file not created at the escaped path: %v", err)
	}
	reopened, err := Open(context.Background(), databasePath, testKeyring(t, "current"))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	_ = reopened.Close()
}

func TestMigrationFromFirstSchemaAssignsGenerationsByCreationOrder(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), DatabaseFileName)
	legacy, err := sql.Open("sqlite", dataSourceName(databasePath))
	if err != nil {
		t.Fatalf("open legacy database: %v", err)
	}
	firstMigration, _ := migrationFiles.ReadFile("migrations/0001-create-data-keys-and-access-log.sql")
	statements := []string{
		`CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL) STRICT`,
		string(firstMigration),
		`INSERT INTO schema_migrations VALUES ('0001-create-data-keys-and-access-log', '2026-12-11T00:00:00.000000000Z')`,
		`INSERT INTO data_keys VALUES ('dk_b', 'acme', x'01', 'current', 1, '2026-12-11T10:00:02.000000000Z')`,
		`INSERT INTO data_keys VALUES ('dk_a', 'acme', x'02', 'current', 0, '2026-12-11T10:00:01.000000000Z')`,
		`INSERT INTO data_keys VALUES ('dk_c', 'globex', x'03', 'current', 1, '2026-12-11T10:00:00.000000000Z')`,
		`INSERT INTO access_log (occurred_at, access_token_id, action, tenant, key_id, outcome) VALUES ('2026-12-11T10:00:00.000000000Z', 'app', 'get_data_key', 'acme', 'dk_a', 'returned')`,
	}
	for _, statement := range statements {
		if _, err := legacy.Exec(statement); err != nil {
			t.Fatalf("prepare legacy database: %v", err)
		}
	}
	_ = legacy.Close()

	store, err := Open(context.Background(), databasePath, testKeyring(t, "current"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()
	ctx := context.Background()
	for keyID, expected := range map[string]int64{"dk_a": 1, "dk_b": 2, "dk_c": 1} {
		migrated, err := store.DataKey(ctx, keyID)
		if err != nil || migrated.Generation != expected || migrated.WrapFormat != keywrap.WrapFormatLegacy {
			t.Fatalf("%s migrated to %+v, %v; want generation %d in the legacy format", keyID, migrated, err, expected)
		}
	}
	if active, _ := store.ActiveDataKey(ctx, "acme"); active.KeyID != "dk_b" {
		t.Fatalf("active key after migration = %q", active.KeyID)
	}
	if err := store.VerifyActiveFlags(ctx); err != nil {
		t.Fatalf("VerifyActiveFlags: %v", err)
	}
	if err := store.AppendAccessLog(ctx, []AccessLogEntry{entry("dk_a", "acme")}); err != nil {
		t.Fatalf("append after migration: %v", err)
	}
	verification, err := store.VerifyAccessLog(ctx, 0)
	if err != nil || !verification.Intact() || verification.UnsignedEntryCount != 1 || verification.CheckedEntryCount != 1 {
		t.Fatalf("verification after migration: %+v, %v", verification, err)
	}
}

func TestInsertActiveDataKeyDeactivatesPrevious(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	if err := store.InsertActiveDataKey(ctx, record("dk_first", "acme", 1), entry("dk_first", "acme")); err != nil {
		t.Fatalf("insert first: %v", err)
	}
	if err := store.InsertActiveDataKey(ctx, record("dk_second", "acme", 2), entry("dk_second", "acme")); err != nil {
		t.Fatalf("insert second: %v", err)
	}
	active, err := store.ActiveDataKey(ctx, "acme")
	if err != nil || active.KeyID != "dk_second" || !active.IsActive {
		t.Fatalf("active key = %+v, %v", active, err)
	}
	previous, err := store.DataKey(ctx, "dk_first")
	if err != nil || previous.IsActive {
		t.Fatalf("previous key = %+v, %v", previous, err)
	}
	if !previous.CreatedAt.Equal(record("dk_first", "acme", 1).CreatedAt) {
		t.Fatal("created_at did not round trip")
	}
	if generation, _ := store.MaxGeneration(ctx, "acme"); generation != 2 {
		t.Fatalf("MaxGeneration = %d, want 2", generation)
	}
	if generation, _ := store.MaxGeneration(ctx, "nobody"); generation != 0 {
		t.Fatalf("MaxGeneration of unknown tenant = %d, want 0", generation)
	}
	if err := store.VerifyActiveFlags(ctx); err != nil {
		t.Fatalf("VerifyActiveFlags: %v", err)
	}
}

func TestInsertActiveDataKeyRejectsRepeatedGeneration(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	_ = store.InsertActiveDataKey(ctx, record("dk_first", "acme", 1), entry("dk_first", "acme"))
	if err := store.InsertActiveDataKey(ctx, record("dk_twin", "acme", 1), entry("dk_twin", "acme")); err == nil {
		t.Fatal("accepted two keys with the same generation for a tenant")
	}
	if active, _ := store.ActiveDataKey(ctx, "acme"); active.KeyID != "dk_first" {
		t.Fatalf("failed insert changed the active key to %q", active.KeyID)
	}
	log, _ := store.AccessLog(ctx)
	if len(log) != 1 {
		t.Fatalf("failed insert left %d access log entries, want 1", len(log))
	}
}

func TestImportDataKeysActivatesNewestGeneration(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	_ = store.InsertActiveDataKey(ctx, record("dk_old", "acme", 1), entry("dk_old", "acme"))
	newer := record("dk_newer", "acme", 2)
	newer.CreatedAt = record("dk_old", "acme", 1).CreatedAt.Add(-time.Hour)
	err := store.ImportDataKeys(ctx, []DataKeyRecord{newer, record("dk_only", "globex", 1)})
	if err != nil {
		t.Fatalf("ImportDataKeys: %v", err)
	}
	if active, _ := store.ActiveDataKey(ctx, "acme"); active.KeyID != "dk_newer" {
		t.Fatalf("acme active key = %q, want the highest generation regardless of the clock", active.KeyID)
	}
	if active, _ := store.ActiveDataKey(ctx, "globex"); active.KeyID != "dk_only" {
		t.Fatalf("globex active key = %q, want dk_only", active.KeyID)
	}
	if err := store.VerifyActiveFlags(ctx); err != nil {
		t.Fatalf("VerifyActiveFlags: %v", err)
	}
}

func TestVerifyActiveFlagsDetectsTampering(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	_ = store.InsertActiveDataKey(ctx, record("dk_old", "acme", 1), entry("dk_old", "acme"))
	_ = store.InsertActiveDataKey(ctx, record("dk_new", "acme", 2), entry("dk_new", "acme"))
	if _, err := store.db.Exec(`UPDATE data_keys SET is_active = 0`); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if _, err := store.db.Exec(`UPDATE data_keys SET is_active = 1 WHERE key_id = 'dk_old'`); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if err := store.VerifyActiveFlags(ctx); !errors.Is(err, ErrActiveFlagsInconsistent) {
		t.Fatalf("got %v, want ErrActiveFlagsInconsistent", err)
	}
	if active, _ := store.ActiveDataKey(ctx, "acme"); active.KeyID != "dk_new" {
		t.Fatalf("tampered flag changed the active key to %q", active.KeyID)
	}
}

func TestReplaceWrappedKeyChecksPreviousWrapping(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	original := record("dk_one", "acme", 1)
	_ = store.InsertActiveDataKey(ctx, original, entry("dk_one", "acme"))
	rewrapped := original
	rewrapped.WrappedKey = []byte("rewrapped")
	rewrapped.MasterKeyID = "next"
	stale := original
	stale.MasterKeyID = "not-the-master"
	if err := store.ReplaceWrappedKey(ctx, stale, rewrapped, entry("dk_one", "acme")); !errors.Is(err, ErrDataKeyNotFound) {
		t.Fatalf("got %v, want ErrDataKeyNotFound", err)
	}
	if err := store.ReplaceWrappedKey(ctx, original, rewrapped, entry("dk_one", "acme")); err != nil {
		t.Fatalf("ReplaceWrappedKey: %v", err)
	}
	updated, _ := store.DataKey(ctx, "dk_one")
	if updated.MasterKeyID != "next" || string(updated.WrappedKey) != "rewrapped" {
		t.Fatalf("record not updated: %+v", updated)
	}
}

func TestDataKeysByID(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	_ = store.InsertActiveDataKey(ctx, record("dk_one", "acme", 1), entry("dk_one", "acme"))
	_ = store.InsertActiveDataKey(ctx, record("dk_two", "globex", 1), entry("dk_two", "globex"))
	records, err := store.DataKeysByID(ctx, []string{"dk_one", "dk_two", "dk_missing"})
	if err != nil {
		t.Fatalf("DataKeysByID: %v", err)
	}
	if len(records) != 2 || records["dk_one"].Tenant != "acme" || records["dk_two"].Tenant != "globex" {
		t.Fatalf("unexpected records: %+v", records)
	}
}

func TestAccessLogChainDetectsTampering(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	for _, keyID := range []string{"dk_1", "dk_2", "dk_3", "dk_4"} {
		if err := store.AppendAccessLog(ctx, []AccessLogEntry{entry(keyID, "acme")}); err != nil {
			t.Fatalf("AppendAccessLog: %v", err)
		}
	}
	records, _ := store.AccessLog(ctx)
	if records[0].Entry.RemoteAddr != "192.0.2.10" || records[0].Entry.RequestID != "request-dk_1" || records[0].MACMasterKeyID != "current" || len(records[0].EntryMAC) == 0 {
		t.Fatalf("access log entry missing fields: %+v", records[0])
	}
	verification, err := store.VerifyAccessLog(ctx, 0)
	if err != nil || !verification.Intact() || verification.CheckedEntryCount != 4 {
		t.Fatalf("intact log failed verification: %+v, %v", verification, err)
	}

	if _, err := store.db.Exec(`UPDATE access_log SET tenant = 'globex' WHERE entry_id = ?`, records[1].EntryID); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	verification, _ = store.VerifyAccessLog(ctx, 0)
	if verification.Intact() || verification.MismatchedEntryIDs[0] != records[1].EntryID {
		t.Fatalf("edited entry not detected: %+v", verification)
	}
	if _, err := store.db.Exec(`UPDATE access_log SET tenant = 'acme' WHERE entry_id = ?`, records[1].EntryID); err != nil {
		t.Fatalf("restore: %v", err)
	}

	if _, err := store.db.Exec(`DELETE FROM access_log WHERE entry_id = ?`, records[2].EntryID); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	verification, _ = store.VerifyAccessLog(ctx, 0)
	if verification.Intact() || verification.MismatchedEntryIDs[0] != records[3].EntryID {
		t.Fatalf("deleted entry not detected: %+v", verification)
	}

	partial, err := store.VerifyAccessLog(ctx, 1)
	if err != nil || partial.CheckedEntryCount != 1 || partial.Intact() {
		t.Fatalf("partial verification must check the newest entry against its predecessor: %+v, %v", partial, err)
	}
}

func TestAccessLogVerificationReportsUnknownMasterKey(t *testing.T) {
	store, databasePath := openTestStore(t)
	ctx := context.Background()
	_ = store.AppendAccessLog(ctx, []AccessLogEntry{entry("dk_1", "acme")})
	_ = store.AppendAccessLog(ctx, []AccessLogEntry{entry("dk_2", "acme")})
	_ = store.Close()
	rotated, err := Open(ctx, databasePath, testKeyring(t, "next"))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer rotated.Close()
	verification, err := rotated.VerifyAccessLog(ctx, 0)
	if err != nil || verification.UnverifiableEntryCount != 1 || len(verification.UnverifiableMasterKeyIDs) != 1 || verification.UnverifiableMasterKeyIDs[0] != "current" {
		t.Fatalf("unexpected verification: %+v, %v", verification, err)
	}
}

func TestDeleteAccessLogBeforeRemovesOnlyExpiredEntriesInBatches(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	now := time.Now()
	var entries []AccessLogEntry
	for index := range 5 {
		old := entry("dk_old", "acme")
		old.OccurredAt = now.Add(-time.Duration(48+index) * time.Hour)
		entries = append(entries, old)
	}
	entries = append(entries, entry("dk_new", "acme"))
	_ = store.AppendAccessLog(ctx, entries)

	deleted, err := store.DeleteAccessLogBefore(ctx, now.Add(-24*time.Hour), 3)
	if err != nil || deleted != 3 {
		t.Fatalf("first batch deleted %d, %v; want 3", deleted, err)
	}
	deleted, _ = store.DeleteAccessLogBefore(ctx, now.Add(-24*time.Hour), 3)
	if deleted != 2 {
		t.Fatalf("second batch deleted %d, want 2", deleted)
	}
	remaining, _ := store.AccessLog(ctx)
	if len(remaining) != 1 || remaining[0].Entry.KeyID != "dk_new" {
		t.Fatalf("unexpected remaining entries: %+v", remaining)
	}
	verification, _ := store.VerifyAccessLog(ctx, 0)
	if !verification.Intact() {
		t.Fatalf("retention broke the verification: %+v", verification)
	}
}
