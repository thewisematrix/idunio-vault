package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func openTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	databasePath := filepath.Join(t.TempDir(), DatabaseFileName)
	store, err := Open(context.Background(), databasePath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, databasePath
}

func record(keyID, tenant string, createdAt time.Time) DataKeyRecord {
	return DataKeyRecord{KeyID: keyID, Tenant: tenant, WrappedKey: []byte("wrapped-" + keyID), MasterKeyID: "current", CreatedAt: createdAt}
}

func entry(keyID, tenant string) AccessLogEntry {
	return AccessLogEntry{OccurredAt: time.Now(), AccessTokenID: "idunio", Action: "create_data_key", Tenant: tenant, KeyID: keyID, Outcome: "created"}
}

func noBackup() error { return nil }

func TestOpenIsIdempotent(t *testing.T) {
	store, databasePath := openTestStore(t)
	_ = store.Close()
	reopened, err := Open(context.Background(), databasePath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	_ = reopened.Close()
}

func TestInsertActiveDataKeyDeactivatesPrevious(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	first := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	if err := store.InsertActiveDataKey(ctx, record("dk_first", "acme", first), entry("dk_first", "acme"), noBackup); err != nil {
		t.Fatalf("insert first: %v", err)
	}
	if err := store.InsertActiveDataKey(ctx, record("dk_second", "acme", first.Add(time.Minute)), entry("dk_second", "acme"), noBackup); err != nil {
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
	if !previous.CreatedAt.Equal(first) {
		t.Fatalf("created_at round trip: got %v want %v", previous.CreatedAt, first)
	}
	log, _ := store.AccessLog(ctx)
	if len(log) != 2 {
		t.Fatalf("access log has %d entries, want 2", len(log))
	}
}

func TestInsertActiveDataKeyRollsBackWhenBackupFails(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	_ = store.InsertActiveDataKey(ctx, record("dk_first", "acme", time.Now()), entry("dk_first", "acme"), noBackup)
	backupFailure := errors.New("bucket unavailable")
	err := store.InsertActiveDataKey(ctx, record("dk_second", "acme", time.Now()), entry("dk_second", "acme"), func() error { return backupFailure })
	if !errors.Is(err, backupFailure) {
		t.Fatalf("got %v, want the backup failure", err)
	}
	active, _ := store.ActiveDataKey(ctx, "acme")
	if active.KeyID != "dk_first" {
		t.Fatalf("active key changed to %q after a failed backup", active.KeyID)
	}
	if _, err := store.DataKey(ctx, "dk_second"); !errors.Is(err, ErrDataKeyNotFound) {
		t.Fatalf("rolled back key still present: %v", err)
	}
	log, _ := store.AccessLog(ctx)
	if len(log) != 1 {
		t.Fatalf("access log has %d entries, want 1", len(log))
	}
}

func TestImportDataKeysActivatesNewestPerTenant(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	base := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	_ = store.InsertActiveDataKey(ctx, record("dk_old", "acme", base), entry("dk_old", "acme"), noBackup)
	err := store.ImportDataKeys(ctx, []DataKeyRecord{
		record("dk_newer", "acme", base.Add(time.Hour)),
		record("dk_only", "globex", base),
	})
	if err != nil {
		t.Fatalf("ImportDataKeys: %v", err)
	}
	if active, _ := store.ActiveDataKey(ctx, "acme"); active.KeyID != "dk_newer" {
		t.Fatalf("acme active key = %q, want dk_newer", active.KeyID)
	}
	if active, _ := store.ActiveDataKey(ctx, "globex"); active.KeyID != "dk_only" {
		t.Fatalf("globex active key = %q, want dk_only", active.KeyID)
	}
}

func TestReplaceWrappedKeyChecksPreviousMasterKey(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	_ = store.InsertActiveDataKey(ctx, record("dk_one", "acme", time.Now()), entry("dk_one", "acme"), noBackup)
	err := store.ReplaceWrappedKey(ctx, "dk_one", "not-the-master", []byte("rewrapped"), "next", entry("dk_one", "acme"), noBackup)
	if !errors.Is(err, ErrDataKeyNotFound) {
		t.Fatalf("got %v, want ErrDataKeyNotFound", err)
	}
	if err := store.ReplaceWrappedKey(ctx, "dk_one", "current", []byte("rewrapped"), "next", entry("dk_one", "acme"), noBackup); err != nil {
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
	_ = store.InsertActiveDataKey(ctx, record("dk_one", "acme", time.Now()), entry("dk_one", "acme"), noBackup)
	_ = store.InsertActiveDataKey(ctx, record("dk_two", "globex", time.Now()), entry("dk_two", "globex"), noBackup)
	records, err := store.DataKeysByID(ctx, []string{"dk_one", "dk_two", "dk_missing"})
	if err != nil {
		t.Fatalf("DataKeysByID: %v", err)
	}
	if len(records) != 2 || records["dk_one"].Tenant != "acme" || records["dk_two"].Tenant != "globex" {
		t.Fatalf("unexpected records: %+v", records)
	}
}
