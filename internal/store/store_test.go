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

func record(keyID, tenant, purpose string, generation int64) TenantKeyRecord {
	return TenantKeyRecord{
		KeyID:       keyID,
		Tenant:      tenant,
		Purpose:     purpose,
		Generation:  generation,
		WrappedKey:  []byte("wrapped-" + keyID),
		MasterKeyID: "current",
		WrapFormat:  keywrap.WrapFormatCurrent,
		CreatedAt:   time.Date(2026, 12, 11, 10, 0, int(generation), 0, time.UTC),
	}
}

func entry(keyID, tenant string) AccessLogEntry {
	return AccessLogEntry{OccurredAt: time.Now(), ClientKeyID: "app", Action: "create_encryption_key", Tenant: tenant, KeyID: keyID, Outcome: "created", RemoteAddr: "192.0.2.10", RequestID: "request-" + keyID}
}

func insert(t *testing.T, store *Store, records ...TenantKeyRecord) {
	t.Helper()
	entries := make([]AccessLogEntry, len(records))
	for index, record := range records {
		entries[index] = entry(record.KeyID, record.Tenant)
	}
	if err := store.InsertTenantKeys(context.Background(), records, entries); err != nil {
		t.Fatalf("InsertTenantKeys: %v", err)
	}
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

func prepareDatabaseWithEarlierSchema(t *testing.T, extraStatements ...string) string {
	t.Helper()
	databasePath := filepath.Join(t.TempDir(), DatabaseFileName)
	earlier, err := sql.Open("sqlite", dataSourceName(databasePath))
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer earlier.Close()
	statements := []string{`CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL) STRICT`}
	for _, version := range []string{"0001-create-data-keys-and-access-log", "0002-add-generations-and-access-log-integrity"} {
		migration, err := migrationFiles.ReadFile("migrations/" + version + ".sql")
		if err != nil {
			t.Fatalf("read migration %s: %v", version, err)
		}
		statements = append(statements, string(migration), `INSERT INTO schema_migrations VALUES ('`+version+`', '2026-12-11T00:00:00.000000000Z')`)
	}
	for _, statement := range append(statements, extraStatements...) {
		if _, err := earlier.Exec(statement); err != nil {
			t.Fatalf("prepare database with the earlier schema: %v", err)
		}
	}
	return databasePath
}

func TestMigrationKeepsTheAccessLogOfADatabaseWithoutDataKeys(t *testing.T) {
	databasePath := prepareDatabaseWithEarlierSchema(t,
		`INSERT INTO access_log (occurred_at, client_key_id, action, tenant, key_id, outcome) VALUES ('2026-12-11T10:00:00.000000000Z', 'app', 'get_data_key', 'acme', 'dk_a', 'not_found')`)
	store, err := Open(context.Background(), databasePath, testKeyring(t, "current"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()
	ctx := context.Background()
	insert(t, store, record("ek_one", "acme", "encryption", 1))
	verification, err := store.VerifyAccessLog(ctx, 0)
	if err != nil || !verification.Intact() || verification.UnsignedEntryCount != 1 || verification.CheckedEntryCount != 1 {
		t.Fatalf("verification after migration: %+v, %v", verification, err)
	}
}

func TestMigrationRefusesDataKeysCreatedBeforeKeyPurposes(t *testing.T) {
	databasePath := prepareDatabaseWithEarlierSchema(t,
		`INSERT INTO data_keys (key_id, tenant, wrapped_key, master_key_id, is_active, created_at, generation, wrap_format) VALUES ('dk_a', 'acme', x'01', 'current', 1, '2026-12-11T10:00:00.000000000Z', 1, 2)`)
	_, err := Open(context.Background(), databasePath, testKeyring(t, "current"))
	if !errors.Is(err, ErrDataKeysWithoutPurpose) {
		t.Fatalf("got %v, want ErrDataKeysWithoutPurpose", err)
	}
	reopened, err := sql.Open("sqlite", dataSourceName(databasePath))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer reopened.Close()
	var count int
	if err := reopened.QueryRow(`SELECT COUNT(*) FROM data_keys`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("the refused migration changed the database: %d, %v", count, err)
	}
}

func TestPurposesHaveIndependentGenerationsAndActiveKeys(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	insert(t, store, record("ik_one", "acme", "index", 1), record("ek_one", "acme", "encryption", 1), record("qk_one", "acme", "quarantine", 1))
	insert(t, store, record("ek_two", "acme", "encryption", 2))

	for purpose, expected := range map[string]string{"index": "ik_one", "encryption": "ek_two", "quarantine": "qk_one"} {
		active, err := store.ActiveTenantKey(ctx, "acme", purpose)
		if err != nil || active.KeyID != expected || !active.IsActive || active.Purpose != purpose {
			t.Fatalf("active %s key = %+v, %v; want %s", purpose, active, err, expected)
		}
	}
	if previous, _ := store.TenantKey(ctx, "ek_one"); previous.IsActive {
		t.Fatal("the previous encryption generation is still active")
	}
	if generation, _ := store.MaxGeneration(ctx, "acme", "encryption"); generation != 2 {
		t.Fatalf("MaxGeneration of encryption = %d, want 2", generation)
	}
	if generation, _ := store.MaxGeneration(ctx, "acme", "index"); generation != 1 {
		t.Fatalf("MaxGeneration of index = %d, want 1", generation)
	}
	if generation, _ := store.MaxGeneration(ctx, "nobody", "index"); generation != 0 {
		t.Fatalf("MaxGeneration of unknown tenant = %d, want 0", generation)
	}
	if _, err := store.ActiveTenantKey(ctx, "globex", "index"); !errors.Is(err, ErrTenantKeyNotFound) {
		t.Fatalf("got %v, want ErrTenantKeyNotFound", err)
	}
	listed, err := store.TenantKeysOfTenant(ctx, "acme")
	if err != nil || len(listed) != 4 {
		t.Fatalf("TenantKeysOfTenant: %d keys, %v", len(listed), err)
	}
	if !listed[0].CreatedAt.Equal(record("ek_one", "acme", "encryption", 1).CreatedAt) {
		t.Fatal("created_at did not round trip")
	}
}

func TestInsertTenantKeysIsAtomicAndRejectsRepeatedGenerations(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	insert(t, store, record("ek_first", "acme", "encryption", 1))
	err := store.InsertTenantKeys(ctx, []TenantKeyRecord{record("ik_first", "acme", "index", 1), record("ek_twin", "acme", "encryption", 1)}, []AccessLogEntry{entry("ik_first", "acme")})
	if err == nil {
		t.Fatal("accepted two encryption keys with the same generation for a tenant")
	}
	if _, err := store.TenantKey(ctx, "ik_first"); !errors.Is(err, ErrTenantKeyNotFound) {
		t.Fatal("a failed insert left part of its keys behind")
	}
	if log, _ := store.AccessLog(ctx); len(log) != 1 {
		t.Fatalf("failed insert left %d access log entries, want 1", len(log))
	}
	if _, err := store.db.Exec(`INSERT INTO tenant_keys (key_id, tenant, purpose, generation, wrapped_key, master_key_id, wrap_format, created_at) VALUES ('xk_one', 'acme', 'signing', 1, x'01', 'current', 3, '2026-12-11T10:00:00.000000000Z')`); err == nil {
		t.Fatal("the schema accepted an unknown purpose")
	}
}

func TestImportTenantKeysMakesTheNewestGenerationActive(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	insert(t, store, record("ek_old", "acme", "encryption", 1))
	newer := record("ek_newer", "acme", "encryption", 2)
	newer.CreatedAt = record("ek_old", "acme", "encryption", 1).CreatedAt.Add(-time.Hour)
	if err := store.ImportTenantKeys(ctx, []TenantKeyRecord{newer, record("ik_only", "globex", "index", 1)}); err != nil {
		t.Fatalf("ImportTenantKeys: %v", err)
	}
	if active, _ := store.ActiveTenantKey(ctx, "acme", "encryption"); active.KeyID != "ek_newer" {
		t.Fatalf("acme active key = %q, want the highest generation regardless of the clock", active.KeyID)
	}
	if active, _ := store.ActiveTenantKey(ctx, "globex", "index"); active.KeyID != "ik_only" {
		t.Fatalf("globex active key = %q, want ik_only", active.KeyID)
	}
}

func TestReplaceWrappedKeyChecksPreviousWrapping(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	original := record("ek_one", "acme", "encryption", 1)
	insert(t, store, original)
	rewrapped := original
	rewrapped.WrappedKey = []byte("rewrapped")
	rewrapped.MasterKeyID = "next"
	stale := original
	stale.MasterKeyID = "not-the-master"
	if err := store.ReplaceWrappedKey(ctx, stale, rewrapped, entry("ek_one", "acme")); !errors.Is(err, ErrTenantKeyNotFound) {
		t.Fatalf("got %v, want ErrTenantKeyNotFound", err)
	}
	if err := store.ReplaceWrappedKey(ctx, original, rewrapped, entry("ek_one", "acme")); err != nil {
		t.Fatalf("ReplaceWrappedKey: %v", err)
	}
	updated, _ := store.TenantKey(ctx, "ek_one")
	if updated.MasterKeyID != "next" || string(updated.WrappedKey) != "rewrapped" {
		t.Fatalf("record not updated: %+v", updated)
	}
}

func TestTenantKeysByID(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	insert(t, store, record("ek_one", "acme", "encryption", 1), record("ik_two", "globex", "index", 1))
	records, err := store.TenantKeysByID(ctx, []string{"ek_one", "ik_two", "ek_missing"})
	if err != nil {
		t.Fatalf("TenantKeysByID: %v", err)
	}
	if len(records) != 2 || records["ek_one"].Tenant != "acme" || records["ik_two"].Purpose != "index" {
		t.Fatalf("unexpected records: %+v", records)
	}
}

func TestAccessLogChainDetectsTampering(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	for _, keyID := range []string{"ek_1", "ek_2", "ek_3", "ek_4"} {
		if err := store.AppendAccessLog(ctx, []AccessLogEntry{entry(keyID, "acme")}); err != nil {
			t.Fatalf("AppendAccessLog: %v", err)
		}
	}
	records, _ := store.AccessLog(ctx)
	if records[0].Entry.RemoteAddr != "192.0.2.10" || records[0].Entry.RequestID != "request-ek_1" || records[0].MACMasterKeyID != "current" || len(records[0].EntryMAC) == 0 {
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

func TestAccessLogChainCoversTheClientScope(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	scoped := entry("ek_scoped", "acme")
	scoped.ClientScope = "provision"
	if err := store.AppendAccessLog(ctx, []AccessLogEntry{entry("ek_unscoped", "acme"), scoped, entry("ek_last", "acme")}); err != nil {
		t.Fatalf("AppendAccessLog: %v", err)
	}
	records, _ := store.AccessLog(ctx)
	if records[0].Entry.ClientScope != "" || records[1].Entry.ClientScope != "provision" {
		t.Fatalf("access log scopes read back wrong: %+v", records)
	}
	verification, err := store.VerifyAccessLog(ctx, 0)
	if err != nil || !verification.Intact() || verification.CheckedEntryCount != 3 {
		t.Fatalf("intact log failed verification: %+v, %v", verification, err)
	}
	for _, tampered := range []string{"write", ""} {
		if _, err := store.db.Exec(`UPDATE access_log SET client_scope = ? WHERE entry_id = ?`, tampered, records[1].EntryID); err != nil {
			t.Fatalf("tamper: %v", err)
		}
		verification, _ = store.VerifyAccessLog(ctx, 0)
		if verification.Intact() || verification.MismatchedEntryIDs[0] != records[1].EntryID {
			t.Fatalf("changing the scope to %q was not detected: %+v", tampered, verification)
		}
	}
}

func TestAccessLogVerificationReportsUnknownMasterKey(t *testing.T) {
	store, databasePath := openTestStore(t)
	ctx := context.Background()
	_ = store.AppendAccessLog(ctx, []AccessLogEntry{entry("ek_1", "acme")})
	_ = store.AppendAccessLog(ctx, []AccessLogEntry{entry("ek_2", "acme")})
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
		old := entry("ek_old", "acme")
		old.OccurredAt = now.Add(-time.Duration(48+index) * time.Hour)
		entries = append(entries, old)
	}
	entries = append(entries, entry("ek_new", "acme"))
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
	if len(remaining) != 1 || remaining[0].Entry.KeyID != "ek_new" {
		t.Fatalf("unexpected remaining entries: %+v", remaining)
	}
	verification, _ := store.VerifyAccessLog(ctx, 0)
	if !verification.Intact() {
		t.Fatalf("retention broke the verification: %+v", verification)
	}
}

func anchorOfHead(t *testing.T, store *Store) AccessLogAnchor {
	t.Helper()
	head, found, err := store.AccessLogHead(context.Background())
	if err != nil || !found {
		t.Fatalf("AccessLogHead: %v, found %t", err, found)
	}
	anchor, err := store.NewAccessLogAnchor(head, time.Now())
	if err != nil {
		t.Fatalf("NewAccessLogAnchor: %v", err)
	}
	return anchor
}

func TestAccessLogAnchorDetectsTheNewestEntriesBeingCutOff(t *testing.T) {
	store, _ := openTestStore(t)
	ctx := context.Background()
	if _, found, err := store.AccessLogHead(ctx); found || err != nil {
		t.Fatalf("an empty access log has a head: %t, %v", found, err)
	}
	for _, keyID := range []string{"ek_1", "ek_2", "ek_3"} {
		_ = store.AppendAccessLog(ctx, []AccessLogEntry{entry(keyID, "acme")})
	}
	anchor := anchorOfHead(t, store)
	check, err := store.CheckAccessLogAgainstAnchor(ctx, anchor)
	if err != nil || check.Status != AnchorStatusHeadPresent || !check.Intact() || !check.SignatureChecked {
		t.Fatalf("intact log against its anchor: %+v, %v", check, err)
	}
	_ = store.AppendAccessLog(ctx, []AccessLogEntry{entry("ek_4", "acme")})
	if check, _ := store.CheckAccessLogAgainstAnchor(ctx, anchor); !check.Intact() || check.NewestEntryID != anchor.HeadEntryID+1 {
		t.Fatalf("entries after the anchor were reported as a problem: %+v", check)
	}

	if _, err := store.db.Exec(`DELETE FROM access_log WHERE entry_id >= ?`, anchor.HeadEntryID); err != nil {
		t.Fatalf("cut the newest entries: %v", err)
	}
	check, _ = store.CheckAccessLogAgainstAnchor(ctx, anchor)
	if check.Intact() || check.Status != AnchorStatusNewestEntriesCut {
		t.Fatalf("cut tail not detected: %+v", check)
	}
	if verification, _ := store.VerifyAccessLog(ctx, 0); !verification.Intact() {
		t.Fatal("the chain alone was expected to look intact after a cut tail; the anchor is what detects it")
	}

	_ = store.AppendAccessLog(ctx, []AccessLogEntry{entry("ek_forged", "acme"), entry("ek_forged", "acme")})
	check, _ = store.CheckAccessLogAgainstAnchor(ctx, anchor)
	if check.Intact() || check.Status != AnchorStatusHeadAltered {
		t.Fatalf("entries rewritten after a cut tail were not detected: %+v", check)
	}
}

func TestAccessLogAnchorSignatureAndRetention(t *testing.T) {
	store, databasePath := openTestStore(t)
	ctx := context.Background()
	old := entry("ek_old", "acme")
	old.OccurredAt = time.Now().Add(-72 * time.Hour)
	_ = store.AppendAccessLog(ctx, []AccessLogEntry{old})
	anchor := anchorOfHead(t, store)

	forged := anchor
	forged.HeadEntryID++
	if check, _ := store.CheckAccessLogAgainstAnchor(ctx, forged); check.Status != AnchorStatusSignatureInvalid || check.Intact() {
		t.Fatalf("an anchor edited without the master key was accepted: %+v", check)
	}

	_ = store.AppendAccessLog(ctx, []AccessLogEntry{entry("ek_new", "acme")})
	if _, err := store.DeleteAccessLogBefore(ctx, time.Now().Add(-24*time.Hour), 100); err != nil {
		t.Fatalf("DeleteAccessLogBefore: %v", err)
	}
	if check, _ := store.CheckAccessLogAgainstAnchor(ctx, anchor); check.Status != AnchorStatusHeadExpired || !check.Intact() {
		t.Fatalf("retention was reported as tampering: %+v", check)
	}

	_ = store.Close()
	rotated, err := Open(ctx, databasePath, testKeyring(t, "next"))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer rotated.Close()
	if check, _ := rotated.CheckAccessLogAgainstAnchor(ctx, anchor); check.SignatureChecked || check.Status != AnchorStatusSignatureUnchecked || !check.Intact() {
		t.Fatalf("anchor of a retired master key: %+v", check)
	}
}
