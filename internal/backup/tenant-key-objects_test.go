package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thewisematrix/idunio-vault/internal/keywrap"
	"github.com/thewisematrix/idunio-vault/internal/objectstore"
	"github.com/thewisematrix/idunio-vault/internal/store"
)

func sampleRecord(keyID string) store.TenantKeyRecord {
	return store.TenantKeyRecord{
		KeyID:       keyID,
		Tenant:      "acme",
		Purpose:     "index",
		Generation:  3,
		WrappedKey:  []byte("wrapped-key-bytes"),
		MasterKeyID: "current",
		WrapFormat:  keywrap.WrapFormatCurrent,
		CreatedAt:   time.Date(2026, 12, 11, 10, 0, 0, 123, time.UTC),
	}
}

func TestTenantKeyObjectsRoundTrip(t *testing.T) {
	ctx := context.Background()
	objects := objectstore.NewMemoryObjectStore()
	tenantKeyObjects := NewTenantKeyObjects(objects, "/production/")
	original := sampleRecord("ik_one")
	if err := tenantKeyObjects.Put(ctx, original, false); err != nil {
		t.Fatalf("Put: %v", err)
	}
	names, _ := objects.List(ctx, "")
	if len(names) != 1 || names[0] != "production/tenant-keys/ik_one.json" {
		t.Fatalf("unexpected object names: %v", names)
	}
	listed, err := tenantKeyObjects.List(ctx)
	if err != nil || len(listed) != 1 {
		t.Fatalf("List: %v, %d records", err, len(listed))
	}
	if listed[0].Committed {
		t.Fatal("committed flag lost")
	}
	record := listed[0].Record
	if record.KeyID != original.KeyID || record.Tenant != original.Tenant || record.Purpose != "index" || record.Generation != 3 || record.WrapFormat != keywrap.WrapFormatCurrent ||
		record.MasterKeyID != original.MasterKeyID || !bytes.Equal(record.WrappedKey, original.WrappedKey) || !record.CreatedAt.Equal(original.CreatedAt) {
		t.Fatalf("round trip changed the record: %+v", record)
	}
	if err := tenantKeyObjects.Put(ctx, original, true); err != nil {
		t.Fatalf("Put committed: %v", err)
	}
	listed, _ = tenantKeyObjects.List(ctx)
	if !listed[0].Committed {
		t.Fatal("commit marker not written")
	}
	if err := tenantKeyObjects.RefuseDataKeyObjectsWithoutPurpose(ctx); err != nil {
		t.Fatalf("a prefix without data-keys/ objects was refused: %v", err)
	}
}

func TestTenantKeyObjectsRefuseDataKeyObjectsWrittenBeforePurposes(t *testing.T) {
	ctx := context.Background()
	objects := objectstore.NewMemoryObjectStore()
	_ = objects.Put(ctx, "p/data-keys/dk_old.json", []byte(`{"format_version":2,"key_id":"dk_old","secret":"should-not-echo"}`))
	err := NewTenantKeyObjects(objects, "p").RefuseDataKeyObjectsWithoutPurpose(ctx)
	if !errors.Is(err, ErrDataKeyObjectsWithoutPurpose) {
		t.Fatalf("got %v, want ErrDataKeyObjectsWithoutPurpose", err)
	}
	if strings.Contains(err.Error(), "should-not-echo") {
		t.Fatal("error echoes the object body")
	}
}

func TestTenantKeyObjectsListsManyObjectsInParallel(t *testing.T) {
	ctx := context.Background()
	objects := objectstore.NewMemoryObjectStore()
	tenantKeyObjects := NewTenantKeyObjects(objects, "p")
	for index := range 100 {
		_ = tenantKeyObjects.Put(ctx, sampleRecord(fmt.Sprintf("ik_%03d", index)), true)
	}
	objects.SetDelay(20 * time.Millisecond)
	started := time.Now()
	listed, err := tenantKeyObjects.List(ctx)
	if err != nil || len(listed) != 100 {
		t.Fatalf("List: %v, %d records", err, len(listed))
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("listing 100 objects took %s; reads are not parallel", elapsed)
	}
}

func TestTenantKeyObjectsRejectsInvalidObjects(t *testing.T) {
	valid := `"tenant":"acme","purpose":"index","generation":1,"wrap_format":3,"wrapped_key_base64":"d3JhcHBlZA==","master_key_id":"m","created_at":"2026-12-11T10:00:00.000000000Z","committed":true`
	cases := map[string]struct {
		name string
		body string
		want string
	}{
		"name mismatch":       {"tenant-keys/ik_two.json", `{"format_version":3,"key_id":"ik_one",` + valid + `}`, "does not match its name"},
		"unknown field":       {"tenant-keys/ik_one.json", `{"format_version":3,"key_id":"ik_one","secret":"should-not-echo"}`, "is not a valid tenant key backup object"},
		"without purpose":     {"tenant-keys/ik_one.json", `{"format_version":3,"key_id":"ik_one","tenant":"acme","generation":1,"wrap_format":3,"wrapped_key_base64":"d3JhcHBlZA==","master_key_id":"m","created_at":"2026-12-11T10:00:00.000000000Z","committed":true}`, "is missing key_id, tenant, purpose"},
		"without generation":  {"tenant-keys/ik_one.json", `{"format_version":3,"key_id":"ik_one","tenant":"acme","purpose":"index","wrap_format":3,"wrapped_key_base64":"d3JhcHBlZA==","master_key_id":"m","created_at":"2026-12-11T10:00:00.000000000Z","committed":true}`, "is missing generation"},
		"earlier version":     {"tenant-keys/ik_one.json", `{"format_version":2,"key_id":"ik_one",` + valid + `}`, "unsupported format_version 2"},
		"invalid wrapped key": {"tenant-keys/ik_one.json", `{"format_version":3,"key_id":"ik_one","tenant":"acme","purpose":"index","generation":1,"wrap_format":3,"wrapped_key_base64":"***","master_key_id":"m","created_at":"2026-12-11T10:00:00.000000000Z","committed":true}`, "invalid wrapped_key_base64"},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			objects := objectstore.NewMemoryObjectStore()
			_ = objects.Put(ctx, testCase.name, []byte(testCase.body))
			_, err := NewTenantKeyObjects(objects, "").List(ctx)
			if err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("got %v, want an error containing %q", err, testCase.want)
			}
			if strings.Contains(err.Error(), "should-not-echo") || strings.Contains(err.Error(), "d3JhcHBlZA") {
				t.Fatal("error echoes the object body")
			}
		})
	}
}

func TestTenantKeyObjectsListFailsWhenBucketIsUnavailable(t *testing.T) {
	ctx := context.Background()
	objects := objectstore.NewMemoryObjectStore()
	_ = NewTenantKeyObjects(objects, "").Put(ctx, sampleRecord("ik_one"), true)
	objects.SetUnavailable(true)
	if _, err := NewTenantKeyObjects(objects, "").List(ctx); !errors.Is(err, objectstore.ErrMemoryObjectStoreUnavailable) {
		t.Fatalf("got %v, want the bucket error", err)
	}
}
