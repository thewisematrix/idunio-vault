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

func sampleRecord(keyID string) store.DataKeyRecord {
	return store.DataKeyRecord{
		KeyID:       keyID,
		Tenant:      "acme",
		Generation:  3,
		WrappedKey:  []byte("wrapped-key-bytes"),
		MasterKeyID: "current",
		WrapFormat:  keywrap.WrapFormatCurrent,
		CreatedAt:   time.Date(2026, 12, 11, 10, 0, 0, 123, time.UTC),
	}
}

func TestDataKeyObjectsRoundTrip(t *testing.T) {
	ctx := context.Background()
	objects := objectstore.NewMemoryObjectStore()
	dataKeyObjects := NewDataKeyObjects(objects, "/production/")
	original := sampleRecord("dk_one")
	if err := dataKeyObjects.Put(ctx, original, false); err != nil {
		t.Fatalf("Put: %v", err)
	}
	names, _ := objects.List(ctx, "")
	if len(names) != 1 || names[0] != "production/data-keys/dk_one.json" {
		t.Fatalf("unexpected object names: %v", names)
	}
	listed, err := dataKeyObjects.List(ctx)
	if err != nil || len(listed) != 1 {
		t.Fatalf("List: %v, %d records", err, len(listed))
	}
	restored := listed[0]
	if restored.Committed || restored.IsLegacy() {
		t.Fatalf("committed flag or format lost: %+v", restored)
	}
	record := restored.Record
	if record.KeyID != original.KeyID || record.Tenant != original.Tenant || record.Generation != 3 || record.WrapFormat != keywrap.WrapFormatCurrent ||
		record.MasterKeyID != original.MasterKeyID || !bytes.Equal(record.WrappedKey, original.WrappedKey) || !record.CreatedAt.Equal(original.CreatedAt) {
		t.Fatalf("round trip changed the record: %+v", record)
	}
	if err := dataKeyObjects.Put(ctx, original, true); err != nil {
		t.Fatalf("Put committed: %v", err)
	}
	listed, _ = dataKeyObjects.List(ctx)
	if !listed[0].Committed {
		t.Fatal("commit marker not written")
	}
}

func TestDataKeyObjectsReadsLegacyObjects(t *testing.T) {
	ctx := context.Background()
	objects := objectstore.NewMemoryObjectStore()
	_ = objects.Put(ctx, "data-keys/dk_old.json", []byte(`{"format_version":1,"key_id":"dk_old","tenant":"acme","wrapped_key_base64":"d3JhcHBlZA==","master_key_id":"current","created_at":"2026-12-11T10:00:00.000000000Z"}`))
	listed, err := NewDataKeyObjects(objects, "").List(ctx)
	if err != nil || len(listed) != 1 {
		t.Fatalf("List: %v", err)
	}
	if !listed[0].IsLegacy() || !listed[0].Committed || listed[0].Record.WrapFormat != keywrap.WrapFormatLegacy || listed[0].Record.Generation != 0 {
		t.Fatalf("legacy object decoded wrong: %+v", listed[0])
	}
}

func TestDataKeyObjectsListsManyObjectsInParallel(t *testing.T) {
	ctx := context.Background()
	objects := objectstore.NewMemoryObjectStore()
	dataKeyObjects := NewDataKeyObjects(objects, "p")
	for index := range 100 {
		_ = dataKeyObjects.Put(ctx, sampleRecord(fmt.Sprintf("dk_%03d", index)), true)
	}
	objects.SetDelay(20 * time.Millisecond)
	started := time.Now()
	listed, err := dataKeyObjects.List(ctx)
	if err != nil || len(listed) != 100 {
		t.Fatalf("List: %v, %d records", err, len(listed))
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("listing 100 objects took %s; reads are not parallel", elapsed)
	}
}

func TestDataKeyObjectsRejectsInvalidObjects(t *testing.T) {
	cases := map[string]struct {
		name string
		body string
		want string
	}{
		"name mismatch":         {"data-keys/dk_two.json", `{"format_version":2,"key_id":"dk_one","tenant":"acme","generation":1,"wrap_format":2,"wrapped_key_base64":"d3JhcHBlZA==","master_key_id":"m","created_at":"2026-12-11T10:00:00.000000000Z","committed":true}`, "does not match its name"},
		"unknown field":         {"data-keys/dk_one.json", `{"format_version":2,"key_id":"dk_one","secret":"should-not-echo"}`, "is not a valid data key backup object"},
		"v2 without generation": {"data-keys/dk_one.json", `{"format_version":2,"key_id":"dk_one","tenant":"acme","wrap_format":2,"wrapped_key_base64":"d3JhcHBlZA==","master_key_id":"m","created_at":"2026-12-11T10:00:00.000000000Z","committed":true}`, "is missing generation"},
		"v1 with later fields":  {"data-keys/dk_one.json", `{"format_version":1,"key_id":"dk_one","tenant":"acme","generation":4,"wrapped_key_base64":"d3JhcHBlZA==","master_key_id":"m","created_at":"2026-12-11T10:00:00.000000000Z"}`, "format_version 1 with fields of a later version"},
		"unsupported version":   {"data-keys/dk_one.json", `{"format_version":9,"key_id":"dk_one","tenant":"acme","wrapped_key_base64":"d3JhcHBlZA==","master_key_id":"m","created_at":"2026-12-11T10:00:00.000000000Z"}`, "unsupported format_version 9"},
		"invalid wrapped key":   {"data-keys/dk_one.json", `{"format_version":1,"key_id":"dk_one","tenant":"acme","wrapped_key_base64":"***","master_key_id":"m","created_at":"2026-12-11T10:00:00.000000000Z"}`, "invalid wrapped_key_base64"},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			objects := objectstore.NewMemoryObjectStore()
			_ = objects.Put(ctx, testCase.name, []byte(testCase.body))
			_, err := NewDataKeyObjects(objects, "").List(ctx)
			if err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("got %v, want an error containing %q", err, testCase.want)
			}
			if strings.Contains(err.Error(), "should-not-echo") || strings.Contains(err.Error(), "d3JhcHBlZA") {
				t.Fatal("error echoes the object body")
			}
		})
	}
}

func TestDataKeyObjectsListFailsWhenBucketIsUnavailable(t *testing.T) {
	ctx := context.Background()
	objects := objectstore.NewMemoryObjectStore()
	_ = NewDataKeyObjects(objects, "").Put(ctx, sampleRecord("dk_one"), true)
	objects.SetUnavailable(true)
	if _, err := NewDataKeyObjects(objects, "").List(ctx); !errors.Is(err, objectstore.ErrMemoryObjectStoreUnavailable) {
		t.Fatalf("got %v, want the bucket error", err)
	}
}
