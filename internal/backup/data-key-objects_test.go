package backup

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/thewisematrix/idunio-vault/internal/objectstore"
	"github.com/thewisematrix/idunio-vault/internal/store"
)

func TestDataKeyObjectsRoundTrip(t *testing.T) {
	ctx := context.Background()
	objects := objectstore.NewMemoryObjectStore()
	dataKeyObjects := NewDataKeyObjects(objects, "/production/")
	original := store.DataKeyRecord{
		KeyID:       "dk_one",
		Tenant:      "acme",
		WrappedKey:  []byte("wrapped-key-bytes"),
		MasterKeyID: "current",
		CreatedAt:   time.Date(2026, 12, 11, 10, 0, 0, 123, time.UTC),
	}
	if err := dataKeyObjects.Put(ctx, original); err != nil {
		t.Fatalf("Put: %v", err)
	}
	names, _ := objects.List(ctx, "")
	if len(names) != 1 || names[0] != "production/data-keys/dk_one.json" {
		t.Fatalf("unexpected object names: %v", names)
	}
	records, err := dataKeyObjects.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("List returned %d records", len(records))
	}
	restored := records[0]
	if restored.KeyID != original.KeyID || restored.Tenant != original.Tenant || restored.MasterKeyID != original.MasterKeyID ||
		!bytes.Equal(restored.WrappedKey, original.WrappedKey) || !restored.CreatedAt.Equal(original.CreatedAt) {
		t.Fatalf("round trip changed the record: %+v", restored)
	}
}

func TestDataKeyObjectsRejectsObjectWhoseNameDoesNotMatchItsKey(t *testing.T) {
	ctx := context.Background()
	objects := objectstore.NewMemoryObjectStore()
	dataKeyObjects := NewDataKeyObjects(objects, "")
	_ = dataKeyObjects.Put(ctx, store.DataKeyRecord{KeyID: "dk_one", Tenant: "acme", WrappedKey: []byte("w"), MasterKeyID: "current", CreatedAt: time.Now()})
	body, _ := objects.Get(ctx, "data-keys/dk_one.json")
	_ = objects.Put(ctx, "data-keys/dk_two.json", body)
	if _, err := dataKeyObjects.List(ctx); err == nil || !strings.Contains(err.Error(), "does not match its name") {
		t.Fatalf("got %v, want a name mismatch error", err)
	}
}

func TestDataKeyObjectsRejectsMalformedObject(t *testing.T) {
	ctx := context.Background()
	objects := objectstore.NewMemoryObjectStore()
	_ = objects.Put(ctx, "data-keys/dk_one.json", []byte(`{"format_version":1,"key_id":"dk_one","secret":"should-not-echo"}`))
	_, err := NewDataKeyObjects(objects, "").List(ctx)
	if err == nil {
		t.Fatal("accepted a malformed object")
	}
	if strings.Contains(err.Error(), "should-not-echo") {
		t.Fatal("error echoes the object body")
	}
}
