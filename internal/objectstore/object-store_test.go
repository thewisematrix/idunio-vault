package objectstore

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestMemoryObjectStoreConditionalWrites(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryObjectStore()
	version, err := store.PutIfAbsent(ctx, "lease.json", []byte("first"))
	if err != nil {
		t.Fatalf("PutIfAbsent: %v", err)
	}
	if _, err := store.PutIfAbsent(ctx, "lease.json", []byte("second")); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("second PutIfAbsent got %v, want ErrPreconditionFailed", err)
	}
	if _, err := store.PutIfVersion(ctx, "lease.json", []byte("stale"), "not-the-version"); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("stale PutIfVersion got %v, want ErrPreconditionFailed", err)
	}
	newVersion, err := store.PutIfVersion(ctx, "lease.json", []byte("renewed"), version)
	if err != nil || newVersion == version {
		t.Fatalf("PutIfVersion: %q, %v", newVersion, err)
	}
	body, currentVersion, _ := store.GetVersioned(ctx, "lease.json")
	if string(body) != "renewed" || currentVersion != newVersion {
		t.Fatalf("GetVersioned returned %q %q", body, currentVersion)
	}
	if err := store.DeleteIfVersion(ctx, "lease.json", version); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("stale DeleteIfVersion got %v, want ErrPreconditionFailed", err)
	}
	if err := store.DeleteIfVersion(ctx, "lease.json", newVersion); err != nil {
		t.Fatalf("DeleteIfVersion: %v", err)
	}
	if _, err := store.Get(ctx, "lease.json"); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("deleted object still readable: %v", err)
	}
}

func TestRequestTimeoutBoundsEveryCall(t *testing.T) {
	memory := NewMemoryObjectStore()
	memory.SetDelay(time.Second)
	bounded := WithRequestTimeout(memory, 20*time.Millisecond)
	ctx := context.Background()
	started := time.Now()
	calls := map[string]func() error{
		"put":               func() error { return bounded.Put(ctx, "a", nil) },
		"get":               func() error { _, err := bounded.Get(ctx, "a"); return err },
		"list":              func() error { _, err := bounded.List(ctx, ""); return err },
		"delete":            func() error { return bounded.Delete(ctx, "a") },
		"get versioned":     func() error { _, _, err := bounded.GetVersioned(ctx, "a"); return err },
		"put if absent":     func() error { _, err := bounded.PutIfAbsent(ctx, "a", nil); return err },
		"put if version":    func() error { _, err := bounded.PutIfVersion(ctx, "a", nil, "1"); return err },
		"delete if version": func() error { return bounded.DeleteIfVersion(ctx, "a", "1") },
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%s got %v, want context.DeadlineExceeded", name, err)
		}
	}
	if time.Since(started) > 500*time.Millisecond {
		t.Fatal("timeouts did not bound the calls")
	}
}

func TestReadLimitedRejectsOversizedObjects(t *testing.T) {
	if _, err := readLimited(bytes.NewReader(make([]byte, MaxObjectSize+1)), "big"); !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("got %v, want ErrObjectTooLarge", err)
	}
	body, err := readLimited(strings.NewReader("small"), "small")
	if err != nil || string(body) != "small" {
		t.Fatalf("small object: %q, %v", body, err)
	}
}
