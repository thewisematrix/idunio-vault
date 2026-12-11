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

func sampleAnchor(anchoredAt time.Time, headEntryID int64) store.AccessLogAnchor {
	return store.AccessLogAnchor{
		HeadEntryID:    headEntryID,
		HeadEntryMAC:   bytes.Repeat([]byte{0x11}, 32),
		HeadOccurredAt: anchoredAt.Add(-time.Minute),
		AnchoredAt:     anchoredAt,
		MACMasterKeyID: "current",
		AnchorMAC:      bytes.Repeat([]byte{0x22}, 32),
	}
}

func TestAccessLogAnchorsReturnTheLatestAnchor(t *testing.T) {
	ctx := context.Background()
	objects := objectstore.NewMemoryObjectStore()
	anchors := NewAccessLogAnchors(objects, "prod")
	if _, found, err := anchors.Latest(ctx); found || err != nil {
		t.Fatalf("empty prefix: found %t, %v", found, err)
	}
	first := time.Date(2026, 12, 11, 10, 0, 0, 5, time.UTC)
	for index, anchoredAt := range []time.Time{first.Add(10 * time.Minute), first, first.Add(5 * time.Minute)} {
		if err := anchors.Put(ctx, sampleAnchor(anchoredAt, int64(index+1))); err != nil {
			t.Fatalf("Put: %v", err)
		}
	}
	names, _ := objects.List(ctx, "prod/access-log-anchors/")
	if len(names) != 3 || !strings.HasPrefix(names[0], "prod/access-log-anchors/20261211T100000.000000005Z") {
		t.Fatalf("unexpected anchor object names: %v", names)
	}
	latest, found, err := anchors.Latest(ctx)
	if err != nil || !found || latest.HeadEntryID != 1 || !latest.AnchoredAt.Equal(first.Add(10*time.Minute)) {
		t.Fatalf("Latest: %+v, %t, %v", latest, found, err)
	}
	if !bytes.Equal(latest.HeadEntryMAC, sampleAnchor(first, 1).HeadEntryMAC) || latest.MACMasterKeyID != "current" {
		t.Fatalf("anchor did not round trip: %+v", latest)
	}
}

func TestAccessLogAnchorsRejectInvalidObjects(t *testing.T) {
	ctx := context.Background()
	for name, body := range map[string]string{
		"unknown field":    `{"format_version":1,"secret":"should-not-echo"}`,
		"missing fields":   `{"format_version":1,"head_entry_id":0}`,
		"other version":    `{"format_version":2,"head_entry_id":1}`,
		"renamed anchored": `{"format_version":1,"head_entry_id":1,"head_entry_mac_hex":"11","head_occurred_at":"2026-12-11T10:00:00.000000000Z","anchored_at":"2026-12-11T09:00:00.000000000Z","mac_master_key_id":"m","anchor_mac_hex":"22"}`,
	} {
		t.Run(name, func(t *testing.T) {
			objects := objectstore.NewMemoryObjectStore()
			_ = objects.Put(ctx, "access-log-anchors/20261211T100000.000000000Z.json", []byte(body))
			_, _, err := NewAccessLogAnchors(objects, "").Latest(ctx)
			if err == nil {
				t.Fatal("an invalid anchor was accepted")
			}
			if strings.Contains(err.Error(), "should-not-echo") {
				t.Fatal("error echoes the object body")
			}
		})
	}
}
