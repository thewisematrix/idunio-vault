package ratelimit

import (
	"testing"
	"time"
)

func TestPerKeyLimiterSeparatesKeysAndRefills(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	limiter := NewPerKeyLimiter(1, 2, 10)
	limiter.now = func() time.Time { return now }
	if !limiter.Allow("a") || !limiter.Allow("a") {
		t.Fatal("burst not allowed")
	}
	if limiter.Allow("a") {
		t.Fatal("request over the burst allowed")
	}
	if !limiter.Allow("b") {
		t.Fatal("another key shares the bucket")
	}
	now = now.Add(time.Second)
	if !limiter.Allow("a") {
		t.Fatal("bucket did not refill")
	}
}

func TestPerKeyLimiterCapsCostAtBurst(t *testing.T) {
	limiter := NewPerKeyLimiter(1, 5, 10)
	if !limiter.AllowN("a", 50) {
		t.Fatal("a cost above the burst must still be allowed once the bucket is full")
	}
	if limiter.AllowN("a", 1) {
		t.Fatal("bucket not drained by a capped cost")
	}
}

func TestPerKeyLimiterUsesOverflowWhenFull(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	limiter := NewPerKeyLimiter(1, 1, 2)
	limiter.now = func() time.Time { return now }
	limiter.Allow("a")
	limiter.Allow("b")
	if !limiter.Allow("c") || limiter.Allow("d") {
		t.Fatal("keys over the capacity must share one overflow bucket")
	}
	now = now.Add(time.Hour)
	limiter.Allow("e")
	if len(limiter.entries) != 1 {
		t.Fatalf("idle entries not evicted: %d entries", len(limiter.entries))
	}
}
