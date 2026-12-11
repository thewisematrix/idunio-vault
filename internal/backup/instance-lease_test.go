package backup

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thewisematrix/idunio-vault/internal/objectstore"
)

type manualClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *manualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *manualClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newLease(objects objectstore.ObjectStore, clock *manualClock) *InstanceLease {
	return NewInstanceLease(objects, "prefix", LeaseOptions{TTL: time.Minute, RenewInterval: 10 * time.Millisecond, RetryInterval: 10 * time.Millisecond, Now: clock.Now})
}

func TestSecondInstanceCannotAcquireAHeldLease(t *testing.T) {
	ctx := context.Background()
	objects := objectstore.NewMemoryObjectStore()
	clock := &manualClock{now: time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)}
	first := newLease(objects, clock)
	second := newLease(objects, clock)
	if err := first.TryAcquire(ctx); err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	var held *LeaseHeldError
	if err := second.TryAcquire(ctx); !errors.As(err, &held) || held.InstanceID != first.InstanceID() {
		t.Fatalf("second acquire got %v, want LeaseHeldError naming the first instance", err)
	}
	if !first.Held() || second.Held() {
		t.Fatal("held state wrong")
	}
}

func TestExpiredLeaseIsTakenOverAndOldHolderNoticesIt(t *testing.T) {
	ctx := context.Background()
	objects := objectstore.NewMemoryObjectStore()
	clock := &manualClock{now: time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)}
	first := newLease(objects, clock)
	second := newLease(objects, clock)
	_ = first.TryAcquire(ctx)
	clock.Advance(2 * time.Minute)
	if first.Held() {
		t.Fatal("lease still held after its TTL")
	}
	if err := second.TryAcquire(ctx); err != nil {
		t.Fatalf("takeover of an expired lease: %v", err)
	}
	if err := first.Renew(ctx); !errors.Is(err, ErrLeaseTakenOver) {
		t.Fatalf("old holder renew got %v, want ErrLeaseTakenOver", err)
	}
}

func TestReleasedLeaseIsFreeImmediately(t *testing.T) {
	ctx := context.Background()
	objects := objectstore.NewMemoryObjectStore()
	clock := &manualClock{now: time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)}
	first := newLease(objects, clock)
	_ = first.TryAcquire(ctx)
	if err := first.Release(ctx); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if err := newLease(objects, clock).TryAcquire(ctx); err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
}

func TestAcquireWaitingStopsWithContext(t *testing.T) {
	objects := objectstore.NewMemoryObjectStore()
	clock := &manualClock{now: time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)}
	_ = newLease(objects, clock).TryAcquire(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	var held *LeaseHeldError
	if err := newLease(objects, clock).AcquireWaiting(ctx, discardLogger()); !errors.As(err, &held) {
		t.Fatalf("got %v, want the LeaseHeldError after the context ended", err)
	}
}

type switchableObjectStore struct {
	objectstore.ObjectStore
	failing atomic.Bool
}

var errSwitchedOff = errors.New("object store switched off for this instance")

func (s *switchableObjectStore) PutIfVersion(ctx context.Context, name string, body []byte, version string) (string, error) {
	if s.failing.Load() {
		return "", errSwitchedOff
	}
	return s.ObjectStore.PutIfVersion(ctx, name, body, version)
}

func TestMaintainReportsExpiryRegainAndTakeover(t *testing.T) {
	shared := objectstore.NewMemoryObjectStore()
	view := &switchableObjectStore{ObjectStore: shared}
	clock := &manualClock{now: time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)}
	lease := newLease(view, clock)
	_ = lease.TryAcquire(context.Background())

	var expired, regained, takenOver, renewErrors atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		lease.Maintain(ctx, LeaseEvents{
			OnExpired:    func() { expired.Add(1) },
			OnRegained:   func() { regained.Add(1) },
			OnTakenOver:  func(error) { takenOver.Add(1) },
			OnRenewError: func(error) { renewErrors.Add(1) },
		})
		close(done)
	}()

	view.failing.Store(true)
	clock.Advance(2 * time.Minute)
	waitFor(t, func() bool { return expired.Load() == 1 })
	view.failing.Store(false)
	waitFor(t, func() bool { return regained.Load() == 1 })

	view.failing.Store(true)
	clock.Advance(2 * time.Minute)
	waitFor(t, func() bool { return expired.Load() == 2 })
	if err := newLease(shared, clock).TryAcquire(context.Background()); err != nil {
		t.Fatalf("other instance could not take the expired lease: %v", err)
	}
	view.failing.Store(false)
	waitFor(t, func() bool { return takenOver.Load() == 1 })
	<-done
	if renewErrors.Load() == 0 {
		t.Fatal("renewal errors were not reported")
	}
}

func discardLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not reached in time")
}
