package backup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/thewisematrix/idunio-vault/internal/objectstore"
)

const (
	leaseObjectName           = "instance-lease.json"
	DefaultLeaseTTL           = 60 * time.Second
	DefaultLeaseRenewInterval = 15 * time.Second
	DefaultLeaseRetryInterval = 5 * time.Second
)

var ErrLeaseTakenOver = errors.New("another vault instance took over the instance lease of this backup prefix")

type LeaseHeldError struct {
	InstanceID string
	Hostname   string
	ExpiresAt  time.Time
}

func (e *LeaseHeldError) Error() string {
	return fmt.Sprintf("another vault instance (id %s on host %q) holds the instance lease of this backup prefix until %s; only one instance may use a backup prefix",
		e.InstanceID, e.Hostname, e.ExpiresAt.UTC().Format(time.RFC3339))
}

type leaseDocument struct {
	InstanceID string `json:"instance_id"`
	Hostname   string `json:"hostname"`
	AcquiredAt string `json:"acquired_at"`
	RenewedAt  string `json:"renewed_at"`
	ExpiresAt  string `json:"expires_at"`
}

type LeaseOptions struct {
	TTL           time.Duration
	RenewInterval time.Duration
	RetryInterval time.Duration
	Now           func() time.Time
}

type LeaseEvents struct {
	OnExpired    func()
	OnRegained   func()
	OnTakenOver  func(error)
	OnRenewError func(error)
}

type InstanceLease struct {
	objects       objectstore.ObjectStore
	name          string
	instanceID    string
	hostname      string
	ttl           time.Duration
	renewInterval time.Duration
	retryInterval time.Duration
	now           func() time.Time

	mu         sync.Mutex
	version    string
	acquiredAt time.Time
	expiresAt  time.Time
	acquired   bool
}

func NewInstanceLease(objects objectstore.ObjectStore, prefix string, options LeaseOptions) *InstanceLease {
	random := make([]byte, 8)
	_, _ = rand.Read(random)
	hostname, _ := os.Hostname()
	lease := &InstanceLease{
		objects:       objects,
		name:          JoinObjectPath(prefix, leaseObjectName),
		instanceID:    hex.EncodeToString(random),
		hostname:      hostname,
		ttl:           options.TTL,
		renewInterval: options.RenewInterval,
		retryInterval: options.RetryInterval,
		now:           options.Now,
	}
	if lease.ttl <= 0 {
		lease.ttl = DefaultLeaseTTL
	}
	if lease.renewInterval <= 0 {
		lease.renewInterval = DefaultLeaseRenewInterval
	}
	if lease.retryInterval <= 0 {
		lease.retryInterval = DefaultLeaseRetryInterval
	}
	if lease.now == nil {
		lease.now = time.Now
	}
	return lease
}

func (l *InstanceLease) InstanceID() string {
	return l.instanceID
}

func (l *InstanceLease) Held() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.acquired && l.now().Before(l.expiresAt)
}

func (l *InstanceLease) document(now time.Time) ([]byte, time.Time) {
	expiresAt := now.Add(l.ttl)
	acquiredAt := l.acquiredAt
	if acquiredAt.IsZero() {
		acquiredAt = now
	}
	body, _ := json.Marshal(leaseDocument{
		InstanceID: l.instanceID,
		Hostname:   l.hostname,
		AcquiredAt: acquiredAt.UTC().Format(time.RFC3339Nano),
		RenewedAt:  now.UTC().Format(time.RFC3339Nano),
		ExpiresAt:  expiresAt.UTC().Format(time.RFC3339Nano),
	})
	return body, expiresAt
}

func (l *InstanceLease) TryAcquire(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	body, version, err := l.objects.GetVersioned(ctx, l.name)
	switch {
	case errors.Is(err, objectstore.ErrObjectNotFound):
		document, expiresAt := l.document(now)
		newVersion, err := l.objects.PutIfAbsent(ctx, l.name, document)
		if err != nil {
			return l.acquireError(err)
		}
		l.markAcquired(newVersion, now, expiresAt)
		return nil
	case err != nil:
		return fmt.Errorf("read the instance lease: %w", err)
	}
	var current leaseDocument
	if err := json.Unmarshal(body, &current); err != nil {
		return fmt.Errorf("the instance lease object %q is not valid JSON; delete it only after making sure no other vault instance uses this prefix", l.name)
	}
	currentExpiry, err := time.Parse(time.RFC3339Nano, current.ExpiresAt)
	if err != nil {
		return fmt.Errorf("the instance lease object %q has an invalid expires_at", l.name)
	}
	if current.InstanceID != l.instanceID && now.Before(currentExpiry) {
		return &LeaseHeldError{InstanceID: current.InstanceID, Hostname: current.Hostname, ExpiresAt: currentExpiry}
	}
	document, expiresAt := l.document(now)
	newVersion, err := l.objects.PutIfVersion(ctx, l.name, document, version)
	if err != nil {
		return l.acquireError(err)
	}
	l.markAcquired(newVersion, now, expiresAt)
	return nil
}

func (l *InstanceLease) acquireError(err error) error {
	if errors.Is(err, objectstore.ErrPreconditionFailed) {
		return fmt.Errorf("another vault instance wrote the instance lease at the same time: %w", err)
	}
	return fmt.Errorf("write the instance lease: %w", err)
}

func (l *InstanceLease) markAcquired(version string, now, expiresAt time.Time) {
	l.version = version
	if !l.acquired {
		l.acquiredAt = now
	}
	l.expiresAt = expiresAt
	l.acquired = true
}

func (l *InstanceLease) AcquireWaiting(ctx context.Context, logger *slog.Logger) error {
	for {
		err := l.TryAcquire(ctx)
		if err == nil {
			return nil
		}
		logger.Warn("waiting for the instance lease of the backup prefix", "error", err)
		timer := time.NewTimer(l.retryInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("instance lease not acquired: %w", errors.Join(ctx.Err(), err))
		case <-timer.C:
		}
	}
}

func (l *InstanceLease) Renew(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.acquired {
		return ErrLeaseTakenOver
	}
	now := l.now()
	document, expiresAt := l.document(now)
	newVersion, err := l.objects.PutIfVersion(ctx, l.name, document, l.version)
	if errors.Is(err, objectstore.ErrPreconditionFailed) {
		l.acquired = false
		return ErrLeaseTakenOver
	}
	if err != nil {
		return fmt.Errorf("renew the instance lease: %w", err)
	}
	l.version = newVersion
	l.expiresAt = expiresAt
	return nil
}

func (l *InstanceLease) Release(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.acquired {
		return nil
	}
	l.acquired = false
	if err := l.objects.DeleteIfVersion(ctx, l.name, l.version); err != nil && !errors.Is(err, objectstore.ErrPreconditionFailed) {
		return fmt.Errorf("release the instance lease: %w", err)
	}
	return nil
}

func (l *InstanceLease) Maintain(ctx context.Context, events LeaseEvents) {
	ticker := time.NewTicker(l.renewInterval)
	defer ticker.Stop()
	expired := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		err := l.Renew(ctx)
		switch {
		case errors.Is(err, ErrLeaseTakenOver):
			if events.OnTakenOver != nil {
				events.OnTakenOver(err)
			}
			return
		case err != nil:
			if ctx.Err() != nil {
				return
			}
			if events.OnRenewError != nil {
				events.OnRenewError(err)
			}
			if !expired && !l.Held() {
				expired = true
				if events.OnExpired != nil {
					events.OnExpired()
				}
			}
		case expired:
			expired = false
			if events.OnRegained != nil {
				events.OnRegained()
			}
		}
	}
}
