package ratelimit

import (
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const idleEntryLifetime = 10 * time.Minute

type limiterEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

type PerKeyLimiter struct {
	mu       sync.Mutex
	entries  map[string]*limiterEntry
	limit    rate.Limit
	burst    int
	maxKeys  int
	overflow *rate.Limiter
	now      func() time.Time
}

func NewPerKeyLimiter(perSecond float64, burst, maxKeys int) *PerKeyLimiter {
	return &PerKeyLimiter{
		entries:  map[string]*limiterEntry{},
		limit:    rate.Limit(perSecond),
		burst:    burst,
		maxKeys:  maxKeys,
		overflow: rate.NewLimiter(rate.Limit(perSecond), burst),
		now:      time.Now,
	}
}

func (l *PerKeyLimiter) Burst() int {
	return l.burst
}

func (l *PerKeyLimiter) Allow(key string) bool {
	return l.AllowN(key, 1)
}

func (l *PerKeyLimiter) AllowN(key string, cost int) bool {
	if cost > l.burst {
		cost = l.burst
	}
	if cost < 1 {
		cost = 1
	}
	now := l.now()
	return l.limiterFor(key, now).AllowN(now, cost)
}

func (l *PerKeyLimiter) limiterFor(key string, now time.Time) *rate.Limiter {
	l.mu.Lock()
	defer l.mu.Unlock()
	if entry, found := l.entries[key]; found {
		entry.lastSeen = now
		return entry.limiter
	}
	if len(l.entries) >= l.maxKeys {
		for storedKey, entry := range l.entries {
			if now.Sub(entry.lastSeen) > idleEntryLifetime {
				delete(l.entries, storedKey)
			}
		}
	}
	if len(l.entries) >= l.maxKeys {
		return l.overflow
	}
	entry := &limiterEntry{limiter: rate.NewLimiter(l.limit, l.burst), lastSeen: now}
	l.entries[key] = entry
	return entry.limiter
}
