package vault

import "sync"

type tenantLock struct {
	mutex   sync.Mutex
	holders int
}

type tenantLocks struct {
	mu    sync.Mutex
	locks map[string]*tenantLock
}

func newTenantLocks() *tenantLocks {
	return &tenantLocks{locks: map[string]*tenantLock{}}
}

func (t *tenantLocks) lock(tenant string) func() {
	t.mu.Lock()
	lock, found := t.locks[tenant]
	if !found {
		lock = &tenantLock{}
		t.locks[tenant] = lock
	}
	lock.holders++
	t.mu.Unlock()

	lock.mutex.Lock()
	return func() {
		lock.mutex.Unlock()
		t.mu.Lock()
		lock.holders--
		if lock.holders == 0 {
			delete(t.locks, tenant)
		}
		t.mu.Unlock()
	}
}
