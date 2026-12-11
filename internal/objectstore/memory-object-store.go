package objectstore

import (
	"bytes"
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var ErrMemoryObjectStoreUnavailable = errors.New("memory object store is set as unavailable")

type memoryObject struct {
	body    []byte
	version string
}

type MemoryObjectStore struct {
	mu          sync.Mutex
	objects     map[string]memoryObject
	unavailable bool
	delay       time.Duration
	sequence    int64
	putCount    int
}

func NewMemoryObjectStore() *MemoryObjectStore {
	return &MemoryObjectStore{objects: map[string]memoryObject{}}
}

func (m *MemoryObjectStore) SetUnavailable(unavailable bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.unavailable = unavailable
}

func (m *MemoryObjectStore) SetDelay(delay time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.delay = delay
}

func (m *MemoryObjectStore) PutCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.putCount
}

func (m *MemoryObjectStore) wait(ctx context.Context) error {
	m.mu.Lock()
	delay := m.delay
	unavailable := m.unavailable
	m.mu.Unlock()
	if delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	if unavailable {
		return ErrMemoryObjectStoreUnavailable
	}
	return nil
}

func (m *MemoryObjectStore) store(name string, body []byte) string {
	m.sequence++
	m.putCount++
	version := strconv.FormatInt(m.sequence, 10)
	m.objects[name] = memoryObject{body: bytes.Clone(body), version: version}
	return version
}

func (m *MemoryObjectStore) Put(ctx context.Context, name string, body []byte) error {
	if err := m.wait(ctx); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.store(name, body)
	return nil
}

func (m *MemoryObjectStore) Get(ctx context.Context, name string) ([]byte, error) {
	body, _, err := m.GetVersioned(ctx, name)
	return body, err
}

func (m *MemoryObjectStore) GetVersioned(ctx context.Context, name string) ([]byte, string, error) {
	if err := m.wait(ctx); err != nil {
		return nil, "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	object, ok := m.objects[name]
	if !ok {
		return nil, "", ErrObjectNotFound
	}
	return bytes.Clone(object.body), object.version, nil
}

func (m *MemoryObjectStore) PutIfAbsent(ctx context.Context, name string, body []byte) (string, error) {
	if err := m.wait(ctx); err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.objects[name]; exists {
		return "", ErrPreconditionFailed
	}
	return m.store(name, body), nil
}

func (m *MemoryObjectStore) PutIfVersion(ctx context.Context, name string, body []byte, version string) (string, error) {
	if err := m.wait(ctx); err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	object, exists := m.objects[name]
	if !exists || object.version != version {
		return "", ErrPreconditionFailed
	}
	return m.store(name, body), nil
}

func (m *MemoryObjectStore) List(ctx context.Context, prefix string) ([]string, error) {
	if err := m.wait(ctx); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var names []string
	for name := range m.objects {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, nil
}

func (m *MemoryObjectStore) Delete(ctx context.Context, name string) error {
	if err := m.wait(ctx); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.objects, name)
	return nil
}

func (m *MemoryObjectStore) DeleteIfVersion(ctx context.Context, name string, version string) error {
	if err := m.wait(ctx); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	object, exists := m.objects[name]
	if !exists {
		return nil
	}
	if object.version != version {
		return ErrPreconditionFailed
	}
	delete(m.objects, name)
	return nil
}
