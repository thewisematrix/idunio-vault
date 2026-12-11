package objectstore

import (
	"bytes"
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
)

var ErrMemoryObjectStoreUnavailable = errors.New("memory object store is set as unavailable")

type MemoryObjectStore struct {
	mu          sync.Mutex
	objects     map[string][]byte
	unavailable bool
}

func NewMemoryObjectStore() *MemoryObjectStore {
	return &MemoryObjectStore{objects: map[string][]byte{}}
}

func (m *MemoryObjectStore) SetUnavailable(unavailable bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.unavailable = unavailable
}

func (m *MemoryObjectStore) Put(_ context.Context, name string, body []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unavailable {
		return ErrMemoryObjectStoreUnavailable
	}
	m.objects[name] = bytes.Clone(body)
	return nil
}

func (m *MemoryObjectStore) Get(_ context.Context, name string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unavailable {
		return nil, ErrMemoryObjectStoreUnavailable
	}
	body, ok := m.objects[name]
	if !ok {
		return nil, ErrObjectNotFound
	}
	return bytes.Clone(body), nil
}

func (m *MemoryObjectStore) List(_ context.Context, prefix string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unavailable {
		return nil, ErrMemoryObjectStoreUnavailable
	}
	var names []string
	for name := range m.objects {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, nil
}

func (m *MemoryObjectStore) Delete(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unavailable {
		return ErrMemoryObjectStoreUnavailable
	}
	delete(m.objects, name)
	return nil
}
