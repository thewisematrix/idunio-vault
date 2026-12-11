package objectstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

const MaxObjectSize = 1 << 20

var (
	ErrObjectNotFound     = errors.New("object not found")
	ErrPreconditionFailed = errors.New("object changed or already exists")
	ErrObjectTooLarge     = errors.New("object is larger than the vault reads")
)

type ObjectStore interface {
	Put(ctx context.Context, name string, body []byte) error
	Get(ctx context.Context, name string) ([]byte, error)
	List(ctx context.Context, prefix string) ([]string, error)
	Delete(ctx context.Context, name string) error
	GetVersioned(ctx context.Context, name string) (body []byte, version string, err error)
	PutIfAbsent(ctx context.Context, name string, body []byte) (version string, err error)
	PutIfVersion(ctx context.Context, name string, body []byte, version string) (newVersion string, err error)
	DeleteIfVersion(ctx context.Context, name string, version string) error
}

func readLimited(reader io.Reader, name string) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(reader, MaxObjectSize+1))
	if err != nil {
		return nil, fmt.Errorf("read object %q: %w", name, err)
	}
	if len(body) > MaxObjectSize {
		return nil, fmt.Errorf("object %q: %w (limit %d bytes)", name, ErrObjectTooLarge, MaxObjectSize)
	}
	return body, nil
}

type timeoutObjectStore struct {
	next    ObjectStore
	timeout time.Duration
}

func WithRequestTimeout(next ObjectStore, timeout time.Duration) ObjectStore {
	return &timeoutObjectStore{next: next, timeout: timeout}
}

func (t *timeoutObjectStore) bounded(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, t.timeout)
}

func (t *timeoutObjectStore) Put(ctx context.Context, name string, body []byte) error {
	ctx, cancel := t.bounded(ctx)
	defer cancel()
	return t.next.Put(ctx, name, body)
}

func (t *timeoutObjectStore) Get(ctx context.Context, name string) ([]byte, error) {
	ctx, cancel := t.bounded(ctx)
	defer cancel()
	return t.next.Get(ctx, name)
}

func (t *timeoutObjectStore) List(ctx context.Context, prefix string) ([]string, error) {
	ctx, cancel := t.bounded(ctx)
	defer cancel()
	return t.next.List(ctx, prefix)
}

func (t *timeoutObjectStore) Delete(ctx context.Context, name string) error {
	ctx, cancel := t.bounded(ctx)
	defer cancel()
	return t.next.Delete(ctx, name)
}

func (t *timeoutObjectStore) GetVersioned(ctx context.Context, name string) ([]byte, string, error) {
	ctx, cancel := t.bounded(ctx)
	defer cancel()
	return t.next.GetVersioned(ctx, name)
}

func (t *timeoutObjectStore) PutIfAbsent(ctx context.Context, name string, body []byte) (string, error) {
	ctx, cancel := t.bounded(ctx)
	defer cancel()
	return t.next.PutIfAbsent(ctx, name, body)
}

func (t *timeoutObjectStore) PutIfVersion(ctx context.Context, name string, body []byte, version string) (string, error) {
	ctx, cancel := t.bounded(ctx)
	defer cancel()
	return t.next.PutIfVersion(ctx, name, body, version)
}

func (t *timeoutObjectStore) DeleteIfVersion(ctx context.Context, name string, version string) error {
	ctx, cancel := t.bounded(ctx)
	defer cancel()
	return t.next.DeleteIfVersion(ctx, name, version)
}
