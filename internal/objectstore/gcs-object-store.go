package objectstore

import (
	"context"
	"errors"
	"fmt"
	"io"

	"cloud.google.com/go/storage"
	"google.golang.org/api/iterator"
)

type GCSObjectStore struct {
	client *storage.Client
	bucket *storage.BucketHandle
}

func NewGCSObjectStore(ctx context.Context, bucket string) (*GCSObjectStore, error) {
	client, err := storage.NewClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("create Google Cloud Storage client: %w", err)
	}
	return &GCSObjectStore{client: client, bucket: client.Bucket(bucket)}, nil
}

func (g *GCSObjectStore) Close() error {
	return g.client.Close()
}

func (g *GCSObjectStore) Put(ctx context.Context, name string, body []byte) error {
	writer := g.bucket.Object(name).NewWriter(ctx)
	writer.ContentType = "application/json"
	if _, err := writer.Write(body); err != nil {
		_ = writer.Close()
		return fmt.Errorf("put gcs object %q: %w", name, err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("put gcs object %q: %w", name, err)
	}
	return nil
}

func (g *GCSObjectStore) Get(ctx context.Context, name string) ([]byte, error) {
	reader, err := g.bucket.Object(name).NewReader(ctx)
	if errors.Is(err, storage.ErrObjectNotExist) {
		return nil, ErrObjectNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get gcs object %q: %w", name, err)
	}
	defer reader.Close()
	body, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("read gcs object %q: %w", name, err)
	}
	return body, nil
}

func (g *GCSObjectStore) List(ctx context.Context, prefix string) ([]string, error) {
	objects := g.bucket.Objects(ctx, &storage.Query{Prefix: prefix})
	var names []string
	for {
		attributes, err := objects.Next()
		if errors.Is(err, iterator.Done) {
			return names, nil
		}
		if err != nil {
			return nil, fmt.Errorf("list gcs objects under %q: %w", prefix, err)
		}
		names = append(names, attributes.Name)
	}
}

func (g *GCSObjectStore) Delete(ctx context.Context, name string) error {
	err := g.bucket.Object(name).Delete(ctx)
	if err != nil && !errors.Is(err, storage.ErrObjectNotExist) {
		return fmt.Errorf("delete gcs object %q: %w", name, err)
	}
	return nil
}
