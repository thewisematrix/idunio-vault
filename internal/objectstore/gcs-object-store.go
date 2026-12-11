package objectstore

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"cloud.google.com/go/storage"
	"google.golang.org/api/googleapi"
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

func (g *GCSObjectStore) write(ctx context.Context, object *storage.ObjectHandle, name string, body []byte) (string, error) {
	writer := object.NewWriter(ctx)
	writer.ContentType = "application/json"
	if _, err := writer.Write(body); err != nil {
		_ = writer.Close()
		return "", g.writeError(name, err)
	}
	if err := writer.Close(); err != nil {
		return "", g.writeError(name, err)
	}
	return strconv.FormatInt(writer.Attrs().Generation, 10), nil
}

func (g *GCSObjectStore) writeError(name string, err error) error {
	if isGCSPreconditionFailed(err) {
		return ErrPreconditionFailed
	}
	return fmt.Errorf("put gcs object %q: %w", name, err)
}

func (g *GCSObjectStore) Put(ctx context.Context, name string, body []byte) error {
	_, err := g.write(ctx, g.bucket.Object(name), name, body)
	return err
}

func (g *GCSObjectStore) PutIfAbsent(ctx context.Context, name string, body []byte) (string, error) {
	return g.write(ctx, g.bucket.Object(name).If(storage.Conditions{DoesNotExist: true}), name, body)
}

func (g *GCSObjectStore) PutIfVersion(ctx context.Context, name string, body []byte, version string) (string, error) {
	generation, err := strconv.ParseInt(version, 10, 64)
	if err != nil || generation <= 0 {
		return "", ErrPreconditionFailed
	}
	return g.write(ctx, g.bucket.Object(name).If(storage.Conditions{GenerationMatch: generation}), name, body)
}

func (g *GCSObjectStore) Get(ctx context.Context, name string) ([]byte, error) {
	body, _, err := g.GetVersioned(ctx, name)
	return body, err
}

func (g *GCSObjectStore) GetVersioned(ctx context.Context, name string) ([]byte, string, error) {
	reader, err := g.bucket.Object(name).NewReader(ctx)
	if errors.Is(err, storage.ErrObjectNotExist) {
		return nil, "", ErrObjectNotFound
	}
	if err != nil {
		return nil, "", fmt.Errorf("get gcs object %q: %w", name, err)
	}
	defer reader.Close()
	body, err := readLimited(reader, name)
	if err != nil {
		return nil, "", err
	}
	return body, strconv.FormatInt(reader.Attrs.Generation, 10), nil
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

func (g *GCSObjectStore) DeleteIfVersion(ctx context.Context, name string, version string) error {
	generation, err := strconv.ParseInt(version, 10, 64)
	if err != nil || generation <= 0 {
		return ErrPreconditionFailed
	}
	err = g.bucket.Object(name).If(storage.Conditions{GenerationMatch: generation}).Delete(ctx)
	switch {
	case err == nil, errors.Is(err, storage.ErrObjectNotExist):
		return nil
	case isGCSPreconditionFailed(err):
		return ErrPreconditionFailed
	default:
		return fmt.Errorf("delete gcs object %q: %w", name, err)
	}
}

func isGCSPreconditionFailed(err error) bool {
	var apiError *googleapi.Error
	return errors.As(err, &apiError) && apiError.Code == http.StatusPreconditionFailed
}
