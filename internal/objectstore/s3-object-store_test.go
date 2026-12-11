package objectstore

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func isolateAWSConfiguration(t *testing.T) {
	t.Helper()
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv("AWS_CONFIG_FILE", missing)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", missing)
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("AWS_PROFILE", "")
}

func TestS3ObjectStoreHasNoDefaultRegion(t *testing.T) {
	isolateAWSConfiguration(t)
	_, err := NewS3ObjectStore(context.Background(), S3Options{Bucket: "bucket", Endpoint: "https://object-store.example"})
	if !errors.Is(err, ErrS3RegionMissing) {
		t.Fatalf("got %v, want ErrS3RegionMissing", err)
	}
}

func TestS3ObjectStoreUsesConfiguredRegion(t *testing.T) {
	isolateAWSConfiguration(t)
	store, err := NewS3ObjectStore(context.Background(), S3Options{Bucket: "bucket", Region: "eu-central-1", ExpectedBucketOwner: "123456789012"})
	if err != nil || store.Region() != "eu-central-1" || store.expectedBucketOwner == nil || *store.expectedBucketOwner != "123456789012" {
		t.Fatalf("store not configured: %v", err)
	}
	t.Setenv("AWS_REGION", "ap-southeast-2")
	fromEnvironment, err := NewS3ObjectStore(context.Background(), S3Options{Bucket: "bucket"})
	if err != nil || fromEnvironment.Region() != "ap-southeast-2" {
		t.Fatalf("AWS_REGION not used: %v", err)
	}
}
