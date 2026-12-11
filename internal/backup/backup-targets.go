package backup

import (
	"context"
	"fmt"

	"github.com/benbjohnson/litestream"
	litestreamgs "github.com/benbjohnson/litestream/gs"
	litestreams3 "github.com/benbjohnson/litestream/s3"

	"github.com/thewisematrix/idunio-vault/internal/config"
	"github.com/thewisematrix/idunio-vault/internal/objectstore"
)

type Targets struct {
	Objects               objectstore.ObjectStore
	ObjectPrefix          string
	DatabaseReplicaClient litestream.ReplicaClient
}

func NewTargets(ctx context.Context, cfg config.Config) (Targets, error) {
	databasePath := JoinObjectPath(cfg.Backup.Prefix, DatabaseReplicaFolder)
	switch cfg.Backup.Scheme {
	case config.BackupSchemeS3:
		objects, err := objectstore.NewS3ObjectStore(ctx, objectstore.S3Options{
			Bucket:              cfg.Backup.Bucket,
			Region:              cfg.BackupRegion,
			Endpoint:            cfg.BackupEndpoint,
			ExpectedBucketOwner: cfg.BackupExpectedBucketOwner,
		})
		if err != nil {
			return Targets{}, err
		}
		replicaClient := litestreams3.NewReplicaClient()
		replicaClient.Bucket = cfg.Backup.Bucket
		replicaClient.Path = databasePath
		replicaClient.Region = objects.Region()
		replicaClient.Endpoint = cfg.BackupEndpoint
		replicaClient.ForcePathStyle = cfg.BackupEndpoint != ""
		return Targets{
			Objects:               objectstore.WithRequestTimeout(objects, cfg.BackupRequestTimeout),
			ObjectPrefix:          cfg.Backup.Prefix,
			DatabaseReplicaClient: replicaClient,
		}, nil
	case config.BackupSchemeGCS:
		objects, err := objectstore.NewGCSObjectStore(ctx, cfg.Backup.Bucket)
		if err != nil {
			return Targets{}, err
		}
		replicaClient := litestreamgs.NewReplicaClient()
		replicaClient.Bucket = cfg.Backup.Bucket
		replicaClient.Path = databasePath
		return Targets{
			Objects:               objectstore.WithRequestTimeout(objects, cfg.BackupRequestTimeout),
			ObjectPrefix:          cfg.Backup.Prefix,
			DatabaseReplicaClient: replicaClient,
		}, nil
	default:
		return Targets{}, fmt.Errorf("unsupported backup scheme %q", cfg.Backup.Scheme)
	}
}
