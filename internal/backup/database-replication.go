package backup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/benbjohnson/litestream"
)

type DatabaseReplication struct {
	store        *litestream.Store
	databasePath string
}

func RestoreDatabase(ctx context.Context, replicaClient litestream.ReplicaClient, databasePath string) (restored bool, err error) {
	if err := replicaClient.Init(ctx); err != nil {
		return false, fmt.Errorf("initialize database replica client: %w", err)
	}
	if err := removeStaleDatabaseCompanions(databasePath); err != nil {
		return false, err
	}
	options := litestream.NewRestoreOptions()
	options.OutputPath = databasePath
	options.IntegrityCheck = litestream.IntegrityCheckQuick
	err = litestream.NewReplicaWithClient(nil, replicaClient).Restore(ctx, options)
	if errors.Is(err, litestream.ErrTxNotAvailable) || errors.Is(err, litestream.ErrNoSnapshots) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("restore database from backup: %w", err)
	}
	return true, nil
}

func removeStaleDatabaseCompanions(databasePath string) error {
	directory, file := filepath.Split(databasePath)
	companions := []string{
		databasePath + "-wal",
		databasePath + "-shm",
		litestream.TXIDPath(databasePath),
		filepath.Join(directory, "."+file+litestream.MetaDirSuffix),
	}
	for _, companion := range companions {
		if err := os.RemoveAll(companion); err != nil {
			return fmt.Errorf("remove stale file %q before restoring the database: %w", companion, err)
		}
	}
	return nil
}

func StartDatabaseReplication(ctx context.Context, replicaClient litestream.ReplicaClient, databasePath string) (*DatabaseReplication, error) {
	database := litestream.NewDB(databasePath)
	database.Replica = litestream.NewReplicaWithClient(database, replicaClient)
	replicationStore := litestream.NewStore([]*litestream.DB{database}, litestream.DefaultCompactionLevels)
	if err := replicationStore.Open(ctx); err != nil {
		return nil, fmt.Errorf("start database replication: %w", err)
	}
	return &DatabaseReplication{store: replicationStore, databasePath: databasePath}, nil
}

func (r *DatabaseReplication) SyncNow(ctx context.Context) error {
	if _, err := r.store.SyncDB(ctx, r.databasePath, true); err != nil {
		return fmt.Errorf("sync database replica: %w", err)
	}
	return nil
}

func (r *DatabaseReplication) Close(ctx context.Context) error {
	if err := r.store.Close(ctx); err != nil {
		return fmt.Errorf("stop database replication: %w", err)
	}
	return nil
}
