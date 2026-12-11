package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"

	"github.com/benbjohnson/litestream"

	"github.com/thewisematrix/idunio-vault/internal/backup"
	"github.com/thewisematrix/idunio-vault/internal/config"
	"github.com/thewisematrix/idunio-vault/internal/httpapi"
	"github.com/thewisematrix/idunio-vault/internal/keywrap"
	"github.com/thewisematrix/idunio-vault/internal/objectstore"
	"github.com/thewisematrix/idunio-vault/internal/store"
	"github.com/thewisematrix/idunio-vault/internal/vault"
)

type Dependencies struct {
	Objects               objectstore.ObjectStore
	ObjectPrefix          string
	DatabaseReplicaClient litestream.ReplicaClient
}

func DependenciesFromTargets(targets backup.Targets) Dependencies {
	return Dependencies{Objects: targets.Objects, ObjectPrefix: targets.ObjectPrefix, DatabaseReplicaClient: targets.DatabaseReplicaClient}
}

type Instance struct {
	Handler     http.Handler
	Service     *vault.Service
	Store       *store.Store
	replication *backup.DatabaseReplication
}

func DatabasePath(cfg config.Config) string {
	return filepath.Join(cfg.DataDir, store.DatabaseFileName)
}

func Start(ctx context.Context, cfg config.Config, dependencies Dependencies, logger *slog.Logger) (*Instance, error) {
	keyring, err := keywrap.NewKeyring(cfg.MasterKeys)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data directory %q: %w", cfg.DataDir, err)
	}
	databasePath := DatabasePath(cfg)
	databaseExisted, err := fileExists(databasePath)
	if err != nil {
		return nil, err
	}
	if !databaseExisted {
		logger.Info("database file not found; restoring from the backup bucket", "database_path", databasePath)
		restored, err := backup.RestoreDatabase(ctx, dependencies.DatabaseReplicaClient, databasePath)
		if err != nil {
			return nil, err
		}
		logger.Info("database restore finished", "restored_from_replica", restored)
	}

	dataStore, err := store.Open(ctx, databasePath)
	if err != nil {
		return nil, err
	}
	service := vault.NewService(dataStore, keyring, backup.NewDataKeyObjects(dependencies.Objects, dependencies.ObjectPrefix), logger)
	if !databaseExisted {
		result, err := service.ReconcileDataKeysWithBackup(ctx)
		if err != nil {
			_ = dataStore.Close()
			return nil, fmt.Errorf("reconcile restored database with data key backup objects: %w", err)
		}
		logger.Info("restored database reconciled with data key backup objects",
			"matched_count", result.MatchedCount,
			"imported_from_backup_count", result.ImportedFromBackupCount,
			"backup_objects_written_count", result.BackupObjectsWrittenCount)
	}
	if err := service.VerifyAllDataKeysUnwrap(ctx); err != nil {
		_ = dataStore.Close()
		return nil, err
	}

	replication, err := backup.StartDatabaseReplication(ctx, dependencies.DatabaseReplicaClient, databasePath)
	if err != nil {
		_ = dataStore.Close()
		return nil, err
	}
	readiness := func(ctx context.Context) error {
		if err := dataStore.Ping(ctx); err != nil {
			return errors.New("database is not reachable")
		}
		return nil
	}
	return &Instance{
		Handler:     httpapi.NewHandler(service, cfg.AccessTokens, readiness, logger),
		Service:     service,
		Store:       dataStore,
		replication: replication,
	}, nil
}

func (i *Instance) SyncDatabaseReplica(ctx context.Context) error {
	return i.replication.SyncNow(ctx)
}

func (i *Instance) Close(ctx context.Context) error {
	storeErr := i.Store.Close()
	replicationErr := i.replication.Close(ctx)
	return errors.Join(storeErr, replicationErr)
}

func RewrapMasterKey(ctx context.Context, cfg config.Config, dependencies Dependencies, logger *slog.Logger) (vault.RewrapResult, error) {
	keyring, err := keywrap.NewKeyring(cfg.MasterKeys)
	if err != nil {
		return vault.RewrapResult{}, err
	}
	databasePath := DatabasePath(cfg)
	databaseExists, err := fileExists(databasePath)
	if err != nil {
		return vault.RewrapResult{}, err
	}
	if !databaseExists {
		return vault.RewrapResult{}, fmt.Errorf("database file %q does not exist; run \"idunio-vault serve\" once so it restores from the backup bucket, then run rewrap-master-key again", databasePath)
	}
	dataStore, err := store.Open(ctx, databasePath)
	if err != nil {
		return vault.RewrapResult{}, err
	}
	defer dataStore.Close()
	service := vault.NewService(dataStore, keyring, backup.NewDataKeyObjects(dependencies.Objects, dependencies.ObjectPrefix), logger)
	return service.RewrapAllDataKeysWithCurrentMasterKey(ctx)
}

func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("check database file %q: %w", path, err)
}
