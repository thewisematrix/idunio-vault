package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/thewisematrix/idunio-vault/internal/config"
	"github.com/thewisematrix/idunio-vault/internal/keywrap"
	"github.com/thewisematrix/idunio-vault/internal/store"
	"github.com/thewisematrix/idunio-vault/internal/vault"
)

func RewrapMasterKey(ctx context.Context, options Options) (vault.RewrapResult, error) {
	options.WaitForLease = false
	instance, err := Start(ctx, options)
	if err != nil {
		return vault.RewrapResult{}, fmt.Errorf("rewrap-master-key needs exclusive use of the backup prefix; stop the running vault first: %w", err)
	}
	result, rewrapErr := instance.Service.RewrapAllDataKeysWithCurrentMasterKey(ctx)
	var snapshotErr error
	if rewrapErr == nil && result.RewrappedCount > 0 {
		snapshotErr = instance.ForceDatabaseSnapshot(ctx)
	}
	closeErr := instance.Close(context.WithoutCancel(ctx))
	return result, errors.Join(rewrapErr, snapshotErr, closeErr)
}

func VerifyAccessLog(ctx context.Context, cfg config.Config) (store.AccessLogVerification, error) {
	keyring, err := keywrap.NewKeyring(cfg.MasterKeys)
	if err != nil {
		return store.AccessLogVerification{}, err
	}
	databasePath := DatabasePath(cfg)
	exists, err := fileExists(databasePath)
	if err != nil {
		return store.AccessLogVerification{}, err
	}
	if !exists {
		return store.AccessLogVerification{}, fmt.Errorf("database file %q does not exist", databasePath)
	}
	dataStore, err := store.Open(ctx, databasePath, keyring)
	if err != nil {
		return store.AccessLogVerification{}, err
	}
	defer dataStore.Close()
	return dataStore.VerifyAccessLog(ctx, 0)
}
