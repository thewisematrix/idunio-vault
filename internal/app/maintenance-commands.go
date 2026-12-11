package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/thewisematrix/idunio-vault/internal/backup"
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
	result, rewrapErr := instance.Service.RewrapAllTenantKeysWithCurrentMasterKey(ctx)
	var snapshotErr error
	if rewrapErr == nil && result.RewrappedCount > 0 {
		snapshotErr = instance.ForceDatabaseSnapshot(ctx)
	}
	closeErr := instance.Close(context.WithoutCancel(ctx))
	return result, errors.Join(rewrapErr, snapshotErr, closeErr)
}

type AccessLogReport struct {
	Chain       store.AccessLogVerification
	AnchorFound bool
	Anchor      store.AnchorCheck
}

func (r AccessLogReport) Intact() bool {
	return r.Chain.Intact() && (!r.AnchorFound || r.Anchor.Intact())
}

func VerifyAccessLog(ctx context.Context, cfg config.Config, dependencies Dependencies) (AccessLogReport, error) {
	keyring, err := keywrap.NewKeyring(cfg.MasterKeys)
	if err != nil {
		return AccessLogReport{}, err
	}
	databasePath := DatabasePath(cfg)
	exists, err := fileExists(databasePath)
	if err != nil {
		return AccessLogReport{}, err
	}
	if !exists {
		return AccessLogReport{}, fmt.Errorf("database file %q does not exist", databasePath)
	}
	dataStore, err := store.Open(ctx, databasePath, keyring)
	if err != nil {
		return AccessLogReport{}, err
	}
	defer dataStore.Close()
	var report AccessLogReport
	if report.Chain, err = dataStore.VerifyAccessLog(ctx, 0); err != nil {
		return AccessLogReport{}, err
	}
	anchor, found, err := backup.NewAccessLogAnchors(dependencies.Objects, dependencies.ObjectPrefix).Latest(ctx)
	if err != nil {
		return AccessLogReport{}, fmt.Errorf("read the newest access log anchor from the bucket: %w", err)
	}
	report.AnchorFound = found
	if found {
		if report.Anchor, err = dataStore.CheckAccessLogAgainstAnchor(ctx, anchor); err != nil {
			return AccessLogReport{}, err
		}
	}
	return report, nil
}
