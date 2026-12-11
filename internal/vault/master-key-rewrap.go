package vault

import (
	"context"
	"fmt"

	"github.com/thewisematrix/idunio-vault/internal/keywrap"
	"github.com/thewisematrix/idunio-vault/internal/store"
)

type RewrapResult struct {
	CurrentMasterKeyID  string
	RewrappedCount      int
	AlreadyCurrentCount int
}

func (s *Service) RewrapAllTenantKeysWithCurrentMasterKey(ctx context.Context) (RewrapResult, error) {
	s.maintenance.Lock()
	defer s.maintenance.Unlock()
	result := RewrapResult{CurrentMasterKeyID: s.keyring.CurrentMasterKeyID()}
	records, err := s.store.AllTenantKeys(ctx)
	if err != nil {
		return result, err
	}
	for _, record := range records {
		if record.MasterKeyID == result.CurrentMasterKeyID && record.WrapFormat == keywrap.WrapFormatCurrent {
			result.AlreadyCurrentCount++
			continue
		}
		if err := s.rewrapTenantKey(ctx, record); err != nil {
			return result, err
		}
		result.RewrappedCount++
	}
	return result, nil
}

func (s *Service) rewrapTenantKey(ctx context.Context, record store.TenantKeyRecord) error {
	material, err := s.keyring.Unwrap(record.WrappedKey, record.MasterKeyID, record.WrapContext())
	if err != nil {
		return fmt.Errorf("rewrap tenant key %q: %w", record.KeyID, err)
	}
	defer clear(material)
	rewrapped := record
	rewrapped.WrapFormat = keywrap.WrapFormatCurrent
	rewrapped.WrappedKey, rewrapped.MasterKeyID, err = s.keyring.Wrap(material, rewrapped.WrapContext())
	if err != nil {
		return fmt.Errorf("rewrap tenant key %q: %w", record.KeyID, err)
	}
	if err := s.backup.Put(ctx, rewrapped, true); err != nil {
		return fmt.Errorf("rewrap tenant key %q: %w: %w", record.KeyID, ErrBackupWriteFailed, err)
	}
	entry := s.accessLogEntry(Caller{ClientKeyID: RewrapCommandClientKeyID}, ActionRewrapTenantKey, OutcomeRewrapped, record.Tenant, record.KeyID)
	entry.ClientScope = RewrapCommandScope
	if err := s.store.ReplaceWrappedKey(ctx, record, rewrapped, entry); err != nil {
		return fmt.Errorf("rewrap tenant key %q: %w", record.KeyID, err)
	}
	s.logger.Info("tenant key rewrapped", "key_id", record.KeyID, "tenant", record.Tenant, "purpose", record.Purpose, "previous_master_key_id", record.MasterKeyID, "master_key_id", rewrapped.MasterKeyID)
	return nil
}
