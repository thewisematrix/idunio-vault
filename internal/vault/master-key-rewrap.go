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

func (s *Service) RewrapAllDataKeysWithCurrentMasterKey(ctx context.Context) (RewrapResult, error) {
	s.maintenance.Lock()
	defer s.maintenance.Unlock()
	result := RewrapResult{CurrentMasterKeyID: s.keyring.CurrentMasterKeyID()}
	records, err := s.store.AllDataKeys(ctx)
	if err != nil {
		return result, err
	}
	for _, record := range records {
		if record.MasterKeyID == result.CurrentMasterKeyID && record.WrapFormat == keywrap.WrapFormatCurrent {
			result.AlreadyCurrentCount++
			continue
		}
		if err := s.rewrapDataKey(ctx, record); err != nil {
			return result, err
		}
		result.RewrappedCount++
	}
	return result, nil
}

func (s *Service) rewrapDataKey(ctx context.Context, record store.DataKeyRecord) error {
	material, err := s.keyring.Unwrap(record.WrappedKey, record.MasterKeyID, record.WrapContext())
	if err != nil {
		return fmt.Errorf("rewrap data key %q: %w", record.KeyID, err)
	}
	defer clear(material)
	rewrapped := record
	rewrapped.WrapFormat = keywrap.WrapFormatCurrent
	rewrapped.WrappedKey, rewrapped.MasterKeyID, err = s.keyring.Wrap(material, rewrapped.WrapContext())
	if err != nil {
		return fmt.Errorf("rewrap data key %q: %w", record.KeyID, err)
	}
	if err := s.backup.Put(ctx, rewrapped, true); err != nil {
		return fmt.Errorf("rewrap data key %q: %w: %w", record.KeyID, ErrBackupWriteFailed, err)
	}
	caller := Caller{ClientKeyID: RewrapCommandClientKeyID}
	if err := s.store.ReplaceWrappedKey(ctx, record, rewrapped, s.accessLogEntry(caller, ActionRewrapDataKey, OutcomeRewrapped, record.Tenant, record.KeyID)); err != nil {
		return fmt.Errorf("rewrap data key %q: %w", record.KeyID, err)
	}
	s.logger.Info("data key rewrapped", "key_id", record.KeyID, "tenant", record.Tenant, "previous_master_key_id", record.MasterKeyID, "previous_wrap_format", record.WrapFormat, "master_key_id", rewrapped.MasterKeyID)
	return nil
}
