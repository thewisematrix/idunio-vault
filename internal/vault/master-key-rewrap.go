package vault

import (
	"context"
	"fmt"

	"github.com/thewisematrix/idunio-vault/internal/store"
)

type RewrapResult struct {
	CurrentMasterKeyID  string
	RewrappedCount      int
	AlreadyCurrentCount int
}

func (s *Service) RewrapAllDataKeysWithCurrentMasterKey(ctx context.Context) (RewrapResult, error) {
	s.creationMutex.Lock()
	defer s.creationMutex.Unlock()
	result := RewrapResult{CurrentMasterKeyID: s.keyring.CurrentMasterKeyID()}
	records, err := s.store.AllDataKeys(ctx)
	if err != nil {
		return result, err
	}
	for _, record := range records {
		if record.MasterKeyID == result.CurrentMasterKeyID {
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
	material, err := s.keyring.Unwrap(record.WrappedKey, record.MasterKeyID, record.KeyID, record.Tenant)
	if err != nil {
		return fmt.Errorf("rewrap data key %q: %w", record.KeyID, err)
	}
	wrappedKey, masterKeyID, err := s.keyring.Wrap(material, record.KeyID, record.Tenant)
	if err != nil {
		return fmt.Errorf("rewrap data key %q: %w", record.KeyID, err)
	}
	rewrapped := record
	rewrapped.WrappedKey = wrappedKey
	rewrapped.MasterKeyID = masterKeyID
	accessLogEntry := store.AccessLogEntry{
		OccurredAt:    s.now().UTC(),
		AccessTokenID: RewrapCommandAccessTokenID,
		Action:        ActionRewrapDataKey,
		Tenant:        record.Tenant,
		KeyID:         record.KeyID,
		Outcome:       OutcomeRewrapped,
	}
	err = s.store.ReplaceWrappedKey(ctx, record.KeyID, record.MasterKeyID, wrappedKey, masterKeyID, accessLogEntry, func() error {
		if err := s.backup.Put(ctx, rewrapped); err != nil {
			return fmt.Errorf("%w: %w", ErrBackupWriteFailed, err)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("rewrap data key %q: %w", record.KeyID, err)
	}
	s.logger.Info("data key rewrapped", "key_id", record.KeyID, "tenant", record.Tenant, "previous_master_key_id", record.MasterKeyID, "master_key_id", masterKeyID)
	return nil
}
