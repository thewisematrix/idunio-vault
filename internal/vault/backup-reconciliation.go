package vault

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/thewisematrix/idunio-vault/internal/store"
)

type ReconciliationResult struct {
	MatchedCount              int
	ImportedFromBackupCount   int
	BackupObjectsWrittenCount int
}

func (s *Service) ReconcileDataKeysWithBackup(ctx context.Context) (ReconciliationResult, error) {
	s.creationMutex.Lock()
	defer s.creationMutex.Unlock()
	var result ReconciliationResult
	backupRecords, err := s.backup.List(ctx)
	if err != nil {
		return result, err
	}
	localRecords, err := s.store.AllDataKeys(ctx)
	if err != nil {
		return result, err
	}
	localByID := make(map[string]store.DataKeyRecord, len(localRecords))
	for _, record := range localRecords {
		localByID[record.KeyID] = record
	}

	var problems []error
	var missingLocally []store.DataKeyRecord
	for _, backupRecord := range backupRecords {
		backupMaterial, err := s.keyring.Unwrap(backupRecord.WrappedKey, backupRecord.MasterKeyID, backupRecord.KeyID, backupRecord.Tenant)
		if err != nil {
			problems = append(problems, fmt.Errorf("backup object: %w", err))
			continue
		}
		localRecord, found := localByID[backupRecord.KeyID]
		if !found {
			missingLocally = append(missingLocally, backupRecord)
			continue
		}
		delete(localByID, backupRecord.KeyID)
		if localRecord.Tenant != backupRecord.Tenant || !localRecord.CreatedAt.Equal(backupRecord.CreatedAt) {
			problems = append(problems, fmt.Errorf("data key %q has a different tenant or created_at in the database and in its backup object", backupRecord.KeyID))
			continue
		}
		localMaterial, err := s.keyring.Unwrap(localRecord.WrappedKey, localRecord.MasterKeyID, localRecord.KeyID, localRecord.Tenant)
		if err != nil {
			problems = append(problems, fmt.Errorf("database: %w", err))
			continue
		}
		if subtle.ConstantTimeCompare(localMaterial, backupMaterial) != 1 {
			problems = append(problems, fmt.Errorf("data key %q has different key material in the database and in its backup object", backupRecord.KeyID))
			continue
		}
		result.MatchedCount++
	}
	if len(problems) > 0 {
		return result, fmt.Errorf("%w: %w", ErrBackupDoesNotMatchDatabase, errors.Join(firstProblems(problems, 10)...))
	}

	if err := s.store.ImportDataKeys(ctx, missingLocally); err != nil {
		return result, fmt.Errorf("import data keys from backup objects: %w", err)
	}
	result.ImportedFromBackupCount = len(missingLocally)

	for _, localRecord := range localByID {
		if err := s.backup.Put(ctx, localRecord); err != nil {
			return result, fmt.Errorf("%w: %w", ErrBackupWriteFailed, err)
		}
		s.logger.Warn("data key had no backup object; it was written again", "key_id", localRecord.KeyID, "tenant", localRecord.Tenant)
		result.BackupObjectsWrittenCount++
	}
	return result, nil
}
