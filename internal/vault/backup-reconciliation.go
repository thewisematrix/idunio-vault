package vault

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/thewisematrix/idunio-vault/internal/backup"
	"github.com/thewisematrix/idunio-vault/internal/store"
)

type ReconciliationResult struct {
	MatchedCount              int
	ImportedFromBackupCount   int
	BackupObjectsWrittenCount int
	UncommittedOrphanKeyIDs   []string
}

type tenantGeneration struct {
	tenant     string
	generation int64
}

func (s *Service) ReconcileDataKeysWithBackup(ctx context.Context) (ReconciliationResult, error) {
	s.maintenance.Lock()
	defer s.maintenance.Unlock()
	var result ReconciliationResult
	backedUpKeys, err := s.backup.List(ctx)
	if err != nil {
		return result, err
	}
	localRecords, err := s.store.AllDataKeys(ctx)
	if err != nil {
		return result, err
	}
	if len(localRecords) > 0 && len(backedUpKeys) == 0 {
		return result, ErrBackupPrefixEmpty
	}
	localByID := make(map[string]store.DataKeyRecord, len(localRecords))
	generationOwners := make(map[tenantGeneration]string, len(localRecords))
	for _, record := range localRecords {
		localByID[record.KeyID] = record
		generationOwners[tenantGeneration{record.Tenant, record.Generation}] = record.KeyID
	}

	var problems []error
	var toImport []store.DataKeyRecord
	var toWrite []store.DataKeyRecord
	for _, backedUp := range backedUpKeys {
		backupRecord := backedUp.Record
		localRecord, found := localByID[backupRecord.KeyID]
		if !found {
			problem, importable := s.checkImportable(backedUp, generationOwners, &result)
			if problem != nil {
				problems = append(problems, problem)
			}
			if importable {
				toImport = append(toImport, backupRecord)
				generationOwners[tenantGeneration{backupRecord.Tenant, backupRecord.Generation}] = backupRecord.KeyID
			}
			continue
		}
		delete(localByID, backupRecord.KeyID)
		if problem := s.compareWithDatabase(backedUp, localRecord); problem != nil {
			problems = append(problems, problem)
			continue
		}
		if needsRewrite(backedUp, localRecord) {
			toWrite = append(toWrite, localRecord)
		}
		result.MatchedCount++
	}
	if len(problems) > 0 {
		return result, fmt.Errorf("%w: %w", ErrBackupDoesNotMatchDatabase, errors.Join(firstProblems(problems, 10)...))
	}

	if err := s.store.ImportDataKeys(ctx, toImport); err != nil {
		return result, fmt.Errorf("import data keys from backup objects: %w", err)
	}
	result.ImportedFromBackupCount = len(toImport)

	for _, localRecord := range localByID {
		s.logger.Warn("data key had no backup object; writing it again", "key_id", localRecord.KeyID, "tenant", localRecord.Tenant)
		toWrite = append(toWrite, localRecord)
	}
	for _, record := range toWrite {
		if err := s.backup.Put(ctx, record, true); err != nil {
			return result, fmt.Errorf("%w: %w", ErrBackupWriteFailed, err)
		}
		result.BackupObjectsWrittenCount++
	}
	if len(result.UncommittedOrphanKeyIDs) > 0 {
		s.logger.Warn("backup objects of data keys that were never committed were found and not imported; they were never returned to a client and can be deleted",
			"key_ids", result.UncommittedOrphanKeyIDs)
	}
	if err := s.store.VerifyActiveFlags(ctx); err != nil {
		return result, err
	}
	return result, nil
}

func (s *Service) checkImportable(backedUp backup.BackedUpDataKey, generationOwners map[tenantGeneration]string, result *ReconciliationResult) (error, bool) {
	record := backedUp.Record
	if !backedUp.Committed {
		result.UncommittedOrphanKeyIDs = append(result.UncommittedOrphanKeyIDs, record.KeyID)
		return nil, false
	}
	if backedUp.IsLegacy() {
		return fmt.Errorf("data key %q exists only in a format_version 1 backup object, which has no generation; restore the database file that holds it, then start again", record.KeyID), false
	}
	material, err := s.keyring.Unwrap(record.WrappedKey, record.MasterKeyID, record.WrapContext())
	if err != nil {
		return fmt.Errorf("backup object: %w", err), false
	}
	clear(material)
	if owner, taken := generationOwners[tenantGeneration{record.Tenant, record.Generation}]; taken {
		return fmt.Errorf("data keys %q and %q both claim generation %d of tenant %q; two vault instances may have written to this backup prefix", owner, record.KeyID, record.Generation, record.Tenant), false
	}
	return nil, true
}

func (s *Service) compareWithDatabase(backedUp backup.BackedUpDataKey, localRecord store.DataKeyRecord) error {
	backupRecord := backedUp.Record
	if localRecord.Tenant != backupRecord.Tenant || !localRecord.CreatedAt.Equal(backupRecord.CreatedAt) {
		return fmt.Errorf("data key %q has a different tenant or created_at in the database and in its backup object", backupRecord.KeyID)
	}
	if !backedUp.IsLegacy() && localRecord.Generation != backupRecord.Generation {
		return fmt.Errorf("data key %q has a different generation in the database and in its backup object", backupRecord.KeyID)
	}
	if backedUp.IsLegacy() {
		backupRecord.Generation = localRecord.Generation
	}
	backupMaterial, err := s.keyring.Unwrap(backupRecord.WrappedKey, backupRecord.MasterKeyID, backupRecord.WrapContext())
	if err != nil {
		return fmt.Errorf("backup object: %w", err)
	}
	defer clear(backupMaterial)
	localMaterial, err := s.keyring.Unwrap(localRecord.WrappedKey, localRecord.MasterKeyID, localRecord.WrapContext())
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer clear(localMaterial)
	if subtle.ConstantTimeCompare(localMaterial, backupMaterial) != 1 {
		return fmt.Errorf("data key %q has different key material in the database and in its backup object", backupRecord.KeyID)
	}
	return nil
}

func needsRewrite(backedUp backup.BackedUpDataKey, localRecord store.DataKeyRecord) bool {
	backupRecord := backedUp.Record
	return !backedUp.Committed ||
		backedUp.IsLegacy() ||
		backupRecord.MasterKeyID != localRecord.MasterKeyID ||
		backupRecord.WrapFormat != localRecord.WrapFormat ||
		!bytes.Equal(backupRecord.WrappedKey, localRecord.WrappedKey)
}
