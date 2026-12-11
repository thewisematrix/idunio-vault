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

type tenantPurposeGeneration struct {
	tenant     string
	purpose    string
	generation int64
}

func generationOf(record store.TenantKeyRecord) tenantPurposeGeneration {
	return tenantPurposeGeneration{tenant: record.Tenant, purpose: record.Purpose, generation: record.Generation}
}

func (s *Service) ReconcileTenantKeysWithBackup(ctx context.Context) (ReconciliationResult, error) {
	s.maintenance.Lock()
	defer s.maintenance.Unlock()
	var result ReconciliationResult
	if err := s.backup.RefuseDataKeyObjectsWithoutPurpose(ctx); err != nil {
		return result, err
	}
	backedUpKeys, err := s.backup.List(ctx)
	if err != nil {
		return result, err
	}
	localRecords, err := s.store.AllTenantKeys(ctx)
	if err != nil {
		return result, err
	}
	if len(localRecords) > 0 && len(backedUpKeys) == 0 {
		return result, ErrBackupPrefixEmpty
	}
	localByID := make(map[string]store.TenantKeyRecord, len(localRecords))
	generationOwners := make(map[tenantPurposeGeneration]string, len(localRecords))
	for _, record := range localRecords {
		localByID[record.KeyID] = record
		generationOwners[generationOf(record)] = record.KeyID
	}

	var problems []error
	var toImport []store.TenantKeyRecord
	var toWrite []store.TenantKeyRecord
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
				generationOwners[generationOf(backupRecord)] = backupRecord.KeyID
			}
			continue
		}
		delete(localByID, backupRecord.KeyID)
		if problem := s.compareWithDatabase(backupRecord, localRecord); problem != nil {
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

	if err := s.store.ImportTenantKeys(ctx, toImport); err != nil {
		return result, fmt.Errorf("import tenant keys from backup objects: %w", err)
	}
	result.ImportedFromBackupCount = len(toImport)

	for _, localRecord := range localByID {
		s.logger.Warn("tenant key had no backup object; writing it again", "key_id", localRecord.KeyID, "tenant", localRecord.Tenant, "purpose", localRecord.Purpose)
		toWrite = append(toWrite, localRecord)
	}
	for _, record := range toWrite {
		if err := s.backup.Put(ctx, record, true); err != nil {
			return result, fmt.Errorf("%w: %w", ErrBackupWriteFailed, err)
		}
		result.BackupObjectsWrittenCount++
	}
	if len(result.UncommittedOrphanKeyIDs) > 0 {
		s.logger.Warn("backup objects of tenant keys that were never committed were found and not imported; they were never returned to a client and can be deleted",
			"key_ids", result.UncommittedOrphanKeyIDs)
	}
	return result, nil
}

func (s *Service) checkImportable(backedUp backup.BackedUpTenantKey, generationOwners map[tenantPurposeGeneration]string, result *ReconciliationResult) (error, bool) {
	record := backedUp.Record
	if !backedUp.Committed {
		result.UncommittedOrphanKeyIDs = append(result.UncommittedOrphanKeyIDs, record.KeyID)
		return nil, false
	}
	if err := ValidatePurpose(record.Purpose); err != nil {
		return fmt.Errorf("tenant key %q has the unknown purpose %q in its backup object", record.KeyID, record.Purpose), false
	}
	if err := ValidateKeyID(record.Purpose, record.KeyID); err != nil {
		return fmt.Errorf("tenant key %q does not have the key id format of a %s key", record.KeyID, record.Purpose), false
	}
	material, err := s.keyring.Unwrap(record.WrappedKey, record.MasterKeyID, record.WrapContext())
	if err != nil {
		return fmt.Errorf("backup object: %w", err), false
	}
	size := len(material)
	clear(material)
	if size != TenantKeySize {
		return fmt.Errorf("tenant key %q has %d bytes in its backup object instead of %d", record.KeyID, size, TenantKeySize), false
	}
	if owner, taken := generationOwners[generationOf(record)]; taken {
		return fmt.Errorf("tenant keys %q and %q both claim generation %d of the %s keys of tenant %q; two vault instances may have written to this backup prefix", owner, record.KeyID, record.Generation, record.Purpose, record.Tenant), false
	}
	return nil, true
}

func (s *Service) compareWithDatabase(backupRecord store.TenantKeyRecord, localRecord store.TenantKeyRecord) error {
	if localRecord.Tenant != backupRecord.Tenant || localRecord.Purpose != backupRecord.Purpose || localRecord.Generation != backupRecord.Generation || !localRecord.CreatedAt.Equal(backupRecord.CreatedAt) {
		return fmt.Errorf("tenant key %q has a different tenant, purpose, generation or created_at in the database and in its backup object", backupRecord.KeyID)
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
		return fmt.Errorf("tenant key %q has different key material in the database and in its backup object", backupRecord.KeyID)
	}
	return nil
}

func needsRewrite(backedUp backup.BackedUpTenantKey, localRecord store.TenantKeyRecord) bool {
	backupRecord := backedUp.Record
	return !backedUp.Committed ||
		backupRecord.MasterKeyID != localRecord.MasterKeyID ||
		backupRecord.WrapFormat != localRecord.WrapFormat ||
		!bytes.Equal(backupRecord.WrappedKey, localRecord.WrappedKey)
}
