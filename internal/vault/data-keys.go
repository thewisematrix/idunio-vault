package vault

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/thewisematrix/idunio-vault/internal/keywrap"
	"github.com/thewisematrix/idunio-vault/internal/store"
)

const (
	DataKeySize      = 64
	DataKeyAlgorithm = "AES-256-SIV"
	MaxBatchSize     = 1000
	keyIDPrefix      = "dk_"
	keyIDRandomBytes = 16

	ActionGetOrCreateActiveDataKey = "get_or_create_active_data_key"
	ActionCreateDataKey            = "create_data_key"
	ActionGetDataKey               = "get_data_key"
	ActionBatchGetDataKeys         = "batch_get_data_keys"
	ActionRewrapDataKey            = "rewrap_data_key"

	OutcomeReturnedExisting = "returned_existing"
	OutcomeCreated          = "created"
	OutcomeReturned         = "returned"
	OutcomeNotFound         = "not_found"
	OutcomeTenantMismatch   = "tenant_mismatch"
	OutcomeUnwrapFailed     = "unwrap_failed"
	OutcomeRewrapped        = "rewrapped"

	RewrapCommandAccessTokenID = "rewrap-master-key-command"
)

var (
	tenantPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	keyIDPattern  = regexp.MustCompile(`^dk_[a-z2-7]{26}$`)
	keyIDEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)
)

type DataKeyBackup interface {
	Put(ctx context.Context, record store.DataKeyRecord) error
	Delete(ctx context.Context, keyID string) error
	List(ctx context.Context) ([]store.DataKeyRecord, error)
}

type Caller struct {
	AccessTokenID string
}

type DataKey struct {
	KeyID     string
	Tenant    string
	Material  []byte
	IsActive  bool
	CreatedAt time.Time
}

type DataKeyReference struct {
	Tenant string
	KeyID  string
}

type MissingDataKey struct {
	Tenant string
	KeyID  string
	Reason error
}

type BatchResult struct {
	DataKeys        []DataKey
	MissingDataKeys []MissingDataKey
}

type Service struct {
	store         *store.Store
	keyring       *keywrap.Keyring
	backup        DataKeyBackup
	logger        *slog.Logger
	now           func() time.Time
	creationMutex sync.Mutex
}

func NewService(dataStore *store.Store, keyring *keywrap.Keyring, backup DataKeyBackup, logger *slog.Logger) *Service {
	return &Service{store: dataStore, keyring: keyring, backup: backup, logger: logger, now: time.Now}
}

func ValidateTenant(tenant string) error {
	if !tenantPattern.MatchString(tenant) {
		return ErrInvalidTenant
	}
	return nil
}

func ValidateKeyID(keyID string) error {
	if !keyIDPattern.MatchString(keyID) {
		return ErrInvalidKeyID
	}
	return nil
}

func newKeyID() (string, error) {
	random := make([]byte, keyIDRandomBytes)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("generate key id: %w", err)
	}
	return keyIDPrefix + strings.ToLower(keyIDEncoding.EncodeToString(random)), nil
}

func (s *Service) GetOrCreateActiveDataKey(ctx context.Context, caller Caller, tenant string) (DataKey, bool, error) {
	if err := ValidateTenant(tenant); err != nil {
		return DataKey{}, false, err
	}
	if dataKey, found, err := s.revealActiveDataKey(ctx, caller, tenant); found || err != nil {
		return dataKey, false, err
	}

	s.creationMutex.Lock()
	defer s.creationMutex.Unlock()
	if dataKey, found, err := s.revealActiveDataKey(ctx, caller, tenant); found || err != nil {
		return dataKey, false, err
	}
	dataKey, err := s.createActiveDataKey(ctx, caller, tenant, ActionGetOrCreateActiveDataKey)
	if err != nil {
		return DataKey{}, false, err
	}
	return dataKey, true, nil
}

func (s *Service) revealActiveDataKey(ctx context.Context, caller Caller, tenant string) (DataKey, bool, error) {
	record, err := s.store.ActiveDataKey(ctx, tenant)
	if errors.Is(err, store.ErrDataKeyNotFound) {
		return DataKey{}, false, nil
	}
	if err != nil {
		return DataKey{}, false, err
	}
	dataKey, err := s.revealAndLog(ctx, caller, ActionGetOrCreateActiveDataKey, OutcomeReturnedExisting, record)
	return dataKey, true, err
}

func (s *Service) CreateDataKey(ctx context.Context, caller Caller, tenant string) (DataKey, error) {
	if err := ValidateTenant(tenant); err != nil {
		return DataKey{}, err
	}
	s.creationMutex.Lock()
	defer s.creationMutex.Unlock()
	return s.createActiveDataKey(ctx, caller, tenant, ActionCreateDataKey)
}

func (s *Service) createActiveDataKey(ctx context.Context, caller Caller, tenant, action string) (DataKey, error) {
	material := make([]byte, DataKeySize)
	if _, err := rand.Read(material); err != nil {
		return DataKey{}, fmt.Errorf("generate data key: %w", err)
	}
	keyID, err := newKeyID()
	if err != nil {
		return DataKey{}, err
	}
	wrappedKey, masterKeyID, err := s.keyring.Wrap(material, keyID, tenant)
	if err != nil {
		return DataKey{}, err
	}
	createdAt := s.now().UTC()
	record := store.DataKeyRecord{
		KeyID:       keyID,
		Tenant:      tenant,
		WrappedKey:  wrappedKey,
		MasterKeyID: masterKeyID,
		IsActive:    true,
		CreatedAt:   createdAt,
	}
	accessLogEntry := store.AccessLogEntry{
		OccurredAt:    createdAt,
		AccessTokenID: caller.AccessTokenID,
		Action:        action,
		Tenant:        tenant,
		KeyID:         keyID,
		Outcome:       OutcomeCreated,
	}
	backupWritten := false
	err = s.store.InsertActiveDataKey(ctx, record, accessLogEntry, func() error {
		if err := s.backup.Put(ctx, record); err != nil {
			return fmt.Errorf("%w: %w", ErrBackupWriteFailed, err)
		}
		backupWritten = true
		return nil
	})
	if err != nil {
		if backupWritten {
			s.removeUncommittedBackup(ctx, keyID)
		}
		return DataKey{}, fmt.Errorf("create data key for tenant %q: %w", tenant, err)
	}
	s.logger.Info("data key created", "key_id", keyID, "tenant", tenant, "master_key_id", masterKeyID, "access_token_id", caller.AccessTokenID, "action", action)
	return DataKey{KeyID: keyID, Tenant: tenant, Material: material, IsActive: true, CreatedAt: createdAt}, nil
}

func (s *Service) removeUncommittedBackup(ctx context.Context, keyID string) {
	cleanupContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := s.backup.Delete(cleanupContext, keyID); err != nil {
		s.logger.Error("backup object of a data key that was not committed could not be removed; delete it from the bucket before the next restore", "key_id", keyID, "error", err)
	}
}

func (s *Service) GetDataKey(ctx context.Context, caller Caller, tenant, keyID string) (DataKey, error) {
	if err := ValidateTenant(tenant); err != nil {
		return DataKey{}, err
	}
	if err := ValidateKeyID(keyID); err != nil {
		return DataKey{}, err
	}
	record, err := s.store.DataKey(ctx, keyID)
	if errors.Is(err, store.ErrDataKeyNotFound) {
		if logErr := s.appendAccessLog(ctx, caller, ActionGetDataKey, OutcomeNotFound, tenant, keyID); logErr != nil {
			return DataKey{}, logErr
		}
		return DataKey{}, ErrDataKeyNotFound
	}
	if err != nil {
		return DataKey{}, err
	}
	if record.Tenant != tenant {
		if logErr := s.appendAccessLog(ctx, caller, ActionGetDataKey, OutcomeTenantMismatch, tenant, keyID); logErr != nil {
			return DataKey{}, logErr
		}
		return DataKey{}, ErrDataKeyBelongsToAnotherTenant
	}
	return s.revealAndLog(ctx, caller, ActionGetDataKey, OutcomeReturned, record)
}

func (s *Service) GetDataKeys(ctx context.Context, caller Caller, references []DataKeyReference) (BatchResult, error) {
	if len(references) == 0 {
		return BatchResult{}, ErrBatchEmpty
	}
	if len(references) > MaxBatchSize {
		return BatchResult{}, fmt.Errorf("%w: at most %d, got %d", ErrBatchTooLarge, MaxBatchSize, len(references))
	}
	seen := make(map[DataKeyReference]bool, len(references))
	var unique []DataKeyReference
	var keyIDs []string
	for index, reference := range references {
		if err := ValidateTenant(reference.Tenant); err != nil {
			return BatchResult{}, fmt.Errorf("data_keys[%d]: %w", index, err)
		}
		if err := ValidateKeyID(reference.KeyID); err != nil {
			return BatchResult{}, fmt.Errorf("data_keys[%d]: %w", index, err)
		}
		if seen[reference] {
			continue
		}
		seen[reference] = true
		unique = append(unique, reference)
		keyIDs = append(keyIDs, reference.KeyID)
	}
	records, err := s.store.DataKeysByID(ctx, keyIDs)
	if err != nil {
		return BatchResult{}, err
	}
	now := s.now().UTC()
	result := BatchResult{DataKeys: []DataKey{}, MissingDataKeys: []MissingDataKey{}}
	entries := make([]store.AccessLogEntry, 0, len(unique))
	var unwrapFailure error
	for _, reference := range unique {
		entry := store.AccessLogEntry{OccurredAt: now, AccessTokenID: caller.AccessTokenID, Action: ActionBatchGetDataKeys, Tenant: reference.Tenant, KeyID: reference.KeyID}
		record, found := records[reference.KeyID]
		switch {
		case !found:
			entry.Outcome = OutcomeNotFound
			result.MissingDataKeys = append(result.MissingDataKeys, MissingDataKey{Tenant: reference.Tenant, KeyID: reference.KeyID, Reason: ErrDataKeyNotFound})
		case record.Tenant != reference.Tenant:
			entry.Outcome = OutcomeTenantMismatch
			result.MissingDataKeys = append(result.MissingDataKeys, MissingDataKey{Tenant: reference.Tenant, KeyID: reference.KeyID, Reason: ErrDataKeyBelongsToAnotherTenant})
		default:
			dataKey, err := s.reveal(record)
			if err != nil {
				entry.Outcome = OutcomeUnwrapFailed
				if unwrapFailure == nil {
					unwrapFailure = err
				}
			} else {
				entry.Outcome = OutcomeReturned
				result.DataKeys = append(result.DataKeys, dataKey)
			}
		}
		entries = append(entries, entry)
	}
	if err := s.store.AppendAccessLog(ctx, entries); err != nil {
		return BatchResult{}, fmt.Errorf("record access log: %w", err)
	}
	if unwrapFailure != nil {
		return BatchResult{}, unwrapFailure
	}
	return result, nil
}

func (s *Service) reveal(record store.DataKeyRecord) (DataKey, error) {
	material, err := s.keyring.Unwrap(record.WrappedKey, record.MasterKeyID, record.KeyID, record.Tenant)
	if err != nil {
		s.logger.Error("data key could not be unwrapped", "key_id", record.KeyID, "tenant", record.Tenant, "master_key_id", record.MasterKeyID, "error", err)
		return DataKey{}, fmt.Errorf("%w: key_id %q", ErrDataKeyUnwrapFailed, record.KeyID)
	}
	return DataKey{KeyID: record.KeyID, Tenant: record.Tenant, Material: material, IsActive: record.IsActive, CreatedAt: record.CreatedAt}, nil
}

func (s *Service) revealAndLog(ctx context.Context, caller Caller, action, outcome string, record store.DataKeyRecord) (DataKey, error) {
	dataKey, err := s.reveal(record)
	if err != nil {
		if logErr := s.appendAccessLog(ctx, caller, action, OutcomeUnwrapFailed, record.Tenant, record.KeyID); logErr != nil {
			return DataKey{}, errors.Join(err, logErr)
		}
		return DataKey{}, err
	}
	if err := s.appendAccessLog(ctx, caller, action, outcome, record.Tenant, record.KeyID); err != nil {
		return DataKey{}, err
	}
	return dataKey, nil
}

func (s *Service) appendAccessLog(ctx context.Context, caller Caller, action, outcome, tenant, keyID string) error {
	entry := store.AccessLogEntry{OccurredAt: s.now().UTC(), AccessTokenID: caller.AccessTokenID, Action: action, Tenant: tenant, KeyID: keyID, Outcome: outcome}
	if err := s.store.AppendAccessLog(ctx, []store.AccessLogEntry{entry}); err != nil {
		return fmt.Errorf("record access log: %w", err)
	}
	return nil
}

func (s *Service) VerifyAllDataKeysUnwrap(ctx context.Context) error {
	records, err := s.store.AllDataKeys(ctx)
	if err != nil {
		return err
	}
	var problems []error
	for _, record := range records {
		if _, err := s.keyring.Unwrap(record.WrappedKey, record.MasterKeyID, record.KeyID, record.Tenant); err != nil {
			problems = append(problems, err)
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d of %d data keys cannot be unwrapped with the configured master keys: %w", len(problems), len(records), errors.Join(firstProblems(problems, 10)...))
	}
	return nil
}

func firstProblems(problems []error, limit int) []error {
	if len(problems) <= limit {
		return problems
	}
	return append(problems[:limit:limit], fmt.Errorf("and %d more", len(problems)-limit))
}
