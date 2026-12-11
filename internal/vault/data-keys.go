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
	"sync/atomic"
	"time"

	"github.com/thewisematrix/idunio-vault/internal/backup"
	"github.com/thewisematrix/idunio-vault/internal/clientauth"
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
	OutcomeTenantNotAllowed = "tenant_not_allowed"
	OutcomeReadOnlyClient   = "read_only_client"
	OutcomeUnwrapFailed     = "unwrap_failed"
	OutcomeRewrapped        = "rewrapped"

	RewrapCommandClientKeyID = "rewrap-master-key-command"
)

var (
	tenantPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	keyIDPattern  = regexp.MustCompile(`^dk_[a-z2-7]{26}$`)
	keyIDEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)
)

type DataKeyBackup interface {
	Put(ctx context.Context, record store.DataKeyRecord, committed bool) error
	Delete(ctx context.Context, keyID string) error
	List(ctx context.Context) ([]backup.BackedUpDataKey, error)
}

type CreationLimiter interface {
	AllowCreation(clientKeyID string) bool
}

type Caller struct {
	ClientKeyID string
	RemoteAddr  string
	RequestID   string
	Scope       clientauth.AccessScope
}

type DataKey struct {
	KeyID      string
	Tenant     string
	Generation int64
	Material   []byte
	IsActive   bool
	CreatedAt  time.Time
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
	store           *store.Store
	keyring         *keywrap.Keyring
	backup          DataKeyBackup
	logger          *slog.Logger
	now             func() time.Time
	creationLimiter CreationLimiter
	tenantLocks     *tenantLocks
	maintenance     sync.RWMutex
	creationsPaused atomic.Bool

	pendingMarkersMutex sync.Mutex
	pendingMarkers      map[string]bool
}

func NewService(dataStore *store.Store, keyring *keywrap.Keyring, dataKeyBackup DataKeyBackup, creationLimiter CreationLimiter, logger *slog.Logger) *Service {
	return &Service{
		store:           dataStore,
		keyring:         keyring,
		backup:          dataKeyBackup,
		logger:          logger,
		now:             time.Now,
		creationLimiter: creationLimiter,
		tenantLocks:     newTenantLocks(),
		pendingMarkers:  map[string]bool{},
	}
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

func (s *Service) PauseCreations(paused bool) {
	s.creationsPaused.Store(paused)
}

func (s *Service) CreationsPaused() bool {
	return s.creationsPaused.Load()
}

func (s *Service) authorizeTenant(ctx context.Context, caller Caller, action, tenant, keyID string) error {
	if err := ValidateTenant(tenant); err != nil {
		return err
	}
	if caller.Scope.AllowsTenant(tenant) {
		return nil
	}
	if err := s.appendAccessLog(ctx, caller, action, OutcomeTenantNotAllowed, tenant, keyID); err != nil {
		return err
	}
	return ErrTenantNotAllowed
}

func (s *Service) GetOrCreateActiveDataKey(ctx context.Context, caller Caller, tenant string) (DataKey, bool, error) {
	if err := s.authorizeTenant(ctx, caller, ActionGetOrCreateActiveDataKey, tenant, ""); err != nil {
		return DataKey{}, false, err
	}
	if dataKey, found, err := s.revealActiveDataKey(ctx, caller, tenant); found || err != nil {
		return dataKey, false, err
	}
	if !caller.Scope.CanWrite {
		if err := s.appendAccessLog(ctx, caller, ActionGetOrCreateActiveDataKey, OutcomeReadOnlyClient, tenant, ""); err != nil {
			return DataKey{}, false, err
		}
		return DataKey{}, false, ErrReadOnlyClient
	}

	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	unlock := s.tenantLocks.lock(tenant)
	defer unlock()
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
	if err := s.authorizeTenant(ctx, caller, ActionCreateDataKey, tenant, ""); err != nil {
		return DataKey{}, err
	}
	if !caller.Scope.CanWrite {
		if err := s.appendAccessLog(ctx, caller, ActionCreateDataKey, OutcomeReadOnlyClient, tenant, ""); err != nil {
			return DataKey{}, err
		}
		return DataKey{}, ErrReadOnlyClient
	}
	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	unlock := s.tenantLocks.lock(tenant)
	defer unlock()
	return s.createActiveDataKey(ctx, caller, tenant, ActionCreateDataKey)
}

func (s *Service) createActiveDataKey(ctx context.Context, caller Caller, tenant, action string) (DataKey, error) {
	if s.creationsPaused.Load() {
		return DataKey{}, ErrCreationPaused
	}
	if s.creationLimiter != nil && !s.creationLimiter.AllowCreation(caller.ClientKeyID) {
		s.logger.Warn("data key creation rate limit reached", "client_key_id", caller.ClientKeyID, "tenant", tenant, "request_id", caller.RequestID)
		return DataKey{}, ErrCreationRateLimited
	}
	newestGeneration, err := s.store.MaxGeneration(ctx, tenant)
	if err != nil {
		return DataKey{}, err
	}
	material := make([]byte, DataKeySize)
	if _, err := rand.Read(material); err != nil {
		return DataKey{}, fmt.Errorf("generate data key: %w", err)
	}
	keyID, err := newKeyID()
	if err != nil {
		return DataKey{}, err
	}
	createdAt := s.now().UTC()
	record := store.DataKeyRecord{
		KeyID:      keyID,
		Tenant:     tenant,
		Generation: newestGeneration + 1,
		WrapFormat: keywrap.WrapFormatCurrent,
		IsActive:   true,
		CreatedAt:  createdAt,
	}
	record.WrappedKey, record.MasterKeyID, err = s.keyring.Wrap(material, record.WrapContext())
	if err != nil {
		clear(material)
		return DataKey{}, err
	}
	if err := s.backup.Put(ctx, record, false); err != nil {
		clear(material)
		return DataKey{}, fmt.Errorf("%w: %w", ErrBackupWriteFailed, err)
	}
	accessLogEntry := s.accessLogEntry(caller, action, OutcomeCreated, tenant, keyID)
	if err := s.store.InsertActiveDataKey(ctx, record, accessLogEntry); err != nil {
		clear(material)
		s.removeUncommittedBackup(ctx, keyID)
		return DataKey{}, fmt.Errorf("create data key for tenant %q: %w", tenant, err)
	}
	if err := s.backup.Put(context.WithoutCancel(ctx), record, true); err != nil {
		s.logger.Warn("data key created but its backup object is not yet marked as committed; it will be retried", "key_id", keyID, "tenant", tenant, "error", err)
		s.queueCommitMarker(keyID)
	}
	s.logger.Info("data key created", "key_id", keyID, "tenant", tenant, "generation", record.Generation, "master_key_id", record.MasterKeyID, "client_key_id", caller.ClientKeyID, "action", action, "request_id", caller.RequestID)
	return DataKey{KeyID: keyID, Tenant: tenant, Generation: record.Generation, Material: material, IsActive: true, CreatedAt: createdAt}, nil
}

func (s *Service) removeUncommittedBackup(ctx context.Context, keyID string) {
	if err := s.backup.Delete(context.WithoutCancel(ctx), keyID); err != nil {
		s.logger.Warn("backup object of a data key that was not committed could not be removed; it stays marked as uncommitted and is never imported", "key_id", keyID, "error", err)
	}
}

func (s *Service) queueCommitMarker(keyID string) {
	s.pendingMarkersMutex.Lock()
	defer s.pendingMarkersMutex.Unlock()
	s.pendingMarkers[keyID] = true
}

func (s *Service) PendingCommitMarkerCount() int {
	s.pendingMarkersMutex.Lock()
	defer s.pendingMarkersMutex.Unlock()
	return len(s.pendingMarkers)
}

func (s *Service) RetryCommitMarkers(ctx context.Context) error {
	s.pendingMarkersMutex.Lock()
	keyIDs := make([]string, 0, len(s.pendingMarkers))
	for keyID := range s.pendingMarkers {
		keyIDs = append(keyIDs, keyID)
	}
	s.pendingMarkersMutex.Unlock()
	var problems []error
	for _, keyID := range keyIDs {
		record, err := s.store.DataKey(ctx, keyID)
		if err == nil {
			err = s.backup.Put(ctx, record, true)
		}
		if err != nil {
			problems = append(problems, fmt.Errorf("data key %q: %w", keyID, err))
			continue
		}
		s.pendingMarkersMutex.Lock()
		delete(s.pendingMarkers, keyID)
		s.pendingMarkersMutex.Unlock()
	}
	return errors.Join(problems...)
}

func (s *Service) GetDataKey(ctx context.Context, caller Caller, tenant, keyID string) (DataKey, error) {
	if err := ValidateKeyID(keyID); err != nil {
		return DataKey{}, err
	}
	if err := s.authorizeTenant(ctx, caller, ActionGetDataKey, tenant, keyID); err != nil {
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
		return DataKey{}, ErrDataKeyNotFound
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
	var refused []store.AccessLogEntry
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
		if !caller.Scope.AllowsTenant(reference.Tenant) {
			refused = append(refused, s.accessLogEntry(caller, ActionBatchGetDataKeys, OutcomeTenantNotAllowed, reference.Tenant, reference.KeyID))
			continue
		}
		unique = append(unique, reference)
		keyIDs = append(keyIDs, reference.KeyID)
	}
	if len(refused) > 0 {
		if err := s.store.AppendAccessLog(ctx, refused); err != nil {
			return BatchResult{}, fmt.Errorf("record access log: %w", err)
		}
		return BatchResult{}, fmt.Errorf("%w: %s", ErrTenantNotAllowed, refused[0].Tenant)
	}
	records, err := s.store.DataKeysByID(ctx, keyIDs)
	if err != nil {
		return BatchResult{}, err
	}
	result := BatchResult{DataKeys: []DataKey{}, MissingDataKeys: []MissingDataKey{}}
	entries := make([]store.AccessLogEntry, 0, len(unique))
	var unwrapFailure error
	for _, reference := range unique {
		record, found := records[reference.KeyID]
		var outcome string
		switch {
		case !found:
			outcome = OutcomeNotFound
			result.MissingDataKeys = append(result.MissingDataKeys, MissingDataKey{Tenant: reference.Tenant, KeyID: reference.KeyID, Reason: ErrDataKeyNotFound})
		case record.Tenant != reference.Tenant:
			outcome = OutcomeTenantMismatch
			result.MissingDataKeys = append(result.MissingDataKeys, MissingDataKey{Tenant: reference.Tenant, KeyID: reference.KeyID, Reason: ErrDataKeyNotFound})
		default:
			dataKey, err := s.reveal(record)
			if err != nil {
				outcome = OutcomeUnwrapFailed
				if unwrapFailure == nil {
					unwrapFailure = err
				}
			} else {
				outcome = OutcomeReturned
				result.DataKeys = append(result.DataKeys, dataKey)
			}
		}
		entries = append(entries, s.accessLogEntry(caller, ActionBatchGetDataKeys, outcome, reference.Tenant, reference.KeyID))
	}
	if err := s.store.AppendAccessLog(ctx, entries); err != nil {
		clearDataKeys(result.DataKeys)
		return BatchResult{}, fmt.Errorf("record access log: %w", err)
	}
	if unwrapFailure != nil {
		clearDataKeys(result.DataKeys)
		return BatchResult{}, unwrapFailure
	}
	return result, nil
}

func clearDataKeys(dataKeys []DataKey) {
	for _, dataKey := range dataKeys {
		clear(dataKey.Material)
	}
}

func (s *Service) reveal(record store.DataKeyRecord) (DataKey, error) {
	material, err := s.keyring.Unwrap(record.WrappedKey, record.MasterKeyID, record.WrapContext())
	if err != nil {
		s.logger.Error("data key could not be unwrapped", "key_id", record.KeyID, "tenant", record.Tenant, "master_key_id", record.MasterKeyID, "error", err)
		return DataKey{}, fmt.Errorf("%w: key_id %q", ErrDataKeyUnwrapFailed, record.KeyID)
	}
	return DataKey{KeyID: record.KeyID, Tenant: record.Tenant, Generation: record.Generation, Material: material, IsActive: record.IsActive, CreatedAt: record.CreatedAt}, nil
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
		clear(dataKey.Material)
		return DataKey{}, err
	}
	return dataKey, nil
}

func (s *Service) accessLogEntry(caller Caller, action, outcome, tenant, keyID string) store.AccessLogEntry {
	return store.AccessLogEntry{
		OccurredAt:  s.now().UTC(),
		ClientKeyID: caller.ClientKeyID,
		Action:      action,
		Tenant:      tenant,
		KeyID:       keyID,
		Outcome:     outcome,
		RemoteAddr:  caller.RemoteAddr,
		RequestID:   caller.RequestID,
	}
}

func (s *Service) appendAccessLog(ctx context.Context, caller Caller, action, outcome, tenant, keyID string) error {
	if err := s.store.AppendAccessLog(ctx, []store.AccessLogEntry{s.accessLogEntry(caller, action, outcome, tenant, keyID)}); err != nil {
		return fmt.Errorf("record access log: %w", err)
	}
	return nil
}

type KeyHealth struct {
	DataKeyCount       int
	NeedingRewrapCount int
}

func (s *Service) VerifyAllDataKeys(ctx context.Context) (KeyHealth, error) {
	records, err := s.store.AllDataKeys(ctx)
	if err != nil {
		return KeyHealth{}, err
	}
	health := KeyHealth{DataKeyCount: len(records)}
	var problems []error
	for _, record := range records {
		material, err := s.keyring.Unwrap(record.WrappedKey, record.MasterKeyID, record.WrapContext())
		if err != nil {
			problems = append(problems, err)
			continue
		}
		clear(material)
		if record.MasterKeyID != s.keyring.CurrentMasterKeyID() || record.WrapFormat != keywrap.WrapFormatCurrent {
			health.NeedingRewrapCount++
		}
	}
	if len(problems) > 0 {
		return health, fmt.Errorf("%d of %d data keys cannot be unwrapped with the configured master keys: %w", len(problems), len(records), errors.Join(firstProblems(problems, 10)...))
	}
	if err := s.store.VerifyActiveFlags(ctx); err != nil {
		return health, err
	}
	return health, nil
}

func firstProblems(problems []error, limit int) []error {
	if len(problems) <= limit {
		return problems
	}
	return append(problems[:limit:limit], fmt.Errorf("and %d more", len(problems)-limit))
}
