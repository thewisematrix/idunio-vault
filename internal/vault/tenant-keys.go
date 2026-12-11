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
	PurposeIndex      = "index"
	PurposeEncryption = "encryption"
	PurposeQuarantine = "quarantine"

	TenantKeySize    = 32
	MaxBatchSize     = 1000
	keyIDRandomBytes = 16

	ActionProvisionTenantKeys      = "provision_tenant_keys"
	ActionListTenantKeys           = "list_tenant_keys"
	ActionGetQuarantinePublicKey   = "get_quarantine_public_key"
	ActionUnsealQuarantineBatchKey = "unseal_quarantine_batch_key"
	ActionRewrapTenantKey          = "rewrap_tenant_key"

	OutcomeCreated             = "created"
	OutcomeAlreadyProvisioned  = "already_provisioned"
	OutcomeReturned            = "returned"
	OutcomeListed              = "listed"
	OutcomeNotFound            = "not_found"
	OutcomeNotProvisioned      = "not_provisioned"
	OutcomeTenantMismatch      = "tenant_mismatch"
	OutcomeTenantNotAllowed    = "tenant_not_allowed"
	OutcomeReadOnlyClient      = "read_only_client"
	OutcomeProvisionOnlyClient = "provision_only_client"
	OutcomeUnwrapFailed        = "unwrap_failed"
	OutcomeDoesNotOpen         = "does_not_open"
	OutcomeRewrapped           = "rewrapped"

	RewrapCommandClientKeyID = "rewrap-master-key-command"
	RewrapCommandScope       = "maintenance_command"
)

var (
	ProvisionedPurposes = []string{PurposeIndex, PurposeEncryption, PurposeQuarantine}

	tenantPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	keyIDPattern  = regexp.MustCompile(`^(ik|ek|qk)_[a-z2-7]{26}$`)
	keyIDEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

	keyIDPrefixes = map[string]string{PurposeIndex: "ik_", PurposeEncryption: "ek_", PurposeQuarantine: "qk_"}
	keyAlgorithms = map[string]string{PurposeIndex: "HMAC-SHA256", PurposeEncryption: "AES-256-GCM", PurposeQuarantine: "X25519"}
)

func ActionGetActiveKey(purpose string) string {
	return "get_active_" + purpose + "_key"
}

func ActionGetKey(purpose string) string {
	return "get_" + purpose + "_key"
}

func ActionBatchGetKey(purpose string) string {
	return "batch_get_" + purpose + "_key"
}

func ActionCreateKey(purpose string) string {
	return "create_" + purpose + "_key"
}

func KeyAlgorithm(purpose string) string {
	return keyAlgorithms[purpose]
}

type TenantKeyBackup interface {
	Put(ctx context.Context, record store.TenantKeyRecord, committed bool) error
	Delete(ctx context.Context, keyID string) error
	List(ctx context.Context) ([]backup.BackedUpTenantKey, error)
	RefuseDataKeyObjectsWithoutPurpose(ctx context.Context) error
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

type TenantKey struct {
	KeyID      string
	Tenant     string
	Purpose    string
	Generation int64
	Material   []byte
	IsActive   bool
	CreatedAt  time.Time
}

type TenantKeyMetadata struct {
	KeyID      string
	Tenant     string
	Purpose    string
	Generation int64
	IsActive   bool
	CreatedAt  time.Time
	PublicKey  []byte
}

type ProvisionedTenantKey struct {
	TenantKeyMetadata
	WasCreated bool
}

type TenantKeyReference struct {
	Tenant  string
	Purpose string
	KeyID   string
}

type BatchResult struct {
	TenantKeys        []TenantKey
	MissingTenantKeys []TenantKeyReference
}

type Service struct {
	store           *store.Store
	keyring         *keywrap.Keyring
	backup          TenantKeyBackup
	logger          *slog.Logger
	now             func() time.Time
	creationLimiter CreationLimiter
	tenantLocks     *tenantLocks
	maintenance     sync.RWMutex
	creationsPaused atomic.Bool

	pendingMarkersMutex sync.Mutex
	pendingMarkers      map[string]bool
}

func NewService(dataStore *store.Store, keyring *keywrap.Keyring, tenantKeyBackup TenantKeyBackup, creationLimiter CreationLimiter, logger *slog.Logger) *Service {
	return &Service{
		store:           dataStore,
		keyring:         keyring,
		backup:          tenantKeyBackup,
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

func ValidatePurpose(purpose string) error {
	if _, known := keyIDPrefixes[purpose]; !known {
		return ErrInvalidPurpose
	}
	return nil
}

func validateRevealablePurpose(purpose string) error {
	if err := ValidatePurpose(purpose); err != nil {
		return err
	}
	if purpose == PurposeQuarantine {
		return ErrPurposeNotRevealable
	}
	return nil
}

func ValidateKeyID(purpose, keyID string) error {
	if !keyIDPattern.MatchString(keyID) || !strings.HasPrefix(keyID, keyIDPrefixes[purpose]) {
		return ErrInvalidKeyID
	}
	return nil
}

func newKeyID(purpose string) (string, error) {
	random := make([]byte, keyIDRandomBytes)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("generate key id: %w", err)
	}
	return keyIDPrefixes[purpose] + strings.ToLower(keyIDEncoding.EncodeToString(random)), nil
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

func (s *Service) authorizeWrite(ctx context.Context, caller Caller, action, tenant string) error {
	if caller.Scope.CanWrite() {
		return nil
	}
	return s.refuseScope(ctx, caller, action, tenant)
}

func (s *Service) authorizeProvision(ctx context.Context, caller Caller, action, tenant string) error {
	if caller.Scope.CanProvision() {
		return nil
	}
	return s.refuseScope(ctx, caller, action, tenant)
}

func (s *Service) refuseScope(ctx context.Context, caller Caller, action, tenant string) error {
	outcome, refusal := OutcomeReadOnlyClient, ErrReadOnlyClient
	if caller.Scope.CanProvision() {
		outcome, refusal = OutcomeProvisionOnlyClient, ErrProvisionOnlyClient
	}
	if err := s.appendAccessLog(ctx, caller, action, outcome, tenant, ""); err != nil {
		return err
	}
	return refusal
}

func (s *Service) GetActiveTenantKey(ctx context.Context, caller Caller, tenant, purpose string) (TenantKey, error) {
	if err := validateRevealablePurpose(purpose); err != nil {
		return TenantKey{}, err
	}
	action := ActionGetActiveKey(purpose)
	if err := s.authorizeTenant(ctx, caller, action, tenant, ""); err != nil {
		return TenantKey{}, err
	}
	record, err := s.store.ActiveTenantKey(ctx, tenant, purpose)
	if errors.Is(err, store.ErrTenantKeyNotFound) {
		if logErr := s.appendAccessLog(ctx, caller, action, OutcomeNotProvisioned, tenant, ""); logErr != nil {
			return TenantKey{}, logErr
		}
		return TenantKey{}, ErrTenantKeyNotProvisioned
	}
	if err != nil {
		return TenantKey{}, err
	}
	return s.revealAndLog(ctx, caller, action, OutcomeReturned, record)
}

func (s *Service) CreateNextGeneration(ctx context.Context, caller Caller, tenant, purpose string) (TenantKeyMetadata, error) {
	if err := ValidatePurpose(purpose); err != nil {
		return TenantKeyMetadata{}, err
	}
	action := ActionCreateKey(purpose)
	if err := s.authorizeTenant(ctx, caller, action, tenant, ""); err != nil {
		return TenantKeyMetadata{}, err
	}
	if err := s.authorizeWrite(ctx, caller, action, tenant); err != nil {
		return TenantKeyMetadata{}, err
	}
	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	unlock := s.tenantLocks.lock(tenant)
	defer unlock()
	created, err := s.createTenantKeys(ctx, caller, tenant, []string{purpose}, action)
	if err != nil {
		return TenantKeyMetadata{}, err
	}
	return created[0], nil
}

func (s *Service) ProvisionTenant(ctx context.Context, caller Caller, tenant string) ([]ProvisionedTenantKey, error) {
	if err := s.authorizeTenant(ctx, caller, ActionProvisionTenantKeys, tenant, ""); err != nil {
		return nil, err
	}
	if err := s.authorizeProvision(ctx, caller, ActionProvisionTenantKeys, tenant); err != nil {
		return nil, err
	}
	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	unlock := s.tenantLocks.lock(tenant)
	defer unlock()

	existing := map[string]store.TenantKeyRecord{}
	var missing []string
	for _, purpose := range ProvisionedPurposes {
		record, err := s.store.ActiveTenantKey(ctx, tenant, purpose)
		switch {
		case errors.Is(err, store.ErrTenantKeyNotFound):
			missing = append(missing, purpose)
		case err != nil:
			return nil, err
		default:
			existing[purpose] = record
		}
	}
	created := map[string]TenantKeyMetadata{}
	if len(missing) > 0 {
		createdKeys, err := s.createTenantKeys(ctx, caller, tenant, missing, ActionProvisionTenantKeys)
		if err != nil {
			return nil, err
		}
		for _, metadata := range createdKeys {
			created[metadata.Purpose] = metadata
		}
	}
	provisioned := make([]ProvisionedTenantKey, 0, len(ProvisionedPurposes))
	var alreadyProvisioned []store.AccessLogEntry
	for _, purpose := range ProvisionedPurposes {
		if metadata, wasCreated := created[purpose]; wasCreated {
			provisioned = append(provisioned, ProvisionedTenantKey{TenantKeyMetadata: metadata, WasCreated: true})
			continue
		}
		record := existing[purpose]
		metadata, err := s.metadataWithPublicKey(record)
		if err != nil {
			return nil, err
		}
		provisioned = append(provisioned, ProvisionedTenantKey{TenantKeyMetadata: metadata})
		alreadyProvisioned = append(alreadyProvisioned, s.accessLogEntry(caller, ActionProvisionTenantKeys, OutcomeAlreadyProvisioned, tenant, record.KeyID))
	}
	if err := s.store.AppendAccessLog(ctx, alreadyProvisioned); err != nil {
		return nil, fmt.Errorf("record access log: %w", err)
	}
	return provisioned, nil
}

func (s *Service) createTenantKeys(ctx context.Context, caller Caller, tenant string, purposes []string, action string) ([]TenantKeyMetadata, error) {
	if s.creationsPaused.Load() {
		return nil, ErrCreationPaused
	}
	if s.creationLimiter != nil && !s.creationLimiter.AllowCreation(caller.ClientKeyID) {
		s.logger.Warn("tenant key creation rate limit reached", "client_key_id", caller.ClientKeyID, "tenant", tenant, "request_id", caller.RequestID)
		return nil, ErrCreationRateLimited
	}
	createdAt := s.now().UTC()
	records := make([]store.TenantKeyRecord, 0, len(purposes))
	created := make([]TenantKeyMetadata, 0, len(purposes))
	for _, purpose := range purposes {
		newestGeneration, err := s.store.MaxGeneration(ctx, tenant, purpose)
		if err != nil {
			return nil, err
		}
		keyID, err := newKeyID(purpose)
		if err != nil {
			return nil, err
		}
		record := store.TenantKeyRecord{
			KeyID:      keyID,
			Tenant:     tenant,
			Purpose:    purpose,
			Generation: newestGeneration + 1,
			WrapFormat: keywrap.WrapFormatCurrent,
			IsActive:   true,
			CreatedAt:  createdAt,
		}
		metadata, err := s.wrapNewTenantKey(&record)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
		created = append(created, metadata)
	}
	for index, record := range records {
		if err := s.backup.Put(ctx, record, false); err != nil {
			s.removeUncommittedBackups(ctx, records[:index])
			return nil, fmt.Errorf("%w: %w", ErrBackupWriteFailed, err)
		}
	}
	entries := make([]store.AccessLogEntry, len(records))
	for index, record := range records {
		entries[index] = s.accessLogEntry(caller, action, OutcomeCreated, tenant, record.KeyID)
	}
	if err := s.store.InsertTenantKeys(ctx, records, entries); err != nil {
		s.removeUncommittedBackups(ctx, records)
		return nil, fmt.Errorf("create tenant keys for tenant %q: %w", tenant, err)
	}
	for _, record := range records {
		if err := s.backup.Put(context.WithoutCancel(ctx), record, true); err != nil {
			s.logger.Warn("tenant key created but its backup object is not yet marked as committed; it will be retried", "key_id", record.KeyID, "tenant", tenant, "error", err)
			s.queueCommitMarker(record.KeyID)
		}
		s.logger.Info("tenant key created", "key_id", record.KeyID, "tenant", tenant, "purpose", record.Purpose, "generation", record.Generation, "master_key_id", record.MasterKeyID, "client_key_id", caller.ClientKeyID, "action", action, "request_id", caller.RequestID)
	}
	return created, nil
}

func (s *Service) wrapNewTenantKey(record *store.TenantKeyRecord) (TenantKeyMetadata, error) {
	material := make([]byte, TenantKeySize)
	defer clear(material)
	if _, err := rand.Read(material); err != nil {
		return TenantKeyMetadata{}, fmt.Errorf("generate tenant key: %w", err)
	}
	metadata := metadataOf(*record)
	if record.Purpose == PurposeQuarantine {
		publicKey, err := clientauth.X25519PublicKeyBytes(material)
		if err != nil {
			return TenantKeyMetadata{}, fmt.Errorf("derive the quarantine public key: %w", err)
		}
		metadata.PublicKey = publicKey
	}
	var err error
	record.WrappedKey, record.MasterKeyID, err = s.keyring.Wrap(material, record.WrapContext())
	if err != nil {
		return TenantKeyMetadata{}, err
	}
	return metadata, nil
}

func metadataOf(record store.TenantKeyRecord) TenantKeyMetadata {
	return TenantKeyMetadata{
		KeyID:      record.KeyID,
		Tenant:     record.Tenant,
		Purpose:    record.Purpose,
		Generation: record.Generation,
		IsActive:   record.IsActive,
		CreatedAt:  record.CreatedAt,
	}
}

func (s *Service) metadataWithPublicKey(record store.TenantKeyRecord) (TenantKeyMetadata, error) {
	metadata := metadataOf(record)
	if record.Purpose != PurposeQuarantine {
		return metadata, nil
	}
	material, err := s.unwrap(record)
	if err != nil {
		return TenantKeyMetadata{}, err
	}
	defer clear(material)
	metadata.PublicKey, err = clientauth.X25519PublicKeyBytes(material)
	if err != nil {
		return TenantKeyMetadata{}, fmt.Errorf("derive the public key of quarantine key %q: %w", record.KeyID, err)
	}
	return metadata, nil
}

func (s *Service) removeUncommittedBackups(ctx context.Context, records []store.TenantKeyRecord) {
	for _, record := range records {
		if err := s.backup.Delete(context.WithoutCancel(ctx), record.KeyID); err != nil {
			s.logger.Warn("backup object of a tenant key that was not committed could not be removed; it stays marked as uncommitted and is never imported", "key_id", record.KeyID, "error", err)
		}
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
		record, err := s.store.TenantKey(ctx, keyID)
		if err == nil {
			err = s.backup.Put(ctx, record, true)
		}
		if err != nil {
			problems = append(problems, fmt.Errorf("tenant key %q: %w", keyID, err))
			continue
		}
		s.pendingMarkersMutex.Lock()
		delete(s.pendingMarkers, keyID)
		s.pendingMarkersMutex.Unlock()
	}
	return errors.Join(problems...)
}

func (s *Service) GetTenantKey(ctx context.Context, caller Caller, tenant, purpose, keyID string) (TenantKey, error) {
	if err := validateRevealablePurpose(purpose); err != nil {
		return TenantKey{}, err
	}
	if err := ValidateKeyID(purpose, keyID); err != nil {
		return TenantKey{}, err
	}
	action := ActionGetKey(purpose)
	if err := s.authorizeTenant(ctx, caller, action, tenant, keyID); err != nil {
		return TenantKey{}, err
	}
	record, err := s.store.TenantKey(ctx, keyID)
	if errors.Is(err, store.ErrTenantKeyNotFound) {
		if logErr := s.appendAccessLog(ctx, caller, action, OutcomeNotFound, tenant, keyID); logErr != nil {
			return TenantKey{}, logErr
		}
		return TenantKey{}, ErrTenantKeyNotFound
	}
	if err != nil {
		return TenantKey{}, err
	}
	if record.Tenant != tenant || record.Purpose != purpose {
		if logErr := s.appendAccessLog(ctx, caller, action, OutcomeTenantMismatch, tenant, keyID); logErr != nil {
			return TenantKey{}, logErr
		}
		return TenantKey{}, ErrTenantKeyNotFound
	}
	return s.revealAndLog(ctx, caller, action, OutcomeReturned, record)
}

func (s *Service) GetTenantKeys(ctx context.Context, caller Caller, references []TenantKeyReference) (BatchResult, error) {
	if len(references) == 0 {
		return BatchResult{}, ErrBatchEmpty
	}
	if len(references) > MaxBatchSize {
		return BatchResult{}, fmt.Errorf("%w: at most %d, got %d", ErrBatchTooLarge, MaxBatchSize, len(references))
	}
	seen := make(map[TenantKeyReference]bool, len(references))
	var unique []TenantKeyReference
	var keyIDs []string
	var refused []store.AccessLogEntry
	for index, reference := range references {
		if err := ValidateTenant(reference.Tenant); err != nil {
			return BatchResult{}, fmt.Errorf("keys[%d]: %w", index, err)
		}
		if err := validateRevealablePurpose(reference.Purpose); err != nil {
			return BatchResult{}, fmt.Errorf("keys[%d]: %w", index, err)
		}
		if err := ValidateKeyID(reference.Purpose, reference.KeyID); err != nil {
			return BatchResult{}, fmt.Errorf("keys[%d]: %w", index, err)
		}
		if seen[reference] {
			continue
		}
		seen[reference] = true
		if !caller.Scope.AllowsTenant(reference.Tenant) {
			refused = append(refused, s.accessLogEntry(caller, ActionBatchGetKey(reference.Purpose), OutcomeTenantNotAllowed, reference.Tenant, reference.KeyID))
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
	records, err := s.store.TenantKeysByID(ctx, keyIDs)
	if err != nil {
		return BatchResult{}, err
	}
	result := BatchResult{TenantKeys: []TenantKey{}, MissingTenantKeys: []TenantKeyReference{}}
	entries := make([]store.AccessLogEntry, 0, len(unique))
	var unwrapFailure error
	for _, reference := range unique {
		record, found := records[reference.KeyID]
		var outcome string
		switch {
		case !found:
			outcome = OutcomeNotFound
			result.MissingTenantKeys = append(result.MissingTenantKeys, reference)
		case record.Tenant != reference.Tenant || record.Purpose != reference.Purpose:
			outcome = OutcomeTenantMismatch
			result.MissingTenantKeys = append(result.MissingTenantKeys, reference)
		default:
			tenantKey, err := s.reveal(record)
			if err != nil {
				outcome = OutcomeUnwrapFailed
				if unwrapFailure == nil {
					unwrapFailure = err
				}
			} else {
				outcome = OutcomeReturned
				result.TenantKeys = append(result.TenantKeys, tenantKey)
			}
		}
		entries = append(entries, s.accessLogEntry(caller, ActionBatchGetKey(reference.Purpose), outcome, reference.Tenant, reference.KeyID))
	}
	if err := s.store.AppendAccessLog(ctx, entries); err != nil {
		clearTenantKeys(result.TenantKeys)
		return BatchResult{}, fmt.Errorf("record access log: %w", err)
	}
	if unwrapFailure != nil {
		clearTenantKeys(result.TenantKeys)
		return BatchResult{}, unwrapFailure
	}
	return result, nil
}

func (s *Service) ListTenantKeys(ctx context.Context, caller Caller, tenant string) ([]TenantKeyMetadata, error) {
	if err := s.authorizeTenant(ctx, caller, ActionListTenantKeys, tenant, ""); err != nil {
		return nil, err
	}
	records, err := s.store.TenantKeysOfTenant(ctx, tenant)
	if err != nil {
		return nil, err
	}
	if err := s.appendAccessLog(ctx, caller, ActionListTenantKeys, OutcomeListed, tenant, ""); err != nil {
		return nil, err
	}
	listed := make([]TenantKeyMetadata, 0, len(records))
	for _, record := range records {
		listed = append(listed, metadataOf(record))
	}
	return listed, nil
}

func clearTenantKeys(tenantKeys []TenantKey) {
	for _, tenantKey := range tenantKeys {
		clear(tenantKey.Material)
	}
}

func (s *Service) unwrap(record store.TenantKeyRecord) ([]byte, error) {
	material, err := s.keyring.Unwrap(record.WrappedKey, record.MasterKeyID, record.WrapContext())
	if err != nil {
		s.logger.Error("tenant key could not be unwrapped", "key_id", record.KeyID, "tenant", record.Tenant, "purpose", record.Purpose, "master_key_id", record.MasterKeyID, "error", err)
		return nil, fmt.Errorf("%w: key_id %q", ErrTenantKeyUnwrapFailed, record.KeyID)
	}
	return material, nil
}

func (s *Service) reveal(record store.TenantKeyRecord) (TenantKey, error) {
	material, err := s.unwrap(record)
	if err != nil {
		return TenantKey{}, err
	}
	return TenantKey{KeyID: record.KeyID, Tenant: record.Tenant, Purpose: record.Purpose, Generation: record.Generation, Material: material, IsActive: record.IsActive, CreatedAt: record.CreatedAt}, nil
}

func (s *Service) revealAndLog(ctx context.Context, caller Caller, action, outcome string, record store.TenantKeyRecord) (TenantKey, error) {
	tenantKey, err := s.reveal(record)
	if err != nil {
		if logErr := s.appendAccessLog(ctx, caller, action, OutcomeUnwrapFailed, record.Tenant, record.KeyID); logErr != nil {
			return TenantKey{}, errors.Join(err, logErr)
		}
		return TenantKey{}, err
	}
	if err := s.appendAccessLog(ctx, caller, action, outcome, record.Tenant, record.KeyID); err != nil {
		clear(tenantKey.Material)
		return TenantKey{}, err
	}
	return tenantKey, nil
}

func (s *Service) accessLogEntry(caller Caller, action, outcome, tenant, keyID string) store.AccessLogEntry {
	return store.AccessLogEntry{
		OccurredAt:  s.now().UTC(),
		ClientKeyID: caller.ClientKeyID,
		ClientScope: caller.Scope.Level.Name(),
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
	TenantKeyCount     int
	NeedingRewrapCount int
}

func (s *Service) VerifyAllTenantKeys(ctx context.Context) (KeyHealth, error) {
	records, err := s.store.AllTenantKeys(ctx)
	if err != nil {
		return KeyHealth{}, err
	}
	health := KeyHealth{TenantKeyCount: len(records)}
	var problems []error
	for _, record := range records {
		material, err := s.keyring.Unwrap(record.WrappedKey, record.MasterKeyID, record.WrapContext())
		if err != nil {
			problems = append(problems, err)
			continue
		}
		size := len(material)
		clear(material)
		if size != TenantKeySize {
			problems = append(problems, fmt.Errorf("tenant key %q has %d bytes instead of %d", record.KeyID, size, TenantKeySize))
			continue
		}
		if record.MasterKeyID != s.keyring.CurrentMasterKeyID() || record.WrapFormat != keywrap.WrapFormatCurrent {
			health.NeedingRewrapCount++
		}
	}
	if len(problems) > 0 {
		return health, fmt.Errorf("%d of %d tenant keys cannot be unwrapped with the configured master keys: %w", len(problems), len(records), errors.Join(firstProblems(problems, 10)...))
	}
	return health, nil
}

func firstProblems(problems []error, limit int) []error {
	if len(problems) <= limit {
		return problems
	}
	return append(problems[:limit:limit], fmt.Errorf("and %d more", len(problems)-limit))
}
