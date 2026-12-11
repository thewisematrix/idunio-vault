package vault

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/thewisematrix/idunio-vault/internal/clientauth"
	"github.com/thewisematrix/idunio-vault/internal/store"
)

const (
	BatchKeySize                = 32
	MaxUnsealBatchSize          = 1000
	MaxSealedBatchKeyCharacters = 128
)

var batchIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

type SealedBatchKey struct {
	BatchID         string
	QuarantineKeyID string
	SealedBatchKey  string
}

type UnsealedBatchKey struct {
	BatchID         string
	QuarantineKeyID string
	Material        []byte
}

type FailedBatchKey struct {
	BatchID         string
	QuarantineKeyID string
	Reason          error
}

type UnsealResult struct {
	BatchKeys       []UnsealedBatchKey
	FailedBatchKeys []FailedBatchKey
}

func ClearUnsealedBatchKeys(batchKeys []UnsealedBatchKey) {
	for _, batchKey := range batchKeys {
		clear(batchKey.Material)
	}
}

func (s *Service) GetQuarantinePublicKey(ctx context.Context, caller Caller, tenant string) (TenantKeyMetadata, error) {
	if err := s.authorizeTenant(ctx, caller, ActionGetQuarantinePublicKey, tenant, ""); err != nil {
		return TenantKeyMetadata{}, err
	}
	record, err := s.store.ActiveTenantKey(ctx, tenant, PurposeQuarantine)
	if errors.Is(err, store.ErrTenantKeyNotFound) {
		if logErr := s.appendAccessLog(ctx, caller, ActionGetQuarantinePublicKey, OutcomeNotProvisioned, tenant, ""); logErr != nil {
			return TenantKeyMetadata{}, logErr
		}
		return TenantKeyMetadata{}, ErrTenantKeyNotProvisioned
	}
	if err != nil {
		return TenantKeyMetadata{}, err
	}
	metadata, err := s.metadataWithPublicKey(record)
	if err != nil {
		if logErr := s.appendAccessLog(ctx, caller, ActionGetQuarantinePublicKey, OutcomeUnwrapFailed, tenant, record.KeyID); logErr != nil {
			return TenantKeyMetadata{}, errors.Join(err, logErr)
		}
		return TenantKeyMetadata{}, err
	}
	if err := s.appendAccessLog(ctx, caller, ActionGetQuarantinePublicKey, OutcomeReturned, tenant, record.KeyID); err != nil {
		return TenantKeyMetadata{}, err
	}
	return metadata, nil
}

func validateSealedBatchKeys(sealedBatchKeys []SealedBatchKey) error {
	if len(sealedBatchKeys) == 0 {
		return ErrBatchEmpty
	}
	if len(sealedBatchKeys) > MaxUnsealBatchSize {
		return fmt.Errorf("%w: at most %d, got %d", ErrBatchTooLarge, MaxUnsealBatchSize, len(sealedBatchKeys))
	}
	for index, sealed := range sealedBatchKeys {
		if !batchIDPattern.MatchString(sealed.BatchID) {
			return fmt.Errorf("sealed_batch_keys[%d]: %w", index, ErrInvalidBatchID)
		}
		if err := ValidateKeyID(PurposeQuarantine, sealed.QuarantineKeyID); err != nil {
			return fmt.Errorf("sealed_batch_keys[%d]: %w", index, err)
		}
		if len(sealed.SealedBatchKey) > MaxSealedBatchKeyCharacters {
			return fmt.Errorf("sealed_batch_keys[%d]: %w (at most %d characters)", index, ErrSealedBatchKeyTooLarge, MaxSealedBatchKeyCharacters)
		}
	}
	return nil
}

func (s *Service) UnsealQuarantineBatchKeys(ctx context.Context, caller Caller, tenant string, sealedBatchKeys []SealedBatchKey) (UnsealResult, error) {
	if err := ValidateTenant(tenant); err != nil {
		return UnsealResult{}, err
	}
	if err := validateSealedBatchKeys(sealedBatchKeys); err != nil {
		return UnsealResult{}, err
	}
	if err := s.authorizeTenant(ctx, caller, ActionUnsealQuarantineBatchKey, tenant, ""); err != nil {
		return UnsealResult{}, err
	}
	keyIDs := make([]string, 0, len(sealedBatchKeys))
	seenKeyIDs := map[string]bool{}
	for _, sealed := range sealedBatchKeys {
		if !seenKeyIDs[sealed.QuarantineKeyID] {
			seenKeyIDs[sealed.QuarantineKeyID] = true
			keyIDs = append(keyIDs, sealed.QuarantineKeyID)
		}
	}
	records, err := s.store.TenantKeysByID(ctx, keyIDs)
	if err != nil {
		return UnsealResult{}, err
	}
	privateKeys := map[string][]byte{}
	defer func() {
		for _, material := range privateKeys {
			clear(material)
		}
	}()

	result := UnsealResult{BatchKeys: []UnsealedBatchKey{}, FailedBatchKeys: []FailedBatchKey{}}
	entries := make([]store.AccessLogEntry, 0, len(sealedBatchKeys))
	var unwrapFailure error
	for _, sealed := range sealedBatchKeys {
		record, found := records[sealed.QuarantineKeyID]
		var outcome string
		switch {
		case !found:
			outcome = OutcomeNotFound
			result.FailedBatchKeys = append(result.FailedBatchKeys, FailedBatchKey{BatchID: sealed.BatchID, QuarantineKeyID: sealed.QuarantineKeyID, Reason: ErrQuarantineKeyNotFound})
		case record.Tenant != tenant || record.Purpose != PurposeQuarantine:
			outcome = OutcomeTenantMismatch
			result.FailedBatchKeys = append(result.FailedBatchKeys, FailedBatchKey{BatchID: sealed.BatchID, QuarantineKeyID: sealed.QuarantineKeyID, Reason: ErrQuarantineKeyNotFound})
		default:
			material, cached := privateKeys[record.KeyID]
			if !cached {
				material, err = s.unwrap(record)
				if err != nil {
					outcome = OutcomeUnwrapFailed
					if unwrapFailure == nil {
						unwrapFailure = err
					}
					break
				}
				privateKeys[record.KeyID] = material
			}
			batchKey, err := openQuarantineBatchKey(material, tenant, sealed)
			if err != nil {
				outcome = OutcomeDoesNotOpen
				result.FailedBatchKeys = append(result.FailedBatchKeys, FailedBatchKey{BatchID: sealed.BatchID, QuarantineKeyID: sealed.QuarantineKeyID, Reason: ErrSealedBatchKeyDoesNotOpen})
				break
			}
			outcome = OutcomeReturned
			result.BatchKeys = append(result.BatchKeys, UnsealedBatchKey{BatchID: sealed.BatchID, QuarantineKeyID: sealed.QuarantineKeyID, Material: batchKey})
		}
		entries = append(entries, s.accessLogEntry(caller, ActionUnsealQuarantineBatchKey, outcome, tenant, sealed.QuarantineKeyID))
	}
	if err := s.store.AppendAccessLog(ctx, entries); err != nil {
		ClearUnsealedBatchKeys(result.BatchKeys)
		return UnsealResult{}, fmt.Errorf("record access log: %w", err)
	}
	if unwrapFailure != nil {
		ClearUnsealedBatchKeys(result.BatchKeys)
		return UnsealResult{}, unwrapFailure
	}
	return result, nil
}

func openQuarantineBatchKey(privateMaterial []byte, tenant string, sealed SealedBatchKey) ([]byte, error) {
	privateKey, err := clientauth.X25519PrivateKey(privateMaterial)
	if err != nil {
		return nil, err
	}
	batchKey, err := clientauth.OpenQuarantineBatchKey(privateKey, clientauth.QuarantineBatchKeyBinding{
		Tenant:          tenant,
		QuarantineKeyID: sealed.QuarantineKeyID,
		BatchID:         sealed.BatchID,
	}, sealed.SealedBatchKey)
	if err != nil {
		return nil, err
	}
	if len(batchKey) != BatchKeySize {
		clear(batchKey)
		return nil, clientauth.ErrSealedKeyDoesNotOpen
	}
	return batchKey, nil
}
