package vault

import "errors"

var (
	ErrInvalidTenant              = errors.New("tenant must be 1 to 128 characters from A-Z a-z 0-9 . _ -")
	ErrInvalidPurpose             = errors.New("purpose must be index, encryption or quarantine")
	ErrPurposeNotRevealable       = errors.New("quarantine private keys never leave the vault; read the public key with GET /v1/tenants/{tenant}/quarantine-public-key and open batch keys with POST /v1/tenants/{tenant}/quarantine-keys/unseal")
	ErrInvalidKeyID               = errors.New("key_id must be ik_ (index), ek_ (encryption) or qk_ (quarantine) followed by 26 characters from a-z 2-7, with the prefix of its purpose")
	ErrTenantKeyNotFound          = errors.New("tenant key not found for this tenant and purpose")
	ErrTenantKeyNotProvisioned    = errors.New("the tenant has no key of this purpose yet; a client key whose scope ends in :provision or :write must provision the tenant first, for example with idunio-vault admin provision-tenant")
	ErrTenantKeyUnwrapFailed      = errors.New("tenant key could not be unwrapped with the configured master keys")
	ErrBackupWriteFailed          = errors.New("tenant key backup object could not be written to the bucket")
	ErrBatchEmpty                 = errors.New("batch must have at least one entry")
	ErrBatchTooLarge              = errors.New("batch has more entries than allowed")
	ErrBackupDoesNotMatchDatabase = errors.New("tenant key backup objects do not match the database")
	ErrBackupPrefixEmpty          = errors.New("the database has tenant keys but the backup prefix has no tenant key objects; check VAULT_BACKUP_URL, or copy the tenant-keys/ objects to the new prefix before starting")
	ErrTenantNotAllowed           = errors.New("the client key is not allowed to use this tenant")
	ErrReadOnlyClient             = errors.New("the client key is read-only; provisioning a tenant needs a client key whose scope in VAULT_CLIENT_PUBLIC_KEYS ends in :provision or :write, and creating a new generation needs :write")
	ErrProvisionOnlyClient        = errors.New("the client key can only read keys and provision tenants; creating a new generation needs a client key whose scope in VAULT_CLIENT_PUBLIC_KEYS ends in :write")
	ErrCreationPaused             = errors.New("tenant key creation is paused because this instance cannot renew its lease on the backup bucket; existing keys can still be read")
	ErrCreationRateLimited        = errors.New("the client key exceeded its tenant key creation rate")
	ErrInvalidBatchID             = errors.New("batch_id must be 1 to 128 characters from A-Z a-z 0-9 . _ -")
	ErrSealedBatchKeyTooLarge     = errors.New("sealed_batch_key is longer than a sealed 32-byte batch key")
	ErrQuarantineKeyNotFound      = errors.New("quarantine key not found for this tenant")
	ErrSealedBatchKeyDoesNotOpen  = errors.New("sealed batch key does not open with this quarantine key, tenant and batch id")
)
