package vault

import "errors"

var (
	ErrInvalidTenant              = errors.New("tenant must be 1 to 128 characters from A-Z a-z 0-9 . _ -")
	ErrInvalidKeyID               = errors.New("key_id must be \"dk_\" followed by 26 characters from a-z 2-7")
	ErrDataKeyNotFound            = errors.New("data key not found for this tenant")
	ErrDataKeyUnwrapFailed        = errors.New("data key could not be unwrapped with the configured master keys")
	ErrBackupWriteFailed          = errors.New("data key backup object could not be written to the bucket")
	ErrBatchEmpty                 = errors.New("batch must request at least one data key")
	ErrBatchTooLarge              = errors.New("batch requests more data keys than allowed")
	ErrBackupDoesNotMatchDatabase = errors.New("data key backup objects do not match the database")
	ErrBackupPrefixEmpty          = errors.New("the database has data keys but the backup prefix has no data key objects; check VAULT_BACKUP_URL, or copy the data-keys/ objects to the new prefix before starting")
	ErrTenantNotAllowed           = errors.New("the client key is not allowed to use this tenant")
	ErrReadOnlyClient             = errors.New("the client key is read-only and cannot create data keys")
	ErrCreationPaused             = errors.New("data key creation is paused because this instance cannot renew its lease on the backup bucket; existing keys can still be read")
	ErrCreationRateLimited        = errors.New("the client key exceeded its data key creation rate")
)
