package vault

import "errors"

var (
	ErrInvalidTenant                 = errors.New("tenant must be 1 to 128 characters from A-Z a-z 0-9 . _ -")
	ErrInvalidKeyID                  = errors.New("key_id must be \"dk_\" followed by 26 characters from a-z 2-7")
	ErrDataKeyNotFound               = errors.New("data key not found")
	ErrDataKeyBelongsToAnotherTenant = errors.New("data key belongs to another tenant")
	ErrDataKeyUnwrapFailed           = errors.New("data key could not be unwrapped with the configured master keys")
	ErrBackupWriteFailed             = errors.New("data key backup object could not be written to the bucket")
	ErrBatchEmpty                    = errors.New("batch must request at least one data key")
	ErrBatchTooLarge                 = errors.New("batch requests more data keys than allowed")
	ErrBackupDoesNotMatchDatabase    = errors.New("data key backup objects do not match the database")
)
