package keywrap

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
)

const (
	MasterKeySize = 32
	nonceSize     = 12
	aadLabel      = "idunio-vault/data-key/v1"
)

var (
	ErrMasterKeyNotConfigured = errors.New("master key not configured")
	ErrUnwrapFailed           = errors.New("data key could not be unwrapped: the configured master key material does not match, or the wrapped key, key id or tenant was altered")
	ErrNoMasterKeys           = errors.New("at least one master key is required")
)

type MasterKey struct {
	ID       string
	Material []byte
}

type Keyring struct {
	currentID string
	aeads     map[string]cipher.AEAD
}

func NewKeyring(masterKeys []MasterKey) (*Keyring, error) {
	if len(masterKeys) == 0 {
		return nil, ErrNoMasterKeys
	}
	keyring := &Keyring{currentID: masterKeys[0].ID, aeads: make(map[string]cipher.AEAD, len(masterKeys))}
	for _, masterKey := range masterKeys {
		if len(masterKey.Material) != MasterKeySize {
			return nil, fmt.Errorf("master key %q must be exactly %d bytes", masterKey.ID, MasterKeySize)
		}
		if _, duplicated := keyring.aeads[masterKey.ID]; duplicated {
			return nil, fmt.Errorf("master key id %q is configured more than once", masterKey.ID)
		}
		block, err := aes.NewCipher(masterKey.Material)
		if err != nil {
			return nil, fmt.Errorf("master key %q: cannot create AES cipher", masterKey.ID)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("master key %q: cannot create AES-GCM", masterKey.ID)
		}
		keyring.aeads[masterKey.ID] = aead
	}
	return keyring, nil
}

func (k *Keyring) CurrentMasterKeyID() string {
	return k.currentID
}

func (k *Keyring) HasMasterKey(masterKeyID string) bool {
	_, ok := k.aeads[masterKeyID]
	return ok
}

func (k *Keyring) Wrap(dataKey []byte, keyID, tenant string) (wrappedKey []byte, masterKeyID string, err error) {
	aead := k.aeads[k.currentID]
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, "", fmt.Errorf("generate wrapping nonce: %w", err)
	}
	return aead.Seal(nonce, nonce, dataKey, associatedData(keyID, tenant)), k.currentID, nil
}

func (k *Keyring) Unwrap(wrappedKey []byte, masterKeyID, keyID, tenant string) ([]byte, error) {
	aead, ok := k.aeads[masterKeyID]
	if !ok {
		return nil, fmt.Errorf("data key %q is wrapped by master key %q: %w", keyID, masterKeyID, ErrMasterKeyNotConfigured)
	}
	if len(wrappedKey) < nonceSize+aead.Overhead() {
		return nil, fmt.Errorf("data key %q: %w", keyID, ErrUnwrapFailed)
	}
	dataKey, err := aead.Open(nil, wrappedKey[:nonceSize], wrappedKey[nonceSize:], associatedData(keyID, tenant))
	if err != nil {
		return nil, fmt.Errorf("data key %q with master key %q: %w", keyID, masterKeyID, ErrUnwrapFailed)
	}
	return dataKey, nil
}

func associatedData(keyID, tenant string) []byte {
	aad := make([]byte, 0, len(aadLabel)+len(keyID)+len(tenant)+2)
	aad = append(aad, aadLabel...)
	aad = append(aad, 0)
	aad = append(aad, keyID...)
	aad = append(aad, 0)
	aad = append(aad, tenant...)
	return aad
}
