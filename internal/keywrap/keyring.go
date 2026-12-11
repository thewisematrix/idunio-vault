package keywrap

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
)

const (
	MasterKeySize       = 32
	AccessLogMACKeySize = 32
	nonceSize           = 12

	WrapFormatCurrent = 3

	tenantKeyLabel       = "idunio-vault/tenant-key/v3"
	accessLogMACKeyLabel = "idunio-vault/access-log-mac/v1"
)

var (
	ErrMasterKeyNotConfigured = errors.New("master key not configured")
	ErrUnwrapFailed           = errors.New("tenant key could not be unwrapped: the configured master key material does not match, or the wrapped key or its key id, tenant, purpose, generation or creation time was altered")
	ErrNoMasterKeys           = errors.New("at least one master key is required")
	ErrUnsupportedWrapFormat  = errors.New("unsupported wrap format")
)

type MasterKey struct {
	ID       string
	Material []byte
}

type WrapContext struct {
	KeyID      string
	Tenant     string
	Purpose    string
	Generation int64
	CreatedAt  string
	Format     int
}

type Keyring struct {
	currentID        string
	aeads            map[string]cipher.AEAD
	accessLogMACKeys map[string][]byte
}

func NewKeyring(masterKeys []MasterKey) (*Keyring, error) {
	if len(masterKeys) == 0 {
		return nil, ErrNoMasterKeys
	}
	keyring := &Keyring{
		currentID:        masterKeys[0].ID,
		aeads:            make(map[string]cipher.AEAD, len(masterKeys)),
		accessLogMACKeys: make(map[string][]byte, len(masterKeys)),
	}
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
		macKey, err := hkdf.Key(sha256.New, masterKey.Material, nil, accessLogMACKeyLabel, AccessLogMACKeySize)
		if err != nil {
			return nil, fmt.Errorf("master key %q: cannot derive the access log key", masterKey.ID)
		}
		keyring.aeads[masterKey.ID] = aead
		keyring.accessLogMACKeys[masterKey.ID] = macKey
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

func (k *Keyring) AccessLogMACKey(masterKeyID string) ([]byte, error) {
	key, ok := k.accessLogMACKeys[masterKeyID]
	if !ok {
		return nil, fmt.Errorf("access log key of master key %q: %w", masterKeyID, ErrMasterKeyNotConfigured)
	}
	return key, nil
}

func (k *Keyring) Wrap(tenantKey []byte, wrapContext WrapContext) (wrappedKey []byte, masterKeyID string, err error) {
	aad, err := associatedData(wrapContext)
	if err != nil {
		return nil, "", err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, "", fmt.Errorf("generate wrapping nonce: %w", err)
	}
	return k.aeads[k.currentID].Seal(nonce, nonce, tenantKey, aad), k.currentID, nil
}

func (k *Keyring) Unwrap(wrappedKey []byte, masterKeyID string, wrapContext WrapContext) ([]byte, error) {
	aead, ok := k.aeads[masterKeyID]
	if !ok {
		return nil, fmt.Errorf("tenant key %q is wrapped by master key %q: %w", wrapContext.KeyID, masterKeyID, ErrMasterKeyNotConfigured)
	}
	aad, err := associatedData(wrapContext)
	if err != nil {
		return nil, err
	}
	if len(wrappedKey) < nonceSize+aead.Overhead() {
		return nil, fmt.Errorf("tenant key %q: %w", wrapContext.KeyID, ErrUnwrapFailed)
	}
	tenantKey, err := aead.Open(nil, wrappedKey[:nonceSize], wrappedKey[nonceSize:], aad)
	if err != nil {
		return nil, fmt.Errorf("tenant key %q with master key %q: %w", wrapContext.KeyID, masterKeyID, ErrUnwrapFailed)
	}
	return tenantKey, nil
}

func associatedData(wrapContext WrapContext) ([]byte, error) {
	if wrapContext.Format != WrapFormatCurrent {
		return nil, fmt.Errorf("tenant key %q has wrap format %d, only format %d exists: %w", wrapContext.KeyID, wrapContext.Format, WrapFormatCurrent, ErrUnsupportedWrapFormat)
	}
	fields := []string{tenantKeyLabel, wrapContext.KeyID, wrapContext.Tenant, wrapContext.Purpose, strconv.FormatInt(wrapContext.Generation, 10), wrapContext.CreatedAt}
	aad := make([]byte, 0, 160)
	for index, field := range fields {
		if index > 0 {
			aad = append(aad, 0)
		}
		aad = append(aad, field...)
	}
	return aad, nil
}
