package clientauth

import (
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	SealingAlgorithm = "HPKE-Base-DHKEM-X25519-HKDF-SHA256-AES-256-GCM"
	x25519EncSize    = 32

	tenantKeySealInfo     = "idunio-vault/sealed-tenant-key/v1"
	tenantKeySealAADLabel = "IDUNIO-VAULT-SEALED-TENANT-KEY-V1"

	quarantineBatchKeySealInfo     = "idunio-vault/quarantine-batch-key/v1"
	quarantineBatchKeySealAADLabel = "IDUNIO-VAULT-QUARANTINE-BATCH-KEY-V1"

	unsealedBatchKeySealInfo     = "idunio-vault/unsealed-batch-key/v1"
	unsealedBatchKeySealAADLabel = "IDUNIO-VAULT-UNSEALED-BATCH-KEY-V1"
)

var (
	ErrSealedKeyDoesNotOpen    = errors.New("sealed key does not open with this private key and binding")
	ErrInvalidX25519PublicKey  = errors.New("x25519 public key must be 32 bytes in base64url without padding")
	ErrInvalidX25519PrivateKey = errors.New("x25519 private key must be 32 bytes")
)

type TenantKeySealBinding struct {
	ClientKeyID  string
	RequestNonce string
	Tenant       string
	Purpose      string
	KeyID        string
	Generation   int64
	CreatedAt    string
}

func (b TenantKeySealBinding) associatedData() []byte {
	return joinLines(tenantKeySealAADLabel, b.ClientKeyID, b.RequestNonce, b.Tenant, b.Purpose, b.KeyID, strconv.FormatInt(b.Generation, 10), b.CreatedAt)
}

type QuarantineBatchKeyBinding struct {
	Tenant          string
	QuarantineKeyID string
	BatchID         string
}

func (b QuarantineBatchKeyBinding) associatedData() []byte {
	return joinLines(quarantineBatchKeySealAADLabel, b.Tenant, b.QuarantineKeyID, b.BatchID)
}

type UnsealedBatchKeyBinding struct {
	ClientKeyID     string
	RequestNonce    string
	Tenant          string
	QuarantineKeyID string
	BatchID         string
}

func (b UnsealedBatchKeyBinding) associatedData() []byte {
	return joinLines(unsealedBatchKeySealAADLabel, b.ClientKeyID, b.RequestNonce, b.Tenant, b.QuarantineKeyID, b.BatchID)
}

func joinLines(lines ...string) []byte {
	return []byte(strings.Join(lines, "\n"))
}

func seal(recipient hpke.PublicKey, info string, associatedData, plaintext []byte) (string, error) {
	encapsulatedKey, sender, err := hpke.NewSender(recipient, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info))
	if err != nil {
		return "", err
	}
	ciphertext, err := sender.Seal(associatedData, plaintext)
	if err != nil {
		return "", err
	}
	return encode(append(encapsulatedKey, ciphertext...)), nil
}

func open(recipient hpke.PrivateKey, info string, associatedData []byte, sealed string) ([]byte, error) {
	decoded, err := base64URLDecode(sealed)
	if err != nil || len(decoded) <= x25519EncSize {
		return nil, ErrSealedKeyDoesNotOpen
	}
	receiver, err := hpke.NewRecipient(decoded[:x25519EncSize], recipient, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info))
	if err != nil {
		return nil, ErrSealedKeyDoesNotOpen
	}
	plaintext, err := receiver.Open(associatedData, decoded[x25519EncSize:])
	if err != nil {
		return nil, ErrSealedKeyDoesNotOpen
	}
	return plaintext, nil
}

func SealTenantKey(recipient hpke.PublicKey, binding TenantKeySealBinding, tenantKey []byte) (string, error) {
	sealed, err := seal(recipient, tenantKeySealInfo, binding.associatedData(), tenantKey)
	if err != nil {
		return "", fmt.Errorf("seal tenant key %q: %w", binding.KeyID, err)
	}
	return sealed, nil
}

func OpenSealedTenantKey(recipient hpke.PrivateKey, binding TenantKeySealBinding, sealed string) ([]byte, error) {
	return open(recipient, tenantKeySealInfo, binding.associatedData(), sealed)
}

func SealQuarantineBatchKey(quarantinePublicKey hpke.PublicKey, binding QuarantineBatchKeyBinding, batchKey []byte) (string, error) {
	sealed, err := seal(quarantinePublicKey, quarantineBatchKeySealInfo, binding.associatedData(), batchKey)
	if err != nil {
		return "", fmt.Errorf("seal the key of batch %q: %w", binding.BatchID, err)
	}
	return sealed, nil
}

func OpenQuarantineBatchKey(quarantinePrivateKey hpke.PrivateKey, binding QuarantineBatchKeyBinding, sealed string) ([]byte, error) {
	return open(quarantinePrivateKey, quarantineBatchKeySealInfo, binding.associatedData(), sealed)
}

func SealUnsealedBatchKey(recipient hpke.PublicKey, binding UnsealedBatchKeyBinding, batchKey []byte) (string, error) {
	sealed, err := seal(recipient, unsealedBatchKeySealInfo, binding.associatedData(), batchKey)
	if err != nil {
		return "", fmt.Errorf("seal the key of batch %q for the client: %w", binding.BatchID, err)
	}
	return sealed, nil
}

func OpenUnsealedBatchKey(recipient hpke.PrivateKey, binding UnsealedBatchKeyBinding, sealed string) ([]byte, error) {
	return open(recipient, unsealedBatchKeySealInfo, binding.associatedData(), sealed)
}

func X25519PrivateKey(material []byte) (hpke.PrivateKey, error) {
	if len(material) != x25519KeySize {
		return nil, ErrInvalidX25519PrivateKey
	}
	privateKey, err := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(material)
	if err != nil {
		return nil, ErrInvalidX25519PrivateKey
	}
	return privateKey, nil
}

func X25519PublicKeyBytes(privateMaterial []byte) ([]byte, error) {
	privateKey, err := ecdh.X25519().NewPrivateKey(privateMaterial)
	if err != nil {
		return nil, ErrInvalidX25519PrivateKey
	}
	return privateKey.PublicKey().Bytes(), nil
}

func ParseX25519PublicKey(encoded string) (hpke.PublicKey, error) {
	raw, ok := decodeFixed(encoded, x25519KeySize)
	if !ok {
		return nil, ErrInvalidX25519PublicKey
	}
	publicKey, err := hpke.DHKEM(ecdh.X25519()).NewPublicKey(raw)
	if err != nil {
		return nil, ErrInvalidX25519PublicKey
	}
	return publicKey, nil
}

func EncodeKeyBytes(raw []byte) string {
	return encode(raw)
}
