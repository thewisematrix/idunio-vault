package clientauth

import (
	"crypto/hpke"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	SealingAlgorithm = "HPKE-Base-DHKEM-X25519-HKDF-SHA256-AES-256-GCM"
	sealInfo         = "idunio-vault/sealed-data-key/v1"
	sealAADLabel     = "IDUNIO-VAULT-SEALED-DATA-KEY-V1"
	x25519EncSize    = 32
)

var ErrSealedDataKeyDoesNotOpen = errors.New("sealed data key does not open with this private key and binding")

type SealBinding struct {
	ClientKeyID  string
	RequestNonce string
	Tenant       string
	KeyID        string
	Generation   int64
	CreatedAt    string
}

func (b SealBinding) associatedData() []byte {
	return []byte(strings.Join([]string{
		sealAADLabel,
		b.ClientKeyID,
		b.RequestNonce,
		b.Tenant,
		b.KeyID,
		strconv.FormatInt(b.Generation, 10),
		b.CreatedAt,
	}, "\n"))
}

func SealDataKey(recipient hpke.PublicKey, binding SealBinding, dataKey []byte) (string, error) {
	encapsulatedKey, sender, err := hpke.NewSender(recipient, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(sealInfo))
	if err != nil {
		return "", fmt.Errorf("seal data key %q: %w", binding.KeyID, err)
	}
	ciphertext, err := sender.Seal(binding.associatedData(), dataKey)
	if err != nil {
		return "", fmt.Errorf("seal data key %q: %w", binding.KeyID, err)
	}
	return encode(append(encapsulatedKey, ciphertext...)), nil
}

func OpenSealedDataKey(recipient hpke.PrivateKey, binding SealBinding, sealed string) ([]byte, error) {
	decoded, err := base64URLDecode(sealed)
	if err != nil || len(decoded) <= x25519EncSize {
		return nil, ErrSealedDataKeyDoesNotOpen
	}
	receiver, err := hpke.NewRecipient(decoded[:x25519EncSize], recipient, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(sealInfo))
	if err != nil {
		return nil, ErrSealedDataKeyDoesNotOpen
	}
	dataKey, err := receiver.Open(binding.associatedData(), decoded[x25519EncSize:])
	if err != nil {
		return nil, ErrSealedDataKeyDoesNotOpen
	}
	return dataKey, nil
}
