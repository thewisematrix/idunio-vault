package clientauth

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const (
	signingKeyPrefix     = "ed25519:"
	sealingKeyPrefix     = "x25519:"
	signingSeedPrefix    = "ed25519-seed:"
	sealingPrivatePrefix = "x25519-private:"
	keyLineSeparator     = "."
	x25519KeySize        = 32
)

var (
	ErrInvalidPublicKeyLine  = errors.New("public key line must be ed25519:<32 bytes base64url>.x25519:<32 bytes base64url>")
	ErrInvalidPrivateKeyLine = errors.New("private key line must be ed25519-seed:<32 bytes base64url>.x25519-private:<32 bytes base64url>")
)

type AccessLevel int

const (
	AccessLevelRead AccessLevel = iota
	AccessLevelProvision
	AccessLevelWrite
)

const (
	AccessLevelNameRead      = "read"
	AccessLevelNameProvision = "provision"
	AccessLevelNameWrite     = "write"
)

func (l AccessLevel) Name() string {
	switch l {
	case AccessLevelProvision:
		return AccessLevelNameProvision
	case AccessLevelWrite:
		return AccessLevelNameWrite
	default:
		return AccessLevelNameRead
	}
}

type AccessScope struct {
	AllTenants bool
	Tenants    []string
	Level      AccessLevel
}

func (s AccessScope) CanWrite() bool {
	return s.Level == AccessLevelWrite
}

func (s AccessScope) CanProvision() bool {
	return s.Level == AccessLevelProvision || s.Level == AccessLevelWrite
}

func (s AccessScope) AllowsTenant(tenant string) bool {
	if s.AllTenants {
		return true
	}
	for _, allowed := range s.Tenants {
		if allowed == tenant {
			return true
		}
	}
	return false
}

type ClientKey struct {
	ID         string
	SigningKey ed25519.PublicKey
	SealingKey hpke.PublicKey
	Scope      AccessScope
}

type ClientPrivateKeys struct {
	SigningKey ed25519.PrivateKey
	SealingKey hpke.PrivateKey
}

func encode(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}

func decodeFixed(value string, size int) ([]byte, bool) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != size {
		return nil, false
	}
	return decoded, true
}

func ParsePublicKeyLine(line string) (ed25519.PublicKey, hpke.PublicKey, error) {
	signingPart, sealingPart, found := strings.Cut(strings.TrimSpace(line), keyLineSeparator)
	if !found || !strings.HasPrefix(signingPart, signingKeyPrefix) || !strings.HasPrefix(sealingPart, sealingKeyPrefix) {
		return nil, nil, ErrInvalidPublicKeyLine
	}
	signingBytes, ok := decodeFixed(strings.TrimPrefix(signingPart, signingKeyPrefix), ed25519.PublicKeySize)
	if !ok {
		return nil, nil, ErrInvalidPublicKeyLine
	}
	sealingBytes, ok := decodeFixed(strings.TrimPrefix(sealingPart, sealingKeyPrefix), x25519KeySize)
	if !ok {
		return nil, nil, ErrInvalidPublicKeyLine
	}
	sealingKey, err := hpke.DHKEM(ecdh.X25519()).NewPublicKey(sealingBytes)
	if err != nil {
		return nil, nil, ErrInvalidPublicKeyLine
	}
	if _, _, err := hpke.NewSender(sealingKey, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(tenantKeySealInfo)); err != nil {
		return nil, nil, fmt.Errorf("%w: the x25519 key cannot be used for key agreement", ErrInvalidPublicKeyLine)
	}
	return ed25519.PublicKey(signingBytes), sealingKey, nil
}

func FormatPublicKeyLine(signingKey ed25519.PublicKey, sealingKey hpke.PublicKey) string {
	return signingKeyPrefix + encode(signingKey) + keyLineSeparator + sealingKeyPrefix + encode(sealingKey.Bytes())
}

func ParsePrivateKeyLine(line string) (ClientPrivateKeys, error) {
	signingPart, sealingPart, found := strings.Cut(strings.TrimSpace(line), keyLineSeparator)
	if !found || !strings.HasPrefix(signingPart, signingSeedPrefix) || !strings.HasPrefix(sealingPart, sealingPrivatePrefix) {
		return ClientPrivateKeys{}, ErrInvalidPrivateKeyLine
	}
	seed, ok := decodeFixed(strings.TrimPrefix(signingPart, signingSeedPrefix), ed25519.SeedSize)
	if !ok {
		return ClientPrivateKeys{}, ErrInvalidPrivateKeyLine
	}
	sealingBytes, ok := decodeFixed(strings.TrimPrefix(sealingPart, sealingPrivatePrefix), x25519KeySize)
	if !ok {
		return ClientPrivateKeys{}, ErrInvalidPrivateKeyLine
	}
	sealingKey, err := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(sealingBytes)
	if err != nil {
		return ClientPrivateKeys{}, ErrInvalidPrivateKeyLine
	}
	return ClientPrivateKeys{SigningKey: ed25519.NewKeyFromSeed(seed), SealingKey: sealingKey}, nil
}

func GenerateClientKeys() (privateLine, publicLine string, err error) {
	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate ed25519 key: %w", err)
	}
	sealingKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate x25519 key: %w", err)
	}
	hpkeSealingKey, err := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(sealingKey.Bytes())
	if err != nil {
		return "", "", fmt.Errorf("load x25519 key: %w", err)
	}
	privateLine = signingSeedPrefix + encode(signingKey.Seed()) + keyLineSeparator + sealingPrivatePrefix + encode(sealingKey.Bytes())
	publicLine = FormatPublicKeyLine(signingKey.Public().(ed25519.PublicKey), hpkeSealingKey.PublicKey())
	return privateLine, publicLine, nil
}

func base64URLDecode(value string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(value)
}
