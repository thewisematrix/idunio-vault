package clientauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	HeaderClientKeyID = "Vault-Client-Key-Id"
	HeaderTimestamp   = "Vault-Timestamp"
	HeaderNonce       = "Vault-Nonce"
	HeaderSignature   = "Vault-Signature"

	requestSignatureLabel = "IDUNIO-VAULT-REQUEST-V1"
	MaxClockSkew          = 5 * time.Minute
	nonceSize             = 16
	nonceRetention        = 2*MaxClockSkew + time.Minute
	defaultNonceCapacity  = 1_000_000
)

var (
	ErrSignatureHeadersMissing = errors.New("signed request headers are missing")
	ErrMalformedSignedRequest  = errors.New("signed request headers are malformed")
	ErrUnknownClientKey        = errors.New("client key id is not configured")
	ErrInvalidSignature        = errors.New("request signature does not verify")
	ErrTimestampOutOfRange     = errors.New("request timestamp is outside the allowed clock skew")
	ErrTimestampBeforeStart    = errors.New("request timestamp is earlier than the start of the vault process")
	ErrNonceReused             = errors.New("request nonce was already used")
	ErrNonceCacheFull          = errors.New("too many recent requests to track their nonces")
)

type SignedRequest struct {
	Method      string
	RequestURI  string
	Body        []byte
	ClientKeyID string
	Timestamp   string
	Nonce       string
	Signature   string
}

func CanonicalRequest(method, requestURI string, body []byte, timestamp, nonce, clientKeyID string) []byte {
	bodyHash := sha256.Sum256(body)
	return []byte(strings.Join([]string{
		requestSignatureLabel,
		method,
		requestURI,
		hex.EncodeToString(bodyHash[:]),
		timestamp,
		nonce,
		clientKeyID,
	}, "\n"))
}

type SignatureHeaders struct {
	ClientKeyID string
	Timestamp   string
	Nonce       string
	Signature   string
}

func SignRequest(signingKey ed25519.PrivateKey, clientKeyID, method, requestURI string, body []byte, now time.Time) (SignatureHeaders, error) {
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return SignatureHeaders{}, fmt.Errorf("generate nonce: %w", err)
	}
	headers := SignatureHeaders{
		ClientKeyID: clientKeyID,
		Timestamp:   now.UTC().Format(time.RFC3339),
		Nonce:       encode(nonce),
	}
	signature := ed25519.Sign(signingKey, CanonicalRequest(method, requestURI, body, headers.Timestamp, headers.Nonce, clientKeyID))
	headers.Signature = encode(signature)
	return headers, nil
}

type ClientKeySet struct {
	byID map[string]ClientKey
}

func NewClientKeySet(clientKeys []ClientKey) *ClientKeySet {
	set := &ClientKeySet{byID: make(map[string]ClientKey, len(clientKeys))}
	for _, clientKey := range clientKeys {
		set.byID[clientKey.ID] = clientKey
	}
	return set
}

type Verifier struct {
	keys      atomic.Pointer[ClientKeySet]
	nonces    *nonceCache
	now       func() time.Time
	startedAt time.Time
}

func NewVerifier(clientKeys []ClientKey, now func() time.Time, startedAt time.Time) *Verifier {
	verifier := &Verifier{nonces: newNonceCache(defaultNonceCapacity), now: now, startedAt: startedAt}
	verifier.keys.Store(NewClientKeySet(clientKeys))
	return verifier
}

func (v *Verifier) ReplaceClientKeys(clientKeys []ClientKey) {
	v.keys.Store(NewClientKeySet(clientKeys))
}

func (v *Verifier) Verify(request SignedRequest) (ClientKey, error) {
	if request.ClientKeyID == "" && request.Timestamp == "" && request.Nonce == "" && request.Signature == "" {
		return ClientKey{}, ErrSignatureHeadersMissing
	}
	if request.ClientKeyID == "" || request.Timestamp == "" || request.Nonce == "" || request.Signature == "" {
		return ClientKey{}, fmt.Errorf("%w: send %s, %s, %s and %s together", ErrMalformedSignedRequest, HeaderClientKeyID, HeaderTimestamp, HeaderNonce, HeaderSignature)
	}
	timestamp, err := time.Parse(time.RFC3339, request.Timestamp)
	if err != nil || !strings.HasSuffix(request.Timestamp, "Z") {
		return ClientKey{}, fmt.Errorf("%w: %s must be RFC 3339 in UTC, such as 2026-12-11T10:00:00Z", ErrMalformedSignedRequest, HeaderTimestamp)
	}
	if _, ok := decodeFixed(request.Nonce, nonceSize); !ok {
		return ClientKey{}, fmt.Errorf("%w: %s must be 16 random bytes in base64url without padding", ErrMalformedSignedRequest, HeaderNonce)
	}
	signature, ok := decodeFixed(request.Signature, ed25519.SignatureSize)
	if !ok {
		return ClientKey{}, fmt.Errorf("%w: %s must be a 64-byte Ed25519 signature in base64url without padding", ErrMalformedSignedRequest, HeaderSignature)
	}
	clientKey, found := v.keys.Load().byID[request.ClientKeyID]
	if !found {
		return ClientKey{}, ErrUnknownClientKey
	}
	canonical := CanonicalRequest(request.Method, request.RequestURI, request.Body, request.Timestamp, request.Nonce, request.ClientKeyID)
	if !ed25519.Verify(clientKey.SigningKey, canonical, signature) {
		return ClientKey{}, ErrInvalidSignature
	}
	now := v.now()
	if timestamp.Before(now.Add(-MaxClockSkew)) || timestamp.After(now.Add(MaxClockSkew)) {
		return ClientKey{}, ErrTimestampOutOfRange
	}
	if timestamp.Before(v.startedAt) {
		return ClientKey{}, ErrTimestampBeforeStart
	}
	if err := v.nonces.remember(request.ClientKeyID+"\x00"+request.Nonce, now); err != nil {
		return ClientKey{}, err
	}
	return clientKey, nil
}

type nonceCache struct {
	mu        sync.Mutex
	expiries  map[string]time.Time
	capacity  int
	lastSweep time.Time
}

func newNonceCache(capacity int) *nonceCache {
	return &nonceCache{expiries: map[string]time.Time{}, capacity: capacity}
}

func (c *nonceCache) remember(key string, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.lastSweep) > time.Minute || len(c.expiries) >= c.capacity {
		for stored, expiry := range c.expiries {
			if now.After(expiry) {
				delete(c.expiries, stored)
			}
		}
		c.lastSweep = now
	}
	if expiry, seen := c.expiries[key]; seen && now.Before(expiry) {
		return ErrNonceReused
	}
	if len(c.expiries) >= c.capacity {
		return ErrNonceCacheFull
	}
	c.expiries[key] = now.Add(nonceRetention)
	return nil
}
