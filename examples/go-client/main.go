package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	requestSignatureLabel = "IDUNIO-VAULT-REQUEST-V1"
	x25519EncSize         = 32

	tenantKeySealInfo     = "idunio-vault/sealed-tenant-key/v1"
	tenantKeySealAADLabel = "IDUNIO-VAULT-SEALED-TENANT-KEY-V1"

	quarantineSealInfo     = "idunio-vault/quarantine-batch-key/v1"
	quarantineSealAADLabel = "IDUNIO-VAULT-QUARANTINE-BATCH-KEY-V1"

	unsealedSealInfo     = "idunio-vault/unsealed-batch-key/v1"
	unsealedSealAADLabel = "IDUNIO-VAULT-UNSEALED-BATCH-KEY-V1"

	indexTokenVersion      = "idx1"
	encryptedValueVersion  = "enc1"
	indexTokenDomain       = "idunio-vault/index-token/v1"
	encryptedValueDomain   = "idunio-vault/encrypted-value/v1"
	signedBeforeStartError = "request_signed_before_vault_start"
)

var encoding = base64.RawURLEncoding

type Client struct {
	BaseURL    string
	KeyID      string
	SigningKey ed25519.PrivateKey
	SealingKey hpke.PrivateKey
	HTTP       *http.Client
}

type TenantKey struct {
	KeyID      string
	Tenant     string
	Purpose    string
	Generation int64
	IsActive   bool
	CreatedAt  string
	Material   []byte
}

type KeyReference struct {
	Tenant  string `json:"tenant"`
	Purpose string `json:"purpose"`
	KeyID   string `json:"key_id"`
}

type QuarantinePublicKey struct {
	KeyID      string `json:"key_id"`
	Tenant     string `json:"tenant"`
	Generation int64  `json:"generation"`
	PublicKey  string `json:"public_key"`
	CreatedAt  string `json:"created_at"`
}

type SealedBatchKey struct {
	BatchID         string `json:"batch_id"`
	QuarantineKeyID string `json:"quarantine_key_id"`
	SealedBatchKey  string `json:"sealed_batch_key"`
}

type sealedTenantKey struct {
	KeyID      string `json:"key_id"`
	Tenant     string `json:"tenant"`
	Purpose    string `json:"purpose"`
	Generation int64  `json:"generation"`
	SealedKey  string `json:"sealed_key"`
	IsActive   bool   `json:"is_active"`
	CreatedAt  string `json:"created_at"`
}

type VaultError struct {
	Status  int
	Code    string
	Message string
}

func (e *VaultError) Error() string {
	return fmt.Sprintf("vault answered %d %s: %s", e.Status, e.Code, e.Message)
}

func GenerateKeys() (privateLine, publicLine string, err error) {
	signingPublic, signingPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	sealingPrivate, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	privateLine = "ed25519-seed:" + encoding.EncodeToString(signingPrivate.Seed()) + ".x25519-private:" + encoding.EncodeToString(sealingPrivate.Bytes())
	publicLine = "ed25519:" + encoding.EncodeToString(signingPublic) + ".x25519:" + encoding.EncodeToString(sealingPrivate.PublicKey().Bytes())
	return privateLine, publicLine, nil
}

func ParsePrivateLine(line string) (ed25519.PrivateKey, hpke.PrivateKey, error) {
	signingPart, sealingPart, found := strings.Cut(strings.TrimSpace(line), ".")
	if !found || !strings.HasPrefix(signingPart, "ed25519-seed:") || !strings.HasPrefix(sealingPart, "x25519-private:") {
		return nil, nil, errors.New("private line must be ed25519-seed:<b64url>.x25519-private:<b64url>")
	}
	seed, err := encoding.DecodeString(strings.TrimPrefix(signingPart, "ed25519-seed:"))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, nil, errors.New("invalid ed25519 seed")
	}
	sealingBytes, err := encoding.DecodeString(strings.TrimPrefix(sealingPart, "x25519-private:"))
	if err != nil {
		return nil, nil, errors.New("invalid x25519 private key")
	}
	sealingKey, err := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(sealingBytes)
	if err != nil {
		return nil, nil, errors.New("invalid x25519 private key")
	}
	return ed25519.NewKeyFromSeed(seed), sealingKey, nil
}

func canonicalRequest(method, requestURI string, body []byte, timestamp, nonce, keyID string) []byte {
	bodyHash := sha256.Sum256(body)
	return []byte(strings.Join([]string{requestSignatureLabel, method, requestURI, hex.EncodeToString(bodyHash[:]), timestamp, nonce, keyID}, "\n"))
}

func lines(values ...string) []byte {
	return []byte(strings.Join(values, "\n"))
}

func (c *Client) do(method, requestURI string, body []byte) ([]byte, string, error) {
	responseBody, nonce, err := c.doOnce(method, requestURI, body)
	var vaultError *VaultError
	if errors.As(err, &vaultError) && vaultError.Code == signedBeforeStartError {
		time.Sleep(1100 * time.Millisecond)
		return c.doOnce(method, requestURI, body)
	}
	return responseBody, nonce, err
}

func (c *Client) doOnce(method, requestURI string, body []byte) ([]byte, string, error) {
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, "", err
	}
	nonce := encoding.EncodeToString(nonceBytes)
	timestamp := time.Now().UTC().Format(time.RFC3339)
	signature := ed25519.Sign(c.SigningKey, canonicalRequest(method, requestURI, body, timestamp, nonce, c.KeyID))

	request, err := http.NewRequest(method, strings.TrimSuffix(c.BaseURL, "/")+requestURI, bytes.NewReader(body))
	if err != nil {
		return nil, "", err
	}
	request.Header.Set("Vault-Client-Key-Id", c.KeyID)
	request.Header.Set("Vault-Timestamp", timestamp)
	request.Header.Set("Vault-Nonce", nonce)
	request.Header.Set("Vault-Signature", encoding.EncodeToString(signature))
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return nil, "", err
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if err != nil {
		return nil, "", err
	}
	if response.StatusCode != http.StatusOK {
		var decoded struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(responseBody, &decoded)
		return nil, "", &VaultError{Status: response.StatusCode, Code: decoded.Error.Code, Message: decoded.Error.Message}
	}
	return responseBody, nonce, nil
}

func open(recipient hpke.PrivateKey, info string, aad []byte, sealed string) ([]byte, error) {
	decoded, err := encoding.DecodeString(sealed)
	if err != nil || len(decoded) <= x25519EncSize {
		return nil, errors.New("malformed sealed value")
	}
	receiver, err := hpke.NewRecipient(decoded[:x25519EncSize], recipient, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info))
	if err != nil {
		return nil, err
	}
	plaintext, err := receiver.Open(aad, decoded[x25519EncSize:])
	if err != nil {
		return nil, errors.New("sealed value did not open; the response does not belong to this request or key")
	}
	return plaintext, nil
}

func (c *Client) openTenantKey(nonce string, sealed sealedTenantKey) (TenantKey, error) {
	aad := lines(tenantKeySealAADLabel, c.KeyID, nonce, sealed.Tenant, sealed.Purpose, sealed.KeyID, strconv.FormatInt(sealed.Generation, 10), sealed.CreatedAt)
	material, err := open(c.SealingKey, tenantKeySealInfo, aad, sealed.SealedKey)
	if err != nil {
		return TenantKey{}, err
	}
	return TenantKey{KeyID: sealed.KeyID, Tenant: sealed.Tenant, Purpose: sealed.Purpose, Generation: sealed.Generation, IsActive: sealed.IsActive, CreatedAt: sealed.CreatedAt, Material: material}, nil
}

func (c *Client) GetActiveKey(tenant, purpose string) (TenantKey, error) {
	body, nonce, err := c.do(http.MethodGet, "/v1/tenants/"+tenant+"/keys/"+purpose+"/active", nil)
	if err != nil {
		return TenantKey{}, err
	}
	var response struct {
		Key sealedTenantKey `json:"key"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return TenantKey{}, err
	}
	return c.openTenantKey(nonce, response.Key)
}

func (c *Client) GetKeys(references []KeyReference) ([]TenantKey, error) {
	body, err := json.Marshal(map[string][]KeyReference{"keys": references})
	if err != nil {
		return nil, err
	}
	responseBody, nonce, err := c.do(http.MethodPost, "/v1/keys/batch-get", body)
	if err != nil {
		return nil, err
	}
	var response struct {
		Keys []sealedTenantKey `json:"keys"`
	}
	if err := json.Unmarshal(responseBody, &response); err != nil {
		return nil, err
	}
	tenantKeys := make([]TenantKey, 0, len(response.Keys))
	for _, sealed := range response.Keys {
		tenantKey, err := c.openTenantKey(nonce, sealed)
		if err != nil {
			return nil, err
		}
		tenantKeys = append(tenantKeys, tenantKey)
	}
	return tenantKeys, nil
}

func (c *Client) GetQuarantinePublicKey(tenant string) (QuarantinePublicKey, error) {
	body, _, err := c.do(http.MethodGet, "/v1/tenants/"+tenant+"/quarantine-public-key", nil)
	if err != nil {
		return QuarantinePublicKey{}, err
	}
	var response struct {
		QuarantinePublicKey QuarantinePublicKey `json:"quarantine_public_key"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return QuarantinePublicKey{}, err
	}
	return response.QuarantinePublicKey, nil
}

func NewBatchKey() ([]byte, error) {
	batchKey := make([]byte, 32)
	_, err := rand.Read(batchKey)
	return batchKey, err
}

func SealBatchKeyForQuarantine(publicKey QuarantinePublicKey, batchID string, batchKey []byte) (SealedBatchKey, error) {
	raw, err := encoding.DecodeString(publicKey.PublicKey)
	if err != nil {
		return SealedBatchKey{}, errors.New("invalid quarantine public key")
	}
	recipient, err := hpke.DHKEM(ecdh.X25519()).NewPublicKey(raw)
	if err != nil {
		return SealedBatchKey{}, errors.New("invalid quarantine public key")
	}
	encapsulatedKey, sender, err := hpke.NewSender(recipient, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(quarantineSealInfo))
	if err != nil {
		return SealedBatchKey{}, err
	}
	ciphertext, err := sender.Seal(lines(quarantineSealAADLabel, publicKey.Tenant, publicKey.KeyID, batchID), batchKey)
	if err != nil {
		return SealedBatchKey{}, err
	}
	return SealedBatchKey{BatchID: batchID, QuarantineKeyID: publicKey.KeyID, SealedBatchKey: encoding.EncodeToString(append(encapsulatedKey, ciphertext...))}, nil
}

func (c *Client) UnsealBatchKeys(tenant string, sealedBatchKeys []SealedBatchKey) (map[string][]byte, map[string]string, error) {
	body, err := json.Marshal(map[string][]SealedBatchKey{"sealed_batch_keys": sealedBatchKeys})
	if err != nil {
		return nil, nil, err
	}
	responseBody, nonce, err := c.do(http.MethodPost, "/v1/tenants/"+tenant+"/quarantine-keys/unseal", body)
	if err != nil {
		return nil, nil, err
	}
	var response struct {
		BatchKeys []struct {
			BatchID                 string `json:"batch_id"`
			QuarantineKeyID         string `json:"quarantine_key_id"`
			SealedBatchKeyForClient string `json:"sealed_batch_key_for_client"`
		} `json:"batch_keys"`
		FailedBatchKeys []struct {
			BatchID string `json:"batch_id"`
			Reason  string `json:"reason"`
		} `json:"failed_batch_keys"`
	}
	if err := json.Unmarshal(responseBody, &response); err != nil {
		return nil, nil, err
	}
	opened := map[string][]byte{}
	for _, batchKey := range response.BatchKeys {
		aad := lines(unsealedSealAADLabel, c.KeyID, nonce, tenant, batchKey.QuarantineKeyID, batchKey.BatchID)
		material, err := open(c.SealingKey, unsealedSealInfo, aad, batchKey.SealedBatchKeyForClient)
		if err != nil {
			return nil, nil, err
		}
		opened[batchKey.BatchID] = material
	}
	failed := map[string]string{}
	for _, failure := range response.FailedBatchKeys {
		failed[failure.BatchID] = failure.Reason
	}
	return opened, failed, nil
}

func IndexToken(indexKey TenantKey, identifierType, normalizedValue string) string {
	mac := hmac.New(sha256.New, indexKey.Material)
	mac.Write([]byte(indexTokenDomain + "\x00" + identifierType + "\x00" + normalizedValue))
	return indexTokenVersion + "." + indexKey.KeyID + "." + encoding.EncodeToString(mac.Sum(nil))
}

func encryptedValueAAD(identifierType, keyID string) []byte {
	return []byte(encryptedValueDomain + "\x00" + identifierType + "\x00" + keyID)
}

func EncryptValue(encryptionKey TenantKey, identifierType, value string) (string, error) {
	block, err := aes.NewCipher(encryptionKey.Material)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(value), encryptedValueAAD(identifierType, encryptionKey.KeyID))
	return encryptedValueVersion + "." + encryptionKey.KeyID + "." + encoding.EncodeToString(sealed), nil
}

func EncryptedValueKeyID(encrypted string) (string, error) {
	parts := strings.Split(encrypted, ".")
	if len(parts) != 3 || parts[0] != encryptedValueVersion {
		return "", errors.New("encrypted value must be enc1.<key_id>.<base64url>")
	}
	return parts[1], nil
}

func DecryptValue(encryptionKeys map[string]TenantKey, identifierType, encrypted string) (string, error) {
	keyID, err := EncryptedValueKeyID(encrypted)
	if err != nil {
		return "", err
	}
	encryptionKey, found := encryptionKeys[keyID]
	if !found {
		return "", fmt.Errorf("encryption key %s is not loaded; fetch it with POST /v1/keys/batch-get", keyID)
	}
	sealed, err := encoding.DecodeString(strings.Split(encrypted, ".")[2])
	if err != nil {
		return "", errors.New("encrypted value is not base64url")
	}
	block, err := aes.NewCipher(encryptionKey.Material)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return "", errors.New("encrypted value is too short")
	}
	plaintext, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], encryptedValueAAD(identifierType, keyID))
	if err != nil {
		return "", errors.New("encrypted value does not open with its key and identifier type")
	}
	return string(plaintext), nil
}

func main() {
	usage := "usage: go-client generate-keys | go-client get-active <tenant> <index|encryption>"
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "generate-keys":
		privateLine, publicLine, err := GenerateKeys()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "keep the private line secret; give the vault only the public line")
		fmt.Printf("private=%s\npublic=%s\n", privateLine, publicLine)
	case "get-active":
		if len(os.Args) != 4 {
			fmt.Fprintln(os.Stderr, usage)
			os.Exit(2)
		}
		signingKey, sealingKey, err := ParsePrivateLine(os.Getenv("VAULT_CLIENT_PRIVATE_KEY"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		client := &Client{BaseURL: os.Getenv("VAULT_URL"), KeyID: os.Getenv("VAULT_CLIENT_KEY_ID"), SigningKey: signingKey, SealingKey: sealingKey}
		tenantKey, err := client.GetActiveKey(os.Args[2], os.Args[3])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("key_id=%s tenant=%s purpose=%s generation=%d is_active=%t key_bytes=%d\n", tenantKey.KeyID, tenantKey.Tenant, tenantKey.Purpose, tenantKey.Generation, tenantKey.IsActive, len(tenantKey.Material))
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
}
