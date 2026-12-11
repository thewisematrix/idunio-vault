package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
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
	sealInfo              = "idunio-vault/sealed-data-key/v1"
	sealAADLabel          = "IDUNIO-VAULT-SEALED-DATA-KEY-V1"
	x25519EncSize         = 32
)

var encoding = base64.RawURLEncoding

type Client struct {
	BaseURL    string
	KeyID      string
	SigningKey ed25519.PrivateKey
	SealingKey hpke.PrivateKey
	HTTP       *http.Client
}

type DataKey struct {
	KeyID      string
	Tenant     string
	Generation int64
	IsActive   bool
	CreatedAt  string
	Material   []byte
}

type sealedDataKey struct {
	KeyID         string `json:"key_id"`
	Tenant        string `json:"tenant"`
	Generation    int64  `json:"generation"`
	SealedDataKey string `json:"sealed_data_key"`
	IsActive      bool   `json:"is_active"`
	CreatedAt     string `json:"created_at"`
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

func (c *Client) do(method, requestURI string, body []byte) (status int, responseBody []byte, nonce string, err error) {
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return 0, nil, "", err
	}
	nonce = encoding.EncodeToString(nonceBytes)
	timestamp := time.Now().UTC().Format(time.RFC3339)
	signature := ed25519.Sign(c.SigningKey, canonicalRequest(method, requestURI, body, timestamp, nonce, c.KeyID))

	request, err := http.NewRequest(method, strings.TrimSuffix(c.BaseURL, "/")+requestURI, bytes.NewReader(body))
	if err != nil {
		return 0, nil, "", err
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
		return 0, nil, "", err
	}
	defer response.Body.Close()
	responseBody, err = io.ReadAll(io.LimitReader(response.Body, 8<<20))
	return response.StatusCode, responseBody, nonce, err
}

func (c *Client) open(nonce string, sealed sealedDataKey) (DataKey, error) {
	decoded, err := encoding.DecodeString(sealed.SealedDataKey)
	if err != nil || len(decoded) <= x25519EncSize {
		return DataKey{}, errors.New("malformed sealed_data_key")
	}
	aad := strings.Join([]string{sealAADLabel, c.KeyID, nonce, sealed.Tenant, sealed.KeyID, strconv.FormatInt(sealed.Generation, 10), sealed.CreatedAt}, "\n")
	recipient, err := hpke.NewRecipient(decoded[:x25519EncSize], c.SealingKey, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(sealInfo))
	if err != nil {
		return DataKey{}, err
	}
	material, err := recipient.Open([]byte(aad), decoded[x25519EncSize:])
	if err != nil {
		return DataKey{}, errors.New("sealed_data_key did not open; the response does not belong to this request or key")
	}
	return DataKey{KeyID: sealed.KeyID, Tenant: sealed.Tenant, Generation: sealed.Generation, IsActive: sealed.IsActive, CreatedAt: sealed.CreatedAt, Material: material}, nil
}

func (c *Client) GetOrCreateActiveDataKey(tenant string) (DataKey, error) {
	status, body, nonce, err := c.do(http.MethodPost, "/v1/tenants/"+tenant+"/data-keys/get-or-create-active", nil)
	if err != nil {
		return DataKey{}, err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return DataKey{}, fmt.Errorf("vault answered %d: %s", status, body)
	}
	var response struct {
		DataKey sealedDataKey `json:"data_key"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return DataKey{}, err
	}
	return c.open(nonce, response.DataKey)
}

func (c *Client) GetDataKeys(references map[string][]string) ([]DataKey, error) {
	type reference struct {
		Tenant string `json:"tenant"`
		KeyID  string `json:"key_id"`
	}
	var request struct {
		DataKeys []reference `json:"data_keys"`
	}
	for tenant, keyIDs := range references {
		for _, keyID := range keyIDs {
			request.DataKeys = append(request.DataKeys, reference{Tenant: tenant, KeyID: keyID})
		}
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	status, responseBody, nonce, err := c.do(http.MethodPost, "/v1/data-keys/batch-get", body)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("vault answered %d: %s", status, responseBody)
	}
	var response struct {
		DataKeys []sealedDataKey `json:"data_keys"`
	}
	if err := json.Unmarshal(responseBody, &response); err != nil {
		return nil, err
	}
	dataKeys := make([]DataKey, 0, len(response.DataKeys))
	for _, sealed := range response.DataKeys {
		dataKey, err := c.open(nonce, sealed)
		if err != nil {
			return nil, err
		}
		dataKeys = append(dataKeys, dataKey)
	}
	return dataKeys, nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: go-client generate-keys | go-client get-active <tenant>")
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
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: go-client get-active <tenant>")
			os.Exit(2)
		}
		signingKey, sealingKey, err := ParsePrivateLine(os.Getenv("VAULT_CLIENT_PRIVATE_KEY"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		client := &Client{BaseURL: os.Getenv("VAULT_URL"), KeyID: os.Getenv("VAULT_CLIENT_KEY_ID"), SigningKey: signingKey, SealingKey: sealingKey}
		dataKey, err := client.GetOrCreateActiveDataKey(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("key_id=%s tenant=%s generation=%d is_active=%t data_key_bytes=%d\n", dataKey.KeyID, dataKey.Tenant, dataKey.Generation, dataKey.IsActive, len(dataKey.Material))
	default:
		fmt.Fprintln(os.Stderr, "usage: go-client generate-keys | go-client get-active <tenant>")
		os.Exit(2)
	}
}
