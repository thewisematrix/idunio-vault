package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/benbjohnson/litestream/file"

	"github.com/thewisematrix/idunio-vault/internal/app"
	"github.com/thewisematrix/idunio-vault/internal/clientauth"
	"github.com/thewisematrix/idunio-vault/internal/config"
	"github.com/thewisematrix/idunio-vault/internal/keywrap"
	"github.com/thewisematrix/idunio-vault/internal/objectstore"
	"github.com/thewisematrix/idunio-vault/internal/vault"
)

func startVault(t *testing.T, publicLine string) (*app.Instance, string) {
	t.Helper()
	clientKeys, err := config.ParseClientPublicKeys("example=" + publicLine + "@*")
	if err != nil {
		t.Fatalf("the example public line is not accepted by the vault: %v", err)
	}
	instance, err := app.Start(context.Background(), app.Options{
		Config: config.Config{
			MasterKeys:             []keywrap.MasterKey{{ID: "master", Material: bytes.Repeat([]byte{7}, keywrap.MasterKeySize)}},
			ClientKeys:             clientKeys,
			AllowPlaintextHTTP:     true,
			DataDir:                filepath.Join(t.TempDir(), "data"),
			RateLimitPerSecond:     100,
			AccessLogRetentionDays: 400,
		},
		Dependencies: app.Dependencies{
			Objects:               objectstore.NewMemoryObjectStore(),
			ObjectPrefix:          "example",
			DatabaseReplicaClient: file.NewReplicaClient(filepath.Join(t.TempDir(), "replica")),
		},
		Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("start vault: %v", err)
	}
	server := httptest.NewServer(instance.Handler)
	t.Cleanup(func() {
		server.Close()
		_ = instance.Close(context.Background())
	})
	return instance, server.URL
}

func TestExampleClientFollowsTheVaultContract(t *testing.T) {
	privateLine, publicLine, err := GenerateKeys()
	if err != nil {
		t.Fatalf("GenerateKeys: %v", err)
	}
	instance, serverURL := startVault(t, publicLine)
	signingKey, sealingKey, err := ParsePrivateLine(privateLine)
	if err != nil {
		t.Fatalf("ParsePrivateLine: %v", err)
	}
	client := &Client{BaseURL: serverURL, KeyID: "example", SigningKey: signingKey, SealingKey: sealingKey}

	_, err = client.GetActiveKey("acme", "index")
	var vaultError *VaultError
	if !errors.As(err, &vaultError) || vaultError.Code != "tenant_key_not_provisioned" {
		t.Fatalf("reading an unprovisioned tenant got %v, want tenant_key_not_provisioned", err)
	}

	operator := vault.Caller{ClientKeyID: "onboarding", Scope: clientauth.AccessScope{AllTenants: true, Level: clientauth.AccessLevelProvision}}
	if _, err := instance.Service.ProvisionTenant(context.Background(), operator, "acme"); err != nil {
		t.Fatalf("provision the tenant: %v", err)
	}

	indexKey, err := client.GetActiveKey("acme", "index")
	if err != nil || len(indexKey.Material) != 32 || indexKey.Purpose != "index" || !indexKey.IsActive {
		t.Fatalf("GetActiveKey index: %+v, %v", indexKey, err)
	}
	encryptionKey, err := client.GetActiveKey("acme", "encryption")
	if err != nil || len(encryptionKey.Material) != 32 || encryptionKey.Purpose != "encryption" {
		t.Fatalf("GetActiveKey encryption: %+v, %v", encryptionKey, err)
	}

	token := IndexToken(indexKey, "email", "ana@example.com")
	if token != IndexToken(indexKey, "email", "ana@example.com") || !strings.HasPrefix(token, "idx1."+indexKey.KeyID+".") {
		t.Fatalf("index token is not deterministic or misses its key id: %s", token)
	}
	if token == IndexToken(indexKey, "phone", "ana@example.com") {
		t.Fatal("the identifier type does not separate index tokens")
	}

	encrypted, err := EncryptValue(encryptionKey, "email", "ana@example.com")
	if err != nil || !strings.HasPrefix(encrypted, "enc1."+encryptionKey.KeyID+".") {
		t.Fatalf("EncryptValue: %s, %v", encrypted, err)
	}
	if again, _ := EncryptValue(encryptionKey, "email", "ana@example.com"); again == encrypted {
		t.Fatal("encryption is not randomized")
	}
	keyID, _ := EncryptedValueKeyID(encrypted)
	fetched, err := client.GetKeys([]KeyReference{{Tenant: "acme", Purpose: "encryption", KeyID: keyID}})
	if err != nil || len(fetched) != 1 || !bytes.Equal(fetched[0].Material, encryptionKey.Material) {
		t.Fatalf("GetKeys: %v", err)
	}
	keys := map[string]TenantKey{fetched[0].KeyID: fetched[0]}
	if decrypted, err := DecryptValue(keys, "email", encrypted); err != nil || decrypted != "ana@example.com" {
		t.Fatalf("DecryptValue: %q, %v", decrypted, err)
	}
	if _, err := DecryptValue(keys, "phone", encrypted); err == nil {
		t.Fatal("a value decrypted under another identifier type")
	}

	publicKey, err := client.GetQuarantinePublicKey("acme")
	if err != nil || publicKey.Tenant != "acme" || publicKey.Generation != 1 {
		t.Fatalf("GetQuarantinePublicKey: %+v, %v", publicKey, err)
	}
	batchKey, err := NewBatchKey()
	if err != nil {
		t.Fatalf("NewBatchKey: %v", err)
	}
	sealed, err := SealBatchKeyForQuarantine(publicKey, "batch-2026-12-11-0001", batchKey)
	if err != nil {
		t.Fatalf("SealBatchKeyForQuarantine: %v", err)
	}
	renamed := sealed
	renamed.BatchID = "batch-renamed"
	opened, failed, err := client.UnsealBatchKeys("acme", []SealedBatchKey{sealed, renamed})
	if err != nil || !bytes.Equal(opened[sealed.BatchID], batchKey) {
		t.Fatalf("UnsealBatchKeys: %v", err)
	}
	if failed["batch-renamed"] != "sealed_batch_key_does_not_open" {
		t.Fatalf("a batch key opened under another batch id: %v", failed)
	}
}
