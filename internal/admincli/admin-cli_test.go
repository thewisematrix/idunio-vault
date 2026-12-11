package admincli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/benbjohnson/litestream/file"

	"github.com/thewisematrix/idunio-vault/internal/admincli"
	"github.com/thewisematrix/idunio-vault/internal/app"
	"github.com/thewisematrix/idunio-vault/internal/clientauth"
	"github.com/thewisematrix/idunio-vault/internal/config"
	"github.com/thewisematrix/idunio-vault/internal/keywrap"
	"github.com/thewisematrix/idunio-vault/internal/objectstore"
)

type adminFixture struct {
	t           *testing.T
	serverURL   string
	privateKeys map[string]string
}

func newAdminFixture(t *testing.T) *adminFixture {
	t.Helper()
	fixture := &adminFixture{t: t, privateKeys: map[string]string{}}
	var entries []string
	for _, client := range []struct{ id, scope string }{{"operator", "*:write"}, {"reader", "*"}} {
		privateLine, publicLine, err := clientauth.GenerateClientKeys()
		if err != nil {
			t.Fatalf("GenerateClientKeys: %v", err)
		}
		fixture.privateKeys[client.id] = privateLine
		entries = append(entries, client.id+"="+publicLine+"@"+client.scope)
	}
	clientKeys, err := config.ParseClientPublicKeys(strings.Join(entries, ";"))
	if err != nil {
		t.Fatalf("ParseClientPublicKeys: %v", err)
	}
	instance, err := app.Start(context.Background(), app.Options{
		Config: config.Config{
			MasterKeys:             []keywrap.MasterKey{{ID: "master", Material: bytes.Repeat([]byte{9}, keywrap.MasterKeySize)}},
			ClientKeys:             clientKeys,
			AllowPlaintextHTTP:     true,
			DataDir:                filepath.Join(t.TempDir(), "data"),
			RateLimitPerSecond:     100,
			AccessLogRetentionDays: 400,
		},
		Dependencies: app.Dependencies{
			Objects:               objectstore.NewMemoryObjectStore(),
			ObjectPrefix:          "admin-test",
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
	fixture.serverURL = server.URL
	return fixture
}

func (f *adminFixture) run(clientID string, arguments ...string) (int, string, string) {
	f.t.Helper()
	directory := f.t.TempDir()
	keyFile := filepath.Join(directory, "client-private-key")
	if err := os.WriteFile(keyFile, []byte("private="+f.privateKeys[clientID]+"\n"), 0o600); err != nil {
		f.t.Fatalf("write key file: %v", err)
	}
	environment := map[string]string{
		admincli.EnvURL:                f.serverURL,
		admincli.EnvClientKeyID:        clientID,
		admincli.EnvPrivateKeyFile:     keyFile,
		admincli.EnvAllowPlaintextHTTP: "true",
	}
	var output, errorOutput bytes.Buffer
	code := admincli.Run(context.Background(), arguments, admincli.Environment{
		Getenv:      func(name string) string { return environment[name] },
		ReadFile:    os.ReadFile,
		Output:      &output,
		ErrorOutput: &errorOutput,
		Now:         func() time.Time { return time.Now().Add(time.Second) },
	})
	for _, privateLine := range f.privateKeys {
		if strings.Contains(output.String(), privateLine) || strings.Contains(errorOutput.String(), privateLine) {
			f.t.Fatal("the admin command printed a client private key")
		}
	}
	return code, output.String(), errorOutput.String()
}

func TestAdminProvisionsTenantsAndRotatesKeys(t *testing.T) {
	fixture := newAdminFixture(t)
	code, output, errorOutput := fixture.run("operator", "provision-tenant", "acme")
	if code != 0 || !strings.Contains(output, "tenant acme provisioned") || errorOutput != "" {
		t.Fatalf("provision-tenant: %d %q %q", code, output, errorOutput)
	}
	for _, purpose := range []string{"index", "encryption", "quarantine", "quarantine public key qk_"} {
		if !strings.Contains(output, purpose) {
			t.Fatalf("provision-tenant output misses %q: %s", purpose, output)
		}
	}

	code, output, _ = fixture.run("operator", "provision-tenant", "acme", "--json")
	var provisioned struct {
		Tenant string `json:"tenant"`
		Keys   []struct {
			KeyID      string `json:"key_id"`
			Purpose    string `json:"purpose"`
			WasCreated bool   `json:"was_created"`
			PublicKey  string `json:"public_key"`
		} `json:"keys"`
	}
	if code != 0 || json.Unmarshal([]byte(output), &provisioned) != nil || len(provisioned.Keys) != 3 {
		t.Fatalf("provision-tenant --json: %d %s", code, output)
	}
	var quarantineKeyID, quarantinePublicKey string
	for _, key := range provisioned.Keys {
		if key.WasCreated {
			t.Fatalf("provisioning again created the %s key", key.Purpose)
		}
		if key.Purpose == "quarantine" {
			quarantineKeyID, quarantinePublicKey = key.KeyID, key.PublicKey
		}
	}

	code, output, _ = fixture.run("operator", "--json", "create-next-generation", "acme", "encryption")
	var created struct {
		Key struct {
			Purpose    string `json:"purpose"`
			Generation int64  `json:"generation"`
			IsActive   bool   `json:"is_active"`
		} `json:"key"`
	}
	if code != 0 || json.Unmarshal([]byte(output), &created) != nil || created.Key.Purpose != "encryption" || created.Key.Generation != 2 || !created.Key.IsActive {
		t.Fatalf("create-next-generation: %d %s", code, output)
	}

	code, output, _ = fixture.run("reader", "list-keys", "acme")
	if code != 0 || strings.Count(output, "encryption") != 2 || strings.Contains(output, "sealed") {
		t.Fatalf("list-keys: %d %s", code, output)
	}

	code, output, _ = fixture.run("reader", "get-quarantine-public-key", "acme")
	if code != 0 || !strings.Contains(output, "key_id "+quarantineKeyID) || !strings.Contains(output, "public_key "+quarantinePublicKey) {
		t.Fatalf("get-quarantine-public-key: %d %s", code, output)
	}

	code, output, errorOutput = fixture.run("operator", "status")
	if code != 0 || errorOutput != "" {
		t.Fatalf("status: %d %q %q", code, output, errorOutput)
	}
	for _, line := range []string{"status", "ready", "instance lease held", "tenant key creation", "available", "database replication running", "tenant keys needing rewrap", "pending commit markers", "data directory free bytes", "warnings"} {
		if !strings.Contains(output, line) {
			t.Fatalf("status output misses %q: %s", line, output)
		}
	}

	code, output, _ = fixture.run("operator", "status", "--json")
	var status struct {
		Status            string `json:"status"`
		InstanceLeaseHeld bool   `json:"instance_lease_held"`
		TenantKeyCreation string `json:"tenant_key_creation"`
	}
	if code != 0 || json.Unmarshal([]byte(output), &status) != nil || status.Status != "ready" || !status.InstanceLeaseHeld || status.TenantKeyCreation != "available" {
		t.Fatalf("status --json: %d %s", code, output)
	}
}

func TestAdminRefusesReadOnlyKeysAndUnsafeSettings(t *testing.T) {
	fixture := newAdminFixture(t)
	code, _, errorOutput := fixture.run("reader", "provision-tenant", "acme")
	if code != 1 || !strings.Contains(errorOutput, "client_key_is_read_only") || !strings.Contains(errorOutput, "request id") {
		t.Fatalf("a read-only key provisioned a tenant: %d %q", code, errorOutput)
	}
	code, _, errorOutput = fixture.run("reader", "status")
	if code != 1 || !strings.Contains(errorOutput, "client_key_is_read_only") {
		t.Fatalf("a read-only key read the vault status: %d %q", code, errorOutput)
	}
	if code, _, _ := fixture.run("operator", "status", "extra"); code != 2 {
		t.Fatalf("status accepted an extra argument: %d", code)
	}
	code, _, errorOutput = fixture.run("operator", "create-next-generation", "acme", "signing")
	if code != 1 || !strings.Contains(errorOutput, "invalid_key_purpose") {
		t.Fatalf("an unknown purpose was accepted: %d %q", code, errorOutput)
	}
	code, _, errorOutput = fixture.run("operator", "get-quarantine-public-key", "acme")
	if code != 1 || !strings.Contains(errorOutput, "tenant_key_not_provisioned") {
		t.Fatalf("an unprovisioned tenant returned a public key: %d %q", code, errorOutput)
	}
	if code, _, _ := fixture.run("operator", "provision-tenant"); code != 2 {
		t.Fatalf("a missing tenant argument was accepted: %d", code)
	}
	if code, _, _ := fixture.run("operator", "rotate-everything", "acme"); code != 2 {
		t.Fatalf("an unknown command was accepted: %d", code)
	}

	var output, errorBuffer bytes.Buffer
	environment := map[string]string{
		admincli.EnvURL:         fixture.serverURL,
		admincli.EnvClientKeyID: "operator",
		admincli.EnvPrivateKey:  fixture.privateKeys["operator"],
	}
	code = admincli.Run(context.Background(), []string{"list-keys", "acme"}, admincli.Environment{
		Getenv:      func(name string) string { return environment[name] },
		ReadFile:    func(string) ([]byte, error) { return nil, errors.New("no files") },
		Output:      &output,
		ErrorOutput: &errorBuffer,
	})
	if code != 2 || !strings.Contains(errorBuffer.String(), "http://") || strings.Contains(errorBuffer.String(), fixture.privateKeys["operator"]) {
		t.Fatalf("an http:// URL was accepted without --allow-plaintext-http: %d %q", code, errorBuffer.String())
	}

	environment[admincli.EnvPrivateKey] = "ed25519-seed:not-a-key.x25519-private:secret-looking-value"
	environment[admincli.EnvAllowPlaintextHTTP] = "true"
	errorBuffer.Reset()
	code = admincli.Run(context.Background(), []string{"list-keys", "acme"}, admincli.Environment{
		Getenv:      func(name string) string { return environment[name] },
		ReadFile:    os.ReadFile,
		Output:      &output,
		ErrorOutput: &errorBuffer,
	})
	if code != 2 || strings.Contains(errorBuffer.String(), "secret-looking-value") {
		t.Fatalf("a malformed private key was accepted or echoed: %d %q", code, errorBuffer.String())
	}
}
