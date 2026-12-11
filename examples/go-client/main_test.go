package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/benbjohnson/litestream/file"

	"github.com/thewisematrix/idunio-vault/internal/app"
	"github.com/thewisematrix/idunio-vault/internal/config"
	"github.com/thewisematrix/idunio-vault/internal/keywrap"
	"github.com/thewisematrix/idunio-vault/internal/objectstore"
)

func TestExampleClientFollowsTheVaultContract(t *testing.T) {
	privateLine, publicLine, err := GenerateKeys()
	if err != nil {
		t.Fatalf("GenerateKeys: %v", err)
	}
	clientKeys, err := config.ParseClientPublicKeys("example=" + publicLine + "@*:write")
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
	defer instance.Close(context.Background())
	server := httptest.NewServer(instance.Handler)
	defer server.Close()

	signingKey, sealingKey, err := ParsePrivateLine(privateLine)
	if err != nil {
		t.Fatalf("ParsePrivateLine: %v", err)
	}
	client := &Client{BaseURL: server.URL, KeyID: "example", SigningKey: signingKey, SealingKey: sealingKey}
	active, err := client.GetOrCreateActiveDataKey("acme")
	if err != nil || len(active.Material) != 64 || !active.IsActive || active.Generation != 1 {
		t.Fatalf("GetOrCreateActiveDataKey: %+v, %v", active, err)
	}
	fetched, err := client.GetDataKeys(map[string][]string{"acme": {active.KeyID}})
	if err != nil || len(fetched) != 1 || !bytes.Equal(fetched[0].Material, active.Material) {
		t.Fatalf("GetDataKeys: %v", err)
	}
}
