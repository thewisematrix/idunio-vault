package app_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/benbjohnson/litestream/file"

	"github.com/thewisematrix/idunio-vault/internal/app"
	"github.com/thewisematrix/idunio-vault/internal/backup"
	"github.com/thewisematrix/idunio-vault/internal/config"
	"github.com/thewisematrix/idunio-vault/internal/keywrap"
	"github.com/thewisematrix/idunio-vault/internal/objectstore"
	"github.com/thewisematrix/idunio-vault/internal/store"
	"github.com/thewisematrix/idunio-vault/internal/vault"
)

const (
	fakeAccessToken      = "fake-idunio-access-token-0123456789abcdef"
	fakeOtherAccessToken = "fake-operator-access-token-0123456789abcdef"
	fakeWrongAccessToken = "fake-wrong-access-token-0123456789abcdef"
	objectPrefix         = "tests/vault"
)

var (
	fakeMasterKeyA = keywrap.MasterKey{ID: "master-a", Material: bytes.Repeat([]byte{0xa1}, keywrap.MasterKeySize)}
	fakeMasterKeyB = keywrap.MasterKey{ID: "master-b", Material: bytes.Repeat([]byte{0xb2}, keywrap.MasterKeySize)}
)

type lockedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

type testVault struct {
	t          *testing.T
	dataDir    string
	replicaDir string
	objects    *objectstore.MemoryObjectStore
	logs       *lockedBuffer
	logger     *slog.Logger
	masterKeys []keywrap.MasterKey
	instance   *app.Instance
	server     *httptest.Server

	revealedMu   sync.Mutex
	revealedKeys []string
}

func newTestVault(t *testing.T) *testVault {
	t.Helper()
	logs := &lockedBuffer{}
	tv := &testVault{
		t:          t,
		dataDir:    filepath.Join(t.TempDir(), "data"),
		replicaDir: filepath.Join(t.TempDir(), "replica"),
		objects:    objectstore.NewMemoryObjectStore(),
		logs:       logs,
		logger:     slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		masterKeys: []keywrap.MasterKey{fakeMasterKeyA},
	}
	t.Cleanup(func() {
		tv.stop()
		tv.assertNoSecretsInLogs()
	})
	return tv
}

func (tv *testVault) config() config.Config {
	return config.Config{
		MasterKeys: tv.masterKeys,
		AccessTokens: []config.AccessToken{
			{ID: "idunio", Token: fakeAccessToken},
			{ID: "operator", Token: fakeOtherAccessToken},
		},
		ListenAddr: "127.0.0.1:0",
		DataDir:    tv.dataDir,
		Backup:     config.BackupLocation{Scheme: config.BackupSchemeS3, Bucket: "test-bucket", Prefix: objectPrefix},
	}
}

func (tv *testVault) dependencies() app.Dependencies {
	return app.Dependencies{Objects: tv.objects, ObjectPrefix: objectPrefix, DatabaseReplicaClient: file.NewReplicaClient(tv.replicaDir)}
}

func (tv *testVault) tryStart() error {
	instance, err := app.Start(context.Background(), tv.config(), tv.dependencies(), tv.logger)
	if err != nil {
		return err
	}
	tv.instance = instance
	tv.server = httptest.NewServer(instance.Handler)
	return nil
}

func (tv *testVault) start() {
	tv.t.Helper()
	if err := tv.tryStart(); err != nil {
		tv.t.Fatalf("start vault: %v", err)
	}
}

func (tv *testVault) stop() {
	if tv.server != nil {
		tv.server.Close()
		tv.server = nil
	}
	if tv.instance != nil {
		if err := tv.instance.Close(context.Background()); err != nil {
			tv.t.Errorf("close vault: %v", err)
		}
		tv.instance = nil
	}
}

func (tv *testVault) stopAndLoseDataDirectory() {
	tv.t.Helper()
	if err := tv.instance.SyncDatabaseReplica(context.Background()); err != nil {
		tv.t.Fatalf("sync database replica: %v", err)
	}
	tv.stop()
	if err := os.RemoveAll(tv.dataDir); err != nil {
		tv.t.Fatalf("remove data directory: %v", err)
	}
}

func (tv *testVault) assertNoSecretsInLogs() {
	logs := tv.logs.String()
	secrets := []string{
		fakeAccessToken,
		fakeOtherAccessToken,
		fakeWrongAccessToken,
		base64.StdEncoding.EncodeToString(fakeMasterKeyA.Material),
		base64.StdEncoding.EncodeToString(fakeMasterKeyB.Material),
		string(fakeMasterKeyA.Material),
		string(fakeMasterKeyB.Material),
	}
	tv.revealedMu.Lock()
	secrets = append(secrets, tv.revealedKeys...)
	tv.revealedMu.Unlock()
	for _, secret := range secrets {
		if strings.Contains(logs, secret) {
			tv.t.Errorf("logs contain a secret value")
		}
	}
}

type apiDataKey struct {
	KeyID         string `json:"key_id"`
	Tenant        string `json:"tenant"`
	DataKeyBase64 string `json:"data_key_base64"`
	Algorithm     string `json:"algorithm"`
	IsActive      bool   `json:"is_active"`
	CreatedAt     string `json:"created_at"`
}

type apiError struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type apiResponse struct {
	status int
	body   []byte
}

func (tv *testVault) send(method, path, accessToken string, body any) (apiResponse, error) {
	var reader io.Reader
	switch typed := body.(type) {
	case nil:
	case string:
		reader = strings.NewReader(typed)
	default:
		encoded, err := json.Marshal(typed)
		if err != nil {
			return apiResponse{}, err
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequest(method, tv.server.URL+path, reader)
	if err != nil {
		return apiResponse{}, err
	}
	if accessToken != "" {
		request.Header.Set("Authorization", "Bearer "+accessToken)
	}
	if reader != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return apiResponse{}, err
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		return apiResponse{}, err
	}
	if accessToken != "" && strings.Contains(string(responseBody), accessToken) {
		return apiResponse{}, errors.New("response echoes the access token")
	}
	return apiResponse{status: response.StatusCode, body: responseBody}, nil
}

func (tv *testVault) call(method, path, accessToken string, body any) apiResponse {
	tv.t.Helper()
	response, err := tv.send(method, path, accessToken, body)
	if err != nil {
		tv.t.Fatalf("%s %s: %v", method, path, err)
	}
	return response
}

func (tv *testVault) remember(dataKeys ...apiDataKey) {
	tv.revealedMu.Lock()
	defer tv.revealedMu.Unlock()
	for _, dataKey := range dataKeys {
		tv.revealedKeys = append(tv.revealedKeys, dataKey.DataKeyBase64)
		if material, err := base64.StdEncoding.DecodeString(dataKey.DataKeyBase64); err == nil {
			tv.revealedKeys = append(tv.revealedKeys, string(material))
		}
	}
}

func (tv *testVault) decodeDataKey(response apiResponse, expectedStatus int) apiDataKey {
	tv.t.Helper()
	if response.status != expectedStatus {
		tv.t.Fatalf("status %d, want %d: %s", response.status, expectedStatus, response.body)
	}
	var decoded struct {
		DataKey apiDataKey `json:"data_key"`
	}
	if err := json.Unmarshal(response.body, &decoded); err != nil {
		tv.t.Fatalf("decode data key response: %v", err)
	}
	material, err := base64.StdEncoding.DecodeString(decoded.DataKey.DataKeyBase64)
	if err != nil || len(material) != vault.DataKeySize {
		tv.t.Fatalf("data_key_base64 must hold %d bytes", vault.DataKeySize)
	}
	if decoded.DataKey.Algorithm != vault.DataKeyAlgorithm {
		tv.t.Fatalf("algorithm %q, want %q", decoded.DataKey.Algorithm, vault.DataKeyAlgorithm)
	}
	tv.remember(decoded.DataKey)
	return decoded.DataKey
}

func (tv *testVault) expectError(response apiResponse, expectedStatus int, expectedCode string) {
	tv.t.Helper()
	if response.status != expectedStatus {
		tv.t.Fatalf("status %d, want %d: %s", response.status, expectedStatus, response.body)
	}
	var decoded apiError
	if err := json.Unmarshal(response.body, &decoded); err != nil {
		tv.t.Fatalf("decode error response: %v", err)
	}
	if decoded.Error.Code != expectedCode {
		tv.t.Fatalf("error code %q, want %q (%s)", decoded.Error.Code, expectedCode, decoded.Error.Message)
	}
}

func (tv *testVault) getOrCreateActive(tenant string, expectedStatus int) apiDataKey {
	tv.t.Helper()
	return tv.decodeDataKey(tv.call(http.MethodPost, "/v1/tenants/"+tenant+"/data-keys/get-or-create-active", fakeAccessToken, nil), expectedStatus)
}

func (tv *testVault) createDataKey(tenant string) apiDataKey {
	tv.t.Helper()
	return tv.decodeDataKey(tv.call(http.MethodPost, "/v1/tenants/"+tenant+"/data-keys", fakeAccessToken, nil), http.StatusCreated)
}

func (tv *testVault) getDataKey(tenant, keyID string) apiDataKey {
	tv.t.Helper()
	return tv.decodeDataKey(tv.call(http.MethodGet, "/v1/tenants/"+tenant+"/data-keys/"+keyID, fakeAccessToken, nil), http.StatusOK)
}

func (tv *testVault) accessLog() []store.AccessLogEntry {
	tv.t.Helper()
	entries, err := tv.instance.Store.AccessLog(context.Background())
	if err != nil {
		tv.t.Fatalf("read access log: %v", err)
	}
	return entries
}

func TestHealthAndReadiness(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	if response := tv.call(http.MethodGet, "/healthz", "", nil); response.status != http.StatusOK || !strings.Contains(string(response.body), `"alive"`) {
		t.Fatalf("healthz: %d %s", response.status, response.body)
	}
	if response := tv.call(http.MethodGet, "/readyz", "", nil); response.status != http.StatusOK || !strings.Contains(string(response.body), `"ready"`) {
		t.Fatalf("readyz: %d %s", response.status, response.body)
	}
}

func TestRequestsWithoutValidAccessTokenAreRejected(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	path := "/v1/tenants/acme/data-keys/get-or-create-active"
	tv.expectError(tv.call(http.MethodPost, path, "", nil), http.StatusUnauthorized, "access_token_missing")
	tv.expectError(tv.call(http.MethodPost, path, fakeWrongAccessToken, nil), http.StatusUnauthorized, "access_token_invalid")
	tv.expectError(tv.call(http.MethodPost, path, fakeAccessToken[:len(fakeAccessToken)-1], nil), http.StatusUnauthorized, "access_token_invalid")

	request, _ := http.NewRequest(http.MethodPost, tv.server.URL+path, nil)
	request.Header.Set("Authorization", "Basic "+fakeAccessToken)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("Basic scheme accepted: %d", response.StatusCode)
	}
	if entries := tv.accessLog(); len(entries) != 0 {
		t.Fatalf("rejected requests wrote %d access log entries", len(entries))
	}
	names, _ := tv.objects.List(context.Background(), "")
	if len(names) != 0 {
		t.Fatal("rejected request created a data key")
	}
}

func TestGetOrCreateActiveDataKeyCreatesOnceAndReturnsTheSameKeyAfterwards(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	created := tv.getOrCreateActive("acme", http.StatusCreated)
	if !created.IsActive || created.Tenant != "acme" || !strings.HasPrefix(created.KeyID, "dk_") {
		t.Fatalf("unexpected created key: %+v", created)
	}
	if err := vault.ValidateKeyID(created.KeyID); err != nil {
		t.Fatalf("key id %q has an invalid format", created.KeyID)
	}
	again := tv.getOrCreateActive("acme", http.StatusOK)
	if again.KeyID != created.KeyID || again.DataKeyBase64 != created.DataKeyBase64 || again.CreatedAt != created.CreatedAt {
		t.Fatal("second call returned a different key")
	}

	if _, err := tv.objects.Get(context.Background(), objectPrefix+"/data-keys/"+created.KeyID+".json"); err != nil {
		t.Fatalf("backup object missing: %v", err)
	}
	body, _ := tv.objects.Get(context.Background(), objectPrefix+"/data-keys/"+created.KeyID+".json")
	if strings.Contains(string(body), created.DataKeyBase64) {
		t.Fatal("backup object holds the plaintext data key")
	}

	entries := tv.accessLog()
	if len(entries) != 2 {
		t.Fatalf("access log has %d entries, want 2", len(entries))
	}
	if entries[0].Outcome != vault.OutcomeCreated || entries[1].Outcome != vault.OutcomeReturnedExisting {
		t.Fatalf("unexpected outcomes: %+v", entries)
	}
	for _, entry := range entries {
		if entry.AccessTokenID != "idunio" || entry.Action != vault.ActionGetOrCreateActiveDataKey || entry.Tenant != "acme" || entry.KeyID != created.KeyID {
			t.Fatalf("unexpected access log entry: %+v", entry)
		}
	}
}

func TestCreateDataKeyReplacesActiveKeyAndKeepsPreviousReadable(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	first := tv.getOrCreateActive("acme", http.StatusCreated)
	second := tv.createDataKey("acme")
	if second.KeyID == first.KeyID || second.DataKeyBase64 == first.DataKeyBase64 || !second.IsActive {
		t.Fatalf("new key is not a fresh active key: %+v", second)
	}
	if active := tv.getOrCreateActive("acme", http.StatusOK); active.KeyID != second.KeyID {
		t.Fatalf("active key %q, want %q", active.KeyID, second.KeyID)
	}
	previous := tv.getDataKey("acme", first.KeyID)
	if previous.IsActive || previous.DataKeyBase64 != first.DataKeyBase64 {
		t.Fatalf("previous key changed: %+v", previous)
	}
	other := tv.getOrCreateActive("globex", http.StatusCreated)
	if other.KeyID == second.KeyID {
		t.Fatal("tenants share a data key")
	}
}

func TestGetDataKeyChecksTenantAndKeyID(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	acme := tv.getOrCreateActive("acme", http.StatusCreated)
	tv.expectError(tv.call(http.MethodGet, "/v1/tenants/globex/data-keys/"+acme.KeyID, fakeAccessToken, nil), http.StatusNotFound, "data_key_belongs_to_another_tenant")
	tv.expectError(tv.call(http.MethodGet, "/v1/tenants/acme/data-keys/dk_aaaaaaaaaaaaaaaaaaaaaaaaaa", fakeAccessToken, nil), http.StatusNotFound, "data_key_not_found")
	tv.expectError(tv.call(http.MethodGet, "/v1/tenants/acme/data-keys/not-a-key-id", fakeAccessToken, nil), http.StatusBadRequest, "invalid_key_id")
	tv.expectError(tv.call(http.MethodGet, "/v1/tenants/bad%20tenant/data-keys/"+acme.KeyID, fakeAccessToken, nil), http.StatusBadRequest, "invalid_tenant")
	tv.expectError(tv.call(http.MethodDelete, "/v1/tenants/acme/data-keys/"+acme.KeyID, fakeAccessToken, nil), http.StatusNotFound, "route_not_found")

	outcomes := map[string]bool{}
	for _, entry := range tv.accessLog() {
		outcomes[entry.Outcome] = true
	}
	if !outcomes[vault.OutcomeTenantMismatch] || !outcomes[vault.OutcomeNotFound] {
		t.Fatalf("access log misses denied lookups: %+v", outcomes)
	}
}

func TestBatchGetDataKeys(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	acmeOld := tv.getOrCreateActive("acme", http.StatusCreated)
	acmeNew := tv.createDataKey("acme")
	globex := tv.getOrCreateActive("globex", http.StatusCreated)

	response := tv.call(http.MethodPost, "/v1/data-keys/batch-get", fakeOtherAccessToken, map[string]any{
		"data_keys": []map[string]string{
			{"tenant": "acme", "key_id": acmeOld.KeyID},
			{"tenant": "acme", "key_id": acmeNew.KeyID},
			{"tenant": "globex", "key_id": globex.KeyID},
			{"tenant": "acme", "key_id": globex.KeyID},
			{"tenant": "acme", "key_id": "dk_aaaaaaaaaaaaaaaaaaaaaaaaaa"},
			{"tenant": "acme", "key_id": acmeOld.KeyID},
		},
	})
	if response.status != http.StatusOK {
		t.Fatalf("batch-get status %d: %s", response.status, response.body)
	}
	var decoded struct {
		DataKeys        []apiDataKey `json:"data_keys"`
		MissingDataKeys []struct {
			Tenant string `json:"tenant"`
			KeyID  string `json:"key_id"`
			Reason string `json:"reason"`
		} `json:"missing_data_keys"`
	}
	if err := json.Unmarshal(response.body, &decoded); err != nil {
		t.Fatalf("decode batch response: %v", err)
	}
	tv.remember(decoded.DataKeys...)
	if len(decoded.DataKeys) != 3 {
		t.Fatalf("batch returned %d keys, want 3", len(decoded.DataKeys))
	}
	byID := map[string]apiDataKey{}
	for _, dataKey := range decoded.DataKeys {
		byID[dataKey.KeyID] = dataKey
	}
	if byID[acmeOld.KeyID].DataKeyBase64 != acmeOld.DataKeyBase64 || byID[acmeOld.KeyID].IsActive {
		t.Fatal("batch returned the wrong old acme key")
	}
	if byID[acmeNew.KeyID].DataKeyBase64 != acmeNew.DataKeyBase64 || !byID[acmeNew.KeyID].IsActive {
		t.Fatal("batch returned the wrong active acme key")
	}
	if len(decoded.MissingDataKeys) != 2 {
		t.Fatalf("batch reported %d missing keys, want 2", len(decoded.MissingDataKeys))
	}
	reasons := map[string]bool{}
	for _, missing := range decoded.MissingDataKeys {
		reasons[missing.Reason] = true
	}
	if !reasons["data_key_belongs_to_another_tenant"] || !reasons["data_key_not_found"] {
		t.Fatalf("unexpected missing reasons: %+v", reasons)
	}

	batchEntries := 0
	for _, entry := range tv.accessLog() {
		if entry.Action == vault.ActionBatchGetDataKeys {
			batchEntries++
			if entry.AccessTokenID != "operator" {
				t.Fatalf("batch access logged with token id %q", entry.AccessTokenID)
			}
		}
	}
	if batchEntries != 5 {
		t.Fatalf("batch wrote %d access log entries, want 5", batchEntries)
	}

	tv.expectError(tv.call(http.MethodPost, "/v1/data-keys/batch-get", fakeAccessToken, map[string]any{"data_keys": []any{}}), http.StatusBadRequest, "batch_empty")
	tv.expectError(tv.call(http.MethodPost, "/v1/data-keys/batch-get", fakeAccessToken, `{"data_keys":[],"secret":"should-not-echo"}`), http.StatusBadRequest, "invalid_request_body")
	tv.expectError(tv.call(http.MethodPost, "/v1/data-keys/batch-get", fakeAccessToken, `not json`), http.StatusBadRequest, "invalid_request_body")
	tooMany := make([]map[string]string, vault.MaxBatchSize+1)
	for index := range tooMany {
		tooMany[index] = map[string]string{"tenant": "acme", "key_id": acmeOld.KeyID}
	}
	tv.expectError(tv.call(http.MethodPost, "/v1/data-keys/batch-get", fakeAccessToken, map[string]any{"data_keys": tooMany}), http.StatusBadRequest, "batch_too_large")
}

func TestConcurrentGetOrCreateActiveDataKeyCreatesASingleKey(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	const callers = 32
	keyIDs := make(chan string, callers)
	var waitGroup sync.WaitGroup
	start := make(chan struct{})
	for range callers {
		waitGroup.Go(func() {
			<-start
			response, err := tv.send(http.MethodPost, "/v1/tenants/acme/data-keys/get-or-create-active", fakeAccessToken, nil)
			if err != nil {
				t.Errorf("request: %v", err)
				return
			}
			if response.status != http.StatusOK && response.status != http.StatusCreated {
				t.Errorf("status %d: %s", response.status, response.body)
				return
			}
			var decoded struct {
				DataKey apiDataKey `json:"data_key"`
			}
			_ = json.Unmarshal(response.body, &decoded)
			tv.remember(decoded.DataKey)
			keyIDs <- decoded.DataKey.KeyID
		})
	}
	close(start)
	waitGroup.Wait()
	close(keyIDs)
	distinct := map[string]bool{}
	for keyID := range keyIDs {
		distinct[keyID] = true
	}
	if len(distinct) != 1 {
		t.Fatalf("concurrent calls produced %d distinct keys", len(distinct))
	}
	records, _ := tv.instance.Store.AllDataKeys(context.Background())
	if len(records) != 1 {
		t.Fatalf("database holds %d keys, want 1", len(records))
	}
	created := 0
	for _, entry := range tv.accessLog() {
		if entry.Outcome == vault.OutcomeCreated {
			created++
		}
	}
	if created != 1 {
		t.Fatalf("access log records %d creations, want 1", created)
	}
}

func TestBucketUnavailableFailsCreationWithoutChangingState(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	existing := tv.getOrCreateActive("acme", http.StatusCreated)

	tv.objects.SetUnavailable(true)
	tv.expectError(tv.call(http.MethodPost, "/v1/tenants/acme/data-keys", fakeAccessToken, nil), http.StatusServiceUnavailable, "backup_unavailable")
	tv.expectError(tv.call(http.MethodPost, "/v1/tenants/globex/data-keys/get-or-create-active", fakeAccessToken, nil), http.StatusServiceUnavailable, "backup_unavailable")

	if active := tv.getOrCreateActive("acme", http.StatusOK); active.KeyID != existing.KeyID {
		t.Fatal("failed creation changed the active key")
	}
	records, _ := tv.instance.Store.AllDataKeys(context.Background())
	if len(records) != 1 {
		t.Fatalf("database holds %d keys after failed creations, want 1", len(records))
	}
	for _, entry := range tv.accessLog() {
		if entry.Tenant == "globex" {
			t.Fatal("failed creation left an access log entry")
		}
	}

	tv.objects.SetUnavailable(false)
	created := tv.getOrCreateActive("globex", http.StatusCreated)
	if created.KeyID == "" {
		t.Fatal("creation did not recover after the bucket came back")
	}
}

func TestStartRestoresFromBackupWhenDatabaseFileIsMissing(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	acmeOld := tv.getOrCreateActive("acme", http.StatusCreated)
	acmeNew := tv.createDataKey("acme")
	globex := tv.getOrCreateActive("globex", http.StatusCreated)
	accessLogBefore := len(tv.accessLog())
	tv.stopAndLoseDataDirectory()

	tv.start()
	if restored := tv.getDataKey("acme", acmeOld.KeyID); restored.DataKeyBase64 != acmeOld.DataKeyBase64 || restored.IsActive {
		t.Fatal("old acme key not restored")
	}
	if active := tv.getOrCreateActive("acme", http.StatusOK); active.KeyID != acmeNew.KeyID || active.DataKeyBase64 != acmeNew.DataKeyBase64 {
		t.Fatal("active acme key not restored")
	}
	if restored := tv.getOrCreateActive("globex", http.StatusOK); restored.DataKeyBase64 != globex.DataKeyBase64 {
		t.Fatal("globex key not restored")
	}
	if after := len(tv.accessLog()); after < accessLogBefore {
		t.Fatalf("access log lost entries: %d before, %d after", accessLogBefore, after)
	}
}

func TestStartImportsKeysFromBackupObjectsWhenDatabaseReplicaIsBehind(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	acmeOld := tv.getOrCreateActive("acme", http.StatusCreated)
	time.Sleep(2 * time.Millisecond)
	acmeNew := tv.createDataKey("acme")
	globex := tv.getOrCreateActive("globex", http.StatusCreated)
	tv.stopAndLoseDataDirectory()
	tv.replicaDir = filepath.Join(t.TempDir(), "empty-replica")

	tv.start()
	if active := tv.getOrCreateActive("acme", http.StatusOK); active.KeyID != acmeNew.KeyID || active.DataKeyBase64 != acmeNew.DataKeyBase64 {
		t.Fatal("newest acme key is not active after import")
	}
	if restored := tv.getDataKey("acme", acmeOld.KeyID); restored.DataKeyBase64 != acmeOld.DataKeyBase64 || restored.IsActive {
		t.Fatal("old acme key not imported as inactive")
	}
	if restored := tv.getOrCreateActive("globex", http.StatusOK); restored.DataKeyBase64 != globex.DataKeyBase64 {
		t.Fatal("globex key not imported")
	}
}

func TestStartFailsWhenBackupObjectDoesNotMatchRestoredDatabase(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	acme := tv.getOrCreateActive("acme", http.StatusCreated)
	records, _ := tv.instance.Store.AllDataKeys(context.Background())
	tv.stopAndLoseDataDirectory()

	keyring, _ := keywrap.NewKeyring([]keywrap.MasterKey{fakeMasterKeyA})
	forgedWrappedKey, masterKeyID, _ := keyring.Wrap(bytes.Repeat([]byte{0x42}, vault.DataKeySize), acme.KeyID, "acme")
	forged := records[0]
	forged.WrappedKey = forgedWrappedKey
	forged.MasterKeyID = masterKeyID
	if err := backup.NewDataKeyObjects(tv.objects, objectPrefix).Put(context.Background(), forged); err != nil {
		t.Fatalf("forge backup object: %v", err)
	}

	err := tv.tryStart()
	if !errors.Is(err, vault.ErrBackupDoesNotMatchDatabase) {
		t.Fatalf("got %v, want ErrBackupDoesNotMatchDatabase", err)
	}
	if strings.Contains(err.Error(), acme.DataKeyBase64) {
		t.Fatal("error contains the data key")
	}
}

func TestStartFailsWithWrongMasterKeyMaterial(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.getOrCreateActive("acme", http.StatusCreated)
	tv.stop()

	impostor := keywrap.MasterKey{ID: fakeMasterKeyA.ID, Material: bytes.Repeat([]byte{0xee}, keywrap.MasterKeySize)}
	tv.masterKeys = []keywrap.MasterKey{impostor}
	err := tv.tryStart()
	if !errors.Is(err, keywrap.ErrUnwrapFailed) {
		t.Fatalf("got %v, want ErrUnwrapFailed", err)
	}
	if strings.Contains(err.Error(), string(impostor.Material)) || strings.Contains(err.Error(), base64.StdEncoding.EncodeToString(impostor.Material)) {
		t.Fatal("error contains master key material")
	}
}

func TestStartFailsWhenMasterKeyOfStoredDataKeysIsNotConfigured(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.getOrCreateActive("acme", http.StatusCreated)
	tv.stop()

	tv.masterKeys = []keywrap.MasterKey{fakeMasterKeyB}
	err := tv.tryStart()
	if !errors.Is(err, keywrap.ErrMasterKeyNotConfigured) {
		t.Fatalf("got %v, want ErrMasterKeyNotConfigured", err)
	}
	if !strings.Contains(err.Error(), fakeMasterKeyA.ID) {
		t.Fatalf("error %q does not name the missing master key id", err)
	}
}

func TestRewrapMasterKeyKeepsDataKeysAndRetiresPreviousMasterKey(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	acmeOld := tv.getOrCreateActive("acme", http.StatusCreated)
	acmeNew := tv.createDataKey("acme")
	globex := tv.getOrCreateActive("globex", http.StatusCreated)
	tv.stop()

	tv.masterKeys = []keywrap.MasterKey{fakeMasterKeyB, fakeMasterKeyA}
	result, err := app.RewrapMasterKey(context.Background(), tv.config(), tv.dependencies(), tv.logger)
	if err != nil {
		t.Fatalf("RewrapMasterKey: %v", err)
	}
	if result.CurrentMasterKeyID != fakeMasterKeyB.ID || result.RewrappedCount != 3 || result.AlreadyCurrentCount != 0 {
		t.Fatalf("unexpected rewrap result: %+v", result)
	}
	again, err := app.RewrapMasterKey(context.Background(), tv.config(), tv.dependencies(), tv.logger)
	if err != nil || again.RewrappedCount != 0 || again.AlreadyCurrentCount != 3 {
		t.Fatalf("second rewrap: %+v, %v", again, err)
	}

	objectRecords, err := backup.NewDataKeyObjects(tv.objects, objectPrefix).List(context.Background())
	if err != nil {
		t.Fatalf("list backup objects: %v", err)
	}
	for _, record := range objectRecords {
		if record.MasterKeyID != fakeMasterKeyB.ID {
			t.Fatalf("backup object of %q still wrapped by %q", record.KeyID, record.MasterKeyID)
		}
	}

	tv.masterKeys = []keywrap.MasterKey{fakeMasterKeyB}
	tv.start()
	if restored := tv.getDataKey("acme", acmeOld.KeyID); restored.DataKeyBase64 != acmeOld.DataKeyBase64 {
		t.Fatal("old acme key changed after rewrap")
	}
	if active := tv.getOrCreateActive("acme", http.StatusOK); active.KeyID != acmeNew.KeyID || active.DataKeyBase64 != acmeNew.DataKeyBase64 {
		t.Fatal("active acme key changed after rewrap")
	}
	if restored := tv.getOrCreateActive("globex", http.StatusOK); restored.DataKeyBase64 != globex.DataKeyBase64 {
		t.Fatal("globex key changed after rewrap")
	}
	rewrapEntries := 0
	for _, entry := range tv.accessLog() {
		if entry.Action == vault.ActionRewrapDataKey && entry.AccessTokenID == vault.RewrapCommandAccessTokenID {
			rewrapEntries++
		}
	}
	if rewrapEntries != 3 {
		t.Fatalf("access log records %d rewraps, want 3", rewrapEntries)
	}
}

func TestRewrapMasterKeyFailsWhenBucketIsUnavailable(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	acme := tv.getOrCreateActive("acme", http.StatusCreated)
	tv.stop()

	tv.masterKeys = []keywrap.MasterKey{fakeMasterKeyB, fakeMasterKeyA}
	tv.objects.SetUnavailable(true)
	if _, err := app.RewrapMasterKey(context.Background(), tv.config(), tv.dependencies(), tv.logger); !errors.Is(err, vault.ErrBackupWriteFailed) {
		t.Fatalf("got %v, want ErrBackupWriteFailed", err)
	}
	tv.objects.SetUnavailable(false)

	tv.masterKeys = []keywrap.MasterKey{fakeMasterKeyA}
	tv.start()
	if restored := tv.getDataKey("acme", acme.KeyID); restored.DataKeyBase64 != acme.DataKeyBase64 {
		t.Fatal("failed rewrap changed the stored key")
	}
}

func TestRewrapMasterKeyRequiresDatabaseFile(t *testing.T) {
	tv := newTestVault(t)
	_, err := app.RewrapMasterKey(context.Background(), tv.config(), tv.dependencies(), tv.logger)
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("got %v, want a missing database error", err)
	}
}
