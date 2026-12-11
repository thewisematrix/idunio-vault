package app_test

import (
	"bytes"
	"context"
	"crypto/rand"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/benbjohnson/litestream/file"

	"github.com/thewisematrix/idunio-vault/internal/app"
	"github.com/thewisematrix/idunio-vault/internal/backup"
	"github.com/thewisematrix/idunio-vault/internal/clientauth"
	"github.com/thewisematrix/idunio-vault/internal/config"
	"github.com/thewisematrix/idunio-vault/internal/keywrap"
	"github.com/thewisematrix/idunio-vault/internal/objectstore"
	"github.com/thewisematrix/idunio-vault/internal/store"
	"github.com/thewisematrix/idunio-vault/internal/vault"
)

const defaultObjectPrefix = "tests/vault"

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

type faultyObjectStore struct {
	objectstore.ObjectStore
	failList          atomic.Bool
	failCommitMarkers atomic.Bool
	failLeaseRenewals atomic.Bool
}

var errInjectedFault = errors.New("injected bucket fault")

func (f *faultyObjectStore) List(ctx context.Context, prefix string) ([]string, error) {
	if f.failList.Load() {
		return nil, errInjectedFault
	}
	return f.ObjectStore.List(ctx, prefix)
}

func (f *faultyObjectStore) Put(ctx context.Context, name string, body []byte) error {
	if f.failCommitMarkers.Load() && bytes.Contains(body, []byte(`"committed":true`)) {
		return errInjectedFault
	}
	return f.ObjectStore.Put(ctx, name, body)
}

func (f *faultyObjectStore) PutIfVersion(ctx context.Context, name string, body []byte, version string) (string, error) {
	if f.failLeaseRenewals.Load() {
		return "", errInjectedFault
	}
	return f.ObjectStore.PutIfVersion(ctx, name, body, version)
}

type testClient struct {
	id         string
	private    clientauth.ClientPrivateKeys
	publicLine string
	scope      string
}

type testVault struct {
	t                  *testing.T
	dataDir            string
	replicaDir         string
	objectPrefix       string
	memory             *objectstore.MemoryObjectStore
	faults             *faultyObjectStore
	requestTimeout     time.Duration
	logs               *lockedBuffer
	logger             *slog.Logger
	masterKeys         []keywrap.MasterKey
	clients            map[string]testClient
	clientOrder        []string
	rateLimitPerSecond int
	retentionDays      int
	anchorInterval     time.Duration
	clientKeysFile     string
	readFile           func(string) ([]byte, error)
	leaseOptions       backup.LeaseOptions
	instance           *app.Instance
	startedAt          time.Time
	server             *httptest.Server
	fatalErrors        chan error

	revealedMu   sync.Mutex
	revealedKeys []string
}

func newTestVault(t *testing.T) *testVault {
	t.Helper()
	logs := &lockedBuffer{}
	memory := objectstore.NewMemoryObjectStore()
	tv := &testVault{
		t:                  t,
		dataDir:            filepath.Join(t.TempDir(), "data"),
		replicaDir:         filepath.Join(t.TempDir(), "replica"),
		objectPrefix:       defaultObjectPrefix,
		memory:             memory,
		faults:             &faultyObjectStore{ObjectStore: memory},
		requestTimeout:     2 * time.Second,
		logs:               logs,
		logger:             slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		masterKeys:         []keywrap.MasterKey{fakeMasterKeyA},
		clients:            map[string]testClient{},
		rateLimitPerSecond: 1000,
		retentionDays:      400,
		leaseOptions:       backup.LeaseOptions{TTL: 3 * time.Second, RenewInterval: 100 * time.Millisecond, RetryInterval: 50 * time.Millisecond},
		fatalErrors:        make(chan error, 1),
	}
	tv.addClient("admin", "*:write")
	tv.addClient("app", "*")
	tv.addClient("other", "*")
	t.Cleanup(func() {
		tv.stop()
		tv.assertNoSecretsInLogs()
	})
	return tv
}

func (tv *testVault) addClient(id, scope string) testClient {
	tv.t.Helper()
	privateLine, publicLine, err := clientauth.GenerateClientKeys()
	if err != nil {
		tv.t.Fatalf("GenerateClientKeys: %v", err)
	}
	private, err := clientauth.ParsePrivateKeyLine(privateLine)
	if err != nil {
		tv.t.Fatalf("ParsePrivateKeyLine: %v", err)
	}
	client := testClient{id: id, private: private, publicLine: publicLine, scope: scope}
	tv.clients[id] = client
	tv.clientOrder = append(tv.clientOrder, id)
	tv.revealedKeys = append(tv.revealedKeys, privateLine)
	return client
}

func (tv *testVault) clientPublicKeys() string {
	var entries []string
	for _, id := range tv.clientOrder {
		client := tv.clients[id]
		entries = append(entries, id+"="+client.publicLine+"@"+client.scope)
	}
	return strings.Join(entries, ";")
}

func (tv *testVault) config() config.Config {
	clientKeys, err := config.ParseClientPublicKeys(tv.clientPublicKeys())
	if err != nil {
		tv.t.Fatalf("ParseClientPublicKeys: %v", err)
	}
	return config.Config{
		MasterKeys:              tv.masterKeys,
		ClientKeys:              clientKeys,
		ClientPublicKeysFile:    tv.clientKeysFile,
		AllowPlaintextHTTP:      true,
		ListenAddr:              "127.0.0.1:0",
		DataDir:                 tv.dataDir,
		Backup:                  config.BackupLocation{Scheme: config.BackupSchemeS3, Bucket: "test-bucket", Prefix: tv.objectPrefix},
		BackupRequestTimeout:    tv.requestTimeout,
		RateLimitPerSecond:      tv.rateLimitPerSecond,
		AccessLogRetentionDays:  tv.retentionDays,
		AccessLogAnchorInterval: tv.anchorInterval,
	}
}

func (tv *testVault) dependencies() app.Dependencies {
	return app.Dependencies{
		Objects:               objectstore.WithRequestTimeout(tv.faults, tv.requestTimeout),
		ObjectPrefix:          tv.objectPrefix,
		DatabaseReplicaClient: file.NewReplicaClient(tv.replicaDir),
		LeaseOptions:          tv.leaseOptions,
		ReadFile:              tv.readFile,
	}
}

func (tv *testVault) options() app.Options {
	return app.Options{Config: tv.config(), Dependencies: tv.dependencies(), Logger: tv.logger}
}

func (tv *testVault) tryStart() error {
	instance, err := app.Start(context.Background(), tv.options())
	if err != nil {
		return err
	}
	tv.instance = instance
	tv.startedAt = time.Now()
	tv.server = httptest.NewServer(instance.Handler)
	return nil
}

func (tv *testVault) start() {
	tv.t.Helper()
	if err := tv.tryStart(); err != nil {
		tv.t.Fatalf("start vault: %v", err)
	}
}

func (tv *testVault) signingTime() time.Time {
	now := time.Now()
	if now.Truncate(time.Second).Before(tv.startedAt) {
		return tv.startedAt.Truncate(time.Second).Add(time.Second)
	}
	return now
}

func (tv *testVault) runBackgroundJobs() {
	tv.instance.RunBackgroundJobs(func(err error) {
		select {
		case tv.fatalErrors <- err:
		default:
		}
	})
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

func (tv *testVault) secretValues() []string {
	secrets := []string{
		base64.StdEncoding.EncodeToString(fakeMasterKeyA.Material),
		base64.StdEncoding.EncodeToString(fakeMasterKeyB.Material),
		base64.RawURLEncoding.EncodeToString(fakeMasterKeyA.Material),
		string(fakeMasterKeyA.Material),
		string(fakeMasterKeyB.Material),
	}
	tv.revealedMu.Lock()
	defer tv.revealedMu.Unlock()
	return append(secrets, tv.revealedKeys...)
}

func (tv *testVault) assertNoSecretsInLogs() {
	logs := tv.logs.String()
	for _, secret := range tv.secretValues() {
		if secret != "" && strings.Contains(logs, secret) {
			tv.t.Errorf("logs contain a secret value")
		}
	}
}

func (tv *testVault) assertNoSecretsIn(what string, content []byte) {
	tv.t.Helper()
	for _, secret := range tv.secretValues() {
		if secret != "" && bytes.Contains(content, []byte(secret)) {
			tv.t.Fatalf("%s contains a secret value", what)
		}
	}
}

type apiTenantKey struct {
	KeyID      string `json:"key_id"`
	Tenant     string `json:"tenant"`
	Purpose    string `json:"purpose"`
	Generation int64  `json:"generation"`
	SealedKey  string `json:"sealed_key"`
	Sealing    string `json:"sealing"`
	Algorithm  string `json:"algorithm"`
	IsActive   bool   `json:"is_active"`
	CreatedAt  string `json:"created_at"`
	material   []byte
}

func (k apiTenantKey) materialBase64() string {
	return base64.StdEncoding.EncodeToString(k.material)
}

type apiKeyMetadata struct {
	KeyID      string `json:"key_id"`
	Tenant     string `json:"tenant"`
	Purpose    string `json:"purpose"`
	Generation int64  `json:"generation"`
	Algorithm  string `json:"algorithm"`
	IsActive   bool   `json:"is_active"`
	CreatedAt  string `json:"created_at"`
	PublicKey  string `json:"public_key"`
	WasCreated bool   `json:"was_created"`
}

type apiQuarantinePublicKey struct {
	KeyID      string `json:"key_id"`
	Tenant     string `json:"tenant"`
	Generation int64  `json:"generation"`
	PublicKey  string `json:"public_key"`
	KEM        string `json:"kem"`
	Sealing    string `json:"sealing"`
	CreatedAt  string `json:"created_at"`
}

type apiError struct {
	Error struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	} `json:"error"`
}

type apiResponse struct {
	status    int
	body      []byte
	header    http.Header
	clientID  string
	nonce     string
	requestID string
}

type requestTweaks struct {
	signedBody    []byte
	signingClient string
	timestamp     time.Time
	reuse         *clientauth.SignatureHeaders
	unsigned      bool
}

func encodeBody(body any) []byte {
	switch typed := body.(type) {
	case nil:
		return nil
	case string:
		return []byte(typed)
	default:
		encoded, _ := json.Marshal(typed)
		return encoded
	}
}

func (tv *testVault) send(clientID, method, path string, body any, tweaks requestTweaks) (apiResponse, clientauth.SignatureHeaders, error) {
	payload := encodeBody(body)
	var headers clientauth.SignatureHeaders
	if !tweaks.unsigned {
		signingClient := clientID
		if tweaks.signingClient != "" {
			signingClient = tweaks.signingClient
		}
		signedBody := payload
		if tweaks.signedBody != nil {
			signedBody = tweaks.signedBody
		}
		at := tweaks.timestamp
		if at.IsZero() {
			at = tv.signingTime()
		}
		var err error
		headers, err = clientauth.SignRequest(tv.clients[signingClient].private.SigningKey, clientID, method, path, signedBody, at)
		if err != nil {
			return apiResponse{}, headers, err
		}
		if tweaks.reuse != nil {
			headers = *tweaks.reuse
		}
	}
	request, err := http.NewRequest(method, tv.server.URL+path, bytes.NewReader(payload))
	if err != nil {
		return apiResponse{}, headers, err
	}
	if !tweaks.unsigned {
		request.Header.Set(clientauth.HeaderClientKeyID, headers.ClientKeyID)
		request.Header.Set(clientauth.HeaderTimestamp, headers.Timestamp)
		request.Header.Set(clientauth.HeaderNonce, headers.Nonce)
		request.Header.Set(clientauth.HeaderSignature, headers.Signature)
	}
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return apiResponse{}, headers, err
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		return apiResponse{}, headers, err
	}
	return apiResponse{status: response.StatusCode, body: responseBody, header: response.Header, clientID: clientID, nonce: headers.Nonce, requestID: response.Header.Get("X-Request-Id")}, headers, nil
}

func (tv *testVault) call(clientID, method, path string, body any) apiResponse {
	tv.t.Helper()
	response, _, err := tv.send(clientID, method, path, body, requestTweaks{})
	if err != nil {
		tv.t.Fatalf("%s %s: %v", method, path, err)
	}
	return response
}

func (tv *testVault) remember(material []byte) {
	tv.revealedMu.Lock()
	defer tv.revealedMu.Unlock()
	tv.revealedKeys = append(tv.revealedKeys, base64.StdEncoding.EncodeToString(material), base64.RawURLEncoding.EncodeToString(material), string(material))
}

func (tv *testVault) open(clientID, nonce string, tenantKey apiTenantKey) ([]byte, error) {
	return clientauth.OpenSealedTenantKey(tv.clients[clientID].private.SealingKey, clientauth.TenantKeySealBinding{
		ClientKeyID:  clientID,
		RequestNonce: nonce,
		Tenant:       tenantKey.Tenant,
		Purpose:      tenantKey.Purpose,
		KeyID:        tenantKey.KeyID,
		Generation:   tenantKey.Generation,
		CreatedAt:    tenantKey.CreatedAt,
	}, tenantKey.SealedKey)
}

func (tv *testVault) openAll(response apiResponse, tenantKeys ...apiTenantKey) []apiTenantKey {
	tv.t.Helper()
	opened := make([]apiTenantKey, len(tenantKeys))
	for index, tenantKey := range tenantKeys {
		material, err := tv.open(response.clientID, response.nonce, tenantKey)
		if err != nil || len(material) != vault.TenantKeySize {
			tv.t.Fatalf("sealed key %q did not open with the caller's private key: %v", tenantKey.KeyID, err)
		}
		if tenantKey.Sealing != clientauth.SealingAlgorithm || tenantKey.Algorithm != vault.KeyAlgorithm(tenantKey.Purpose) {
			tv.t.Fatalf("unexpected sealing or algorithm: %q %q", tenantKey.Sealing, tenantKey.Algorithm)
		}
		if strings.Contains(string(response.body), base64.StdEncoding.EncodeToString(material)) || strings.Contains(string(response.body), base64.RawURLEncoding.EncodeToString(material)) {
			tv.t.Fatal("response body contains the tenant key in plaintext")
		}
		tv.remember(material)
		tenantKey.material = material
		opened[index] = tenantKey
	}
	return opened
}

func (tv *testVault) expectStatus(response apiResponse, expectedStatus int) {
	tv.t.Helper()
	if response.status != expectedStatus {
		tv.t.Fatalf("status %d, want %d: %s", response.status, expectedStatus, response.body)
	}
}

func (tv *testVault) decodeTenantKey(response apiResponse) apiTenantKey {
	tv.t.Helper()
	tv.expectStatus(response, http.StatusOK)
	var decoded struct {
		Key apiTenantKey `json:"key"`
	}
	if err := json.Unmarshal(response.body, &decoded); err != nil {
		tv.t.Fatalf("decode tenant key response: %v", err)
	}
	return tv.openAll(response, decoded.Key)[0]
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
	if response.requestID == "" {
		tv.t.Fatal("response has no X-Request-Id")
	}
	tv.assertNoSecretsIn("an error response", response.body)
}

func (tv *testVault) provision(tenant string) map[string]apiKeyMetadata {
	tv.t.Helper()
	response := tv.call("admin", http.MethodPost, "/v1/tenants/"+tenant+"/provision-keys", nil)
	if response.status != http.StatusCreated && response.status != http.StatusOK {
		tv.t.Fatalf("provision %s: %d %s", tenant, response.status, response.body)
	}
	byPurpose := map[string]apiKeyMetadata{}
	for _, key := range tv.decodeProvisioned(response) {
		byPurpose[key.Purpose] = key
	}
	return byPurpose
}

func (tv *testVault) decodeProvisioned(response apiResponse) []apiKeyMetadata {
	tv.t.Helper()
	var decoded struct {
		Tenant string           `json:"tenant"`
		Keys   []apiKeyMetadata `json:"keys"`
	}
	if err := json.Unmarshal(response.body, &decoded); err != nil {
		tv.t.Fatalf("decode provision response: %v", err)
	}
	return decoded.Keys
}

func (tv *testVault) getActive(clientID, tenant, purpose string) apiTenantKey {
	tv.t.Helper()
	return tv.decodeTenantKey(tv.call(clientID, http.MethodGet, "/v1/tenants/"+tenant+"/keys/"+purpose+"/active", nil))
}

func (tv *testVault) getKey(clientID, tenant, purpose, keyID string) apiTenantKey {
	tv.t.Helper()
	return tv.decodeTenantKey(tv.call(clientID, http.MethodGet, "/v1/tenants/"+tenant+"/keys/"+purpose+"/"+keyID, nil))
}

func (tv *testVault) createNextGeneration(tenant, purpose string) apiKeyMetadata {
	tv.t.Helper()
	response := tv.call("admin", http.MethodPost, "/v1/tenants/"+tenant+"/keys/"+purpose+"/create-next-generation", nil)
	tv.expectStatus(response, http.StatusCreated)
	var decoded struct {
		Key apiKeyMetadata `json:"key"`
	}
	if err := json.Unmarshal(response.body, &decoded); err != nil {
		tv.t.Fatalf("decode created key: %v", err)
	}
	return decoded.Key
}

func (tv *testVault) quarantinePublicKey(clientID, tenant string) apiQuarantinePublicKey {
	tv.t.Helper()
	response := tv.call(clientID, http.MethodGet, "/v1/tenants/"+tenant+"/quarantine-public-key", nil)
	tv.expectStatus(response, http.StatusOK)
	var decoded struct {
		QuarantinePublicKey apiQuarantinePublicKey `json:"quarantine_public_key"`
	}
	if err := json.Unmarshal(response.body, &decoded); err != nil {
		tv.t.Fatalf("decode quarantine public key: %v", err)
	}
	return decoded.QuarantinePublicKey
}

type sealedBatch struct {
	BatchID         string `json:"batch_id"`
	QuarantineKeyID string `json:"quarantine_key_id"`
	SealedBatchKey  string `json:"sealed_batch_key"`
	batchKey        []byte
}

func (tv *testVault) sealBatch(publicKey apiQuarantinePublicKey, tenant, batchID string) sealedBatch {
	tv.t.Helper()
	recipient, err := clientauth.ParseX25519PublicKey(publicKey.PublicKey)
	if err != nil {
		tv.t.Fatalf("ParseX25519PublicKey: %v", err)
	}
	batchKey := make([]byte, vault.BatchKeySize)
	_, _ = rand.Read(batchKey)
	tv.remember(batchKey)
	sealed, err := clientauth.SealQuarantineBatchKey(recipient, clientauth.QuarantineBatchKeyBinding{Tenant: tenant, QuarantineKeyID: publicKey.KeyID, BatchID: batchID}, batchKey)
	if err != nil {
		tv.t.Fatalf("SealQuarantineBatchKey: %v", err)
	}
	return sealedBatch{BatchID: batchID, QuarantineKeyID: publicKey.KeyID, SealedBatchKey: sealed, batchKey: batchKey}
}

type unsealOutcome struct {
	opened map[string][]byte
	failed map[string]string
}

func (tv *testVault) unseal(clientID, tenant string, batches ...sealedBatch) (apiResponse, unsealOutcome) {
	tv.t.Helper()
	response := tv.call(clientID, http.MethodPost, "/v1/tenants/"+tenant+"/quarantine-keys/unseal", map[string]any{"sealed_batch_keys": batches})
	outcome := unsealOutcome{opened: map[string][]byte{}, failed: map[string]string{}}
	if response.status != http.StatusOK {
		return response, outcome
	}
	var decoded struct {
		Tenant    string `json:"tenant"`
		BatchKeys []struct {
			BatchID                 string `json:"batch_id"`
			QuarantineKeyID         string `json:"quarantine_key_id"`
			SealedBatchKeyForClient string `json:"sealed_batch_key_for_client"`
			Sealing                 string `json:"sealing"`
		} `json:"batch_keys"`
		FailedBatchKeys []struct {
			BatchID string `json:"batch_id"`
			Reason  string `json:"reason"`
		} `json:"failed_batch_keys"`
	}
	if err := json.Unmarshal(response.body, &decoded); err != nil {
		tv.t.Fatalf("decode unseal response: %v", err)
	}
	tv.assertNoSecretsIn("an unseal response", response.body)
	for _, batchKey := range decoded.BatchKeys {
		material, err := clientauth.OpenUnsealedBatchKey(tv.clients[clientID].private.SealingKey, clientauth.UnsealedBatchKeyBinding{
			ClientKeyID:     clientID,
			RequestNonce:    response.nonce,
			Tenant:          tenant,
			QuarantineKeyID: batchKey.QuarantineKeyID,
			BatchID:         batchKey.BatchID,
		}, batchKey.SealedBatchKeyForClient)
		if err != nil || batchKey.Sealing != clientauth.SealingAlgorithm {
			tv.t.Fatalf("the caller could not open the batch key of %q: %v", batchKey.BatchID, err)
		}
		outcome.opened[batchKey.BatchID] = material
	}
	for _, failed := range decoded.FailedBatchKeys {
		outcome.failed[failed.BatchID] = failed.Reason
	}
	return response, outcome
}

func (tv *testVault) accessLog() []store.AccessLogRecord {
	tv.t.Helper()
	records, err := tv.instance.Store.AccessLog(context.Background())
	if err != nil {
		tv.t.Fatalf("read access log: %v", err)
	}
	return records
}

func (tv *testVault) accessLogOutcomes() map[string]bool {
	outcomes := map[string]bool{}
	for _, record := range tv.accessLog() {
		outcomes[record.Entry.Action+":"+record.Entry.Outcome] = true
	}
	return outcomes
}

func (tv *testVault) backedUpKeys() map[string]backup.BackedUpTenantKey {
	tv.t.Helper()
	listed, err := backup.NewTenantKeyObjects(tv.memory, tv.objectPrefix).List(context.Background())
	if err != nil {
		tv.t.Fatalf("list backup objects: %v", err)
	}
	byID := map[string]backup.BackedUpTenantKey{}
	for _, backedUp := range listed {
		byID[backedUp.Record.KeyID] = backedUp
	}
	return byID
}

func waitUntil(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not reached in time")
}
