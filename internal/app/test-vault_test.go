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
	tv.addClient("app", "*:write")
	tv.addClient("other", "*:write")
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
		MasterKeys:             tv.masterKeys,
		ClientKeys:             clientKeys,
		ClientPublicKeysFile:   tv.clientKeysFile,
		AllowPlaintextHTTP:     true,
		ListenAddr:             "127.0.0.1:0",
		DataDir:                tv.dataDir,
		Backup:                 config.BackupLocation{Scheme: config.BackupSchemeS3, Bucket: "test-bucket", Prefix: tv.objectPrefix},
		BackupRequestTimeout:   tv.requestTimeout,
		RateLimitPerSecond:     tv.rateLimitPerSecond,
		AccessLogRetentionDays: tv.retentionDays,
	}
}

func (tv *testVault) options() app.Options {
	return app.Options{
		Config: tv.config(),
		Dependencies: app.Dependencies{
			Objects:               objectstore.WithRequestTimeout(tv.faults, tv.requestTimeout),
			ObjectPrefix:          tv.objectPrefix,
			DatabaseReplicaClient: file.NewReplicaClient(tv.replicaDir),
			LeaseOptions:          tv.leaseOptions,
			ReadFile:              tv.readFile,
		},
		Logger: tv.logger,
	}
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

func (tv *testVault) signingTime() time.Time {
	now := time.Now()
	if now.Truncate(time.Second).Before(tv.startedAt) {
		return tv.startedAt.Truncate(time.Second).Add(time.Second)
	}
	return now
}

func (tv *testVault) start() {
	tv.t.Helper()
	if err := tv.tryStart(); err != nil {
		tv.t.Fatalf("start vault: %v", err)
	}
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

func (tv *testVault) assertNoSecretsInLogs() {
	logs := tv.logs.String()
	secrets := []string{
		base64.StdEncoding.EncodeToString(fakeMasterKeyA.Material),
		base64.StdEncoding.EncodeToString(fakeMasterKeyB.Material),
		base64.RawURLEncoding.EncodeToString(fakeMasterKeyA.Material),
		string(fakeMasterKeyA.Material),
		string(fakeMasterKeyB.Material),
	}
	tv.revealedMu.Lock()
	secrets = append(secrets, tv.revealedKeys...)
	tv.revealedMu.Unlock()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(logs, secret) {
			tv.t.Errorf("logs contain a secret value")
		}
	}
}

type apiDataKey struct {
	KeyID         string `json:"key_id"`
	Tenant        string `json:"tenant"`
	Generation    int64  `json:"generation"`
	SealedDataKey string `json:"sealed_data_key"`
	Sealing       string `json:"sealing"`
	Algorithm     string `json:"algorithm"`
	IsActive      bool   `json:"is_active"`
	CreatedAt     string `json:"created_at"`
	material      []byte
}

func (k apiDataKey) materialBase64() string {
	return base64.StdEncoding.EncodeToString(k.material)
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

func (tv *testVault) open(clientID, nonce string, dataKey apiDataKey) ([]byte, error) {
	return clientauth.OpenSealedDataKey(tv.clients[clientID].private.SealingKey, clientauth.SealBinding{
		ClientKeyID:  clientID,
		RequestNonce: nonce,
		Tenant:       dataKey.Tenant,
		KeyID:        dataKey.KeyID,
		Generation:   dataKey.Generation,
		CreatedAt:    dataKey.CreatedAt,
	}, dataKey.SealedDataKey)
}

func (tv *testVault) openAll(response apiResponse, dataKeys ...apiDataKey) []apiDataKey {
	tv.t.Helper()
	opened := make([]apiDataKey, len(dataKeys))
	for index, dataKey := range dataKeys {
		material, err := tv.open(response.clientID, response.nonce, dataKey)
		if err != nil || len(material) != vault.DataKeySize {
			tv.t.Fatalf("sealed data key %q did not open with the caller's private key: %v", dataKey.KeyID, err)
		}
		if dataKey.Sealing != clientauth.SealingAlgorithm || dataKey.Algorithm != vault.DataKeyAlgorithm {
			tv.t.Fatalf("unexpected sealing or algorithm: %q %q", dataKey.Sealing, dataKey.Algorithm)
		}
		if strings.Contains(string(response.body), base64.StdEncoding.EncodeToString(material)) || strings.Contains(string(response.body), base64.RawURLEncoding.EncodeToString(material)) {
			tv.t.Fatal("response body contains the data key in plaintext")
		}
		tv.remember(material)
		dataKey.material = material
		opened[index] = dataKey
	}
	return opened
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
	if strings.Contains(string(response.body), "data_key_base64") {
		tv.t.Fatal("response still carries a plaintext key field")
	}
	return tv.openAll(response, decoded.DataKey)[0]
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
}

func (tv *testVault) getOrCreateActive(tenant string, expectedStatus int) apiDataKey {
	tv.t.Helper()
	return tv.decodeDataKey(tv.call("app", http.MethodPost, "/v1/tenants/"+tenant+"/data-keys/get-or-create-active", nil), expectedStatus)
}

func (tv *testVault) createDataKey(tenant string) apiDataKey {
	tv.t.Helper()
	return tv.decodeDataKey(tv.call("app", http.MethodPost, "/v1/tenants/"+tenant+"/data-keys", nil), http.StatusCreated)
}

func (tv *testVault) getDataKey(tenant, keyID string) apiDataKey {
	tv.t.Helper()
	return tv.decodeDataKey(tv.call("app", http.MethodGet, "/v1/tenants/"+tenant+"/data-keys/"+keyID, nil), http.StatusOK)
}

func (tv *testVault) accessLog() []store.AccessLogRecord {
	tv.t.Helper()
	records, err := tv.instance.Store.AccessLog(context.Background())
	if err != nil {
		tv.t.Fatalf("read access log: %v", err)
	}
	return records
}

func (tv *testVault) backedUpKeys() map[string]backup.BackedUpDataKey {
	tv.t.Helper()
	listed, err := backup.NewDataKeyObjects(tv.memory, tv.objectPrefix).List(context.Background())
	if err != nil {
		tv.t.Fatalf("list backup objects: %v", err)
	}
	byID := map[string]backup.BackedUpDataKey{}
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
