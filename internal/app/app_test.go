package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thewisematrix/idunio-vault/internal/app"
	"github.com/thewisematrix/idunio-vault/internal/backup"
	"github.com/thewisematrix/idunio-vault/internal/keywrap"
	"github.com/thewisematrix/idunio-vault/internal/store"
	"github.com/thewisematrix/idunio-vault/internal/vault"
)

func TestHealthAndReadiness(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	health := tv.call("app", http.MethodGet, "/healthz", nil)
	if health.status != http.StatusOK || !strings.Contains(string(health.body), `"alive"`) {
		t.Fatalf("healthz: %d %s", health.status, health.body)
	}
	ready := tv.call("app", http.MethodGet, "/readyz", nil)
	var report struct {
		Status              string `json:"status"`
		InstanceLeaseHeld   bool   `json:"instance_lease_held"`
		DataKeyCreation     string `json:"data_key_creation"`
		DatabaseReplication struct {
			Running bool `json:"running"`
		} `json:"database_replication"`
	}
	_ = json.Unmarshal(ready.body, &report)
	if ready.status != http.StatusOK || report.Status != "ready" || !report.InstanceLeaseHeld || report.DataKeyCreation != "available" || !report.DatabaseReplication.Running {
		t.Fatalf("readyz: %d %s", ready.status, ready.body)
	}
}

func TestRequestsMustBeSignedByAConfiguredClientKey(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	path := "/v1/tenants/acme/data-keys/get-or-create-active"
	send := func(clientID string, body any, tweaks requestTweaks) apiResponse {
		t.Helper()
		response, _, err := tv.send(clientID, http.MethodPost, path, body, tweaks)
		if err != nil {
			t.Fatalf("send: %v", err)
		}
		return response
	}
	tv.expectError(send("app", nil, requestTweaks{unsigned: true}), http.StatusUnauthorized, "signature_headers_missing")
	tv.expectError(send("app", nil, requestTweaks{signingClient: "other"}), http.StatusUnauthorized, "signature_invalid")
	tv.expectError(send("app", `{"tampered":true}`, requestTweaks{signedBody: []byte(`{}`)}), http.StatusUnauthorized, "signature_invalid")
	tv.expectError(send("app", nil, requestTweaks{timestamp: time.Now().Add(-10 * time.Minute)}), http.StatusUnauthorized, "request_timestamp_out_of_range")
	tv.clients["stranger"] = tv.clients["app"]
	tv.expectError(send("stranger", nil, requestTweaks{}), http.StatusUnauthorized, "client_key_unknown")

	first, headers, err := tv.send("app", http.MethodGet, "/v1/tenants/acme/data-keys/dk_aaaaaaaaaaaaaaaaaaaaaaaaaa", nil, requestTweaks{})
	if err != nil || first.status != http.StatusNotFound {
		t.Fatalf("first signed request: %d %v", first.status, err)
	}
	replay, _, _ := tv.send("app", http.MethodGet, "/v1/tenants/acme/data-keys/dk_aaaaaaaaaaaaaaaaaaaaaaaaaa", nil, requestTweaks{reuse: &headers})
	tv.expectError(replay, http.StatusUnauthorized, "request_nonce_reused")

	for _, record := range tv.accessLog() {
		if record.Entry.Tenant == "acme" && record.Entry.Action == vault.ActionGetOrCreateActiveDataKey {
			t.Fatal("a rejected request reached the access log")
		}
	}
	if names, _ := tv.memory.List(context.Background(), tv.objectPrefix+"/data-keys/"); len(names) != 0 {
		t.Fatal("a rejected request created a data key")
	}
}

func TestRestartRefusesRequestsSignedBeforeTheNewProcessStarted(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	path := "/v1/tenants/acme/data-keys/dk_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	first, headers, err := tv.send("app", http.MethodGet, path, nil, requestTweaks{})
	if err != nil || first.status != http.StatusNotFound {
		t.Fatalf("first signed request: %d %v", first.status, err)
	}
	tv.stop()
	tv.start()
	replay, _, err := tv.send("app", http.MethodGet, path, nil, requestTweaks{reuse: &headers})
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	tv.expectError(replay, http.StatusUnauthorized, "request_signed_before_vault_start")
	fresh := tv.call("app", http.MethodGet, path, nil)
	if fresh.status != http.StatusNotFound {
		t.Fatalf("a request signed after the restart was refused: %d %s", fresh.status, fresh.body)
	}
}

func TestRepeatedAuthenticationFailuresAreThrottled(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	var last apiResponse
	for range 40 {
		response, _, err := tv.send("app", http.MethodPost, "/v1/tenants/acme/data-keys", nil, requestTweaks{signingClient: "other"})
		if err != nil {
			t.Fatalf("send: %v", err)
		}
		last = response
		if response.status == http.StatusTooManyRequests {
			break
		}
	}
	tv.expectError(last, http.StatusTooManyRequests, "too_many_failed_authentications")
	valid := tv.call("app", http.MethodPost, "/v1/tenants/acme/data-keys/get-or-create-active", nil)
	if valid.status != http.StatusCreated {
		t.Fatalf("a valid signature was blocked by the failure throttle: %d %s", valid.status, valid.body)
	}
	tv.decodeDataKey(valid, http.StatusCreated)
}

func TestGetOrCreateActiveDataKeyCreatesOnceAndReturnsTheSameKeyAfterwards(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	created := tv.getOrCreateActive("acme", http.StatusCreated)
	if !created.IsActive || created.Tenant != "acme" || created.Generation != 1 || vault.ValidateKeyID(created.KeyID) != nil {
		t.Fatalf("unexpected created key: %+v", created)
	}
	again := tv.getOrCreateActive("acme", http.StatusOK)
	if again.KeyID != created.KeyID || !bytes.Equal(again.material, created.material) || again.CreatedAt != created.CreatedAt {
		t.Fatal("second call returned a different key")
	}
	if again.SealedDataKey == created.SealedDataKey {
		t.Fatal("two responses carry the same sealed value; sealing must be fresh per request")
	}

	backedUp := tv.backedUpKeys()[created.KeyID]
	if !backedUp.Committed || backedUp.Record.Generation != 1 {
		t.Fatalf("backup object not committed: %+v", backedUp)
	}
	body, _ := tv.memory.Get(context.Background(), tv.objectPrefix+"/data-keys/"+created.KeyID+".json")
	if strings.Contains(string(body), created.materialBase64()) {
		t.Fatal("backup object holds the plaintext data key")
	}

	records := tv.accessLog()
	if len(records) != 2 || records[0].Entry.Outcome != vault.OutcomeCreated || records[1].Entry.Outcome != vault.OutcomeReturnedExisting {
		t.Fatalf("unexpected access log: %+v", records)
	}
	for _, record := range records {
		entry := record.Entry
		if entry.ClientKeyID != "app" || entry.Tenant != "acme" || entry.KeyID != created.KeyID || entry.RemoteAddr == "" || entry.RequestID == "" || len(record.EntryMAC) == 0 {
			t.Fatalf("access log entry is incomplete: %+v", record)
		}
	}
	verification, err := tv.instance.Store.VerifyAccessLog(context.Background(), 0)
	if err != nil || !verification.Intact() {
		t.Fatalf("access log chain broken: %+v %v", verification, err)
	}
}

func TestSealedDataKeyOpensOnlyForTheCallerAndItsRequest(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	response := tv.call("app", http.MethodPost, "/v1/tenants/acme/data-keys/get-or-create-active", nil)
	dataKey := tv.decodeDataKey(response, http.StatusCreated)
	if _, err := tv.open("other", response.nonce, dataKey); err == nil {
		t.Fatal("another client's private key opened the sealed data key")
	}
	if _, err := tv.open("app", "another-request-nonce", dataKey); err == nil {
		t.Fatal("the sealed data key opened outside the request it answered")
	}
	altered := dataKey
	altered.Tenant = "globex"
	if _, err := tv.open("app", response.nonce, altered); err == nil {
		t.Fatal("the sealed data key opened for another tenant")
	}
}

func TestCreateDataKeyReplacesActiveKeyAndKeepsPreviousReadable(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	first := tv.getOrCreateActive("acme", http.StatusCreated)
	second := tv.createDataKey("acme")
	if second.KeyID == first.KeyID || bytes.Equal(second.material, first.material) || !second.IsActive || second.Generation != 2 {
		t.Fatalf("new key is not a fresh active key of the next generation: %+v", second)
	}
	if active := tv.getOrCreateActive("acme", http.StatusOK); active.KeyID != second.KeyID {
		t.Fatalf("active key %q, want %q", active.KeyID, second.KeyID)
	}
	previous := tv.getDataKey("acme", first.KeyID)
	if previous.IsActive || !bytes.Equal(previous.material, first.material) {
		t.Fatalf("previous key changed: %+v", previous)
	}
}

func TestGetDataKeyDoesNotRevealKeysOfOtherTenants(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	acme := tv.getOrCreateActive("acme", http.StatusCreated)
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/globex/data-keys/"+acme.KeyID, nil), http.StatusNotFound, "data_key_not_found")
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/acme/data-keys/dk_aaaaaaaaaaaaaaaaaaaaaaaaaa", nil), http.StatusNotFound, "data_key_not_found")
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/acme/data-keys/not-a-key-id", nil), http.StatusBadRequest, "invalid_key_id")
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/bad%20tenant/data-keys/"+acme.KeyID, nil), http.StatusBadRequest, "invalid_tenant")
	tv.expectError(tv.call("app", http.MethodDelete, "/v1/tenants/acme/data-keys/"+acme.KeyID, nil), http.StatusNotFound, "route_not_found")

	outcomes := map[string]bool{}
	for _, record := range tv.accessLog() {
		outcomes[record.Entry.Outcome] = true
	}
	if !outcomes[vault.OutcomeTenantMismatch] || !outcomes[vault.OutcomeNotFound] {
		t.Fatalf("access log misses denied lookups: %+v", outcomes)
	}
}

func TestClientKeyScopesLimitTenantsAndCreation(t *testing.T) {
	tv := newTestVault(t)
	tv.addClient("acme-only", "acme")
	tv.addClient("reader", "*")
	tv.start()
	acme := tv.getOrCreateActive("acme", http.StatusCreated)

	tv.expectError(tv.call("acme-only", http.MethodPost, "/v1/tenants/globex/data-keys/get-or-create-active", nil), http.StatusForbidden, "tenant_not_allowed_for_client_key")
	tv.expectError(tv.call("acme-only", http.MethodGet, "/v1/tenants/globex/data-keys/"+acme.KeyID, nil), http.StatusForbidden, "tenant_not_allowed_for_client_key")
	tv.expectError(tv.call("acme-only", http.MethodPost, "/v1/data-keys/batch-get", map[string]any{"data_keys": []map[string]string{
		{"tenant": "acme", "key_id": acme.KeyID}, {"tenant": "globex", "key_id": acme.KeyID},
	}}), http.StatusForbidden, "tenant_not_allowed_for_client_key")
	scoped := tv.call("acme-only", http.MethodGet, "/v1/tenants/acme/data-keys/"+acme.KeyID, nil)
	if opened := tv.decodeDataKey(scoped, http.StatusOK); !bytes.Equal(opened.material, acme.material) {
		t.Fatal("scoped client could not read its tenant")
	}

	reader := tv.call("reader", http.MethodPost, "/v1/tenants/acme/data-keys/get-or-create-active", nil)
	if opened := tv.decodeDataKey(reader, http.StatusOK); opened.KeyID != acme.KeyID {
		t.Fatal("read-only client could not read the existing active key")
	}
	tv.expectError(tv.call("reader", http.MethodPost, "/v1/tenants/globex/data-keys/get-or-create-active", nil), http.StatusForbidden, "client_key_is_read_only")
	tv.expectError(tv.call("reader", http.MethodPost, "/v1/tenants/acme/data-keys", nil), http.StatusForbidden, "client_key_is_read_only")
	if active := tv.getOrCreateActive("acme", http.StatusOK); active.KeyID != acme.KeyID {
		t.Fatal("a refused creation changed the active key")
	}
	outcomes := map[string]bool{}
	for _, record := range tv.accessLog() {
		outcomes[record.Entry.Outcome] = true
	}
	if !outcomes[vault.OutcomeTenantNotAllowed] || !outcomes[vault.OutcomeReadOnlyClient] {
		t.Fatalf("access log misses refused requests: %+v", outcomes)
	}
}

func TestBatchGetDataKeys(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	acmeOld := tv.getOrCreateActive("acme", http.StatusCreated)
	acmeNew := tv.createDataKey("acme")
	globex := tv.getOrCreateActive("globex", http.StatusCreated)

	response := tv.call("other", http.MethodPost, "/v1/data-keys/batch-get", map[string]any{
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
	opened := tv.openAll(response, decoded.DataKeys...)
	if len(opened) != 3 {
		t.Fatalf("batch returned %d keys, want 3", len(opened))
	}
	byID := map[string]apiDataKey{}
	for _, dataKey := range opened {
		byID[dataKey.KeyID] = dataKey
	}
	if !bytes.Equal(byID[acmeOld.KeyID].material, acmeOld.material) || byID[acmeOld.KeyID].IsActive {
		t.Fatal("batch returned the wrong old acme key")
	}
	if !bytes.Equal(byID[acmeNew.KeyID].material, acmeNew.material) || !byID[acmeNew.KeyID].IsActive {
		t.Fatal("batch returned the wrong active acme key")
	}
	if len(decoded.MissingDataKeys) != 2 {
		t.Fatalf("batch reported %d missing keys, want 2", len(decoded.MissingDataKeys))
	}
	for _, missing := range decoded.MissingDataKeys {
		if missing.Reason != "data_key_not_found" {
			t.Fatalf("missing key reason %q reveals more than not found", missing.Reason)
		}
	}

	tv.expectError(tv.call("app", http.MethodPost, "/v1/data-keys/batch-get", map[string]any{"data_keys": []any{}}), http.StatusBadRequest, "batch_empty")
	invalid := tv.call("app", http.MethodPost, "/v1/data-keys/batch-get", `{"data_keys":[],"secret":"should-not-echo"}`)
	tv.expectError(invalid, http.StatusBadRequest, "invalid_request_body")
	if strings.Contains(string(invalid.body), "should-not-echo") {
		t.Fatal("error echoes the request body")
	}
	tooMany := make([]map[string]string, vault.MaxBatchSize+1)
	for index := range tooMany {
		tooMany[index] = map[string]string{"tenant": "acme", "key_id": acmeOld.KeyID}
	}
	tv.expectError(tv.call("app", http.MethodPost, "/v1/data-keys/batch-get", map[string]any{"data_keys": tooMany}), http.StatusBadRequest, "batch_too_large")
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
			response, _, err := tv.send("app", http.MethodPost, "/v1/tenants/acme/data-keys/get-or-create-active", nil, requestTweaks{})
			if err != nil || (response.status != http.StatusOK && response.status != http.StatusCreated) {
				t.Errorf("request failed: %v %d %s", err, response.status, response.body)
				return
			}
			var decoded struct {
				DataKey apiDataKey `json:"data_key"`
			}
			_ = json.Unmarshal(response.body, &decoded)
			if material, err := tv.open("app", response.nonce, decoded.DataKey); err == nil {
				tv.remember(material)
			}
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
}

func TestRateLimits(t *testing.T) {
	tv := newTestVault(t)
	tv.rateLimitPerSecond = 1
	tv.start()
	statuses := map[int]int{}
	var limited apiResponse
	for range 5 {
		response := tv.call("app", http.MethodGet, "/v1/tenants/acme/data-keys/dk_aaaaaaaaaaaaaaaaaaaaaaaaaa", nil)
		statuses[response.status]++
		if response.status == http.StatusTooManyRequests {
			limited = response
		}
	}
	if statuses[http.StatusTooManyRequests] == 0 {
		t.Fatalf("no request was limited: %v", statuses)
	}
	tv.expectError(limited, http.StatusTooManyRequests, "rate_limit_exceeded")
	if limited.header.Get("Retry-After") == "" {
		t.Fatal("429 without Retry-After")
	}
	other := tv.call("other", http.MethodGet, "/v1/tenants/acme/data-keys/dk_aaaaaaaaaaaaaaaaaaaaaaaaaa", nil)
	if other.status == http.StatusTooManyRequests {
		t.Fatal("rate limit is shared between client keys")
	}
}

func TestDataKeyCreationHasItsOwnLowerLimit(t *testing.T) {
	tv := newTestVault(t)
	tv.rateLimitPerSecond = 20
	tv.start()
	var last apiResponse
	for index := range 30 {
		last = tv.call("app", http.MethodPost, "/v1/tenants/acme/data-keys", nil)
		if last.status == http.StatusTooManyRequests {
			if index < 10 {
				t.Fatalf("creation limited after only %d creations", index)
			}
			break
		}
		tv.decodeDataKey(last, http.StatusCreated)
	}
	tv.expectError(last, http.StatusTooManyRequests, "data_key_creation_rate_limit_exceeded")
	read := tv.call("app", http.MethodGet, "/v1/tenants/acme/data-keys/dk_aaaaaaaaaaaaaaaaaaaaaaaaaa", nil)
	if read.status != http.StatusNotFound {
		t.Fatalf("reads were blocked by the creation limit: %d", read.status)
	}
}

func TestBucketUnavailableFailsCreationWithoutChangingState(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	existing := tv.getOrCreateActive("acme", http.StatusCreated)

	tv.memory.SetUnavailable(true)
	tv.expectError(tv.call("app", http.MethodPost, "/v1/tenants/acme/data-keys", nil), http.StatusServiceUnavailable, "backup_unavailable")
	tv.expectError(tv.call("app", http.MethodPost, "/v1/tenants/globex/data-keys/get-or-create-active", nil), http.StatusServiceUnavailable, "backup_unavailable")
	if active := tv.getOrCreateActive("acme", http.StatusOK); active.KeyID != existing.KeyID {
		t.Fatal("failed creation changed the active key")
	}
	records, _ := tv.instance.Store.AllDataKeys(context.Background())
	if len(records) != 1 {
		t.Fatalf("database holds %d keys after failed creations, want 1", len(records))
	}
	tv.memory.SetUnavailable(false)
	if created := tv.getOrCreateActive("globex", http.StatusCreated); created.KeyID == "" {
		t.Fatal("creation did not recover after the bucket came back")
	}
}

func TestSlowBucketNeverBlocksReads(t *testing.T) {
	tv := newTestVault(t)
	tv.requestTimeout = 500 * time.Millisecond
	tv.start()
	existing := tv.getOrCreateActive("acme", http.StatusCreated)
	tv.memory.SetDelay(10 * time.Second)

	creation := make(chan apiResponse, 1)
	go func() {
		response, _, _ := tv.send("app", http.MethodPost, "/v1/tenants/globex/data-keys", nil, requestTweaks{})
		creation <- response
	}()
	time.Sleep(100 * time.Millisecond)
	started := time.Now()
	read := tv.getDataKey("acme", existing.KeyID)
	if elapsed := time.Since(started); elapsed > 300*time.Millisecond || !bytes.Equal(read.material, existing.material) {
		t.Fatalf("read took %s while a creation waited on the bucket", elapsed)
	}
	select {
	case response := <-creation:
		tv.expectError(response, http.StatusServiceUnavailable, "backup_unavailable")
	case <-time.After(5 * time.Second):
		t.Fatal("bucket call was not bounded by VAULT_BACKUP_REQUEST_TIMEOUT")
	}
	tv.memory.SetDelay(0)
}

func TestCommitMarkerIsRetriedWhenItFails(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.faults.failCommitMarkers.Store(true)
	created := tv.getOrCreateActive("acme", http.StatusCreated)
	if tv.backedUpKeys()[created.KeyID].Committed {
		t.Fatal("commit marker written although the bucket refused it")
	}
	if tv.instance.Service.PendingCommitMarkerCount() != 1 {
		t.Fatal("failed commit marker not queued")
	}
	tv.faults.failCommitMarkers.Store(false)
	if err := tv.instance.Service.RetryCommitMarkers(context.Background()); err != nil {
		t.Fatalf("RetryCommitMarkers: %v", err)
	}
	if !tv.backedUpKeys()[created.KeyID].Committed || tv.instance.Service.PendingCommitMarkerCount() != 0 {
		t.Fatal("commit marker not repaired")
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
	if restored := tv.getDataKey("acme", acmeOld.KeyID); !bytes.Equal(restored.material, acmeOld.material) || restored.IsActive {
		t.Fatal("old acme key not restored")
	}
	if active := tv.getOrCreateActive("acme", http.StatusOK); active.KeyID != acmeNew.KeyID || !bytes.Equal(active.material, acmeNew.material) {
		t.Fatal("active acme key not restored")
	}
	if restored := tv.getOrCreateActive("globex", http.StatusOK); !bytes.Equal(restored.material, globex.material) {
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
	acmeNew := tv.createDataKey("acme")
	globex := tv.getOrCreateActive("globex", http.StatusCreated)
	tv.stopAndLoseDataDirectory()
	tv.replicaDir = tv.t.TempDir()

	tv.start()
	if active := tv.getOrCreateActive("acme", http.StatusOK); active.KeyID != acmeNew.KeyID || !bytes.Equal(active.material, acmeNew.material) {
		t.Fatal("newest acme generation is not active after import")
	}
	if restored := tv.getDataKey("acme", acmeOld.KeyID); !bytes.Equal(restored.material, acmeOld.material) || restored.IsActive {
		t.Fatal("old acme key not imported as inactive")
	}
	if restored := tv.getOrCreateActive("globex", http.StatusOK); !bytes.Equal(restored.material, globex.material) {
		t.Fatal("globex key not imported")
	}
}

func TestReconciliationRunsOnEveryStartAndResumesAfterAFailure(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	acme := tv.getOrCreateActive("acme", http.StatusCreated)
	tv.stopAndLoseDataDirectory()
	tv.replicaDir = tv.t.TempDir()

	tv.faults.failList.Store(true)
	if err := tv.tryStart(); !errors.Is(err, errInjectedFault) {
		t.Fatalf("start with an unreadable bucket got %v, want the bucket fault", err)
	}
	tv.faults.failList.Store(false)

	tv.start()
	if restored := tv.getOrCreateActive("acme", http.StatusOK); restored.KeyID != acme.KeyID || !bytes.Equal(restored.material, acme.material) {
		t.Fatal("the start after an interrupted reconciliation did not import the key")
	}
}

func TestReconciliationImportsKeysCreatedWhileThisDiskWasAway(t *testing.T) {
	tv := newTestVault(t)
	originalDataDir := tv.dataDir
	tv.start()
	first := tv.getOrCreateActive("acme", http.StatusCreated)
	tv.stop()

	tv.dataDir = tv.t.TempDir()
	tv.start()
	second := tv.createDataKey("acme")
	tv.stop()

	tv.dataDir = originalDataDir
	tv.replicaDir = tv.t.TempDir()
	tv.start()
	if active := tv.getOrCreateActive("acme", http.StatusOK); active.KeyID != second.KeyID || !bytes.Equal(active.material, second.material) {
		t.Fatalf("the key created on the other disk is not active after reconciliation (first %s)", first.KeyID)
	}
}

func TestUncommittedOrphanObjectIsNeverImported(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	acme := tv.getOrCreateActive("acme", http.StatusCreated)
	tv.stopAndLoseDataDirectory()

	keyring, _ := keywrap.NewKeyring([]keywrap.MasterKey{fakeMasterKeyA})
	orphan := store.DataKeyRecord{KeyID: "dk_bbbbbbbbbbbbbbbbbbbbbbbbbb", Tenant: "acme", Generation: 2, WrapFormat: keywrap.WrapFormatCurrent, CreatedAt: time.Now()}
	orphan.WrappedKey, orphan.MasterKeyID, _ = keyring.Wrap(bytes.Repeat([]byte{0x33}, vault.DataKeySize), orphan.WrapContext())
	if err := backup.NewDataKeyObjects(tv.memory, tv.objectPrefix).Put(context.Background(), orphan, false); err != nil {
		t.Fatalf("plant orphan: %v", err)
	}

	tv.start()
	if active := tv.getOrCreateActive("acme", http.StatusOK); active.KeyID != acme.KeyID {
		t.Fatalf("uncommitted orphan became the active key: %s", active.KeyID)
	}
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/acme/data-keys/"+orphan.KeyID, nil), http.StatusNotFound, "data_key_not_found")
}

func TestStartRefusesAnEmptyBackupPrefixWhenTheDatabaseHasKeys(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.getOrCreateActive("acme", http.StatusCreated)
	tv.stop()
	tv.objectPrefix = "a/mistyped/prefix"
	if err := tv.tryStart(); !errors.Is(err, vault.ErrBackupPrefixEmpty) {
		t.Fatalf("got %v, want ErrBackupPrefixEmpty", err)
	}
}

func TestSecondInstanceOnTheSamePrefixIsRefused(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	second := newTestVault(t)
	second.memory = tv.memory
	second.faults = tv.faults
	err := second.tryStart()
	var held *backup.LeaseHeldError
	if !errors.As(err, &held) {
		t.Fatalf("got %v, want LeaseHeldError", err)
	}
	tv.stop()
	if err := second.tryStart(); err != nil {
		t.Fatalf("second instance could not start after the first released the lease: %v", err)
	}
}

func TestLeaseLossPausesCreationButNotReads(t *testing.T) {
	tv := newTestVault(t)
	tv.leaseOptions = backup.LeaseOptions{TTL: 400 * time.Millisecond, RenewInterval: 50 * time.Millisecond, RetryInterval: 50 * time.Millisecond}
	tv.start()
	tv.runBackgroundJobs()
	acme := tv.getOrCreateActive("acme", http.StatusCreated)

	tv.faults.failLeaseRenewals.Store(true)
	waitUntil(t, func() bool { return tv.instance.Service.CreationsPaused() })
	tv.expectError(tv.call("app", http.MethodPost, "/v1/tenants/acme/data-keys", nil), http.StatusServiceUnavailable, "data_key_creation_paused")
	if read := tv.getDataKey("acme", acme.KeyID); !bytes.Equal(read.material, acme.material) {
		t.Fatal("reads failed while the lease was lost")
	}

	tv.faults.failLeaseRenewals.Store(false)
	waitUntil(t, func() bool { return !tv.instance.Service.CreationsPaused() })
	tv.createDataKey("acme")
}

func TestLeaseTakeoverStopsTheInstance(t *testing.T) {
	tv := newTestVault(t)
	tv.leaseOptions = backup.LeaseOptions{TTL: 300 * time.Millisecond, RenewInterval: 50 * time.Millisecond, RetryInterval: 50 * time.Millisecond}
	tv.start()
	tv.runBackgroundJobs()
	tv.faults.failLeaseRenewals.Store(true)
	time.Sleep(400 * time.Millisecond)
	intruder := backup.NewInstanceLease(tv.memory, tv.objectPrefix, backup.LeaseOptions{TTL: time.Minute})
	if err := intruder.TryAcquire(context.Background()); err != nil {
		t.Fatalf("intruder could not take the expired lease: %v", err)
	}
	tv.faults.failLeaseRenewals.Store(false)
	select {
	case err := <-tv.fatalErrors:
		if !errors.Is(err, backup.ErrLeaseTakenOver) {
			t.Fatalf("fatal error %v, want ErrLeaseTakenOver", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("takeover was not reported")
	}
}

func TestStartFailsWhenBackupObjectDoesNotMatchRestoredDatabase(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	acme := tv.getOrCreateActive("acme", http.StatusCreated)
	records, _ := tv.instance.Store.AllDataKeys(context.Background())
	tv.stopAndLoseDataDirectory()

	keyring, _ := keywrap.NewKeyring([]keywrap.MasterKey{fakeMasterKeyA})
	forged := records[0]
	forged.WrappedKey, forged.MasterKeyID, _ = keyring.Wrap(bytes.Repeat([]byte{0x42}, vault.DataKeySize), forged.WrapContext())
	if err := backup.NewDataKeyObjects(tv.memory, tv.objectPrefix).Put(context.Background(), forged, true); err != nil {
		t.Fatalf("forge backup object: %v", err)
	}
	err := tv.tryStart()
	if !errors.Is(err, vault.ErrBackupDoesNotMatchDatabase) {
		t.Fatalf("got %v, want ErrBackupDoesNotMatchDatabase", err)
	}
	if strings.Contains(err.Error(), acme.materialBase64()) {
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
	if strings.Contains(err.Error(), string(impostor.Material)) {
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
	if !errors.Is(err, keywrap.ErrMasterKeyNotConfigured) || !strings.Contains(err.Error(), fakeMasterKeyA.ID) {
		t.Fatalf("got %v, want ErrMasterKeyNotConfigured naming %s", err, fakeMasterKeyA.ID)
	}
}

func TestRewrapMasterKeyKeepsDataKeysAndRetiresPreviousMasterKey(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	acmeOld := tv.getOrCreateActive("acme", http.StatusCreated)
	acmeNew := tv.createDataKey("acme")
	globex := tv.getOrCreateActive("globex", http.StatusCreated)

	tv.masterKeys = []keywrap.MasterKey{fakeMasterKeyB, fakeMasterKeyA}
	var held *backup.LeaseHeldError
	if _, err := rewrapMasterKey(tv); !errors.As(err, &held) {
		t.Fatalf("rewrap with the vault running got %v, want LeaseHeldError", err)
	}
	tv.stop()

	result, err := rewrapMasterKey(tv)
	if err != nil {
		t.Fatalf("RewrapMasterKey: %v", err)
	}
	if result.CurrentMasterKeyID != fakeMasterKeyB.ID || result.RewrappedCount != 3 || result.AlreadyCurrentCount != 0 {
		t.Fatalf("unexpected rewrap result: %+v", result)
	}
	again, err := rewrapMasterKey(tv)
	if err != nil || again.RewrappedCount != 0 || again.AlreadyCurrentCount != 3 {
		t.Fatalf("second rewrap: %+v, %v", again, err)
	}
	for keyID, backedUp := range tv.backedUpKeys() {
		if backedUp.Record.MasterKeyID != fakeMasterKeyB.ID || !backedUp.Committed {
			t.Fatalf("backup object of %q still wrapped by %q", keyID, backedUp.Record.MasterKeyID)
		}
	}

	tv.masterKeys = []keywrap.MasterKey{fakeMasterKeyB}
	tv.start()
	if restored := tv.getDataKey("acme", acmeOld.KeyID); !bytes.Equal(restored.material, acmeOld.material) {
		t.Fatal("old acme key changed after rewrap")
	}
	if active := tv.getOrCreateActive("acme", http.StatusOK); active.KeyID != acmeNew.KeyID || !bytes.Equal(active.material, acmeNew.material) {
		t.Fatal("active acme key changed after rewrap")
	}
	if restored := tv.getOrCreateActive("globex", http.StatusOK); !bytes.Equal(restored.material, globex.material) {
		t.Fatal("globex key changed after rewrap")
	}
	rewrapEntries := 0
	for _, record := range tv.accessLog() {
		if record.Entry.Action == vault.ActionRewrapDataKey && record.Entry.ClientKeyID == vault.RewrapCommandClientKeyID {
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
	tv.faults.failCommitMarkers.Store(true)
	if _, err := rewrapMasterKey(tv); !errors.Is(err, vault.ErrBackupWriteFailed) {
		t.Fatalf("got %v, want ErrBackupWriteFailed", err)
	}
	tv.faults.failCommitMarkers.Store(false)
	tv.masterKeys = []keywrap.MasterKey{fakeMasterKeyA}
	tv.start()
	if restored := tv.getDataKey("acme", acme.KeyID); !bytes.Equal(restored.material, acme.material) {
		t.Fatal("failed rewrap changed the stored key")
	}
}

func TestAccessLogRetentionRunsInTheBackground(t *testing.T) {
	tv := newTestVault(t)
	tv.retentionDays = 1
	tv.start()
	old := store.AccessLogEntry{OccurredAt: time.Now().AddDate(0, 0, -3), ClientKeyID: "app", Action: vault.ActionGetDataKey, Tenant: "acme", KeyID: "dk_aaaaaaaaaaaaaaaaaaaaaaaaaa", Outcome: vault.OutcomeNotFound}
	if err := tv.instance.Store.AppendAccessLog(context.Background(), []store.AccessLogEntry{old, old}); err != nil {
		t.Fatalf("AppendAccessLog: %v", err)
	}
	tv.getOrCreateActive("acme", http.StatusCreated)
	tv.runBackgroundJobs()
	waitUntil(t, func() bool { return len(tv.accessLog()) == 1 })
}

func TestClientPublicKeysFileIsReloadedWithoutRestart(t *testing.T) {
	tv := newTestVault(t)
	tv.clientKeysFile = "/etc/vault/client-public-keys"
	var mutex sync.Mutex
	content := tv.clientPublicKeys()
	tv.readFile = func(string) ([]byte, error) {
		mutex.Lock()
		defer mutex.Unlock()
		return []byte(content), nil
	}
	tv.start()
	tv.getOrCreateActive("acme", http.StatusCreated)

	mutex.Lock()
	content = "other=" + tv.clients["other"].publicLine + "@*"
	mutex.Unlock()
	tv.instance.ReloadClientPublicKeys(context.Background())
	tv.expectError(tv.call("app", http.MethodPost, "/v1/tenants/acme/data-keys/get-or-create-active", nil), http.StatusUnauthorized, "client_key_unknown")
	response := tv.call("other", http.MethodPost, "/v1/tenants/acme/data-keys/get-or-create-active", nil)
	tv.decodeDataKey(response, http.StatusOK)

	mutex.Lock()
	content = "broken"
	mutex.Unlock()
	tv.instance.ReloadClientPublicKeys(context.Background())
	tv.decodeDataKey(tv.call("other", http.MethodPost, "/v1/tenants/acme/data-keys/get-or-create-active", nil), http.StatusOK)
}

func rewrapMasterKey(tv *testVault) (vault.RewrapResult, error) {
	return app.RewrapMasterKey(context.Background(), tv.options())
}
