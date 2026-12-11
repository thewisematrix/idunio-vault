package app_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thewisematrix/idunio-vault/internal/app"
	"github.com/thewisematrix/idunio-vault/internal/backup"
	"github.com/thewisematrix/idunio-vault/internal/clientauth"
	"github.com/thewisematrix/idunio-vault/internal/keywrap"
	"github.com/thewisematrix/idunio-vault/internal/store"
	"github.com/thewisematrix/idunio-vault/internal/vault"
)

const missingKeyID = "ik_aaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestHealthAndReadiness(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	health, _, err := tv.send("app", http.MethodGet, "/healthz", nil, requestTweaks{unsigned: true})
	if err != nil || health.status != http.StatusOK || strings.TrimSpace(string(health.body)) != `{"status":"ok"}` {
		t.Fatalf("healthz: %d %s %v", health.status, health.body, err)
	}
	tv.expectReadyz(http.StatusOK, "ready")
}

func TestStatusNeedsASignedRequestFromAWriteClientKey(t *testing.T) {
	tv := newTestVault(t)
	tv.start()

	unsigned, _, err := tv.send("admin", http.MethodGet, "/v1/status", nil, requestTweaks{unsigned: true})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	tv.expectError(unsigned, http.StatusUnauthorized, "signature_headers_missing")
	tv.expectError(tv.call("app", http.MethodGet, "/v1/status", nil), http.StatusForbidden, "client_key_is_read_only")

	status := tv.call("admin", http.MethodGet, "/v1/status", nil)
	var report struct {
		Status              string `json:"status"`
		InstanceLeaseHeld   bool   `json:"instance_lease_held"`
		TenantKeyCreation   string `json:"tenant_key_creation"`
		DatabaseReplication struct {
			Running bool `json:"running"`
		} `json:"database_replication"`
		TenantKeysNeedingRewrap *int     `json:"tenant_keys_needing_rewrap"`
		PendingCommitMarkers    *int     `json:"pending_commit_markers"`
		Warnings                []string `json:"warnings"`
	}
	if err := json.Unmarshal(status.body, &report); err != nil {
		t.Fatalf("status body: %v %s", err, status.body)
	}
	if status.status != http.StatusOK || report.Status != "ready" || !report.InstanceLeaseHeld || report.TenantKeyCreation != "available" || !report.DatabaseReplication.Running || report.TenantKeysNeedingRewrap == nil || report.PendingCommitMarkers == nil || report.Warnings == nil {
		t.Fatalf("status: %d %s", status.status, status.body)
	}
}

func TestRequestsMustBeSignedByAConfiguredClientKey(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	path := "/v1/tenants/acme/provision-keys"
	send := func(clientID string, body any, tweaks requestTweaks) apiResponse {
		t.Helper()
		response, _, err := tv.send(clientID, http.MethodPost, path, body, tweaks)
		if err != nil {
			t.Fatalf("send: %v", err)
		}
		return response
	}
	tv.expectError(send("admin", nil, requestTweaks{unsigned: true}), http.StatusUnauthorized, "signature_headers_missing")
	tv.expectError(send("admin", nil, requestTweaks{signingClient: "other"}), http.StatusUnauthorized, "signature_invalid")
	tv.expectError(send("admin", `{"tampered":true}`, requestTweaks{signedBody: []byte(`{}`)}), http.StatusUnauthorized, "signature_invalid")
	tv.expectError(send("admin", nil, requestTweaks{timestamp: time.Now().Add(-10 * time.Minute)}), http.StatusUnauthorized, "request_timestamp_out_of_range")
	tv.clients["stranger"] = tv.clients["admin"]
	tv.expectError(send("stranger", nil, requestTweaks{}), http.StatusUnauthorized, "client_key_unknown")

	activePath := "/v1/tenants/acme/keys/index/active"
	first, headers, err := tv.send("app", http.MethodGet, activePath, nil, requestTweaks{})
	if err != nil || first.status != http.StatusNotFound {
		t.Fatalf("first signed request: %d %v", first.status, err)
	}
	replay, _, _ := tv.send("app", http.MethodGet, activePath, nil, requestTweaks{reuse: &headers})
	tv.expectError(replay, http.StatusUnauthorized, "request_nonce_reused")

	for _, record := range tv.accessLog() {
		if record.Entry.Action == vault.ActionProvisionTenantKeys {
			t.Fatal("a rejected request reached the access log")
		}
	}
	if names, _ := tv.memory.List(context.Background(), tv.objectPrefix+"/tenant-keys/"); len(names) != 0 {
		t.Fatal("a rejected request created a tenant key")
	}
}

func TestRestartRefusesRequestsSignedBeforeTheNewProcessStarted(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	path := "/v1/tenants/acme/keys/index/active"
	first, headers, err := tv.send("app", http.MethodGet, path, nil, requestTweaks{})
	if err != nil || first.status != http.StatusNotFound {
		t.Fatalf("first signed request: %d %v", first.status, err)
	}
	signedAt, err := time.Parse(time.RFC3339, headers.Timestamp)
	if err != nil {
		t.Fatalf("parse the signed timestamp: %v", err)
	}
	tv.stop()
	for !time.Now().After(signedAt) {
		time.Sleep(20 * time.Millisecond)
	}
	tv.start()
	replay, _, err := tv.send("app", http.MethodGet, path, nil, requestTweaks{reuse: &headers})
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	tv.expectError(replay, http.StatusUnauthorized, "request_signed_before_vault_start")
	tv.expectError(tv.call("app", http.MethodGet, path, nil), http.StatusNotFound, "tenant_key_not_provisioned")
}

func TestRepeatedAuthenticationFailuresAreThrottled(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	var last apiResponse
	for range 40 {
		response, _, err := tv.send("admin", http.MethodPost, "/v1/tenants/acme/provision-keys", nil, requestTweaks{signingClient: "other"})
		if err != nil {
			t.Fatalf("send: %v", err)
		}
		last = response
		if response.status == http.StatusTooManyRequests {
			break
		}
	}
	tv.expectError(last, http.StatusTooManyRequests, "too_many_failed_authentications")
	valid := tv.call("admin", http.MethodPost, "/v1/tenants/acme/provision-keys", nil)
	tv.expectStatus(valid, http.StatusCreated)
}

func TestReadsNeverCreateKeysAndProvisioningCreatesEveryPurposeOnce(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	for _, purpose := range []string{"index", "encryption"} {
		tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/acme/keys/"+purpose+"/active", nil), http.StatusNotFound, "tenant_key_not_provisioned")
		tv.expectError(tv.call("admin", http.MethodGet, "/v1/tenants/acme/keys/"+purpose+"/active", nil), http.StatusNotFound, "tenant_key_not_provisioned")
	}
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/acme/quarantine-public-key", nil), http.StatusNotFound, "tenant_key_not_provisioned")
	tv.expectError(tv.call("app", http.MethodPost, "/v1/tenants/acme/provision-keys", nil), http.StatusForbidden, "client_key_is_read_only")
	tv.expectError(tv.call("app", http.MethodPost, "/v1/tenants/acme/keys/encryption/create-next-generation", nil), http.StatusForbidden, "client_key_is_read_only")
	if records, _ := tv.instance.Store.AllTenantKeys(context.Background()); len(records) != 0 {
		t.Fatalf("reads or refused writes created %d keys", len(records))
	}

	provisioned := tv.provision("acme")
	if len(provisioned) != 3 {
		t.Fatalf("provisioning returned %d keys, want index, encryption and quarantine", len(provisioned))
	}
	for _, purpose := range vault.ProvisionedPurposes {
		key := provisioned[purpose]
		if !key.WasCreated || key.Generation != 1 || !key.IsActive || key.Tenant != "acme" || key.Algorithm != vault.KeyAlgorithm(purpose) || vault.ValidateKeyID(purpose, key.KeyID) != nil {
			t.Fatalf("unexpected provisioned %s key: %+v", purpose, key)
		}
		if (purpose == vault.PurposeQuarantine) != (key.PublicKey != "") {
			t.Fatalf("only the quarantine key carries a public key: %+v", key)
		}
	}
	again := tv.provision("acme")
	for _, purpose := range vault.ProvisionedPurposes {
		if again[purpose].WasCreated || again[purpose].KeyID != provisioned[purpose].KeyID || again[purpose].PublicKey != provisioned[purpose].PublicKey {
			t.Fatalf("provisioning twice changed the %s key: %+v", purpose, again[purpose])
		}
	}

	index := tv.getActive("app", "acme", "index")
	encryption := tv.getActive("app", "acme", "encryption")
	if index.KeyID != provisioned["index"].KeyID || encryption.KeyID != provisioned["encryption"].KeyID || bytes.Equal(index.material, encryption.material) {
		t.Fatal("the active keys do not match the provisioned keys of each purpose")
	}
	if index.Purpose != "index" || index.Algorithm != "HMAC-SHA256" || encryption.Algorithm != "AES-256-GCM" {
		t.Fatalf("purposes or algorithms wrong: %+v %+v", index, encryption)
	}
	if again := tv.getActive("app", "acme", "index"); !bytes.Equal(again.material, index.material) || again.SealedKey == index.SealedKey {
		t.Fatal("reading twice returned another key or reused a sealed value")
	}

	for keyID, backedUp := range tv.backedUpKeys() {
		if !backedUp.Committed || backedUp.Record.Generation != 1 {
			t.Fatalf("backup object of %s not committed: %+v", keyID, backedUp)
		}
		body, _ := tv.memory.Get(context.Background(), tv.objectPrefix+"/tenant-keys/"+keyID+".json")
		tv.assertNoSecretsIn("a backup object", body)
	}
	outcomes := tv.accessLogOutcomes()
	for _, expected := range []string{
		vault.ActionGetActiveKey("index") + ":" + vault.OutcomeNotProvisioned,
		vault.ActionProvisionTenantKeys + ":" + vault.OutcomeReadOnlyClient,
		vault.ActionCreateKey("encryption") + ":" + vault.OutcomeReadOnlyClient,
		vault.ActionProvisionTenantKeys + ":" + vault.OutcomeCreated,
		vault.ActionProvisionTenantKeys + ":" + vault.OutcomeAlreadyProvisioned,
		vault.ActionGetActiveKey("encryption") + ":" + vault.OutcomeReturned,
	} {
		if !outcomes[expected] {
			t.Fatalf("access log misses %s: %v", expected, outcomes)
		}
	}
	verification, err := tv.instance.Store.VerifyAccessLog(context.Background(), 0)
	if err != nil || !verification.Intact() {
		t.Fatalf("access log chain broken: %+v %v", verification, err)
	}
}

func TestEveryRouteValidatesThePurpose(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	provisioned := tv.provision("acme")
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/acme/keys/quarantine/active", nil), http.StatusBadRequest, "invalid_key_purpose")
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/acme/keys/signing/active", nil), http.StatusBadRequest, "invalid_key_purpose")
	tv.expectError(tv.call("admin", http.MethodPost, "/v1/tenants/acme/keys/signing/create-next-generation", nil), http.StatusBadRequest, "invalid_key_purpose")
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/acme/keys/index/"+provisioned["encryption"].KeyID, nil), http.StatusBadRequest, "invalid_key_id")
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/acme/keys/quarantine/"+provisioned["quarantine"].KeyID, nil), http.StatusBadRequest, "invalid_key_purpose")
	tv.expectError(tv.call("app", http.MethodPost, "/v1/keys/batch-get", map[string]any{"keys": []map[string]string{
		{"tenant": "acme", "purpose": "quarantine", "key_id": provisioned["quarantine"].KeyID},
	}}), http.StatusBadRequest, "invalid_key_purpose")
	tv.expectError(tv.call("app", http.MethodPost, "/v1/keys/batch-get", map[string]any{"keys": []map[string]string{
		{"tenant": "acme", "purpose": "index", "key_id": provisioned["encryption"].KeyID},
	}}), http.StatusBadRequest, "invalid_key_id")
	tv.expectError(tv.call("app", http.MethodPost, "/v1/tenants/acme/keys/index/active", nil), http.StatusNotFound, "route_not_found")
}

func TestGenerationsAreIndependentPerPurpose(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	provisioned := tv.provision("acme")
	firstEncryption := tv.getActive("app", "acme", "encryption")
	firstIndex := tv.getActive("app", "acme", "index")

	second := tv.createNextGeneration("acme", "encryption")
	if second.Purpose != "encryption" || second.Generation != 2 || !second.IsActive || second.KeyID == firstEncryption.KeyID || second.PublicKey != "" {
		t.Fatalf("unexpected next encryption generation: %+v", second)
	}
	activeEncryption := tv.getActive("app", "acme", "encryption")
	if activeEncryption.KeyID != second.KeyID || bytes.Equal(activeEncryption.material, firstEncryption.material) {
		t.Fatal("the new encryption generation is not the active one")
	}
	if index := tv.getActive("app", "acme", "index"); index.KeyID != firstIndex.KeyID || index.Generation != 1 || !bytes.Equal(index.material, firstIndex.material) {
		t.Fatal("rotating the encryption key changed the index key")
	}
	previous := tv.getKey("app", "acme", "encryption", firstEncryption.KeyID)
	if previous.IsActive || !bytes.Equal(previous.material, firstEncryption.material) {
		t.Fatalf("the previous encryption key changed: %+v", previous)
	}

	nextQuarantine := tv.createNextGeneration("acme", "quarantine")
	if nextQuarantine.Generation != 2 || nextQuarantine.PublicKey == "" || nextQuarantine.PublicKey == provisioned["quarantine"].PublicKey {
		t.Fatalf("unexpected next quarantine generation: %+v", nextQuarantine)
	}
	if public := tv.quarantinePublicKey("app", "acme"); public.KeyID != nextQuarantine.KeyID || public.Generation != 2 || public.PublicKey != nextQuarantine.PublicKey {
		t.Fatalf("the quarantine public key is not the newest generation: %+v", public)
	}

	listed := tv.call("app", http.MethodGet, "/v1/tenants/acme/keys", nil)
	tv.expectStatus(listed, http.StatusOK)
	var decoded struct {
		Keys []apiKeyMetadata `json:"keys"`
	}
	_ = json.Unmarshal(listed.body, &decoded)
	active := map[string]int64{}
	for _, key := range decoded.Keys {
		if key.IsActive {
			active[key.Purpose] = key.Generation
		}
	}
	if len(decoded.Keys) != 5 || active["index"] != 1 || active["encryption"] != 2 || active["quarantine"] != 2 {
		t.Fatalf("unexpected key list: %s", listed.body)
	}
	tv.assertNoSecretsIn("the key list", listed.body)
	if strings.Contains(string(listed.body), "sealed_key") {
		t.Fatal("the key list carries key material")
	}
}

func TestSealedKeyOpensOnlyForTheCallerAndItsRequest(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.provision("acme")
	response := tv.call("app", http.MethodGet, "/v1/tenants/acme/keys/index/active", nil)
	tenantKey := tv.decodeTenantKey(response)
	if _, err := tv.open("other", response.nonce, tenantKey); err == nil {
		t.Fatal("another client's private key opened the sealed key")
	}
	if _, err := tv.open("app", "another-request-nonce", tenantKey); err == nil {
		t.Fatal("the sealed key opened outside the request it answered")
	}
	for name, alter := range map[string]func(*apiTenantKey){
		"tenant":  func(k *apiTenantKey) { k.Tenant = "globex" },
		"purpose": func(k *apiTenantKey) { k.Purpose = "encryption" },
	} {
		altered := tenantKey
		alter(&altered)
		if _, err := tv.open("app", response.nonce, altered); err == nil {
			t.Fatalf("the sealed key opened with another %s", name)
		}
	}
}

func TestGetKeyDoesNotRevealKeysOfOtherTenants(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	acme := tv.provision("acme")
	tv.provision("globex")
	encryptionKeyID := acme["encryption"].KeyID
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/globex/keys/encryption/"+encryptionKeyID, nil), http.StatusNotFound, "tenant_key_not_found")
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/acme/keys/index/"+missingKeyID, nil), http.StatusNotFound, "tenant_key_not_found")
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/acme/keys/encryption/not-a-key-id", nil), http.StatusBadRequest, "invalid_key_id")
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/bad%20tenant/keys/encryption/"+encryptionKeyID, nil), http.StatusBadRequest, "invalid_tenant")
	tv.expectError(tv.call("app", http.MethodDelete, "/v1/tenants/acme/keys/encryption/"+encryptionKeyID, nil), http.StatusNotFound, "route_not_found")

	outcomes := tv.accessLogOutcomes()
	if !outcomes[vault.ActionGetKey("encryption")+":"+vault.OutcomeTenantMismatch] || !outcomes[vault.ActionGetKey("index")+":"+vault.OutcomeNotFound] {
		t.Fatalf("access log misses denied lookups: %+v", outcomes)
	}
}

func TestClientKeyScopesLimitTenantsAndWrites(t *testing.T) {
	tv := newTestVault(t)
	tv.addClient("acme-only", "acme")
	tv.addClient("acme-writer", "acme:write")
	tv.start()
	acme := tv.provision("acme")

	tv.expectError(tv.call("acme-only", http.MethodGet, "/v1/tenants/globex/keys/index/active", nil), http.StatusForbidden, "tenant_not_allowed_for_client_key")
	tv.expectError(tv.call("acme-only", http.MethodGet, "/v1/tenants/globex/keys/encryption/"+acme["encryption"].KeyID, nil), http.StatusForbidden, "tenant_not_allowed_for_client_key")
	tv.expectError(tv.call("acme-only", http.MethodGet, "/v1/tenants/globex/quarantine-public-key", nil), http.StatusForbidden, "tenant_not_allowed_for_client_key")
	tv.expectError(tv.call("acme-only", http.MethodPost, "/v1/keys/batch-get", map[string]any{"keys": []map[string]string{
		{"tenant": "acme", "purpose": "index", "key_id": acme["index"].KeyID}, {"tenant": "globex", "purpose": "index", "key_id": acme["index"].KeyID},
	}}), http.StatusForbidden, "tenant_not_allowed_for_client_key")
	if scoped := tv.getActive("acme-only", "acme", "index"); scoped.KeyID != acme["index"].KeyID {
		t.Fatal("scoped client could not read its tenant")
	}
	tv.expectError(tv.call("acme-only", http.MethodPost, "/v1/tenants/acme/keys/index/create-next-generation", nil), http.StatusForbidden, "client_key_is_read_only")
	tv.expectError(tv.call("acme-writer", http.MethodPost, "/v1/tenants/globex/provision-keys", nil), http.StatusForbidden, "tenant_not_allowed_for_client_key")
	writer := tv.call("acme-writer", http.MethodPost, "/v1/tenants/acme/keys/index/create-next-generation", nil)
	tv.expectStatus(writer, http.StatusCreated)
	if active := tv.getActive("acme-only", "acme", "index"); active.Generation != 2 {
		t.Fatalf("the write scope did not create the next generation: %+v", active)
	}
	outcomes := tv.accessLogOutcomes()
	if !outcomes[vault.ActionGetActiveKey("index")+":"+vault.OutcomeTenantNotAllowed] || !outcomes[vault.ActionCreateKey("index")+":"+vault.OutcomeReadOnlyClient] {
		t.Fatalf("access log misses refused requests: %+v", outcomes)
	}
}

func TestProvisionScopeProvisionsAndReadsButNeverRotates(t *testing.T) {
	tv := newTestVault(t)
	tv.addClient("idunio", "*:provision")
	tv.start()
	provisionPath := "/v1/tenants/acme/provision-keys"

	first := tv.call("idunio", http.MethodPost, provisionPath, nil)
	tv.expectStatus(first, http.StatusCreated)
	created := tv.decodeProvisioned(first)
	if len(created) != len(vault.ProvisionedPurposes) {
		t.Fatalf("provisioning created %d keys, want %d", len(created), len(vault.ProvisionedPurposes))
	}
	for index, key := range created {
		if !key.WasCreated || key.Generation != 1 || key.Purpose != vault.ProvisionedPurposes[index] {
			t.Fatalf("provisioning with :provision returned %+v", key)
		}
	}

	repeated := tv.call("idunio", http.MethodPost, provisionPath, nil)
	tv.expectStatus(repeated, http.StatusOK)
	again := tv.decodeProvisioned(repeated)
	if len(again) != len(created) {
		t.Fatalf("repeated provisioning returned %d keys, want %d", len(again), len(created))
	}
	for index, key := range again {
		if key.WasCreated || key.KeyID != created[index].KeyID || key.Generation != 1 || !key.IsActive {
			t.Fatalf("repeated provisioning changed a key: %+v, was %+v", key, created[index])
		}
	}

	tv.expectError(tv.call("idunio", http.MethodPost, "/v1/tenants/acme/keys/encryption/create-next-generation", nil), http.StatusForbidden, "client_key_is_provision_only")
	tv.expectError(tv.call("idunio", http.MethodPost, "/v1/tenants/acme/keys/quarantine/create-next-generation", nil), http.StatusForbidden, "client_key_is_provision_only")
	tv.expectError(tv.call("idunio", http.MethodGet, "/v1/status", nil), http.StatusForbidden, "client_key_is_provision_only")
	tv.expectError(tv.call("app", http.MethodPost, "/v1/tenants/globex/provision-keys", nil), http.StatusForbidden, "client_key_is_read_only")

	active := tv.getActive("idunio", "acme", "encryption")
	if active.KeyID != created[1].KeyID || active.Generation != 1 {
		t.Fatalf("the active encryption key changed: %+v", active)
	}
	listed := tv.call("idunio", http.MethodGet, "/v1/tenants/acme/keys", nil)
	tv.expectStatus(listed, http.StatusOK)
	var decodedList struct {
		Keys []apiKeyMetadata `json:"keys"`
	}
	if err := json.Unmarshal(listed.body, &decodedList); err != nil || len(decodedList.Keys) != len(created) {
		t.Fatalf("the tenant has %d keys after the refused rotation, want %d: %v", len(decodedList.Keys), len(created), err)
	}
	tv.createNextGeneration("acme", "index")

	scopes := map[string]string{}
	for _, record := range tv.accessLog() {
		scopes[record.Entry.ClientKeyID+":"+record.Entry.Action+":"+record.Entry.Outcome] = record.Entry.ClientScope
	}
	for _, expected := range []struct{ entry, scope string }{
		{"idunio:" + vault.ActionProvisionTenantKeys + ":" + vault.OutcomeCreated, clientauth.AccessLevelNameProvision},
		{"idunio:" + vault.ActionProvisionTenantKeys + ":" + vault.OutcomeAlreadyProvisioned, clientauth.AccessLevelNameProvision},
		{"idunio:" + vault.ActionCreateKey("encryption") + ":" + vault.OutcomeProvisionOnlyClient, clientauth.AccessLevelNameProvision},
		{"idunio:" + vault.ActionGetActiveKey("encryption") + ":" + vault.OutcomeReturned, clientauth.AccessLevelNameProvision},
		{"app:" + vault.ActionProvisionTenantKeys + ":" + vault.OutcomeReadOnlyClient, clientauth.AccessLevelNameRead},
		{"admin:" + vault.ActionCreateKey("index") + ":" + vault.OutcomeCreated, clientauth.AccessLevelNameWrite},
	} {
		if scope, found := scopes[expected.entry]; !found || scope != expected.scope {
			t.Fatalf("access log entry %q has scope %q (found %v), want %q", expected.entry, scope, found, expected.scope)
		}
	}
}

func TestBatchGetTenantKeys(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	acme := tv.provision("acme")
	acmeNew := tv.createNextGeneration("acme", "encryption")
	globex := tv.provision("globex")

	response := tv.call("other", http.MethodPost, "/v1/keys/batch-get", map[string]any{
		"keys": []map[string]string{
			{"tenant": "acme", "purpose": "encryption", "key_id": acme["encryption"].KeyID},
			{"tenant": "acme", "purpose": "encryption", "key_id": acmeNew.KeyID},
			{"tenant": "acme", "purpose": "index", "key_id": acme["index"].KeyID},
			{"tenant": "globex", "purpose": "index", "key_id": globex["index"].KeyID},
			{"tenant": "acme", "purpose": "index", "key_id": globex["index"].KeyID},
			{"tenant": "acme", "purpose": "index", "key_id": missingKeyID},
			{"tenant": "acme", "purpose": "encryption", "key_id": acme["encryption"].KeyID},
		},
	})
	tv.expectStatus(response, http.StatusOK)
	var decoded struct {
		Keys        []apiTenantKey `json:"keys"`
		MissingKeys []struct {
			Tenant  string `json:"tenant"`
			Purpose string `json:"purpose"`
			KeyID   string `json:"key_id"`
			Reason  string `json:"reason"`
		} `json:"missing_keys"`
	}
	if err := json.Unmarshal(response.body, &decoded); err != nil {
		t.Fatalf("decode batch response: %v", err)
	}
	opened := tv.openAll(response, decoded.Keys...)
	if len(opened) != 4 {
		t.Fatalf("batch returned %d keys, want 4", len(opened))
	}
	byID := map[string]apiTenantKey{}
	for _, tenantKey := range opened {
		byID[tenantKey.KeyID] = tenantKey
	}
	if byID[acme["encryption"].KeyID].IsActive || !byID[acmeNew.KeyID].IsActive || byID[acme["index"].KeyID].Purpose != "index" {
		t.Fatal("batch returned wrong active flags or purposes")
	}
	if len(decoded.MissingKeys) != 2 {
		t.Fatalf("batch reported %d missing keys, want 2", len(decoded.MissingKeys))
	}
	for _, missing := range decoded.MissingKeys {
		if missing.Reason != "tenant_key_not_found" {
			t.Fatalf("missing key reason %q reveals more than not found", missing.Reason)
		}
	}

	tv.expectError(tv.call("app", http.MethodPost, "/v1/keys/batch-get", map[string]any{"keys": []any{}}), http.StatusBadRequest, "batch_empty")
	invalid := tv.call("app", http.MethodPost, "/v1/keys/batch-get", `{"keys":[],"secret":"should-not-echo"}`)
	tv.expectError(invalid, http.StatusBadRequest, "invalid_request_body")
	if strings.Contains(string(invalid.body), "should-not-echo") {
		t.Fatal("error echoes the request body")
	}
	tooMany := make([]map[string]string, vault.MaxBatchSize+1)
	for index := range tooMany {
		tooMany[index] = map[string]string{"tenant": "acme", "purpose": "index", "key_id": acme["index"].KeyID}
	}
	tv.expectError(tv.call("app", http.MethodPost, "/v1/keys/batch-get", map[string]any{"keys": tooMany}), http.StatusBadRequest, "batch_too_large")
}

func TestConcurrentProvisioningCreatesOneKeyPerPurpose(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	const callers = 16
	var waitGroup sync.WaitGroup
	start := make(chan struct{})
	for range callers {
		waitGroup.Go(func() {
			<-start
			response, _, err := tv.send("admin", http.MethodPost, "/v1/tenants/acme/provision-keys", nil, requestTweaks{})
			if err != nil || (response.status != http.StatusOK && response.status != http.StatusCreated) {
				t.Errorf("request failed: %v %d %s", err, response.status, response.body)
			}
		})
	}
	close(start)
	waitGroup.Wait()
	records, _ := tv.instance.Store.AllTenantKeys(context.Background())
	if len(records) != 3 {
		t.Fatalf("database holds %d keys, want one per purpose", len(records))
	}
}

func TestRateLimits(t *testing.T) {
	tv := newTestVault(t)
	tv.rateLimitPerSecond = 1
	tv.start()
	statuses := map[int]int{}
	var limited apiResponse
	for range 5 {
		response := tv.call("app", http.MethodGet, "/v1/tenants/acme/keys/index/"+missingKeyID, nil)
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
	other := tv.call("other", http.MethodGet, "/v1/tenants/acme/keys/index/"+missingKeyID, nil)
	if other.status == http.StatusTooManyRequests {
		t.Fatal("rate limit is shared between client keys")
	}
}

func TestKeyCreationHasItsOwnLowerLimit(t *testing.T) {
	tv := newTestVault(t)
	tv.rateLimitPerSecond = 20
	tv.start()
	var last apiResponse
	for index := range 30 {
		last = tv.call("admin", http.MethodPost, "/v1/tenants/acme/keys/encryption/create-next-generation", nil)
		if last.status == http.StatusTooManyRequests {
			if index < 10 {
				t.Fatalf("creation limited after only %d creations", index)
			}
			break
		}
		tv.expectStatus(last, http.StatusCreated)
	}
	tv.expectError(last, http.StatusTooManyRequests, "tenant_key_creation_rate_limit_exceeded")
	read := tv.call("admin", http.MethodGet, "/v1/tenants/acme/keys/encryption/active", nil)
	tv.expectStatus(read, http.StatusOK)
}

func TestBucketUnavailableFailsCreationWithoutChangingState(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.provision("acme")
	existing := tv.getActive("app", "acme", "encryption")

	tv.memory.SetUnavailable(true)
	tv.expectError(tv.call("admin", http.MethodPost, "/v1/tenants/acme/keys/encryption/create-next-generation", nil), http.StatusServiceUnavailable, "backup_unavailable")
	tv.expectError(tv.call("admin", http.MethodPost, "/v1/tenants/globex/provision-keys", nil), http.StatusServiceUnavailable, "backup_unavailable")
	if active := tv.getActive("app", "acme", "encryption"); active.KeyID != existing.KeyID {
		t.Fatal("failed creation changed the active key")
	}
	records, _ := tv.instance.Store.AllTenantKeys(context.Background())
	if len(records) != 3 {
		t.Fatalf("database holds %d keys after failed creations, want 3", len(records))
	}
	tv.memory.SetUnavailable(false)
	if created := tv.provision("globex"); !created["index"].WasCreated {
		t.Fatal("creation did not recover after the bucket came back")
	}
}

func TestSlowBucketNeverBlocksReads(t *testing.T) {
	tv := newTestVault(t)
	tv.requestTimeout = 500 * time.Millisecond
	tv.start()
	tv.provision("acme")
	existing := tv.getActive("app", "acme", "index")
	tv.memory.SetDelay(10 * time.Second)

	creation := make(chan apiResponse, 1)
	go func() {
		response, _, _ := tv.send("admin", http.MethodPost, "/v1/tenants/globex/provision-keys", nil, requestTweaks{})
		creation <- response
	}()
	time.Sleep(100 * time.Millisecond)
	started := time.Now()
	read := tv.getKey("app", "acme", "index", existing.KeyID)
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
	provisioned := tv.provision("acme")
	if tv.backedUpKeys()[provisioned["index"].KeyID].Committed {
		t.Fatal("commit marker written although the bucket refused it")
	}
	if tv.instance.Service.PendingCommitMarkerCount() != 3 {
		t.Fatalf("failed commit markers not queued: %d", tv.instance.Service.PendingCommitMarkerCount())
	}
	tv.faults.failCommitMarkers.Store(false)
	if err := tv.instance.Service.RetryCommitMarkers(context.Background()); err != nil {
		t.Fatalf("RetryCommitMarkers: %v", err)
	}
	if !tv.backedUpKeys()[provisioned["quarantine"].KeyID].Committed || tv.instance.Service.PendingCommitMarkerCount() != 0 {
		t.Fatal("commit markers not repaired")
	}
}

func TestStartRestoresFromBackupWhenDatabaseFileIsMissing(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.provision("acme")
	acmeOld := tv.getActive("app", "acme", "encryption")
	tv.createNextGeneration("acme", "encryption")
	acmeNew := tv.getActive("app", "acme", "encryption")
	acmeQuarantine := tv.quarantinePublicKey("app", "acme")
	tv.provision("globex")
	globex := tv.getActive("app", "globex", "index")
	accessLogBefore := len(tv.accessLog())
	tv.stopAndLoseDataDirectory()

	tv.start()
	if restored := tv.getKey("app", "acme", "encryption", acmeOld.KeyID); !bytes.Equal(restored.material, acmeOld.material) || restored.IsActive {
		t.Fatal("old acme key not restored")
	}
	if active := tv.getActive("app", "acme", "encryption"); active.KeyID != acmeNew.KeyID || !bytes.Equal(active.material, acmeNew.material) {
		t.Fatal("active acme key not restored")
	}
	if restored := tv.getActive("app", "globex", "index"); !bytes.Equal(restored.material, globex.material) {
		t.Fatal("globex key not restored")
	}
	if restored := tv.quarantinePublicKey("app", "acme"); restored.PublicKey != acmeQuarantine.PublicKey {
		t.Fatal("quarantine key not restored")
	}
	if after := len(tv.accessLog()); after < accessLogBefore {
		t.Fatalf("access log lost entries: %d before, %d after", accessLogBefore, after)
	}
}

func TestStartImportsKeysFromBackupObjectsWhenDatabaseReplicaIsBehind(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.provision("acme")
	acmeOld := tv.getActive("app", "acme", "encryption")
	tv.createNextGeneration("acme", "encryption")
	acmeNew := tv.getActive("app", "acme", "encryption")
	acmeIndex := tv.getActive("app", "acme", "index")
	acmeQuarantine := tv.quarantinePublicKey("app", "acme")
	tv.stopAndLoseDataDirectory()
	tv.replicaDir = tv.t.TempDir()

	tv.start()
	if active := tv.getActive("app", "acme", "encryption"); active.KeyID != acmeNew.KeyID || !bytes.Equal(active.material, acmeNew.material) {
		t.Fatal("newest encryption generation is not active after import")
	}
	if restored := tv.getKey("app", "acme", "encryption", acmeOld.KeyID); !bytes.Equal(restored.material, acmeOld.material) || restored.IsActive {
		t.Fatal("old encryption key not imported as inactive")
	}
	if active := tv.getActive("app", "acme", "index"); !bytes.Equal(active.material, acmeIndex.material) || active.Generation != 1 {
		t.Fatal("index key not imported")
	}
	if restored := tv.quarantinePublicKey("app", "acme"); restored.PublicKey != acmeQuarantine.PublicKey {
		t.Fatal("quarantine key not imported")
	}
}

func TestReconciliationRunsOnEveryStartAndResumesAfterAFailure(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.provision("acme")
	acme := tv.getActive("app", "acme", "index")
	tv.stopAndLoseDataDirectory()
	tv.replicaDir = tv.t.TempDir()

	tv.faults.failList.Store(true)
	if err := tv.tryStart(); !errors.Is(err, errInjectedFault) {
		t.Fatalf("start with an unreadable bucket got %v, want the bucket fault", err)
	}
	tv.faults.failList.Store(false)

	tv.start()
	if restored := tv.getActive("app", "acme", "index"); restored.KeyID != acme.KeyID || !bytes.Equal(restored.material, acme.material) {
		t.Fatal("the start after an interrupted reconciliation did not import the key")
	}
}

func TestReconciliationImportsKeysCreatedWhileThisDiskWasAway(t *testing.T) {
	tv := newTestVault(t)
	originalDataDir := tv.dataDir
	tv.start()
	tv.provision("acme")
	tv.stop()

	tv.dataDir = tv.t.TempDir()
	tv.start()
	second := tv.createNextGeneration("acme", "index")
	tv.stop()

	tv.dataDir = originalDataDir
	tv.replicaDir = tv.t.TempDir()
	tv.start()
	if active := tv.getActive("app", "acme", "index"); active.KeyID != second.KeyID || active.Generation != 2 {
		t.Fatal("the key created on the other disk is not active after reconciliation")
	}
}

func TestUncommittedOrphanObjectIsNeverImported(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.provision("acme")
	acme := tv.getActive("app", "acme", "encryption")
	tv.stopAndLoseDataDirectory()

	keyring, _ := keywrap.NewKeyring([]keywrap.MasterKey{fakeMasterKeyA})
	orphan := store.TenantKeyRecord{KeyID: "ek_bbbbbbbbbbbbbbbbbbbbbbbbbb", Tenant: "acme", Purpose: "encryption", Generation: 2, WrapFormat: keywrap.WrapFormatCurrent, CreatedAt: time.Now()}
	orphan.WrappedKey, orphan.MasterKeyID, _ = keyring.Wrap(bytes.Repeat([]byte{0x33}, vault.TenantKeySize), orphan.WrapContext())
	if err := backup.NewTenantKeyObjects(tv.memory, tv.objectPrefix).Put(context.Background(), orphan, false); err != nil {
		t.Fatalf("plant orphan: %v", err)
	}

	tv.start()
	if active := tv.getActive("app", "acme", "encryption"); active.KeyID != acme.KeyID {
		t.Fatalf("uncommitted orphan became the active key: %s", active.KeyID)
	}
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/acme/keys/encryption/"+orphan.KeyID, nil), http.StatusNotFound, "tenant_key_not_found")
}

func TestStartRefusesAnEmptyBackupPrefixWhenTheDatabaseHasKeys(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.provision("acme")
	tv.stop()
	tv.objectPrefix = "a/mistyped/prefix"
	if err := tv.tryStart(); !errors.Is(err, vault.ErrBackupPrefixEmpty) {
		t.Fatalf("got %v, want ErrBackupPrefixEmpty", err)
	}
}

func TestStartRefusesDataKeyObjectsWrittenBeforeKeyPurposes(t *testing.T) {
	tv := newTestVault(t)
	if err := tv.memory.Put(context.Background(), tv.objectPrefix+"/data-keys/dk_aaaaaaaaaaaaaaaaaaaaaaaaaa.json", []byte(`{"format_version":2}`)); err != nil {
		t.Fatalf("plant object: %v", err)
	}
	if err := tv.tryStart(); !errors.Is(err, backup.ErrDataKeyObjectsWithoutPurpose) {
		t.Fatalf("got %v, want ErrDataKeyObjectsWithoutPurpose", err)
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

func TestStopWhileWaitingForTheLeaseIsACleanStop(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	standby := newTestVault(t)
	standby.memory = tv.memory
	standby.faults = tv.faults
	options := standby.options()
	options.WaitForLease = true

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		instance, err := app.Start(ctx, options)
		if instance != nil {
			_ = instance.Close(context.Background())
		}
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(standby.logs.String(), "waiting for the instance lease") {
		if time.Now().After(deadline) {
			t.Fatalf("standby never waited for the lease; logs: %s", standby.logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, app.ErrStopRequested) || !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want a stop requested during start-up", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("standby did not stop after the stop request")
	}
}

func TestRealLeaseErrorIsNotACleanStop(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	second := newTestVault(t)
	second.memory = tv.memory
	second.faults = tv.faults
	err := second.tryStart()
	var held *backup.LeaseHeldError
	if !errors.As(err, &held) || errors.Is(err, app.ErrStopRequested) {
		t.Fatalf("got %v, want LeaseHeldError as a real error", err)
	}
}

func TestStopRequestedDuringStartKeepsRealFailures(t *testing.T) {
	live := context.Background()
	if err := app.StopRequestedDuringStart(live, errInjectedFault); errors.Is(err, app.ErrStopRequested) || !errors.Is(err, errInjectedFault) {
		t.Fatalf("failure without a stop request: got %v", err)
	}
	if err := app.StopRequestedDuringStart(live, nil); err != nil {
		t.Fatalf("no failure: got %v", err)
	}
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	err := app.StopRequestedDuringStart(stopped, fmt.Errorf("restore the database: %w", context.Canceled))
	if !errors.Is(err, app.ErrStopRequested) || !errors.Is(err, context.Canceled) {
		t.Fatalf("failure after a stop request: got %v", err)
	}
	if again := app.StopRequestedDuringStart(stopped, err); again != err {
		t.Fatalf("wrapped twice: got %v", again)
	}
}

func TestLeaseLossPausesCreationButNotReads(t *testing.T) {
	tv := newTestVault(t)
	tv.leaseOptions = backup.LeaseOptions{TTL: 400 * time.Millisecond, RenewInterval: 50 * time.Millisecond, RetryInterval: 50 * time.Millisecond}
	tv.start()
	tv.runBackgroundJobs()
	tv.provision("acme")
	acme := tv.getActive("app", "acme", "index")

	tv.expectReadyz(http.StatusOK, "ready")

	tv.faults.failLeaseRenewals.Store(true)
	waitUntil(t, func() bool { return tv.instance.Service.CreationsPaused() })
	tv.expectError(tv.call("admin", http.MethodPost, "/v1/tenants/acme/keys/index/create-next-generation", nil), http.StatusServiceUnavailable, "tenant_key_creation_paused")
	if read := tv.getKey("app", "acme", "index", acme.KeyID); !bytes.Equal(read.material, acme.material) {
		t.Fatal("reads failed while the lease was lost")
	}
	tv.expectReadyz(http.StatusServiceUnavailable, "not_ready")
	status := tv.call("admin", http.MethodGet, "/v1/status", nil)
	var report struct {
		Status            string `json:"status"`
		Reason            string `json:"reason"`
		InstanceLeaseHeld bool   `json:"instance_lease_held"`
	}
	if err := json.Unmarshal(status.body, &report); err != nil || status.status != http.StatusOK || report.Status != "not_ready" || report.InstanceLeaseHeld || !strings.Contains(report.Reason, "lease") {
		t.Fatalf("status without the lease: %d %s", status.status, status.body)
	}

	tv.faults.failLeaseRenewals.Store(false)
	waitUntil(t, func() bool { return !tv.instance.Service.CreationsPaused() })
	tv.expectReadyz(http.StatusOK, "ready")
	tv.createNextGeneration("acme", "index")
}

func (tv *testVault) expectReadyz(expectedCode int, expectedStatus string) {
	tv.t.Helper()
	ready, _, err := tv.send("app", http.MethodGet, "/readyz", nil, requestTweaks{unsigned: true})
	if err != nil {
		tv.t.Fatalf("readyz: %v", err)
	}
	if ready.status != expectedCode || strings.TrimSpace(string(ready.body)) != `{"status":"`+expectedStatus+`"}` {
		tv.t.Fatalf("readyz: %d %s, want %d {\"status\":%q}", ready.status, ready.body, expectedCode, expectedStatus)
	}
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
	tv.provision("acme")
	acme := tv.getActive("app", "acme", "index")
	record, err := tv.instance.Store.TenantKey(context.Background(), acme.KeyID)
	if err != nil {
		t.Fatalf("read the stored key: %v", err)
	}
	tv.stopAndLoseDataDirectory()

	keyring, _ := keywrap.NewKeyring([]keywrap.MasterKey{fakeMasterKeyA})
	forged := record
	forged.WrappedKey, forged.MasterKeyID, _ = keyring.Wrap(bytes.Repeat([]byte{0x42}, vault.TenantKeySize), forged.WrapContext())
	if err := backup.NewTenantKeyObjects(tv.memory, tv.objectPrefix).Put(context.Background(), forged, true); err != nil {
		t.Fatalf("forge backup object: %v", err)
	}
	err = tv.tryStart()
	if !errors.Is(err, vault.ErrBackupDoesNotMatchDatabase) {
		t.Fatalf("got %v, want ErrBackupDoesNotMatchDatabase", err)
	}
	if strings.Contains(err.Error(), acme.materialBase64()) {
		t.Fatal("error contains the tenant key")
	}
}

func TestStartFailsWithWrongMasterKeyMaterial(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.provision("acme")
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

func TestStartFailsWhenMasterKeyOfStoredTenantKeysIsNotConfigured(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.provision("acme")
	tv.stop()
	tv.masterKeys = []keywrap.MasterKey{fakeMasterKeyB}
	err := tv.tryStart()
	if !errors.Is(err, keywrap.ErrMasterKeyNotConfigured) || !strings.Contains(err.Error(), fakeMasterKeyA.ID) {
		t.Fatalf("got %v, want ErrMasterKeyNotConfigured naming %s", err, fakeMasterKeyA.ID)
	}
}

func TestRewrapMasterKeyKeepsEveryPurposeAndRetiresPreviousMasterKey(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.provision("acme")
	acmeOld := tv.getActive("app", "acme", "encryption")
	tv.createNextGeneration("acme", "encryption")
	acmeNew := tv.getActive("app", "acme", "encryption")
	acmeIndex := tv.getActive("app", "acme", "index")
	acmeQuarantine := tv.quarantinePublicKey("app", "acme")
	sealed := tv.sealBatch(acmeQuarantine, "acme", "batch-before-rewrap")
	tv.provision("globex")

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
	if result.CurrentMasterKeyID != fakeMasterKeyB.ID || result.RewrappedCount != 7 || result.AlreadyCurrentCount != 0 {
		t.Fatalf("unexpected rewrap result: %+v", result)
	}
	again, err := rewrapMasterKey(tv)
	if err != nil || again.RewrappedCount != 0 || again.AlreadyCurrentCount != 7 {
		t.Fatalf("second rewrap: %+v, %v", again, err)
	}
	for keyID, backedUp := range tv.backedUpKeys() {
		if backedUp.Record.MasterKeyID != fakeMasterKeyB.ID || !backedUp.Committed {
			t.Fatalf("backup object of %q still wrapped by %q", keyID, backedUp.Record.MasterKeyID)
		}
	}

	tv.masterKeys = []keywrap.MasterKey{fakeMasterKeyB}
	tv.start()
	if restored := tv.getKey("app", "acme", "encryption", acmeOld.KeyID); !bytes.Equal(restored.material, acmeOld.material) {
		t.Fatal("old encryption key changed after rewrap")
	}
	if active := tv.getActive("app", "acme", "encryption"); active.KeyID != acmeNew.KeyID || !bytes.Equal(active.material, acmeNew.material) {
		t.Fatal("active encryption key changed after rewrap")
	}
	if index := tv.getActive("app", "acme", "index"); !bytes.Equal(index.material, acmeIndex.material) {
		t.Fatal("index key changed after rewrap")
	}
	if _, outcome := tv.unseal("app", "acme", sealed); !bytes.Equal(outcome.opened[sealed.BatchID], sealed.batchKey) {
		t.Fatal("a batch sealed before the rewrap no longer opens")
	}
	rewrapEntries := 0
	for _, record := range tv.accessLog() {
		if record.Entry.Action == vault.ActionRewrapTenantKey && record.Entry.ClientKeyID == vault.RewrapCommandClientKeyID && record.Entry.ClientScope == vault.RewrapCommandScope {
			rewrapEntries++
		}
	}
	if rewrapEntries != 7 {
		t.Fatalf("access log records %d rewraps, want 7", rewrapEntries)
	}
}

func TestRewrapMasterKeyFailsWhenBucketIsUnavailable(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.provision("acme")
	acme := tv.getActive("app", "acme", "index")
	tv.stop()
	tv.masterKeys = []keywrap.MasterKey{fakeMasterKeyB, fakeMasterKeyA}
	tv.faults.failCommitMarkers.Store(true)
	if _, err := rewrapMasterKey(tv); !errors.Is(err, vault.ErrBackupWriteFailed) {
		t.Fatalf("got %v, want ErrBackupWriteFailed", err)
	}
	tv.faults.failCommitMarkers.Store(false)
	tv.masterKeys = []keywrap.MasterKey{fakeMasterKeyA}
	tv.start()
	if restored := tv.getKey("app", "acme", "index", acme.KeyID); !bytes.Equal(restored.material, acme.material) {
		t.Fatal("failed rewrap changed the stored key")
	}
}

func TestQuarantineUnsealReturnsEachBatchKeySealedForTheCaller(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	provisioned := tv.provision("acme")
	publicKey := tv.quarantinePublicKey("app", "acme")
	if publicKey.KeyID != provisioned["quarantine"].KeyID || publicKey.PublicKey != provisioned["quarantine"].PublicKey || publicKey.KEM != "DHKEM-X25519-HKDF-SHA256" || publicKey.Generation != 1 {
		t.Fatalf("unexpected quarantine public key: %+v", publicKey)
	}
	first := tv.sealBatch(publicKey, "acme", "batch-0001")
	second := tv.sealBatch(publicKey, "acme", "batch-0002")
	response, outcome := tv.unseal("app", "acme", first, second)
	tv.expectStatus(response, http.StatusOK)
	if len(outcome.failed) != 0 || !bytes.Equal(outcome.opened["batch-0001"], first.batchKey) || !bytes.Equal(outcome.opened["batch-0002"], second.batchKey) {
		t.Fatalf("unseal did not return both batch keys: %+v", outcome.failed)
	}
	for _, clientID := range []string{"other", "admin"} {
		_, otherOutcome := tv.unseal(clientID, "acme", first)
		if !bytes.Equal(otherOutcome.opened["batch-0001"], first.batchKey) {
			t.Fatalf("client %s could not unseal for itself", clientID)
		}
	}
	if !tv.accessLogOutcomes()[vault.ActionUnsealQuarantineBatchKey+":"+vault.OutcomeReturned] {
		t.Fatal("access log misses the unseal")
	}
}

func TestQuarantineUnsealRefusesTamperedBatchesOtherTenantsAndBadRequests(t *testing.T) {
	tv := newTestVault(t)
	tv.addClient("globex-only", "globex")
	tv.start()
	acme := tv.provision("acme")
	tv.provision("globex")
	acmePublic := tv.quarantinePublicKey("app", "acme")
	valid := tv.sealBatch(acmePublic, "acme", "batch-valid")

	tampered := tv.sealBatch(acmePublic, "acme", "batch-tampered")
	altered := []byte(tampered.SealedBatchKey)
	if altered[40] == 'A' {
		altered[40] = 'B'
	} else {
		altered[40] = 'A'
	}
	tampered.SealedBatchKey = string(altered)
	renamed := tv.sealBatch(acmePublic, "acme", "batch-original-name")
	renamed.BatchID = "batch-renamed"
	unknown := tv.sealBatch(acmePublic, "acme", "batch-unknown-key")
	unknown.QuarantineKeyID = "qk_aaaaaaaaaaaaaaaaaaaaaaaaaa"

	response, outcome := tv.unseal("app", "acme", valid, tampered, renamed, unknown)
	tv.expectStatus(response, http.StatusOK)
	if !bytes.Equal(outcome.opened["batch-valid"], valid.batchKey) || len(outcome.opened) != 1 {
		t.Fatalf("only the valid batch must open: %d opened", len(outcome.opened))
	}
	for batchID, reason := range map[string]string{"batch-tampered": "sealed_batch_key_does_not_open", "batch-renamed": "sealed_batch_key_does_not_open", "batch-unknown-key": "quarantine_key_not_found"} {
		if outcome.failed[batchID] != reason {
			t.Fatalf("batch %s failed with %q, want %q", batchID, outcome.failed[batchID], reason)
		}
	}

	_, crossTenant := tv.unseal("app", "globex", valid)
	if crossTenant.failed["batch-valid"] != "quarantine_key_not_found" || len(crossTenant.opened) != 0 {
		t.Fatalf("a batch of acme opened through globex: %+v", crossTenant.failed)
	}
	globexPublic := tv.quarantinePublicKey("app", "globex")
	sealedForGlobexAsAcme := tv.sealBatch(globexPublic, "acme", "batch-wrong-tenant-binding")
	_, wrongBinding := tv.unseal("app", "globex", sealedForGlobexAsAcme)
	if wrongBinding.failed["batch-wrong-tenant-binding"] != "sealed_batch_key_does_not_open" {
		t.Fatalf("a batch sealed for another tenant opened: %+v", wrongBinding.failed)
	}
	forbidden, _ := tv.unseal("globex-only", "acme", valid)
	tv.expectError(forbidden, http.StatusForbidden, "tenant_not_allowed_for_client_key")

	tv.expectError(tv.call("app", http.MethodPost, "/v1/tenants/acme/quarantine-keys/unseal", map[string]any{"sealed_batch_keys": []any{}}), http.StatusBadRequest, "batch_empty")
	tooMany := make([]sealedBatch, vault.MaxUnsealBatchSize+1)
	for index := range tooMany {
		tooMany[index] = valid
	}
	tv.expectError(tv.call("app", http.MethodPost, "/v1/tenants/acme/quarantine-keys/unseal", map[string]any{"sealed_batch_keys": tooMany}), http.StatusBadRequest, "batch_too_large")
	oversized := valid
	oversized.SealedBatchKey = strings.Repeat("A", vault.MaxSealedBatchKeyCharacters+1)
	tv.expectError(tv.call("app", http.MethodPost, "/v1/tenants/acme/quarantine-keys/unseal", map[string]any{"sealed_batch_keys": []sealedBatch{oversized}}), http.StatusBadRequest, "sealed_batch_key_too_large")
	badBatchID := valid
	badBatchID.BatchID = "batch with spaces"
	tv.expectError(tv.call("app", http.MethodPost, "/v1/tenants/acme/quarantine-keys/unseal", map[string]any{"sealed_batch_keys": []sealedBatch{badBatchID}}), http.StatusBadRequest, "invalid_batch_id")
	badKeyID := valid
	badKeyID.QuarantineKeyID = acme["index"].KeyID
	tv.expectError(tv.call("app", http.MethodPost, "/v1/tenants/acme/quarantine-keys/unseal", map[string]any{"sealed_batch_keys": []sealedBatch{badKeyID}}), http.StatusBadRequest, "invalid_key_id")
	tv.expectError(tv.call("app", http.MethodPost, "/v1/tenants/acme/quarantine-keys/unseal", `{"sealed_batch_keys":[],"batch_key":"should-not-echo"}`), http.StatusBadRequest, "invalid_request_body")

	outcomes := tv.accessLogOutcomes()
	for _, expected := range []string{vault.OutcomeDoesNotOpen, vault.OutcomeNotFound, vault.OutcomeTenantMismatch, vault.OutcomeTenantNotAllowed} {
		if !outcomes[vault.ActionUnsealQuarantineBatchKey+":"+expected] {
			t.Fatalf("access log misses the unseal outcome %s: %v", expected, outcomes)
		}
	}
}

func TestOlderQuarantineGenerationsStillOpenTheirBatches(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.provision("acme")
	firstPublic := tv.quarantinePublicKey("app", "acme")
	sealedWithFirst := tv.sealBatch(firstPublic, "acme", "batch-generation-1")
	next := tv.createNextGeneration("acme", "quarantine")
	secondPublic := tv.quarantinePublicKey("app", "acme")
	if secondPublic.KeyID != next.KeyID || secondPublic.Generation != 2 {
		t.Fatalf("the public key did not move to the new generation: %+v", secondPublic)
	}
	sealedWithSecond := tv.sealBatch(secondPublic, "acme", "batch-generation-2")
	_, outcome := tv.unseal("app", "acme", sealedWithFirst, sealedWithSecond)
	if !bytes.Equal(outcome.opened["batch-generation-1"], sealedWithFirst.batchKey) || !bytes.Equal(outcome.opened["batch-generation-2"], sealedWithSecond.batchKey) {
		t.Fatalf("both generations must open their batches: %+v", outcome.failed)
	}
	mixed := sealedWithFirst
	mixed.QuarantineKeyID = secondPublic.KeyID
	if _, mismatch := tv.unseal("app", "acme", mixed); mismatch.failed[mixed.BatchID] != "sealed_batch_key_does_not_open" {
		t.Fatal("a batch sealed to the first generation opened as the second")
	}
}

func TestAccessLogAnchorsAreWrittenOnlyWhenTheLogChanges(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	ctx := context.Background()
	anchorNames := func() []string {
		names, _ := tv.memory.List(ctx, tv.objectPrefix+"/access-log-anchors/")
		return names
	}
	if err := tv.instance.AnchorAccessLog(ctx); err != nil || len(anchorNames()) != 0 {
		t.Fatalf("an empty access log was anchored: %v, %d", err, len(anchorNames()))
	}
	tv.provision("acme")
	if err := tv.instance.AnchorAccessLog(ctx); err != nil || len(anchorNames()) != 1 {
		t.Fatalf("first anchor: %v, %d objects", err, len(anchorNames()))
	}
	time.Sleep(2 * time.Millisecond)
	if err := tv.instance.AnchorAccessLog(ctx); err != nil || len(anchorNames()) != 1 {
		t.Fatalf("an unchanged log was anchored again: %v, %d objects", err, len(anchorNames()))
	}
	tv.getActive("app", "acme", "index")
	time.Sleep(2 * time.Millisecond)
	if err := tv.instance.AnchorAccessLog(ctx); err != nil || len(anchorNames()) != 2 {
		t.Fatalf("a changed log was not anchored: %v, %d objects", err, len(anchorNames()))
	}
	body, _ := tv.memory.Get(ctx, anchorNames()[1])
	tv.assertNoSecretsIn("an access log anchor", body)

	tv.anchorInterval = 50 * time.Millisecond
	tv.stop()
	tv.start()
	tv.getActive("app", "acme", "encryption")
	before := len(anchorNames())
	tv.runBackgroundJobs()
	waitUntil(t, func() bool { return len(anchorNames()) > before })
}

func TestVerifyAccessLogDetectsTheNewestEntriesBeingCutOff(t *testing.T) {
	tv := newTestVault(t)
	tv.start()
	tv.provision("acme")
	for range 3 {
		tv.getActive("app", "acme", "index")
	}
	tv.stop()
	ctx := context.Background()
	report, err := app.VerifyAccessLog(ctx, tv.config(), tv.dependencies())
	if err != nil || !report.Intact() || !report.AnchorFound || report.Anchor.Status != store.AnchorStatusHeadPresent {
		t.Fatalf("the log written before a clean stop does not match its anchor: %+v, %v", report, err)
	}

	database, err := sql.Open("sqlite", app.DatabasePath(tv.config()))
	if err != nil {
		t.Fatalf("open the database: %v", err)
	}
	if _, err := database.Exec(`DELETE FROM access_log WHERE entry_id > (SELECT MAX(entry_id) - 2 FROM access_log)`); err != nil {
		t.Fatalf("cut the newest entries: %v", err)
	}
	_ = database.Close()

	report, err = app.VerifyAccessLog(ctx, tv.config(), tv.dependencies())
	if err != nil {
		t.Fatalf("VerifyAccessLog: %v", err)
	}
	if !report.Chain.Intact() {
		t.Fatal("the chain alone was expected to look intact after a cut tail")
	}
	if report.Intact() || report.Anchor.Status != store.AnchorStatusNewestEntriesCut {
		t.Fatalf("the cut tail was not detected: %+v", report.Anchor)
	}
}

func TestAccessLogRetentionRunsInTheBackground(t *testing.T) {
	tv := newTestVault(t)
	tv.retentionDays = 1
	tv.start()
	old := store.AccessLogEntry{OccurredAt: time.Now().AddDate(0, 0, -3), ClientKeyID: "app", Action: vault.ActionGetKey("index"), Tenant: "acme", KeyID: missingKeyID, Outcome: vault.OutcomeNotFound}
	if err := tv.instance.Store.AppendAccessLog(context.Background(), []store.AccessLogEntry{old, old}); err != nil {
		t.Fatalf("AppendAccessLog: %v", err)
	}
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/acme/keys/index/active", nil), http.StatusNotFound, "tenant_key_not_provisioned")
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
	tv.provision("acme")
	tv.getActive("app", "acme", "index")

	mutex.Lock()
	content = "other=" + tv.clients["other"].publicLine + "@*"
	mutex.Unlock()
	tv.instance.ReloadClientPublicKeys(context.Background())
	tv.expectError(tv.call("app", http.MethodGet, "/v1/tenants/acme/keys/index/active", nil), http.StatusUnauthorized, "client_key_unknown")
	tv.getActive("other", "acme", "index")

	mutex.Lock()
	content = "broken"
	mutex.Unlock()
	tv.instance.ReloadClientPublicKeys(context.Background())
	tv.getActive("other", "acme", "index")
}

func rewrapMasterKey(tv *testVault) (vault.RewrapResult, error) {
	return app.RewrapMasterKey(context.Background(), tv.options())
}
