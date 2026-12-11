package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

var internalStatusFields = []string{
	"phase",
	"reason",
	"instance_lease_held",
	"tenant_key_creation",
	"database_replication",
	"last_successful_sync_at",
	"tenant_keys_needing_rewrap",
	"pending_commit_markers",
	"last_access_log_anchor_at",
	"data_directory_free_bytes",
	"warnings",
}

var standardResponseHeaders = map[string]bool{
	"Cache-Control":          true,
	"Content-Type":           true,
	"X-Content-Type-Options": true,
	HeaderRequestID:          true,
}

func expectMinimalStatus(t *testing.T, what string, response *httptest.ResponseRecorder, expectedCode int, expectedStatus string) {
	t.Helper()
	if response.Code != expectedCode {
		t.Fatalf("%s: status code %d, want %d", what, response.Code, expectedCode)
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("%s: body is not JSON: %s", what, response.Body.String())
	}
	if len(body) != 1 || body["status"] != expectedStatus {
		t.Fatalf("%s: body %s, want only {\"status\":%q}", what, response.Body.String(), expectedStatus)
	}
	for _, field := range internalStatusFields {
		if strings.Contains(response.Body.String(), field) {
			t.Fatalf("%s: body exposes %q: %s", what, field, response.Body.String())
		}
	}
	for name := range response.Header() {
		if !standardResponseHeaders[name] {
			t.Fatalf("%s: unexpected header %q", what, name)
		}
	}
}

func TestStartupGateAnswersHealthAndRefusesTheAPIUntilOpened(t *testing.T) {
	var logs bytes.Buffer
	gate := NewStartupGate(slog.New(slog.NewJSONHandler(&logs, nil)))
	gate.SetPhase("restoring the database from the bucket")
	if !strings.Contains(logs.String(), "restoring the database") {
		t.Fatalf("the start-up phase was not logged: %s", logs.String())
	}

	health := httptest.NewRecorder()
	gate.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	expectMinimalStatus(t, "healthz while starting", health, http.StatusOK, "ok")
	ready := httptest.NewRecorder()
	gate.ServeHTTP(ready, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	expectMinimalStatus(t, "readyz while starting", ready, http.StatusServiceUnavailable, "not_ready")
	api := httptest.NewRecorder()
	gate.ServeHTTP(api, httptest.NewRequest(http.MethodPost, "/v1/tenants/acme/provision-keys", nil))
	if api.Code != http.StatusServiceUnavailable || !strings.Contains(api.Body.String(), "vault_starting") || strings.Contains(api.Body.String(), "restoring") {
		t.Fatalf("API while starting: %d %s", api.Code, api.Body.String())
	}
	status := httptest.NewRecorder()
	gate.ServeHTTP(status, httptest.NewRequest(http.MethodGet, "/v1/status", nil))
	if status.Code != http.StatusServiceUnavailable || strings.Contains(status.Body.String(), "restoring") {
		t.Fatalf("status while starting: %d %s", status.Code, status.Body.String())
	}

	gate.Open(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusTeapot) }))
	opened := httptest.NewRecorder()
	gate.ServeHTTP(opened, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if opened.Code != http.StatusTeapot {
		t.Fatalf("gate did not hand over to the real handler: %d", opened.Code)
	}
}

type detailedReport struct {
	Status               string   `json:"status"`
	Reason               string   `json:"reason,omitempty"`
	InstanceLeaseHeld    bool     `json:"instance_lease_held"`
	TenantKeyCreation    string   `json:"tenant_key_creation"`
	PendingCommitMarkers int      `json:"pending_commit_markers"`
	Warnings             []string `json:"warnings"`
}

func TestPublicHealthRoutesHideTheReadinessReport(t *testing.T) {
	cases := []struct {
		name           string
		ready          bool
		expectedCode   int
		expectedStatus string
	}{
		{name: "ready", ready: true, expectedCode: http.StatusOK, expectedStatus: "ready"},
		{name: "not ready", ready: false, expectedCode: http.StatusServiceUnavailable, expectedStatus: "not_ready"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			report := detailedReport{Status: "ready", InstanceLeaseHeld: testCase.ready, TenantKeyCreation: "paused", PendingCommitMarkers: 3, Warnings: []string{"the database replication to the bucket is not succeeding"}}
			if !testCase.ready {
				report.Status = "not_ready"
				report.Reason = "the database is not reachable"
			}
			handler := NewHandler(Options{
				RateLimitPerSecond: 10,
				Readiness:          func(context.Context) (bool, any) { return testCase.ready, report },
				Logger:             slog.New(slog.NewJSONHandler(io.Discard, nil)),
			})

			ready := httptest.NewRecorder()
			handler.ServeHTTP(ready, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			expectMinimalStatus(t, "readyz", ready, testCase.expectedCode, testCase.expectedStatus)
			health := httptest.NewRecorder()
			handler.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/healthz", nil))
			expectMinimalStatus(t, "healthz", health, http.StatusOK, "ok")
		})
	}
}

func TestObservedRecoversPanicsAndAddsRequestIDs(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))

	panicking := observed(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }), logger)
	response := httptest.NewRecorder()
	panicking.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/x", nil))
	requestID := response.Header().Get(HeaderRequestID)
	if response.Code != http.StatusInternalServerError || requestID == "" || !strings.Contains(response.Body.String(), "internal_error") {
		t.Fatalf("panic response: %d %q %s", response.Code, requestID, response.Body.String())
	}
	if !strings.Contains(logs.String(), "boom") || !strings.Contains(logs.String(), requestID) || !strings.Contains(logs.String(), "stack") {
		t.Fatal("panic log lacks the value, stack or request id")
	}

	partial := observed(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusAccepted)
		_, _ = writer.Write([]byte("partial"))
		panic("late")
	}), logger)
	late := httptest.NewRecorder()
	partial.ServeHTTP(late, httptest.NewRequest(http.MethodGet, "/v1/x", nil))
	if late.Code != http.StatusAccepted || late.Body.String() != "partial" {
		t.Fatalf("a panic after the response started corrupted it: %d %q", late.Code, late.Body.String())
	}
}
