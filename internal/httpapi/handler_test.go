package httpapi

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStartupGateAnswersHealthAndRefusesTheAPIUntilOpened(t *testing.T) {
	gate := NewStartupGate()
	gate.SetPhase("restoring the database from the bucket")

	health := httptest.NewRecorder()
	gate.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if health.Code != http.StatusOK {
		t.Fatalf("healthz while starting: %d", health.Code)
	}
	ready := httptest.NewRecorder()
	gate.ServeHTTP(ready, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if ready.Code != http.StatusServiceUnavailable || !strings.Contains(ready.Body.String(), "restoring the database") {
		t.Fatalf("readyz while starting: %d %s", ready.Code, ready.Body.String())
	}
	api := httptest.NewRecorder()
	gate.ServeHTTP(api, httptest.NewRequest(http.MethodPost, "/v1/tenants/acme/provision-keys", nil))
	if api.Code != http.StatusServiceUnavailable || !strings.Contains(api.Body.String(), "vault_starting") {
		t.Fatalf("API while starting: %d %s", api.Code, api.Body.String())
	}

	gate.Open(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusTeapot) }))
	opened := httptest.NewRecorder()
	gate.ServeHTTP(opened, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if opened.Code != http.StatusTeapot {
		t.Fatalf("gate did not hand over to the real handler: %d", opened.Code)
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
