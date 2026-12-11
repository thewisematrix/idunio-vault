package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/thewisematrix/idunio-vault/internal/config"
	"github.com/thewisematrix/idunio-vault/internal/vault"
)

const maxRequestBodyBytes = 1 << 20

type ReadinessCheck func(ctx context.Context) error

type handler struct {
	service   *vault.Service
	verifier  *accessTokenVerifier
	readiness ReadinessCheck
	logger    *slog.Logger
}

type dataKeyResponse struct {
	KeyID         string `json:"key_id"`
	Tenant        string `json:"tenant"`
	DataKeyBase64 string `json:"data_key_base64"`
	Algorithm     string `json:"algorithm"`
	IsActive      bool   `json:"is_active"`
	CreatedAt     string `json:"created_at"`
}

type singleDataKeyResponse struct {
	DataKey dataKeyResponse `json:"data_key"`
}

type getOrCreateActiveDataKeyResponse struct {
	DataKey    dataKeyResponse `json:"data_key"`
	WasCreated bool            `json:"was_created"`
}

type dataKeyReferenceRequest struct {
	Tenant string `json:"tenant"`
	KeyID  string `json:"key_id"`
}

type batchGetDataKeysRequest struct {
	DataKeys []dataKeyReferenceRequest `json:"data_keys"`
}

type missingDataKeyResponse struct {
	Tenant string `json:"tenant"`
	KeyID  string `json:"key_id"`
	Reason string `json:"reason"`
}

type batchGetDataKeysResponse struct {
	DataKeys        []dataKeyResponse        `json:"data_keys"`
	MissingDataKeys []missingDataKeyResponse `json:"missing_data_keys"`
}

type errorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type errorResponse struct {
	Error errorDetail `json:"error"`
}

type statusResponse struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

func NewHandler(service *vault.Service, accessTokens []config.AccessToken, readiness ReadinessCheck, logger *slog.Logger) http.Handler {
	h := &handler{service: service, verifier: newAccessTokenVerifier(accessTokens), readiness: readiness, logger: logger}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", h.handleHealthz)
	mux.HandleFunc("GET /readyz", h.handleReadyz)
	mux.HandleFunc("POST /v1/tenants/{tenant}/data-keys/get-or-create-active", h.authenticated(h.handleGetOrCreateActiveDataKey))
	mux.HandleFunc("POST /v1/tenants/{tenant}/data-keys", h.authenticated(h.handleCreateDataKey))
	mux.HandleFunc("GET /v1/tenants/{tenant}/data-keys/{key_id}", h.authenticated(h.handleGetDataKey))
	mux.HandleFunc("POST /v1/data-keys/batch-get", h.authenticated(h.handleBatchGetDataKeys))
	mux.HandleFunc("/", h.handleRouteNotFound)
	return h.observed(mux)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (h *handler) observed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		started := time.Now()
		recorder := &statusRecorder{ResponseWriter: writer, status: http.StatusOK}
		recorder.Header().Set("Cache-Control", "no-store")
		recorder.Header().Set("X-Content-Type-Options", "nosniff")
		defer func() {
			if recovered := recover(); recovered != nil {
				h.logger.Error("request handler panicked", "method", request.Method, "path", request.URL.Path)
				writeError(recorder, http.StatusInternalServerError, "internal_error", "the vault failed to handle the request; see the vault logs")
			}
			h.logger.Info("request handled", "method", request.Method, "path", request.URL.Path, "status", recorder.status, "duration_ms", time.Since(started).Milliseconds(), "remote_addr", request.RemoteAddr)
		}()
		next.ServeHTTP(recorder, request)
	})
}

type authenticatedHandler func(writer http.ResponseWriter, request *http.Request, caller vault.Caller)

func (h *handler) authenticated(next authenticatedHandler) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		accessTokenID, failure := h.verifier.authenticate(request)
		if failure != nil {
			h.logger.Warn("request rejected", "reason", failure.code, "method", request.Method, "path", request.URL.Path, "remote_addr", request.RemoteAddr)
			writer.Header().Set("WWW-Authenticate", `Bearer realm="idunio-vault"`)
			writeError(writer, http.StatusUnauthorized, failure.code, failure.message)
			return
		}
		next(writer, request, vault.Caller{AccessTokenID: accessTokenID})
	}
}

func (h *handler) handleHealthz(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, statusResponse{Status: "alive"})
}

func (h *handler) handleReadyz(writer http.ResponseWriter, request *http.Request) {
	if err := h.readiness(request.Context()); err != nil {
		h.logger.Warn("readiness check failed", "error", err)
		writeJSON(writer, http.StatusServiceUnavailable, statusResponse{Status: "not_ready", Reason: err.Error()})
		return
	}
	writeJSON(writer, http.StatusOK, statusResponse{Status: "ready"})
}

func (h *handler) handleRouteNotFound(writer http.ResponseWriter, _ *http.Request) {
	writeError(writer, http.StatusNotFound, "route_not_found", "no route matches this method and path; see the API contract in the README")
}

func (h *handler) handleGetOrCreateActiveDataKey(writer http.ResponseWriter, request *http.Request, caller vault.Caller) {
	dataKey, created, err := h.service.GetOrCreateActiveDataKey(request.Context(), caller, request.PathValue("tenant"))
	if err != nil {
		h.writeServiceError(writer, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(writer, status, getOrCreateActiveDataKeyResponse{DataKey: toDataKeyResponse(dataKey), WasCreated: created})
}

func (h *handler) handleCreateDataKey(writer http.ResponseWriter, request *http.Request, caller vault.Caller) {
	dataKey, err := h.service.CreateDataKey(request.Context(), caller, request.PathValue("tenant"))
	if err != nil {
		h.writeServiceError(writer, err)
		return
	}
	writeJSON(writer, http.StatusCreated, singleDataKeyResponse{DataKey: toDataKeyResponse(dataKey)})
}

func (h *handler) handleGetDataKey(writer http.ResponseWriter, request *http.Request, caller vault.Caller) {
	dataKey, err := h.service.GetDataKey(request.Context(), caller, request.PathValue("tenant"), request.PathValue("key_id"))
	if err != nil {
		h.writeServiceError(writer, err)
		return
	}
	writeJSON(writer, http.StatusOK, singleDataKeyResponse{DataKey: toDataKeyResponse(dataKey)})
}

func (h *handler) handleBatchGetDataKeys(writer http.ResponseWriter, request *http.Request, caller vault.Caller) {
	var body batchGetDataKeysRequest
	if !decodeJSONBody(writer, request, &body, `{"data_keys":[{"tenant":"<tenant>","key_id":"<key_id>"}]}`) {
		return
	}
	references := make([]vault.DataKeyReference, len(body.DataKeys))
	for index, reference := range body.DataKeys {
		references[index] = vault.DataKeyReference{Tenant: reference.Tenant, KeyID: reference.KeyID}
	}
	result, err := h.service.GetDataKeys(request.Context(), caller, references)
	if err != nil {
		h.writeServiceError(writer, err)
		return
	}
	response := batchGetDataKeysResponse{
		DataKeys:        make([]dataKeyResponse, 0, len(result.DataKeys)),
		MissingDataKeys: make([]missingDataKeyResponse, 0, len(result.MissingDataKeys)),
	}
	for _, dataKey := range result.DataKeys {
		response.DataKeys = append(response.DataKeys, toDataKeyResponse(dataKey))
	}
	for _, missing := range result.MissingDataKeys {
		code, _, _ := classifyServiceError(missing.Reason)
		response.MissingDataKeys = append(response.MissingDataKeys, missingDataKeyResponse{Tenant: missing.Tenant, KeyID: missing.KeyID, Reason: code})
	}
	writeJSON(writer, http.StatusOK, response)
}

func toDataKeyResponse(dataKey vault.DataKey) dataKeyResponse {
	return dataKeyResponse{
		KeyID:         dataKey.KeyID,
		Tenant:        dataKey.Tenant,
		DataKeyBase64: base64.StdEncoding.EncodeToString(dataKey.Material),
		Algorithm:     vault.DataKeyAlgorithm,
		IsActive:      dataKey.IsActive,
		CreatedAt:     dataKey.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
}

func classifyServiceError(err error) (code string, status int, exposeMessage bool) {
	switch {
	case errors.Is(err, vault.ErrInvalidTenant):
		return "invalid_tenant", http.StatusBadRequest, true
	case errors.Is(err, vault.ErrInvalidKeyID):
		return "invalid_key_id", http.StatusBadRequest, true
	case errors.Is(err, vault.ErrBatchEmpty):
		return "batch_empty", http.StatusBadRequest, true
	case errors.Is(err, vault.ErrBatchTooLarge):
		return "batch_too_large", http.StatusBadRequest, true
	case errors.Is(err, vault.ErrDataKeyNotFound):
		return "data_key_not_found", http.StatusNotFound, true
	case errors.Is(err, vault.ErrDataKeyBelongsToAnotherTenant):
		return "data_key_belongs_to_another_tenant", http.StatusNotFound, true
	case errors.Is(err, vault.ErrBackupWriteFailed):
		return "backup_unavailable", http.StatusServiceUnavailable, false
	case errors.Is(err, vault.ErrDataKeyUnwrapFailed):
		return "data_key_unwrap_failed", http.StatusInternalServerError, false
	default:
		return "internal_error", http.StatusInternalServerError, false
	}
}

func (h *handler) writeServiceError(writer http.ResponseWriter, err error) {
	code, status, exposeMessage := classifyServiceError(err)
	if exposeMessage {
		writeError(writer, status, code, err.Error())
		return
	}
	h.logger.Error("request failed", "code", code, "error", err)
	message := "the vault failed to handle the request; see the vault logs"
	switch code {
	case "backup_unavailable":
		message = "the data key was not created because its backup object could not be written to the bucket; nothing changed, retry later"
	case "data_key_unwrap_failed":
		message = "the data key could not be unwrapped with the configured master keys; check VAULT_MASTER_KEYS"
	}
	writeError(writer, status, code, message)
}

func decodeJSONBody(writer http.ResponseWriter, request *http.Request, target any, expectedShape string) bool {
	body, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, maxRequestBodyBytes))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(writer, http.StatusRequestEntityTooLarge, "request_body_too_large", "the request body is larger than 1 MiB")
		return false
	}
	if err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_request_body", "the request body could not be read")
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil || decoder.More() {
		writeError(writer, http.StatusBadRequest, "invalid_request_body", "the request body must be a single JSON object shaped like "+expectedShape)
		return false
	}
	return true
}

func writeError(writer http.ResponseWriter, status int, code, message string) {
	writeJSON(writer, status, errorResponse{Error: errorDetail{Code: code, Message: message}})
}

func writeJSON(writer http.ResponseWriter, status int, body any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(body)
}
