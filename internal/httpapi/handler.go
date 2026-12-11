package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"time"

	"golang.org/x/time/rate"

	"github.com/thewisematrix/idunio-vault/internal/clientauth"
	"github.com/thewisematrix/idunio-vault/internal/ratelimit"
	"github.com/thewisematrix/idunio-vault/internal/vault"
)

const (
	maxRequestBodyBytes   = 1 << 20
	HeaderRequestID       = "X-Request-Id"
	batchItemsPerRateUnit = 50
	trackedClientKeys     = 10000
)

type Readiness func(ctx context.Context) (ready bool, report any)

type Options struct {
	Service            *vault.Service
	Verifier           *clientauth.Verifier
	RateLimitPerSecond int
	Readiness          Readiness
	Logger             *slog.Logger
}

type handler struct {
	service        *vault.Service
	authenticator  *authenticator
	requestLimiter *ratelimit.PerKeyLimiter
	readiness      Readiness
	logger         *slog.Logger
}

type dataKeyResponse struct {
	KeyID         string `json:"key_id"`
	Tenant        string `json:"tenant"`
	Generation    int64  `json:"generation"`
	SealedDataKey string `json:"sealed_data_key"`
	Sealing       string `json:"sealing"`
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
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id,omitempty"`
}

type errorResponse struct {
	Error errorDetail `json:"error"`
}

type statusResponse struct {
	Status string `json:"status"`
}

func NewHandler(options Options) http.Handler {
	requestLimiter := ratelimit.NewPerKeyLimiter(float64(options.RateLimitPerSecond), 2*options.RateLimitPerSecond, trackedClientKeys)
	h := &handler{
		service:        options.Service,
		requestLimiter: requestLimiter,
		readiness:      options.Readiness,
		logger:         options.Logger,
		authenticator: &authenticator{
			verifier:              options.Verifier,
			requestLimiter:        requestLimiter,
			failedAuthentications: ratelimit.NewPerKeyLimiter(failedAuthenticationsPerSecond, failedAuthenticationBurst, trackedRemoteHosts),
			rejectionLogLimiter:   rate.NewLimiter(1, 5),
			logger:                options.Logger,
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handleHealthz)
	mux.HandleFunc("GET /readyz", h.handleReadyz)
	mux.HandleFunc("POST /v1/tenants/{tenant}/data-keys/get-or-create-active", h.authenticated(h.handleGetOrCreateActiveDataKey))
	mux.HandleFunc("POST /v1/tenants/{tenant}/data-keys", h.authenticated(h.handleCreateDataKey))
	mux.HandleFunc("GET /v1/tenants/{tenant}/data-keys/{key_id}", h.authenticated(h.handleGetDataKey))
	mux.HandleFunc("POST /v1/data-keys/batch-get", h.authenticated(h.handleBatchGetDataKeys))
	mux.HandleFunc("/", handleRouteNotFound)
	return observed(mux, options.Logger)
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.wroteHeader {
		return
	}
	r.status = status
	r.wroteHeader = true
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(body []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	return r.ResponseWriter.Write(body)
}

type requestIDKey struct{}

func requestIDFrom(ctx context.Context) string {
	value, _ := ctx.Value(requestIDKey{}).(string)
	return value
}

func newRequestID() string {
	random := make([]byte, 12)
	_, _ = rand.Read(random)
	return hex.EncodeToString(random)
}

func observed(next http.Handler, logger *slog.Logger) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		started := time.Now()
		requestID := newRequestID()
		recorder := &statusRecorder{ResponseWriter: writer, status: http.StatusOK}
		recorder.Header().Set("Cache-Control", "no-store")
		recorder.Header().Set("X-Content-Type-Options", "nosniff")
		recorder.Header().Set(HeaderRequestID, requestID)
		if request.TLS != nil {
			recorder.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		request = request.WithContext(context.WithValue(request.Context(), requestIDKey{}, requestID))
		defer func() {
			if recovered := recover(); recovered != nil {
				logger.Error("request handler panicked", "method", request.Method, "path", request.URL.Path, "request_id", requestID, "panic", fmt.Sprint(recovered), "stack", string(debug.Stack()))
				if !recorder.wroteHeader {
					writeError(recorder, http.StatusInternalServerError, "internal_error", "the vault failed to handle the request; see the vault logs for this request id")
				}
			}
			logger.Info("request handled", "method", request.Method, "path", request.URL.Path, "status", recorder.status, "duration_ms", time.Since(started).Milliseconds(), "remote_addr", remoteHost(request), "request_id", requestID)
		}()
		next.ServeHTTP(recorder, request)
	})
}

type authenticatedHandler func(writer http.ResponseWriter, request *http.Request, authenticated authenticatedRequest)

func (h *handler) authenticated(next authenticatedHandler) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		authenticated, ok := h.authenticator.authenticate(writer, request, requestIDFrom(request.Context()))
		if !ok {
			return
		}
		next(writer, request, authenticated)
	}
}

func handleHealthz(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, statusResponse{Status: "alive"})
}

func (h *handler) handleReadyz(writer http.ResponseWriter, request *http.Request) {
	ready, report := h.readiness(request.Context())
	status := http.StatusOK
	if !ready {
		status = http.StatusServiceUnavailable
	}
	writeJSON(writer, status, report)
}

func handleRouteNotFound(writer http.ResponseWriter, _ *http.Request) {
	writeError(writer, http.StatusNotFound, "route_not_found", "no route matches this method and path; see the API contract in the README")
}

func (h *handler) handleGetOrCreateActiveDataKey(writer http.ResponseWriter, request *http.Request, authenticated authenticatedRequest) {
	dataKey, created, err := h.service.GetOrCreateActiveDataKey(request.Context(), authenticated.caller, request.PathValue("tenant"))
	if err != nil {
		h.writeServiceError(writer, request, err)
		return
	}
	sealed, err := sealForClient(authenticated, dataKey)
	if err != nil {
		h.writeServiceError(writer, request, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(writer, status, getOrCreateActiveDataKeyResponse{DataKey: sealed, WasCreated: created})
}

func (h *handler) handleCreateDataKey(writer http.ResponseWriter, request *http.Request, authenticated authenticatedRequest) {
	dataKey, err := h.service.CreateDataKey(request.Context(), authenticated.caller, request.PathValue("tenant"))
	if err != nil {
		h.writeServiceError(writer, request, err)
		return
	}
	sealed, err := sealForClient(authenticated, dataKey)
	if err != nil {
		h.writeServiceError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusCreated, singleDataKeyResponse{DataKey: sealed})
}

func (h *handler) handleGetDataKey(writer http.ResponseWriter, request *http.Request, authenticated authenticatedRequest) {
	dataKey, err := h.service.GetDataKey(request.Context(), authenticated.caller, request.PathValue("tenant"), request.PathValue("key_id"))
	if err != nil {
		h.writeServiceError(writer, request, err)
		return
	}
	sealed, err := sealForClient(authenticated, dataKey)
	if err != nil {
		h.writeServiceError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, singleDataKeyResponse{DataKey: sealed})
}

func (h *handler) handleBatchGetDataKeys(writer http.ResponseWriter, request *http.Request, authenticated authenticatedRequest) {
	var body batchGetDataKeysRequest
	decoder := json.NewDecoder(bytes.NewReader(authenticated.body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil || decoder.More() {
		writeError(writer, http.StatusBadRequest, "invalid_request_body", `the request body must be a single JSON object shaped like {"data_keys":[{"tenant":"<tenant>","key_id":"<key_id>"}]}`)
		return
	}
	if extraCost := len(body.DataKeys) / batchItemsPerRateUnit; extraCost > 0 && !h.requestLimiter.AllowN(authenticated.clientKey.ID, extraCost) {
		writer.Header().Set("Retry-After", "1")
		writeError(writer, http.StatusTooManyRequests, "rate_limit_exceeded", "the batch exceeds the rate available to the client key; retry after a second or send fewer keys")
		return
	}
	references := make([]vault.DataKeyReference, len(body.DataKeys))
	for index, reference := range body.DataKeys {
		references[index] = vault.DataKeyReference{Tenant: reference.Tenant, KeyID: reference.KeyID}
	}
	result, err := h.service.GetDataKeys(request.Context(), authenticated.caller, references)
	if err != nil {
		h.writeServiceError(writer, request, err)
		return
	}
	response := batchGetDataKeysResponse{
		DataKeys:        make([]dataKeyResponse, 0, len(result.DataKeys)),
		MissingDataKeys: make([]missingDataKeyResponse, 0, len(result.MissingDataKeys)),
	}
	for index, dataKey := range result.DataKeys {
		sealed, err := sealForClient(authenticated, dataKey)
		if err != nil {
			for _, remaining := range result.DataKeys[index+1:] {
				clear(remaining.Material)
			}
			h.writeServiceError(writer, request, err)
			return
		}
		response.DataKeys = append(response.DataKeys, sealed)
	}
	for _, missing := range result.MissingDataKeys {
		response.MissingDataKeys = append(response.MissingDataKeys, missingDataKeyResponse{Tenant: missing.Tenant, KeyID: missing.KeyID, Reason: "data_key_not_found"})
	}
	writeJSON(writer, http.StatusOK, response)
}

func sealForClient(authenticated authenticatedRequest, dataKey vault.DataKey) (dataKeyResponse, error) {
	defer clear(dataKey.Material)
	createdAt := dataKey.CreatedAt.UTC().Format(time.RFC3339Nano)
	sealed, err := clientauth.SealDataKey(authenticated.clientKey.SealingKey, clientauth.SealBinding{
		ClientKeyID:  authenticated.clientKey.ID,
		RequestNonce: authenticated.nonce,
		Tenant:       dataKey.Tenant,
		KeyID:        dataKey.KeyID,
		Generation:   dataKey.Generation,
		CreatedAt:    createdAt,
	}, dataKey.Material)
	if err != nil {
		return dataKeyResponse{}, err
	}
	return dataKeyResponse{
		KeyID:         dataKey.KeyID,
		Tenant:        dataKey.Tenant,
		Generation:    dataKey.Generation,
		SealedDataKey: sealed,
		Sealing:       clientauth.SealingAlgorithm,
		Algorithm:     vault.DataKeyAlgorithm,
		IsActive:      dataKey.IsActive,
		CreatedAt:     createdAt,
	}, nil
}

type serviceErrorClass struct {
	code          string
	status        int
	exposeMessage bool
	message       string
}

func classifyServiceError(err error) serviceErrorClass {
	switch {
	case errors.Is(err, vault.ErrInvalidTenant):
		return serviceErrorClass{"invalid_tenant", http.StatusBadRequest, true, ""}
	case errors.Is(err, vault.ErrInvalidKeyID):
		return serviceErrorClass{"invalid_key_id", http.StatusBadRequest, true, ""}
	case errors.Is(err, vault.ErrBatchEmpty):
		return serviceErrorClass{"batch_empty", http.StatusBadRequest, true, ""}
	case errors.Is(err, vault.ErrBatchTooLarge):
		return serviceErrorClass{"batch_too_large", http.StatusBadRequest, true, ""}
	case errors.Is(err, vault.ErrTenantNotAllowed):
		return serviceErrorClass{"tenant_not_allowed_for_client_key", http.StatusForbidden, true, ""}
	case errors.Is(err, vault.ErrReadOnlyClient):
		return serviceErrorClass{"client_key_is_read_only", http.StatusForbidden, true, ""}
	case errors.Is(err, vault.ErrDataKeyNotFound):
		return serviceErrorClass{"data_key_not_found", http.StatusNotFound, true, ""}
	case errors.Is(err, vault.ErrCreationRateLimited):
		return serviceErrorClass{"data_key_creation_rate_limit_exceeded", http.StatusTooManyRequests, true, ""}
	case errors.Is(err, vault.ErrCreationPaused):
		return serviceErrorClass{"data_key_creation_paused", http.StatusServiceUnavailable, true, ""}
	case errors.Is(err, vault.ErrBackupWriteFailed):
		return serviceErrorClass{"backup_unavailable", http.StatusServiceUnavailable, false, "the data key was not created because its backup object could not be written to the bucket; nothing changed, retry later"}
	case errors.Is(err, vault.ErrDataKeyUnwrapFailed):
		return serviceErrorClass{"data_key_unwrap_failed", http.StatusInternalServerError, false, "the data key could not be unwrapped with the configured master keys; check the master keys"}
	default:
		return serviceErrorClass{"internal_error", http.StatusInternalServerError, false, "the vault failed to handle the request; see the vault logs for this request id"}
	}
}

func (h *handler) writeServiceError(writer http.ResponseWriter, request *http.Request, err error) {
	class := classifyServiceError(err)
	if class.status == http.StatusTooManyRequests {
		writer.Header().Set("Retry-After", "10")
	}
	if class.exposeMessage {
		writeErrorWithRequestID(writer, request, class.status, class.code, err.Error())
		return
	}
	h.logger.Error("request failed", "code", class.code, "request_id", requestIDFrom(request.Context()), "error", err)
	writeErrorWithRequestID(writer, request, class.status, class.code, class.message)
}

func writeErrorWithRequestID(writer http.ResponseWriter, request *http.Request, status int, code, message string) {
	writeJSON(writer, status, errorResponse{Error: errorDetail{Code: code, Message: message, RequestID: requestIDFrom(request.Context())}})
}

func writeError(writer http.ResponseWriter, status int, code, message string) {
	writeJSON(writer, status, errorResponse{Error: errorDetail{Code: code, Message: message}})
}

func writeJSON(writer http.ResponseWriter, status int, body any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(body)
}
