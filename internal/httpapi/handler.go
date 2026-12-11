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
	quarantineKEM         = "DHKEM-X25519-HKDF-SHA256"

	healthStatusOK          = "ok"
	readinessStatusReady    = "ready"
	readinessStatusNotReady = "not_ready"

	codeReadOnlyClient      = "client_key_is_read_only"
	codeProvisionOnlyClient = "client_key_is_provision_only"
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

type sealedTenantKeyResponse struct {
	KeyID      string `json:"key_id"`
	Tenant     string `json:"tenant"`
	Purpose    string `json:"purpose"`
	Generation int64  `json:"generation"`
	SealedKey  string `json:"sealed_key"`
	Sealing    string `json:"sealing"`
	Algorithm  string `json:"algorithm"`
	IsActive   bool   `json:"is_active"`
	CreatedAt  string `json:"created_at"`
}

type singleSealedTenantKeyResponse struct {
	Key sealedTenantKeyResponse `json:"key"`
}

type tenantKeyMetadataResponse struct {
	KeyID      string `json:"key_id"`
	Tenant     string `json:"tenant"`
	Purpose    string `json:"purpose"`
	Generation int64  `json:"generation"`
	Algorithm  string `json:"algorithm"`
	IsActive   bool   `json:"is_active"`
	CreatedAt  string `json:"created_at"`
	PublicKey  string `json:"public_key,omitempty"`
}

type createdTenantKeyResponse struct {
	Key tenantKeyMetadataResponse `json:"key"`
}

type provisionedTenantKeyResponse struct {
	tenantKeyMetadataResponse
	WasCreated bool `json:"was_created"`
}

type provisionTenantKeysResponse struct {
	Tenant string                         `json:"tenant"`
	Keys   []provisionedTenantKeyResponse `json:"keys"`
}

type listTenantKeysResponse struct {
	Tenant string                      `json:"tenant"`
	Keys   []tenantKeyMetadataResponse `json:"keys"`
}

type quarantinePublicKeyResponse struct {
	KeyID      string `json:"key_id"`
	Tenant     string `json:"tenant"`
	Generation int64  `json:"generation"`
	PublicKey  string `json:"public_key"`
	KEM        string `json:"kem"`
	Sealing    string `json:"sealing"`
	CreatedAt  string `json:"created_at"`
}

type getQuarantinePublicKeyResponse struct {
	QuarantinePublicKey quarantinePublicKeyResponse `json:"quarantine_public_key"`
}

type tenantKeyReferenceRequest struct {
	Tenant  string `json:"tenant"`
	Purpose string `json:"purpose"`
	KeyID   string `json:"key_id"`
}

type batchGetTenantKeysRequest struct {
	Keys []tenantKeyReferenceRequest `json:"keys"`
}

type missingTenantKeyResponse struct {
	Tenant  string `json:"tenant"`
	Purpose string `json:"purpose"`
	KeyID   string `json:"key_id"`
	Reason  string `json:"reason"`
}

type batchGetTenantKeysResponse struct {
	Keys        []sealedTenantKeyResponse  `json:"keys"`
	MissingKeys []missingTenantKeyResponse `json:"missing_keys"`
}

type sealedBatchKeyRequest struct {
	BatchID         string `json:"batch_id"`
	QuarantineKeyID string `json:"quarantine_key_id"`
	SealedBatchKey  string `json:"sealed_batch_key"`
}

type unsealQuarantineBatchKeysRequest struct {
	SealedBatchKeys []sealedBatchKeyRequest `json:"sealed_batch_keys"`
}

type unsealedBatchKeyResponse struct {
	BatchID                 string `json:"batch_id"`
	QuarantineKeyID         string `json:"quarantine_key_id"`
	SealedBatchKeyForClient string `json:"sealed_batch_key_for_client"`
	Sealing                 string `json:"sealing"`
}

type failedBatchKeyResponse struct {
	BatchID         string `json:"batch_id"`
	QuarantineKeyID string `json:"quarantine_key_id"`
	Reason          string `json:"reason"`
}

type unsealQuarantineBatchKeysResponse struct {
	Tenant          string                     `json:"tenant"`
	BatchKeys       []unsealedBatchKeyResponse `json:"batch_keys"`
	FailedBatchKeys []failedBatchKeyResponse   `json:"failed_batch_keys"`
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
	mux.HandleFunc("GET /v1/status", h.authenticated(h.handleStatus))
	mux.HandleFunc("POST /v1/tenants/{tenant}/provision-keys", h.authenticated(h.handleProvisionTenantKeys))
	mux.HandleFunc("GET /v1/tenants/{tenant}/keys", h.authenticated(h.handleListTenantKeys))
	mux.HandleFunc("GET /v1/tenants/{tenant}/keys/{purpose}/active", h.authenticated(h.handleGetActiveTenantKey))
	mux.HandleFunc("POST /v1/tenants/{tenant}/keys/{purpose}/create-next-generation", h.authenticated(h.handleCreateNextGeneration))
	mux.HandleFunc("GET /v1/tenants/{tenant}/keys/{purpose}/{key_id}", h.authenticated(h.handleGetTenantKey))
	mux.HandleFunc("POST /v1/keys/batch-get", h.authenticated(h.handleBatchGetTenantKeys))
	mux.HandleFunc("GET /v1/tenants/{tenant}/quarantine-public-key", h.authenticated(h.handleGetQuarantinePublicKey))
	mux.HandleFunc("POST /v1/tenants/{tenant}/quarantine-keys/unseal", h.authenticated(h.handleUnsealQuarantineBatchKeys))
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
	writeJSON(writer, http.StatusOK, statusResponse{Status: healthStatusOK})
}

func (h *handler) handleReadyz(writer http.ResponseWriter, request *http.Request) {
	ready, _ := h.readiness(request.Context())
	if !ready {
		writeJSON(writer, http.StatusServiceUnavailable, statusResponse{Status: readinessStatusNotReady})
		return
	}
	writeJSON(writer, http.StatusOK, statusResponse{Status: readinessStatusReady})
}

func (h *handler) handleStatus(writer http.ResponseWriter, request *http.Request, authenticated authenticatedRequest) {
	if !authenticated.caller.Scope.CanWrite() {
		code := codeReadOnlyClient
		if authenticated.caller.Scope.CanProvision() {
			code = codeProvisionOnlyClient
		}
		writeErrorWithRequestID(writer, request, http.StatusForbidden, code, "the vault status needs a client key whose scope in VAULT_CLIENT_PUBLIC_KEYS ends in :write")
		return
	}
	_, report := h.readiness(request.Context())
	writeJSON(writer, http.StatusOK, report)
}

func handleRouteNotFound(writer http.ResponseWriter, _ *http.Request) {
	writeError(writer, http.StatusNotFound, "route_not_found", "no route matches this method and path; see the API contract in the README")
}

func formatTime(moment time.Time) string {
	return moment.UTC().Format(time.RFC3339Nano)
}

func metadataResponse(metadata vault.TenantKeyMetadata) tenantKeyMetadataResponse {
	response := tenantKeyMetadataResponse{
		KeyID:      metadata.KeyID,
		Tenant:     metadata.Tenant,
		Purpose:    metadata.Purpose,
		Generation: metadata.Generation,
		Algorithm:  vault.KeyAlgorithm(metadata.Purpose),
		IsActive:   metadata.IsActive,
		CreatedAt:  formatTime(metadata.CreatedAt),
	}
	if len(metadata.PublicKey) > 0 {
		response.PublicKey = clientauth.EncodeKeyBytes(metadata.PublicKey)
	}
	return response
}

func (h *handler) handleProvisionTenantKeys(writer http.ResponseWriter, request *http.Request, authenticated authenticatedRequest) {
	tenant := request.PathValue("tenant")
	provisioned, err := h.service.ProvisionTenant(request.Context(), authenticated.caller, tenant)
	if err != nil {
		h.writeServiceError(writer, request, err)
		return
	}
	response := provisionTenantKeysResponse{Tenant: tenant, Keys: make([]provisionedTenantKeyResponse, 0, len(provisioned))}
	status := http.StatusOK
	for _, key := range provisioned {
		if key.WasCreated {
			status = http.StatusCreated
		}
		response.Keys = append(response.Keys, provisionedTenantKeyResponse{tenantKeyMetadataResponse: metadataResponse(key.TenantKeyMetadata), WasCreated: key.WasCreated})
	}
	writeJSON(writer, status, response)
}

func (h *handler) handleListTenantKeys(writer http.ResponseWriter, request *http.Request, authenticated authenticatedRequest) {
	tenant := request.PathValue("tenant")
	listed, err := h.service.ListTenantKeys(request.Context(), authenticated.caller, tenant)
	if err != nil {
		h.writeServiceError(writer, request, err)
		return
	}
	response := listTenantKeysResponse{Tenant: tenant, Keys: make([]tenantKeyMetadataResponse, 0, len(listed))}
	for _, metadata := range listed {
		response.Keys = append(response.Keys, metadataResponse(metadata))
	}
	writeJSON(writer, http.StatusOK, response)
}

func (h *handler) handleGetActiveTenantKey(writer http.ResponseWriter, request *http.Request, authenticated authenticatedRequest) {
	tenantKey, err := h.service.GetActiveTenantKey(request.Context(), authenticated.caller, request.PathValue("tenant"), request.PathValue("purpose"))
	h.writeSealedTenantKey(writer, request, authenticated, tenantKey, err)
}

func (h *handler) handleGetTenantKey(writer http.ResponseWriter, request *http.Request, authenticated authenticatedRequest) {
	tenantKey, err := h.service.GetTenantKey(request.Context(), authenticated.caller, request.PathValue("tenant"), request.PathValue("purpose"), request.PathValue("key_id"))
	h.writeSealedTenantKey(writer, request, authenticated, tenantKey, err)
}

func (h *handler) writeSealedTenantKey(writer http.ResponseWriter, request *http.Request, authenticated authenticatedRequest, tenantKey vault.TenantKey, err error) {
	if err != nil {
		h.writeServiceError(writer, request, err)
		return
	}
	sealed, err := sealForClient(authenticated, tenantKey)
	if err != nil {
		h.writeServiceError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, singleSealedTenantKeyResponse{Key: sealed})
}

func (h *handler) handleCreateNextGeneration(writer http.ResponseWriter, request *http.Request, authenticated authenticatedRequest) {
	created, err := h.service.CreateNextGeneration(request.Context(), authenticated.caller, request.PathValue("tenant"), request.PathValue("purpose"))
	if err != nil {
		h.writeServiceError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusCreated, createdTenantKeyResponse{Key: metadataResponse(created)})
}

func (h *handler) handleGetQuarantinePublicKey(writer http.ResponseWriter, request *http.Request, authenticated authenticatedRequest) {
	metadata, err := h.service.GetQuarantinePublicKey(request.Context(), authenticated.caller, request.PathValue("tenant"))
	if err != nil {
		h.writeServiceError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, getQuarantinePublicKeyResponse{QuarantinePublicKey: quarantinePublicKeyResponse{
		KeyID:      metadata.KeyID,
		Tenant:     metadata.Tenant,
		Generation: metadata.Generation,
		PublicKey:  clientauth.EncodeKeyBytes(metadata.PublicKey),
		KEM:        quarantineKEM,
		Sealing:    clientauth.SealingAlgorithm,
		CreatedAt:  formatTime(metadata.CreatedAt),
	}})
}

func decodeBody(body []byte, destination any) bool {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	return decoder.Decode(destination) == nil && !decoder.More()
}

func (h *handler) chargeBatch(writer http.ResponseWriter, clientKeyID string, items int) bool {
	extraCost := items / batchItemsPerRateUnit
	if extraCost == 0 || h.requestLimiter.AllowN(clientKeyID, extraCost) {
		return true
	}
	writer.Header().Set("Retry-After", "1")
	writeError(writer, http.StatusTooManyRequests, "rate_limit_exceeded", "the batch exceeds the rate available to the client key; retry after a second or send fewer entries")
	return false
}

func (h *handler) handleBatchGetTenantKeys(writer http.ResponseWriter, request *http.Request, authenticated authenticatedRequest) {
	var body batchGetTenantKeysRequest
	if !decodeBody(authenticated.body, &body) {
		writeErrorWithRequestID(writer, request, http.StatusBadRequest, "invalid_request_body", `the request body must be a single JSON object shaped like {"keys":[{"tenant":"<tenant>","purpose":"index or encryption","key_id":"<key_id>"}]}`)
		return
	}
	if !h.chargeBatch(writer, authenticated.clientKey.ID, len(body.Keys)) {
		return
	}
	references := make([]vault.TenantKeyReference, len(body.Keys))
	for index, reference := range body.Keys {
		references[index] = vault.TenantKeyReference{Tenant: reference.Tenant, Purpose: reference.Purpose, KeyID: reference.KeyID}
	}
	result, err := h.service.GetTenantKeys(request.Context(), authenticated.caller, references)
	if err != nil {
		h.writeServiceError(writer, request, err)
		return
	}
	response := batchGetTenantKeysResponse{
		Keys:        make([]sealedTenantKeyResponse, 0, len(result.TenantKeys)),
		MissingKeys: make([]missingTenantKeyResponse, 0, len(result.MissingTenantKeys)),
	}
	for index, tenantKey := range result.TenantKeys {
		sealed, err := sealForClient(authenticated, tenantKey)
		if err != nil {
			for _, remaining := range result.TenantKeys[index+1:] {
				clear(remaining.Material)
			}
			h.writeServiceError(writer, request, err)
			return
		}
		response.Keys = append(response.Keys, sealed)
	}
	for _, missing := range result.MissingTenantKeys {
		response.MissingKeys = append(response.MissingKeys, missingTenantKeyResponse{Tenant: missing.Tenant, Purpose: missing.Purpose, KeyID: missing.KeyID, Reason: "tenant_key_not_found"})
	}
	writeJSON(writer, http.StatusOK, response)
}

func (h *handler) handleUnsealQuarantineBatchKeys(writer http.ResponseWriter, request *http.Request, authenticated authenticatedRequest) {
	var body unsealQuarantineBatchKeysRequest
	if !decodeBody(authenticated.body, &body) {
		writeErrorWithRequestID(writer, request, http.StatusBadRequest, "invalid_request_body", `the request body must be a single JSON object shaped like {"sealed_batch_keys":[{"batch_id":"<batch id>","quarantine_key_id":"qk_...","sealed_batch_key":"<base64url>"}]}`)
		return
	}
	if !h.chargeBatch(writer, authenticated.clientKey.ID, len(body.SealedBatchKeys)) {
		return
	}
	tenant := request.PathValue("tenant")
	sealedBatchKeys := make([]vault.SealedBatchKey, len(body.SealedBatchKeys))
	for index, sealed := range body.SealedBatchKeys {
		sealedBatchKeys[index] = vault.SealedBatchKey{BatchID: sealed.BatchID, QuarantineKeyID: sealed.QuarantineKeyID, SealedBatchKey: sealed.SealedBatchKey}
	}
	result, err := h.service.UnsealQuarantineBatchKeys(request.Context(), authenticated.caller, tenant, sealedBatchKeys)
	if err != nil {
		h.writeServiceError(writer, request, err)
		return
	}
	defer vault.ClearUnsealedBatchKeys(result.BatchKeys)
	response := unsealQuarantineBatchKeysResponse{
		Tenant:          tenant,
		BatchKeys:       make([]unsealedBatchKeyResponse, 0, len(result.BatchKeys)),
		FailedBatchKeys: make([]failedBatchKeyResponse, 0, len(result.FailedBatchKeys)),
	}
	for _, batchKey := range result.BatchKeys {
		sealed, err := clientauth.SealUnsealedBatchKey(authenticated.clientKey.SealingKey, clientauth.UnsealedBatchKeyBinding{
			ClientKeyID:     authenticated.clientKey.ID,
			RequestNonce:    authenticated.nonce,
			Tenant:          tenant,
			QuarantineKeyID: batchKey.QuarantineKeyID,
			BatchID:         batchKey.BatchID,
		}, batchKey.Material)
		if err != nil {
			h.writeServiceError(writer, request, err)
			return
		}
		response.BatchKeys = append(response.BatchKeys, unsealedBatchKeyResponse{BatchID: batchKey.BatchID, QuarantineKeyID: batchKey.QuarantineKeyID, SealedBatchKeyForClient: sealed, Sealing: clientauth.SealingAlgorithm})
	}
	for _, failed := range result.FailedBatchKeys {
		reason := "sealed_batch_key_does_not_open"
		if errors.Is(failed.Reason, vault.ErrQuarantineKeyNotFound) {
			reason = "quarantine_key_not_found"
		}
		response.FailedBatchKeys = append(response.FailedBatchKeys, failedBatchKeyResponse{BatchID: failed.BatchID, QuarantineKeyID: failed.QuarantineKeyID, Reason: reason})
	}
	writeJSON(writer, http.StatusOK, response)
}

func sealForClient(authenticated authenticatedRequest, tenantKey vault.TenantKey) (sealedTenantKeyResponse, error) {
	defer clear(tenantKey.Material)
	createdAt := formatTime(tenantKey.CreatedAt)
	sealed, err := clientauth.SealTenantKey(authenticated.clientKey.SealingKey, clientauth.TenantKeySealBinding{
		ClientKeyID:  authenticated.clientKey.ID,
		RequestNonce: authenticated.nonce,
		Tenant:       tenantKey.Tenant,
		Purpose:      tenantKey.Purpose,
		KeyID:        tenantKey.KeyID,
		Generation:   tenantKey.Generation,
		CreatedAt:    createdAt,
	}, tenantKey.Material)
	if err != nil {
		return sealedTenantKeyResponse{}, err
	}
	return sealedTenantKeyResponse{
		KeyID:      tenantKey.KeyID,
		Tenant:     tenantKey.Tenant,
		Purpose:    tenantKey.Purpose,
		Generation: tenantKey.Generation,
		SealedKey:  sealed,
		Sealing:    clientauth.SealingAlgorithm,
		Algorithm:  vault.KeyAlgorithm(tenantKey.Purpose),
		IsActive:   tenantKey.IsActive,
		CreatedAt:  createdAt,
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
	case errors.Is(err, vault.ErrInvalidPurpose), errors.Is(err, vault.ErrPurposeNotRevealable):
		return serviceErrorClass{"invalid_key_purpose", http.StatusBadRequest, true, ""}
	case errors.Is(err, vault.ErrInvalidKeyID):
		return serviceErrorClass{"invalid_key_id", http.StatusBadRequest, true, ""}
	case errors.Is(err, vault.ErrInvalidBatchID):
		return serviceErrorClass{"invalid_batch_id", http.StatusBadRequest, true, ""}
	case errors.Is(err, vault.ErrSealedBatchKeyTooLarge):
		return serviceErrorClass{"sealed_batch_key_too_large", http.StatusBadRequest, true, ""}
	case errors.Is(err, vault.ErrBatchEmpty):
		return serviceErrorClass{"batch_empty", http.StatusBadRequest, true, ""}
	case errors.Is(err, vault.ErrBatchTooLarge):
		return serviceErrorClass{"batch_too_large", http.StatusBadRequest, true, ""}
	case errors.Is(err, vault.ErrTenantNotAllowed):
		return serviceErrorClass{"tenant_not_allowed_for_client_key", http.StatusForbidden, true, ""}
	case errors.Is(err, vault.ErrReadOnlyClient):
		return serviceErrorClass{codeReadOnlyClient, http.StatusForbidden, true, ""}
	case errors.Is(err, vault.ErrProvisionOnlyClient):
		return serviceErrorClass{codeProvisionOnlyClient, http.StatusForbidden, true, ""}
	case errors.Is(err, vault.ErrTenantKeyNotProvisioned):
		return serviceErrorClass{"tenant_key_not_provisioned", http.StatusNotFound, true, ""}
	case errors.Is(err, vault.ErrTenantKeyNotFound):
		return serviceErrorClass{"tenant_key_not_found", http.StatusNotFound, true, ""}
	case errors.Is(err, vault.ErrCreationRateLimited):
		return serviceErrorClass{"tenant_key_creation_rate_limit_exceeded", http.StatusTooManyRequests, true, ""}
	case errors.Is(err, vault.ErrCreationPaused):
		return serviceErrorClass{"tenant_key_creation_paused", http.StatusServiceUnavailable, true, ""}
	case errors.Is(err, vault.ErrBackupWriteFailed):
		return serviceErrorClass{"backup_unavailable", http.StatusServiceUnavailable, false, "no key was created because its backup object could not be written to the bucket; nothing changed, retry later"}
	case errors.Is(err, vault.ErrTenantKeyUnwrapFailed):
		return serviceErrorClass{"tenant_key_unwrap_failed", http.StatusInternalServerError, false, "a tenant key could not be unwrapped with the configured master keys; check the master keys"}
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
