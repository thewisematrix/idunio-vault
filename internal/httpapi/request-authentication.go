package httpapi

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"

	"golang.org/x/time/rate"

	"github.com/thewisematrix/idunio-vault/internal/clientauth"
	"github.com/thewisematrix/idunio-vault/internal/ratelimit"
	"github.com/thewisematrix/idunio-vault/internal/vault"
)

const (
	failedAuthenticationsPerSecond = 2
	failedAuthenticationBurst      = 20
	trackedRemoteHosts             = 10000
)

type authenticatedRequest struct {
	clientKey clientauth.ClientKey
	nonce     string
	body      []byte
	caller    vault.Caller
}

type authenticationFailure struct {
	status  int
	code    string
	message string
}

func classifyAuthenticationError(err error) authenticationFailure {
	switch {
	case errors.Is(err, clientauth.ErrSignatureHeadersMissing):
		return authenticationFailure{http.StatusUnauthorized, "signature_headers_missing", "sign the request and send the Vault-Client-Key-Id, Vault-Timestamp, Vault-Nonce and Vault-Signature headers; see the README"}
	case errors.Is(err, clientauth.ErrMalformedSignedRequest):
		return authenticationFailure{http.StatusUnauthorized, "signed_request_malformed", err.Error()}
	case errors.Is(err, clientauth.ErrUnknownClientKey):
		return authenticationFailure{http.StatusUnauthorized, "client_key_unknown", "the Vault-Client-Key-Id is not configured in VAULT_CLIENT_PUBLIC_KEYS"}
	case errors.Is(err, clientauth.ErrInvalidSignature):
		return authenticationFailure{http.StatusUnauthorized, "signature_invalid", "the signature does not match the canonical request; check the method, path with query, body hash, timestamp, nonce and client key id"}
	case errors.Is(err, clientauth.ErrTimestampOutOfRange):
		return authenticationFailure{http.StatusUnauthorized, "request_timestamp_out_of_range", "Vault-Timestamp differs from the vault clock by more than 5 minutes; sync the client clock"}
	case errors.Is(err, clientauth.ErrTimestampBeforeStart):
		return authenticationFailure{http.StatusUnauthorized, "request_signed_before_vault_start", "the vault restarted after this request was signed; sign it again with the current time and a new nonce"}
	case errors.Is(err, clientauth.ErrNonceReused):
		return authenticationFailure{http.StatusUnauthorized, "request_nonce_reused", "Vault-Nonce was already used; send a new random nonce on every request"}
	case errors.Is(err, clientauth.ErrNonceCacheFull):
		return authenticationFailure{http.StatusServiceUnavailable, "request_nonce_tracking_full", "the vault is tracking too many recent requests; retry shortly"}
	default:
		return authenticationFailure{http.StatusUnauthorized, "signed_request_malformed", "the signed request could not be verified"}
	}
}

type authenticator struct {
	verifier              *clientauth.Verifier
	requestLimiter        *ratelimit.PerKeyLimiter
	failedAuthentications *ratelimit.PerKeyLimiter
	rejectionLogLimiter   *rate.Limiter
	suppressedRejections  atomic.Int64
	logger                *slog.Logger
}

func remoteHost(request *http.Request) string {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err != nil {
		return request.RemoteAddr
	}
	return host
}

func (a *authenticator) logRejection(request *http.Request, requestID, code string) {
	if !a.rejectionLogLimiter.Allow() {
		a.suppressedRejections.Add(1)
		return
	}
	a.logger.Warn("request rejected", "reason", code, "method", request.Method, "path", request.URL.Path, "remote_addr", remoteHost(request), "request_id", requestID, "rejections_not_logged_since_last", a.suppressedRejections.Swap(0))
}

func (a *authenticator) authenticate(writer http.ResponseWriter, request *http.Request, requestID string) (authenticatedRequest, bool) {
	host := remoteHost(request)
	body, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, maxRequestBodyBytes))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(writer, http.StatusRequestEntityTooLarge, "request_body_too_large", "the request body is larger than 1 MiB")
		return authenticatedRequest{}, false
	}
	if err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_request_body", "the request body could not be read")
		return authenticatedRequest{}, false
	}
	signed := clientauth.SignedRequest{
		Method:      request.Method,
		RequestURI:  request.URL.RequestURI(),
		Body:        body,
		ClientKeyID: request.Header.Get(clientauth.HeaderClientKeyID),
		Timestamp:   request.Header.Get(clientauth.HeaderTimestamp),
		Nonce:       request.Header.Get(clientauth.HeaderNonce),
		Signature:   request.Header.Get(clientauth.HeaderSignature),
	}
	clientKey, err := a.verifier.Verify(signed)
	if err != nil {
		failure := classifyAuthenticationError(err)
		if failure.status == http.StatusUnauthorized && !a.failedAuthentications.Allow(host) {
			failure = authenticationFailure{http.StatusTooManyRequests, "too_many_failed_authentications", "too many requests from this address failed authentication; retry later"}
			writer.Header().Set("Retry-After", "10")
		}
		a.logRejection(request, requestID, failure.code)
		writeError(writer, failure.status, failure.code, failure.message)
		return authenticatedRequest{}, false
	}
	if !a.requestLimiter.Allow(clientKey.ID) {
		writer.Header().Set("Retry-After", "1")
		a.logRejection(request, requestID, "rate_limit_exceeded")
		writeError(writer, http.StatusTooManyRequests, "rate_limit_exceeded", "the client key exceeded VAULT_RATE_LIMIT_PER_SECOND; retry after a second")
		return authenticatedRequest{}, false
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	return authenticatedRequest{
		clientKey: clientKey,
		nonce:     signed.Nonce,
		body:      body,
		caller: vault.Caller{
			ClientKeyID: clientKey.ID,
			RemoteAddr:  host,
			RequestID:   requestID,
			Scope:       clientKey.Scope,
		},
	}, true
}
