package httpapi

import (
	"log/slog"
	"net/http"
	"sync/atomic"
)

type StartupGate struct {
	ready  atomic.Pointer[http.Handler]
	logger *slog.Logger
}

func NewStartupGate(logger *slog.Logger) *StartupGate {
	return &StartupGate{logger: logger}
}

func (g *StartupGate) SetPhase(phase string) {
	g.logger.Info("idunio-vault start-up phase", "phase", phase)
}

func (g *StartupGate) Open(handler http.Handler) {
	g.ready.Store(&handler)
}

func (g *StartupGate) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if ready := g.ready.Load(); ready != nil {
		(*ready).ServeHTTP(writer, request)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	switch {
	case request.Method == http.MethodGet && request.URL.Path == "/healthz":
		writeJSON(writer, http.StatusOK, statusResponse{Status: healthStatusOK})
	case request.Method == http.MethodGet && request.URL.Path == "/readyz":
		writeJSON(writer, http.StatusServiceUnavailable, statusResponse{Status: readinessStatusNotReady})
	default:
		writer.Header().Set("Retry-After", "5")
		writeError(writer, http.StatusServiceUnavailable, "vault_starting", "the vault is still starting; retry shortly")
	}
}
