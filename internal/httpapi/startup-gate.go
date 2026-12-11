package httpapi

import (
	"net/http"
	"sync/atomic"
)

type startingReport struct {
	Status string `json:"status"`
	Phase  string `json:"phase"`
}

type StartupGate struct {
	ready atomic.Pointer[http.Handler]
	phase atomic.Pointer[string]
}

func NewStartupGate() *StartupGate {
	gate := &StartupGate{}
	gate.SetPhase("starting")
	return gate
}

func (g *StartupGate) SetPhase(phase string) {
	g.phase.Store(&phase)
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
		writeJSON(writer, http.StatusOK, statusResponse{Status: "alive"})
	case request.Method == http.MethodGet && request.URL.Path == "/readyz":
		writeJSON(writer, http.StatusServiceUnavailable, startingReport{Status: "starting", Phase: *g.phase.Load()})
	default:
		writer.Header().Set("Retry-After", "5")
		writeError(writer, http.StatusServiceUnavailable, "vault_starting", "the vault is still starting ("+*g.phase.Load()+"); retry shortly")
	}
}
