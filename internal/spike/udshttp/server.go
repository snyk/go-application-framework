package udshttp

import (
	"encoding/json"
	"net"
	"net/http"
	"time"
)

// DaemonVersionHeader is the pitch's proposed protocol version response header.
const DaemonVersionHeader = "x-snyk-daemon-version"

// SpikeDaemonVersion is the dummy protocol version the stub advertises.
const SpikeDaemonVersion = "0.0.0-spike"

// Handler returns an http.Handler that implements the pitch's two GET routes
// with dummy JSON bodies and the version header on every response.
func Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /profiles/{profile}/oauth/client_credentials/client", handleClient)
	mux.HandleFunc("GET /profiles/{profile}/oauth/client_credentials/assertion", handleAssertion)
	return withVersionHeader(mux)
}

func withVersionHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(DaemonVersionHeader, SpikeDaemonVersion)
		next.ServeHTTP(w, r)
	})
}

func handleClient(w http.ResponseWriter, r *http.Request) {
	profile := r.PathValue("profile")
	writeJSON(w, http.StatusOK, map[string]string{
		"client_id": "spike-client-id",
		"api_url":   "https://api.snyk.io",
		"profile":   profile,
	})
}

func handleAssertion(w http.ResponseWriter, r *http.Request) {
	profile := r.PathValue("profile")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{
		"assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
		"assertion":      "spike.dummy.assertion",
		"profile":        profile,
	})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		// Headers may already be sent; the client will see a truncated body.
		return
	}
}

// Serve starts an HTTP/1.1 server on listener until ctx-less Close.
// Callers own listener lifetime; Serve returns when the listener closes.
func Serve(listener net.Listener) error {
	server := &http.Server{
		Handler:           Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	return server.Serve(listener)
}
