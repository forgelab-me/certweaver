// Package api is the small HTTP API through which another program (Wharf, for example) asks certweaver to make
// sure a certificate exists, instead of certweaver finding out which names are needed by reading containers or
// Git repositories. It answers only for names that are within DOMAINS, and every call but the health check needs
// the bearer token.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/forgelab-me/certweaver/internal/reconcile"
)

const (
	maxBody = 4 << 10
	// retryAfter is what a caller is told to wait before asking again while a certificate is being issued.
	retryAfter = 5 * time.Second
)

// Ensurer is what the API needs from the reconciler.
type Ensurer interface {
	EnsureCertificate(ctx context.Context, commonName, application string, wait time.Duration) reconcile.Outcome
}

// Server answers the API calls.
type Server struct {
	Token   string        // the bearer token every call but /v1/health must carry
	Ensurer Ensurer       //
	Wait    time.Duration // how long a call waits for an issuance before answering "pending"
	Version string
	Log     *slog.Logger
}

type ensureRequest struct {
	ApplicationID string `json:"application_id"`
	CommonName    string `json:"common_name"`
}

type ensureResponse struct {
	State      string `json:"state"`
	NotAfter   string `json:"not_after,omitempty"`
	RetryAfter int    `json:"retry_after,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// Handler returns the routes of the API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", s.health)
	mux.HandleFunc("POST /v1/certificates/ensure", s.authorized(s.ensure))
	return mux
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": s.Version})
}

// authorized refuses a call without the right token. Both sides are hashed first so that the comparison takes
// the same time whatever the length of what was sent.
func (s *Server) authorized(next http.HandlerFunc) http.HandlerFunc {
	want := sha256.Sum256([]byte(s.Token))
	return func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		sum := sha256.Sum256([]byte(strings.TrimSpace(got)))
		if !ok || s.Token == "" || subtle.ConstantTimeCompare(sum[:], want[:]) != 1 {
			s.Log.Warn("API call refused: missing or wrong token", "remote", r.RemoteAddr, "path", r.URL.Path)
			w.Header().Set("WWW-Authenticate", `Bearer realm="certweaver"`)
			writeJSON(w, http.StatusUnauthorized, ensureResponse{State: "unauthorized", Reason: "missing or wrong token"})
			return
		}
		next(w, r)
	}
}

func (s *Server) ensure(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req ensureRequest
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, ensureResponse{State: "invalid", Reason: "invalid JSON body: " + err.Error()})
		return
	}
	out := s.Ensurer.EnsureCertificate(r.Context(), req.CommonName, req.ApplicationID, s.Wait)
	s.Log.Info("API ensure", "cn", req.CommonName, "application", req.ApplicationID, "state", string(out.State))

	resp := ensureResponse{State: string(out.State), Reason: out.Reason}
	status := http.StatusOK
	switch out.State {
	case reconcile.StateReady:
		resp.NotAfter = out.NotAfter.UTC().Format(time.RFC3339)
	case reconcile.StatePending:
		status = http.StatusAccepted
		resp.RetryAfter = int(retryAfter / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(resp.RetryAfter))
	case reconcile.StateRefused:
		status = http.StatusForbidden
	default:
		status = http.StatusUnprocessableEntity
		resp.State = string(reconcile.StateFailed)
	}
	writeJSON(w, status, resp)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Serve listens on addr until ctx ends. With certFile and keyFile it speaks HTTPS, without it plain HTTP, which
// is only reasonable on a private network between two containers.
func (s *Server) Serve(ctx context.Context, addr, certFile, keyFile string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      s.Wait + 30*time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	errc := make(chan error, 1)
	go func() {
		if certFile != "" {
			errc <- srv.ListenAndServeTLS(certFile, keyFile)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdown)
	}
}
