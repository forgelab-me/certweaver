package adcs

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// In NTLM mode the password must never travel as an HTTP Basic header, whatever the server answers.
// NTLM itself (MIC, channel binding) is tested in the ntlmcbt module.
func TestNTLMModeSpeaksNTLMAndNeverSendsBasic(t *testing.T) {
	var mu sync.Mutex
	var auths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Add("WWW-Authenticate", "Negotiate")
		w.Header().Add("WWW-Authenticate", "NTLM")
		w.Header().Add("WWW-Authenticate", `Basic realm="x"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	var trace strings.Builder
	c := New(srv.URL+"/certsrv", `LAB\svc`, "s3cret-pw", AuthNTLM, pool, &trace)
	_, err := c.Check(t.Context(), "WebServer")
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected a 401 error, got %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(auths) == 0 || !strings.HasPrefix(auths[0], "NTLM ") {
		t.Fatalf("the first request must start the NTLM handshake: %q", auths)
	}
	for _, a := range auths {
		if strings.HasPrefix(a, "Basic ") {
			t.Fatalf("the password must never be sent as Basic in NTLM mode: %q", a)
		}
	}
	if strings.Contains(trace.String(), "s3cret-pw") || strings.Contains(trace.String(), "svc") {
		t.Fatalf("the trace must not contain credentials: %q", trace.String())
	}
}

func TestNTLMModeOnlyAuthenticatesToTheCAHost(t *testing.T) {
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("credentials sent to another host: %q", r.Header.Get("Authorization"))
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	ca := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
	}))
	defer ca.Close()
	pool := x509.NewCertPool()
	pool.AddCert(ca.Certificate())
	pool.AddCert(other.Certificate())

	c := New(ca.URL+"/certsrv", `LAB\svc`, "pw", AuthNTLM, pool, nil)
	_, _ = c.Check(t.Context(), "WebServer") // the redirect target must receive no Authorization header
}
