package adcs

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTraceShowsMethodsButNoTokens(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("WWW-Authenticate", "Negotiate")
		w.Header().Add("WWW-Authenticate", "NTLM SECRETCHALLENGEDATA")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	var buf bytes.Buffer
	hc := &http.Client{Transport: traceTransport{rt: http.DefaultTransport, w: &buf}}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/certsrv/", nil)
	req.Header.Set("Authorization", "NTLM SECRETTOKENVALUE")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	out := buf.String()
	if !strings.Contains(out, "HTTP 401") || !strings.Contains(out, "Negotiate") || !strings.Contains(out, "NTLM(+token)") || !strings.Contains(out, "sends: NTLM") {
		t.Fatalf("incomplete trace: %q", out)
	}
	if strings.Contains(out, "SECRET") {
		t.Fatalf("the trace must not contain any token: %q", out)
	}
}
