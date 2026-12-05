package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/forgelab-me/certweaver/internal/reconcile"
)

const token = "0123456789abcdef0123456789abcdef"

type fakeEnsurer struct {
	out    reconcile.Outcome
	calls  int
	cn, ap string
}

func (f *fakeEnsurer) EnsureCertificate(_ context.Context, cn, app string, _ time.Duration) reconcile.Outcome {
	f.calls++
	f.cn, f.ap = cn, app
	return f.out
}

func newServer(f *fakeEnsurer) *httptest.Server {
	s := &Server{Token: token, Ensurer: f, Wait: time.Second, Version: "test",
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return httptest.NewServer(s.Handler())
}

func post(t *testing.T, url, auth, body string) (*http.Response, ensureResponse) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url+"/v1/certificates/ensure", strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out ensureResponse
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func TestHealthNeedsNoToken(t *testing.T) {
	srv := newServer(&fakeEnsurer{})
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/v1/health")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%v %v", resp, err)
	}
	resp.Body.Close()
}

func TestEnsureNeedsTheRightToken(t *testing.T) {
	f := &fakeEnsurer{out: reconcile.Outcome{State: reconcile.StateReady}}
	srv := newServer(f)
	defer srv.Close()
	body := `{"application_id":"app","common_name":"login.example.lan"}`
	for name, auth := range map[string]string{
		"none":         "",
		"wrong":        "Bearer " + strings.Repeat("x", len(token)),
		"prefix":       "Bearer " + token[:10],
		"longer":       "Bearer " + token + "x",
		"other scheme": "Basic " + token,
		"bare":         token,
	} {
		resp, out := post(t, srv.URL, auth, body)
		if resp.StatusCode != http.StatusUnauthorized || out.State != "unauthorized" {
			t.Errorf("%s: %d %+v", name, resp.StatusCode, out)
		}
		if resp.Header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s: no WWW-Authenticate", name)
		}
	}
	if f.calls != 0 {
		t.Fatalf("a refused call reached the reconciler (%d)", f.calls)
	}
}

func TestEnsureStatuses(t *testing.T) {
	notAfter := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	for name, c := range map[string]struct {
		out    reconcile.Outcome
		status int
		state  string
	}{
		"ready":   {reconcile.Outcome{State: reconcile.StateReady, NotAfter: notAfter}, 200, "ready"},
		"pending": {reconcile.Outcome{State: reconcile.StatePending}, 202, "pending"},
		"refused": {reconcile.Outcome{State: reconcile.StateRefused, Reason: "nope"}, 403, "refused"},
		"failed":  {reconcile.Outcome{State: reconcile.StateFailed, Reason: "AD CS said no"}, 422, "failed"},
	} {
		f := &fakeEnsurer{out: c.out}
		srv := newServer(f)
		resp, out := post(t, srv.URL, "Bearer "+token, `{"application_id":"app-1","common_name":"login.example.lan"}`)
		srv.Close()
		if resp.StatusCode != c.status || out.State != c.state {
			t.Errorf("%s: %d %+v", name, resp.StatusCode, out)
		}
		if f.cn != "login.example.lan" || f.ap != "app-1" {
			t.Errorf("%s: asked for %q in %q", name, f.cn, f.ap)
		}
		switch c.state {
		case "ready":
			if out.NotAfter != "2027-01-02T03:04:05Z" {
				t.Errorf("not_after = %q", out.NotAfter)
			}
		case "pending":
			if resp.Header.Get("Retry-After") == "" || out.RetryAfter == 0 {
				t.Errorf("no retry_after: %v %+v", resp.Header, out)
			}
		case "refused", "failed":
			if out.Reason != c.out.Reason {
				t.Errorf("reason = %q", out.Reason)
			}
		}
	}
}

func TestEnsureRejectsBadBodies(t *testing.T) {
	f := &fakeEnsurer{out: reconcile.Outcome{State: reconcile.StateReady}}
	srv := newServer(f)
	defer srv.Close()
	for name, body := range map[string]string{
		"not json":      `common_name=x`,
		"unknown field": `{"common_name":"a.example.lan","template":"Admin"}`,
		"too large":     `{"common_name":"` + strings.Repeat("a", maxBody) + `"}`,
	} {
		if resp, out := post(t, srv.URL, "Bearer "+token, body); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d %+v", name, resp.StatusCode, out)
		}
	}
	if f.calls != 0 {
		t.Fatalf("a bad body reached the reconciler (%d)", f.calls)
	}
}

func TestOtherMethodsAndPathsAreRefused(t *testing.T) {
	srv := newServer(&fakeEnsurer{})
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/v1/certificates/ensure")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", resp.StatusCode)
	}
	resp, err = http.Get(srv.URL + "/v1/certificates")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown path: %d", resp.StatusCode)
	}
}

func TestEmptyServerTokenRefusesEverything(t *testing.T) {
	s := &Server{Token: "", Ensurer: &fakeEnsurer{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	if resp, _ := post(t, srv.URL, "Bearer ", `{}`); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an unset token must never match: %d", resp.StatusCode)
	}
}
