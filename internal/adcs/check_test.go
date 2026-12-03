package adcs

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckListsTemplatesAndFindsWanted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/certsrv/certrqxt.asp" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`<select name="lbCertTemplateID">
			<option value="CertificateTemplate:User">User</option>
			<option value="CertificateTemplate:WebServer" selected>Web Server</option>
		</select>`))
	}))
	defer srv.Close()
	c := NewWithClient(srv.URL+"/certsrv", srv.Client())

	for _, tpl := range []string{"WebServer", "Web Server", "webserver"} {
		res, err := c.Check(t.Context(), tpl)
		if err != nil {
			t.Fatal(err)
		}
		if !res.TemplateFound || len(res.Templates) != 2 {
			t.Fatalf("%q: %+v", tpl, res)
		}
	}
	res, _ := c.Check(t.Context(), "Absent")
	if res.TemplateFound {
		t.Fatal("a missing template must not be found")
	}
}

func TestBasicModeSendsPreemptiveBasicAuth(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != `LAB\svc` || p != "pw" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte(`<option value="CertificateTemplate:WebServer">Web Server</option>`))
	}))
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c := New(srv.URL+"/certsrv", `LAB\svc`, "pw", AuthBasic, pool, nil)
	res, err := c.Check(t.Context(), "WebServer")
	if err != nil || !res.TemplateFound {
		t.Fatalf("got %+v %v", res, err)
	}

	bad := New(srv.URL+"/certsrv", `LAB\svc`, "wrong", AuthBasic, pool, nil)
	if _, err := bad.Check(t.Context(), "WebServer"); err == nil {
		t.Fatal("expected a 401 with a wrong password")
	}
}

func TestBasicModeRefusesPlainHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("no request may be sent in clear text")
	}))
	defer srv.Close()
	_, err := New(srv.URL+"/certsrv", "u", "p", AuthBasic, nil, nil).Check(t.Context(), "WebServer")
	if err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("expected a plain-HTTP refusal, got %v", err)
	}
}

func TestCheckAuthFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	_, err := NewWithClient(srv.URL+"/certsrv", srv.Client()).Check(t.Context(), "WebServer")
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected a 401 error, got %v", err)
	}
}

func TestCheckReadsTheCompactTemplateFormat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<select>
		<option value="E;User;1;1;41;16;-1509949440;0;Microsoft Enhanced Cryptographic Provider v1.0;;;;;User (User)">
		<option value="O;WebServer;1;0;0;0;1;0;Microsoft RSA SChannel Cryptographic Provider;;;;;Web Server (Web Server)">
		</select>`))
	}))
	defer srv.Close()
	c := NewWithClient(srv.URL+"/certsrv", srv.Client())

	res, err := c.Check(t.Context(), "WebServer")
	if err != nil || !res.TemplateFound || len(res.Templates) != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	if res.Templates[1] != "WebServer (Web Server)" || res.Templates[0] != "User" {
		t.Fatalf("readable names expected: %q", res.Templates)
	}
	if r, _ := c.Check(t.Context(), "Web Server"); !r.TemplateFound {
		t.Fatal("the display name must match too")
	}
	if r, _ := c.Check(t.Context(), "Missing"); r.TemplateFound {
		t.Fatal("a missing template must not be found")
	}
}
