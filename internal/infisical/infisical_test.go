package infisical

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestImportLoginOnceAndSendsBody(t *testing.T) {
	var logins atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/universal-auth/login":
			logins.Add(1)
			var in map[string]string
			json.NewDecoder(r.Body).Decode(&in)
			if in["clientId"] != "cid" || in["clientSecret"] != "sec" {
				http.Error(w, `{"message":"bad creds"}`, http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, `{"accessToken":"tok","expiresIn":7200,"tokenType":"Bearer"}`)
		case "/api/v1/cert-manager/certificates/import-certificate":
			if r.Header.Get("Authorization") != "Bearer tok" {
				http.Error(w, `{"message":"no"}`, http.StatusUnauthorized)
				return
			}
			var in ImportRequest
			json.NewDecoder(r.Body).Decode(&in)
			if in.CertificatePEM != "CERT" || in.PrivateKeyPEM != "KEY" || in.ApplicationID != "app-1" || in.FriendlyName != "a.example.lan" {
				t.Errorf("unexpected body: %+v", in)
			}
			fmt.Fprint(w, `{"certificateId":"id-1","certificate":"CERT","serialNumber":"0a"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewWithClient(srv.URL, "cid", "sec", srv.Client())
	for i := 0; i < 2; i++ {
		res, err := c.ImportCertificate(t.Context(), ImportRequest{
			CertificatePEM: "CERT", PrivateKeyPEM: "KEY", FriendlyName: "a.example.lan", ApplicationID: "app-1",
		})
		if err != nil || res.CertificateID != "id-1" {
			t.Fatalf("got %+v %v", res, err)
		}
	}
	if logins.Load() != 1 {
		t.Fatalf("logins = %d, the token must be reused", logins.Load())
	}
}

func TestImportRelogsOnceOn401(t *testing.T) {
	var logins, imports atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			n := logins.Add(1)
			fmt.Fprintf(w, `{"accessToken":"tok%d","expiresIn":7200}`, n)
			return
		}
		if imports.Add(1) == 1 { // first call: token refused
			http.Error(w, `{"message":"expired"}`, http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"certificateId":"id-2","serialNumber":"0b"}`)
	}))
	defer srv.Close()

	res, err := NewWithClient(srv.URL, "c", "s", srv.Client()).ImportCertificate(t.Context(), ImportRequest{CertificatePEM: "C"})
	if err != nil || res.CertificateID != "id-2" || logins.Load() != 2 {
		t.Fatalf("got %+v %v logins=%d", res, err, logins.Load())
	}
}

func TestImportSurfacesAPIMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			fmt.Fprint(w, `{"accessToken":"t","expiresIn":60}`)
			return
		}
		http.Error(w, `{"statusCode":403,"message":"You are not allowed to import on certificates"}`, http.StatusForbidden)
	}))
	defer srv.Close()

	_, err := NewWithClient(srv.URL, "c", "s", srv.Client()).ImportCertificate(t.Context(), ImportRequest{CertificatePEM: "C"})
	if err == nil || !strings.Contains(err.Error(), "not allowed to import") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected the API message, got %v", err)
	}
}
