package infisical

import (
	"encoding/json"
	"errors"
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

func searchServer(t *testing.T, status int, body string, got *map[string]any) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/universal-auth/login":
			fmt.Fprint(w, `{"accessToken":"tok","expiresIn":7200}`)
		case "/api/v1/cert-manager/certificates/search":
			if got != nil {
				json.NewDecoder(r.Body).Decode(got)
			}
			w.WriteHeader(status)
			fmt.Fprint(w, body)
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestFindCertificatesReturnsTheExactMatchesLatestFirst(t *testing.T) {
	var got map[string]any
	srv := searchServer(t, 200, `{"totalCount":3,"certificates":[
		{"id":"old","commonName":"api.example.lan","serialNumber":"01","notAfter":"2027-01-01T00:00:00Z","hasPrivateKey":true},
		{"id":"new","commonName":"API.example.lan","serialNumber":"02","altNames":"DNS:api.example.lan","notAfter":"2028-12-01T00:00:00Z","hasPrivateKey":true},
		{"id":"other","commonName":"api.example.lan.evil","serialNumber":"03","notAfter":"2030-01-01T00:00:00Z","hasPrivateKey":true}]}`, &got)
	defer srv.Close()
	c := NewWithClient(srv.URL, "cid", "sec", srv.Client())

	found, err := c.FindCertificates(t.Context(), "api.example.lan", "app-1")
	if err != nil || len(found) != 2 || found[0].ID != "new" || found[1].ID != "old" {
		t.Fatalf("both exact matches, the latest first, and not the look-alike: %+v %v", found, err)
	}
	if found[0].AltNames != "DNS:api.example.lan" || !found[0].HasPrivateKey {
		t.Fatalf("%+v", found[0])
	}
	if got["commonName"] != "api.example.lan" || fmt.Sprint(got["applicationIds"]) != "[app-1]" || fmt.Sprint(got["status"]) != "[active]" {
		t.Fatalf("unexpected search body: %v", got)
	}
}

func TestFindCertificatesWithoutApplicationOmitsTheFilter(t *testing.T) {
	var got map[string]any
	srv := searchServer(t, 200, `{"totalCount":0,"certificates":[]}`, &got)
	defer srv.Close()
	found, err := NewWithClient(srv.URL, "cid", "sec", srv.Client()).FindCertificates(t.Context(), "a.example.lan", "")
	if err != nil || len(found) != 0 {
		t.Fatalf("%+v %v", found, err)
	}
	if _, has := got["applicationIds"]; has {
		t.Fatal("applicationIds must be absent without an application")
	}
}

func TestFindCertificatesErrors(t *testing.T) {
	for _, status := range []int{403, 404} {
		srv := searchServer(t, status, `{"message":"no"}`, nil)
		_, err := NewWithClient(srv.URL, "cid", "sec", srv.Client()).FindCertificates(t.Context(), "a", "")
		srv.Close()
		if !errors.Is(err, ErrSearchUnavailable) {
			t.Fatalf("%d: %v", status, err)
		}
	}
	srv := searchServer(t, 500, `{"message":"boom"}`, nil)
	defer srv.Close()
	_, err := NewWithClient(srv.URL, "cid", "sec", srv.Client()).FindCertificates(t.Context(), "a", "")
	if err == nil || errors.Is(err, ErrSearchUnavailable) {
		t.Fatalf("a 500 is a real failure: %v", err)
	}
}

func deleteServer(t *testing.T, status int, gotPath, gotMethod *string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/auth/universal-auth/login" {
			fmt.Fprint(w, `{"accessToken":"tok","expiresIn":7200}`)
			return
		}
		*gotPath, *gotMethod = r.URL.Path, r.Method
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, `{"message":"no"}`, http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
		fmt.Fprint(w, `{"message":"x","status":"pending_approval","certificate":{}}`)
	}))
}

func TestDeleteCertificate(t *testing.T) {
	for _, tc := range []struct {
		status      int
		wantPending bool
		wantErr     bool
	}{{200, false, false}, {202, true, false}, {404, false, false}, {403, false, true}, {500, false, true}} {
		var path, method string
		srv := deleteServer(t, tc.status, &path, &method)
		pending, err := NewWithClient(srv.URL, "cid", "sec", srv.Client()).DeleteCertificate(t.Context(), "id-1")
		srv.Close()
		if pending != tc.wantPending || (err != nil) != tc.wantErr {
			t.Errorf("%d: pending=%v err=%v", tc.status, pending, err)
		}
		if method != http.MethodDelete || path != "/api/v1/cert-manager/certificates/id-1" {
			t.Errorf("%d: %s %s", tc.status, method, path)
		}
	}
}
