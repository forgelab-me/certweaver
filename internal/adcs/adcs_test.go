package adcs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/forgelab-me/certweaver/internal/pki"
)

type testCA struct {
	rootKey, interKey *ecdsa.PrivateKey
	root, inter       *x509.Certificate
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	ca := &testCA{}
	var err error
	ca.rootKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Lab Root CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &ca.rootKey.PublicKey, ca.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	ca.root, _ = x509.ParseCertificate(der)

	ca.interKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Lab Issuing CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(5 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err = x509.CreateCertificate(rand.Reader, interTmpl, ca.root, &ca.interKey.PublicKey, ca.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	ca.inter, _ = x509.ParseCertificate(der)
	return ca
}

func (ca *testCA) sign(t *testing.T, csr *x509.CertificateRequest) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: csr.Subject, DNSNames: csr.DNSNames,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.inter, csr.PublicKey, ca.interKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

// buildP7B builds a minimal PKCS#7 SignedData (certificates only), like certnew.p7b.
func buildP7B(t *testing.T, ders ...[]byte) []byte {
	t.Helper()
	m := func(v any) []byte {
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var certs []byte
	for _, d := range ders {
		certs = append(certs, d...)
	}
	body := m(1)
	body = append(body, m(asn1.RawValue{Class: asn1.ClassUniversal, Tag: 17, IsCompound: true})...)
	body = append(body, m(asn1.RawValue{Class: asn1.ClassUniversal, Tag: 16, IsCompound: true,
		Bytes: m(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1})})...)
	body = append(body, m(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: certs})...)
	body = append(body, m(asn1.RawValue{Class: asn1.ClassUniversal, Tag: 17, IsCompound: true})...)

	sd := m(asn1.RawValue{Class: asn1.ClassUniversal, Tag: 16, IsCompound: true, Bytes: body})
	explicit := m(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sd})
	outer := append(m(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}), explicit...)
	return m(asn1.RawValue{Class: asn1.ClassUniversal, Tag: 16, IsCompound: true, Bytes: outer})
}

func pemOf(typ string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

func newFakeCertsrv(t *testing.T, ca *testCA, behavior string) *httptest.Server {
	t.Helper()
	var signed *x509.Certificate
	mux := http.NewServeMux()
	mux.HandleFunc("/certsrv/certfnsh.asp", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if got := r.PostForm.Get("CertAttrib"); got != "CertificateTemplate:LabWebServer" {
			t.Errorf("CertAttrib = %q", got)
		}
		switch behavior {
		case "pending":
			fmt.Fprint(w, "<html><body>Certificate Pending - Your certificate request has been received.</body></html>")
			return
		case "denied":
			fmt.Fprint(w, "<html><body><b>Certificate Request Denied</b><p>The request is not allowed by the template.</p></body></html>")
			return
		}
		b, _ := pem.Decode([]byte(r.PostForm.Get("CertRequest")))
		csr, err := x509.ParseCertificateRequest(b.Bytes)
		if err != nil {
			t.Error(err)
		}
		signed = ca.sign(t, csr)
		fmt.Fprint(w, `<html><a href="certnew.cer?ReqID=7&amp;Enc=b64">Download certificate</a></html>`)
	})
	mux.HandleFunc("/certsrv/certnew.cer", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ReqID") != "7" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, pemOf("CERTIFICATE", signed.Raw))
	})
	mux.HandleFunc("/certsrv/certnew.p7b", func(w http.ResponseWriter, r *http.Request) {
		if behavior == "nochain" {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		// Like a real CA: PKCS#7 under a CERTIFICATE header, root before intermediate (deliberately unordered).
		fmt.Fprint(w, pemOf("CERTIFICATE", buildP7B(t, signed.Raw, ca.root.Raw, ca.inter.Raw)))
	})
	return httptest.NewServer(mux)
}

func TestEnrollSuccessWithChain(t *testing.T) {
	ca := newTestCA(t)
	srv := newFakeCertsrv(t, ca, "ok")
	defer srv.Close()

	_, csrPEM, err := pki.Generate(pki.Request{CommonName: "app.lab.local", DNSNames: []string{"app.lab.local"}, KeyType: pki.ECDSAP256})
	if err != nil {
		t.Fatal(err)
	}
	res, err := NewWithClient(srv.URL+"/certsrv", srv.Client()).Enroll(t.Context(), csrPEM, "LabWebServer")
	if err != nil {
		t.Fatal(err)
	}
	if res.ReqID != "7" || res.NotAfter.Before(time.Now().Add(80*24*time.Hour)) {
		t.Fatalf("unexpected result: %+v", res)
	}
	chain, err := extractCerts([]byte(res.ChainPEM))
	if err != nil || len(chain) != 2 {
		t.Fatalf("chain: %v %v", len(chain), err)
	}
	if chain[0].Subject.CommonName != "Lab Issuing CA" || chain[1].Subject.CommonName != "Lab Root CA" {
		t.Fatalf("unexpected chain order: %s, %s", chain[0].Subject.CommonName, chain[1].Subject.CommonName)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("warnings: %v", res.Warnings)
	}
}

func TestEnrollChainFailureIsNotFatal(t *testing.T) {
	ca := newTestCA(t)
	srv := newFakeCertsrv(t, ca, "nochain")
	defer srv.Close()
	_, csrPEM, _ := pki.Generate(pki.Request{CommonName: "a.lab.local", DNSNames: []string{"a.lab.local"}, KeyType: pki.ECDSAP256})
	res, err := NewWithClient(srv.URL+"/certsrv", srv.Client()).Enroll(t.Context(), csrPEM, "LabWebServer")
	if err != nil {
		t.Fatal(err)
	}
	if res.ChainPEM != "" || len(res.Warnings) != 1 {
		t.Fatalf("expected no chain and 1 warning, got %+v", res)
	}
}

func TestEnrollPendingAndDenied(t *testing.T) {
	ca := newTestCA(t)
	_, csrPEM, _ := pki.Generate(pki.Request{CommonName: "a.lab.local", DNSNames: []string{"a.lab.local"}, KeyType: pki.ECDSAP256})

	srv := newFakeCertsrv(t, ca, "pending")
	_, err := NewWithClient(srv.URL+"/certsrv", srv.Client()).Enroll(t.Context(), csrPEM, "LabWebServer")
	srv.Close()
	if !errors.Is(err, ErrPending) {
		t.Fatalf("expected ErrPending, got %v", err)
	}

	srv = newFakeCertsrv(t, ca, "denied")
	defer srv.Close()
	_, err = NewWithClient(srv.URL+"/certsrv", srv.Client()).Enroll(t.Context(), csrPEM, "LabWebServer")
	if err == nil || !strings.Contains(err.Error(), "Certificate Request Denied") {
		t.Fatalf("expected the denial message, got %v", err)
	}
}

func TestEnrollRejectsCertForOtherKey(t *testing.T) {
	ca := newTestCA(t)
	srv := newFakeCertsrv(t, ca, "ok")
	defer srv.Close()
	c := NewWithClient(srv.URL+"/certsrv", srv.Client())

	// The fake server signs whatever CSR it receives, so the guard is checked through publicKeysEqual directly.
	_, csrA, _ := pki.Generate(pki.Request{CommonName: "a.lab.local", DNSNames: []string{"a.lab.local"}, KeyType: pki.ECDSAP256})
	_, csrB, _ := pki.Generate(pki.Request{CommonName: "a.lab.local", DNSNames: []string{"a.lab.local"}, KeyType: pki.ECDSAP256})
	resA, err := c.Enroll(t.Context(), csrA, "LabWebServer")
	if err != nil {
		t.Fatal(err)
	}
	leafA, _ := extractCerts([]byte(resA.CertPEM))
	bBlock, _ := pem.Decode(csrB)
	reqB, _ := x509.ParseCertificateRequest(bBlock.Bytes)
	if publicKeysEqual(leafA[0], reqB) {
		t.Fatal("two distinct keys must not match")
	}
}

func TestEnrollRequiresTemplate(t *testing.T) {
	_, csrPEM, _ := pki.Generate(pki.Request{CommonName: "a.lab.local", KeyType: pki.ECDSAP256})
	if _, err := NewWithClient("http://x", http.DefaultClient).Enroll(t.Context(), csrPEM, ""); err == nil {
		t.Fatal("expected an error without a template")
	}
}

func TestRefusalExtractsTheDispositionMessage(t *testing.T) {
	page := `<html><body><b>Certificate Request Denied</b><p>Your certificate request was denied.</p>
		<p>Your Request Id is 15.</p><p>The disposition message is "Denied by Policy Module  0x80094800,
		The request was for a certificate template that is not supported by the Certificate Services policy module."
		</p><p>Contact the administrator of the CA for more information.</p></body></html>`
	got := refusal(page)
	for _, want := range []string{"request 15 denied", "Denied by Policy Module", "not supported by the Certificate Services",
		"does not offer this template", "template name, not its display name"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	if strings.Contains(got, "Contact the administrator") {
		t.Errorf("the trailing boilerplate must be dropped: %q", got)
	}
	if got := refusal(`<p>Your Request Id is 7. The disposition message is "Denied by Policy Module 0x80094811, no".</p>`); !strings.Contains(got, "Enroll permission") {
		t.Errorf("permission hint missing: %q", got)
	}
	if got := refusal("<p>Something else entirely</p>"); got != "Something else entirely" {
		t.Errorf("fallback: %q", got)
	}
}
