package pki

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"testing"
)

func TestGenerateAllKeyTypes(t *testing.T) {
	for _, kt := range []KeyType{RSA2048, RSA3072, ECDSAP256} {
		t.Run(string(kt), func(t *testing.T) {
			keyPEM, csrPEM, err := Generate(Request{
				CommonName: "app.example.lan",
				DNSNames:   []string{"app.example.lan", "app"},
				IPs:        []net.IP{net.ParseIP("10.0.0.5")},
				KeyType:    kt,
			})
			if err != nil {
				t.Fatal(err)
			}
			kb, _ := pem.Decode(keyPEM)
			if kb == nil || kb.Type != "PRIVATE KEY" {
				t.Fatalf("invalid key PEM: %q", keyPEM)
			}
			if _, err := x509.ParsePKCS8PrivateKey(kb.Bytes); err != nil {
				t.Fatal(err)
			}
			cb, _ := pem.Decode(csrPEM)
			csr, err := x509.ParseCertificateRequest(cb.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			if err := csr.CheckSignature(); err != nil {
				t.Fatal(err)
			}
			if csr.Subject.CommonName != "app.example.lan" || len(csr.DNSNames) != 2 || len(csr.IPAddresses) != 1 {
				t.Fatalf("unexpected CSR: %+v", csr)
			}
		})
	}
}

func TestParseKeyType(t *testing.T) {
	if kt, err := ParseKeyType(""); err != nil || kt != RSA2048 {
		t.Fatalf("expected the rsa2048 default, got %q %v", kt, err)
	}
	if _, err := ParseKeyType("dsa"); err == nil {
		t.Fatal("expected an error")
	}
}
