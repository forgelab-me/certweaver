// Package pki generates private keys and CSRs. The private key never touches the
// disk: it is handed straight to Infisical.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"net"
	"strings"
)

type KeyType string

const (
	RSA2048   KeyType = "rsa2048"
	RSA3072   KeyType = "rsa3072"
	ECDSAP256 KeyType = "ecdsa-p256"
)

// ParseKeyType normalises a label value. Empty means RSA 2048, the most
// compatible choice for applications that want a PFX.
func ParseKeyType(s string) (KeyType, error) {
	switch KeyType(strings.ToLower(strings.TrimSpace(s))) {
	case "", RSA2048:
		return RSA2048, nil
	case RSA3072:
		return RSA3072, nil
	case ECDSAP256:
		return ECDSAP256, nil
	}
	return "", fmt.Errorf("unknown key type %q (rsa2048, rsa3072, ecdsa-p256)", s)
}

type Request struct {
	CommonName string
	DNSNames   []string
	IPs        []net.IP
	KeyType    KeyType
}

// Generate creates a key (PKCS#8 PEM) and a CSR (PEM) for the request.
func Generate(req Request) (keyPEM, csrPEM []byte, err error) {
	if req.CommonName == "" {
		return nil, nil, fmt.Errorf("empty common name")
	}
	var key crypto.Signer
	switch req.KeyType {
	case RSA3072:
		key, err = rsa.GenerateKey(rand.Reader, 3072)
	case ECDSAP256:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case RSA2048, "":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		return nil, nil, fmt.Errorf("unsupported key type %q", req.KeyType)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("generating key: %w", err)
	}

	tmpl := &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: req.CommonName},
		DNSNames:    req.DNSNames,
		IPAddresses: req.IPs,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, nil, fmt.Errorf("creating CSR: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("encoding key: %w", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	csrPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	return keyPEM, csrPEM, nil
}
