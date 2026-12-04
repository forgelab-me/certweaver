// Package adcs submits a CSR to the Web Enrollment (/certsrv) of a Microsoft CA and
// retrieves the signed certificate and its chain.
package adcs

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/forgelab-me/ntlmcbt"
)

var (
	// ErrPending means the CA put the request on hold (the template requires manager approval).
	ErrPending = errors.New("request pending approval on the CA (the template must issue immediately)")

	reqIDRe = regexp.MustCompile(`(?i)ReqID=(\d+)`)
	tagRe   = regexp.MustCompile(`(?s)<[^>]*>`)
	spaceRe = regexp.MustCompile(`\s+`)
	// "Your Request Id is 15. The disposition message is "Denied by Policy Module 0x80094800, ...""
	dispositionRe = regexp.MustCompile(`(?i)Request Id is (\d+).*?disposition message is "(.*?)"\s*(?:\.|Contact|$)`)
	hexCodeRe     = regexp.MustCompile(`0x8[0-9a-fA-F]{7}`)
)

type Result struct {
	CertPEM  string
	ChainPEM string // intermediates + root, in order; empty if the chain could not be read
	NotAfter time.Time
	Serial   string
	ReqID    string
	Warnings []string
}

type Client struct {
	base       string
	http       *http.Client
	user, pass string
	basic      bool
}

// Authentication modes for /certsrv.
const (
	AuthNTLM  = "ntlm"  // NTLMv2 with channel binding (compatible with Extended Protection)
	AuthBasic = "basic" // Basic, HTTPS only: must be enabled on the CertSrv application in IIS
)

// New creates a client for /certsrv. rootCAs may be nil (system store); otherwise it must
// contain your CA certificate. mode is AuthNTLM (default) or AuthBasic. trace (optional)
// receives the details of the authentication exchange, without any secret.
func New(baseURL, user, pass, mode string, rootCAs *x509.CertPool, trace io.Writer) *Client {
	base := &http.Transport{
		Proxy:           http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{RootCAs: rootCAs, MinVersion: tls.VersionTLS12},
	}
	var rt http.RoundTripper = base
	if mode == AuthBasic || user == "" {
		if trace != nil {
			rt = traceTransport{rt: rt, w: trace}
		}
	} else {
		// NTLMv2 with channel binding (github.com/forgelab-me/ntlmcbt). The credentials live in the
		// transport and never travel as a Basic header; NTLM is only ever spoken to the CA host.
		t := &ntlmcbt.Transport{Base: base, Username: user, Password: pass, Debug: trace}
		if u, err := url.Parse(baseURL); err == nil && u.Host != "" {
			t.AllowedHosts = []string{u.Host}
		}
		rt = t
	}
	return &Client{
		base: strings.TrimRight(baseURL, "/"),
		http: &http.Client{Transport: rt, Timeout: 60 * time.Second},
		user: user, pass: pass,
		basic: mode == AuthBasic,
	}
}

// NewWithClient is meant for tests: the HTTP client is supplied, with no authentication.
func NewWithClient(baseURL string, hc *http.Client) *Client {
	return &Client{base: strings.TrimRight(baseURL, "/"), http: hc}
}

// Enroll submits the CSR with the given template.
func (c *Client) Enroll(ctx context.Context, csrPEM []byte, template string) (*Result, error) {
	if template == "" {
		return nil, errors.New("no ADCS template (certweaver.template label or ADCS_TEMPLATE)")
	}
	csrBlock, _ := pem.Decode(csrPEM)
	if csrBlock == nil {
		return nil, errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid CSR: %w", err)
	}

	form := url.Values{
		"Mode":             {"newreq"},
		"CertRequest":      {string(csrPEM)},
		"CertAttrib":       {"CertificateTemplate:" + template},
		"TargetStoreFlags": {"0"},
		"SaveCert":         {"yes"},
		"ThumbPrint":       {""},
	}
	body, err := c.do(ctx, http.MethodPost, "/certfnsh.asp", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("submitting the CSR: %w", err)
	}
	page := string(body)

	m := reqIDRe.FindStringSubmatch(page)
	if m == nil {
		if strings.Contains(strings.ToLower(page), "certificate pending") {
			return nil, ErrPending
		}
		return nil, fmt.Errorf("the CA refused the request: %s", refusal(page))
	}
	reqID := m[1]

	certData, err := c.do(ctx, http.MethodGet, "/certnew.cer?ReqID="+reqID+"&Enc=b64", nil)
	if err != nil {
		return nil, fmt.Errorf("fetching the certificate (ReqID %s): %w", reqID, err)
	}
	certs, err := extractCerts(certData)
	if err != nil || len(certs) == 0 {
		return nil, fmt.Errorf("unreadable certificate (ReqID %s): %v", reqID, err)
	}
	leaf := certs[0]

	// Safety net: the certificate must match our CSR (and therefore our private key).
	if !publicKeysEqual(leaf, csr) {
		return nil, fmt.Errorf("the certificate received (ReqID %s) does not match the CSR key", reqID)
	}

	res := &Result{
		CertPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})),
		NotAfter: leaf.NotAfter,
		Serial:   hex.EncodeToString(leaf.SerialNumber.Bytes()),
		ReqID:    reqID,
	}

	// The chain is a bonus: failing to get it does not prevent the issuance.
	p7b, err := c.do(ctx, http.MethodGet, "/certnew.p7b?ReqID="+reqID+"&Enc=b64", nil)
	if err != nil {
		res.Warnings = append(res.Warnings, "chain not retrieved: "+err.Error())
		return res, nil
	}
	pool, err := extractCerts(p7b)
	if err != nil {
		res.Warnings = append(res.Warnings, "chain unreadable: "+err.Error())
		return res, nil
	}
	var chain bytes.Buffer
	for _, ca := range orderChain(leaf, pool) {
		chain.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	}
	res.ChainPEM = chain.String()
	return res, nil
}

func (c *Client) do(ctx context.Context, method, path string, body io.Reader) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	if c.user != "" && c.basic {
		if req.URL.Scheme != "https" {
			return nil, errors.New("Basic authentication requires HTTPS: ADCS_URL must start with https://")
		}
		req.SetBasicAuth(c.user, c.pass)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Referer", c.base+"/certrqxt.asp")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusUnauthorized {
			return nil, errors.New("HTTP 401: refused by /certsrv (wrong account or password, NTLM disabled, " +
				"or IIS requires Extended Protection: run with -v to see the exchange, see docs/troubleshooting.md)")
		}
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return data, nil
}

// refusal explains a page answering a refused request: the disposition message the CA gives, when the
// page has one, with a hint for the usual causes. Otherwise the start of the page.
func refusal(page string) string {
	text := plainText(page)
	m := dispositionRe.FindStringSubmatch(text)
	if m == nil {
		return snippet(page)
	}
	msg := fmt.Sprintf("request %s denied: %s", m[1], strings.TrimSpace(m[2]))
	switch strings.ToLower(hexCodeRe.FindString(m[2])) {
	case "0x80094800":
		msg += " (the CA does not offer this template: publish it on the CA in certsrv.msc > Certificate " +
			"Templates, and use its template name, not its display name; `-check` lists what the account can request)"
	case "0x80094811":
		msg += " (the account has no Enroll permission on this template)"
	}
	return msg
}

func plainText(page string) string {
	s := html.UnescapeString(tagRe.ReplaceAllString(page, " "))
	return strings.TrimSpace(spaceRe.ReplaceAllString(s, " "))
}

func snippet(page string) string {
	s := html.UnescapeString(tagRe.ReplaceAllString(page, " "))
	s = strings.TrimSpace(spaceRe.ReplaceAllString(s, " "))
	if len(s) > 600 {
		s = s[:600] + "…"
	}
	return s
}

func publicKeysEqual(cert *x509.Certificate, csr *x509.CertificateRequest) bool {
	// crypto.PublicKey is a defined type (not an alias of any): the signature must match exactly.
	type equaler interface{ Equal(x crypto.PublicKey) bool }
	pub, ok := cert.PublicKey.(equaler)
	return ok && pub.Equal(csr.PublicKey)
}

// extractCerts reads certificates from PEM, whose blocks may carry PKCS#7
// (certnew.p7b?Enc=b64 returns a PKCS#7 under a CERTIFICATE header), or from raw DER.
func extractCerts(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := data
	found := false
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		found = true
		cs, err := parseDER(b.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, cs...)
	}
	if !found {
		return parseDER(bytes.TrimSpace(data))
	}
	return out, nil
}

func parseDER(der []byte) ([]*x509.Certificate, error) {
	if c, err := x509.ParseCertificate(der); err == nil {
		return []*x509.Certificate{c}, nil
	}
	return parsePKCS7Certs(der)
}

// parsePKCS7Certs extracts the certificates of a PKCS#7 SignedData (without verifying any signature).
func parsePKCS7Certs(der []byte) ([]*x509.Certificate, error) {
	var ci asn1.RawValue
	if _, err := asn1.Unmarshal(der, &ci); err != nil {
		return nil, fmt.Errorf("PKCS#7: %w", err)
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(ci.Bytes, &oid)
	if err != nil {
		return nil, fmt.Errorf("PKCS#7: %w", err)
	}
	var explicit asn1.RawValue
	if _, err := asn1.Unmarshal(rest, &explicit); err != nil {
		return nil, fmt.Errorf("PKCS#7: %w", err)
	}
	var sd asn1.RawValue
	if _, err := asn1.Unmarshal(explicit.Bytes, &sd); err != nil {
		return nil, fmt.Errorf("PKCS#7: %w", err)
	}

	var out []*x509.Certificate
	fields := sd.Bytes
	for len(fields) > 0 {
		var f asn1.RawValue
		fields, err = asn1.Unmarshal(fields, &f)
		if err != nil {
			return nil, fmt.Errorf("PKCS#7: %w", err)
		}
		if f.Class != asn1.ClassContextSpecific || f.Tag != 0 {
			continue
		}
		set := f.Bytes
		for len(set) > 0 {
			var c asn1.RawValue
			set, err = asn1.Unmarshal(set, &c)
			if err != nil {
				return nil, fmt.Errorf("PKCS#7: %w", err)
			}
			if cert, err := x509.ParseCertificate(c.FullBytes); err == nil {
				out = append(out, cert)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("PKCS#7 without any certificate")
	}
	return out, nil
}

// orderChain returns the certificates of pool (leaf excluded) ordered issuer → root.
func orderChain(leaf *x509.Certificate, pool []*x509.Certificate) []*x509.Certificate {
	var out []*x509.Certificate
	used := map[int]bool{}
	cur := leaf
	for {
		next := -1
		for i, c := range pool {
			if used[i] || bytes.Equal(c.Raw, leaf.Raw) || bytes.Equal(c.Raw, cur.Raw) {
				continue
			}
			if bytes.Equal(c.RawSubject, cur.RawIssuer) {
				next = i
				break
			}
		}
		if next < 0 {
			return out
		}
		used[next] = true
		out = append(out, pool[next])
		cur = pool[next]
		if bytes.Equal(cur.RawSubject, cur.RawIssuer) { // self-signed root
			return out
		}
	}
}
