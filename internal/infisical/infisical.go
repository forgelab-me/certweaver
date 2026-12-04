// Package infisical imports certificates into Cert Manager (Universal Auth + REST API).
package infisical

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

type ImportRequest struct {
	CertificatePEM string `json:"certificatePem"`
	PrivateKeyPEM  string `json:"privateKeyPem,omitempty"`
	ChainPEM       string `json:"chainPem,omitempty"`
	FriendlyName   string `json:"friendlyName,omitempty"`
	ApplicationID  string `json:"applicationId,omitempty"`
}

type ImportResult struct {
	CertificateID string `json:"certificateId"`
	SerialNumber  string `json:"serialNumber"`
}

type Client struct {
	baseURL, clientID, clientSecret string
	http                            *http.Client

	mu     sync.Mutex
	token  string
	expiry time.Time
}

func New(baseURL, clientID, clientSecret string) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"), clientID: clientID, clientSecret: clientSecret,
		http: &http.Client{Timeout: 30 * time.Second},
	}
}

// NewWithClient is meant for tests.
func NewWithClient(baseURL, clientID, clientSecret string, hc *http.Client) *Client {
	c := New(baseURL, clientID, clientSecret)
	c.http = hc
	return c
}

type apiError struct {
	Status  int
	Message string
}

func (e *apiError) Error() string { return fmt.Sprintf("Infisical HTTP %d: %s", e.Status, e.Message) }

func (c *Client) post(ctx context.Context, path string, token string, in, out any) error {
	_, err := c.request(ctx, http.MethodPost, path, token, in, out)
	return err
}

// request sends a JSON request (no body when in is nil) and returns the HTTP status.
func (c *Client) request(ctx context.Context, method, path string, token string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return 0, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Message string `json:"message"`
		}
		msg := strings.TrimSpace(string(data))
		if json.Unmarshal(data, &e) == nil && e.Message != "" {
			msg = e.Message
		}
		return resp.StatusCode, &apiError{Status: resp.StatusCode, Message: msg}
	}
	if out == nil {
		return resp.StatusCode, nil
	}
	return resp.StatusCode, json.Unmarshal(data, out)
}

func (c *Client) login(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.expiry) {
		return c.token, nil
	}
	var out struct {
		AccessToken string `json:"accessToken"`
		ExpiresIn   int    `json:"expiresIn"`
	}
	err := c.post(ctx, "/api/v1/auth/universal-auth/login", "",
		map[string]string{"clientId": c.clientID, "clientSecret": c.clientSecret}, &out)
	if err != nil {
		return "", fmt.Errorf("Infisical login: %w", err)
	}
	if out.AccessToken == "" {
		return "", errors.New("Infisical login: no accessToken in the response")
	}
	c.token = out.AccessToken
	c.expiry = time.Now().Add(time.Duration(out.ExpiresIn)*time.Second - time.Minute)
	return c.token, nil
}

func (c *Client) invalidate() {
	c.mu.Lock()
	c.token = ""
	c.mu.Unlock()
}

// ImportCertificate imports a certificate (and its private key) into Cert Manager.
func (c *Client) ImportCertificate(ctx context.Context, r ImportRequest) (*ImportResult, error) {
	for attempt := 0; ; attempt++ {
		tok, err := c.login(ctx)
		if err != nil {
			return nil, err
		}
		var out ImportResult
		err = c.post(ctx, "/api/v1/cert-manager/certificates/import-certificate", tok, r, &out)
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized && attempt == 0 {
			c.invalidate() // expired or revoked token: log in again, once
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("importing the certificate: %w", err)
		}
		return &out, nil
	}
}

// ErrSearchUnavailable means the Infisical identity may not search certificates (403) or the instance
// has no such endpoint (404, 405, 501). Callers carry on without looking for existing certificates.
var ErrSearchUnavailable = errors.New("certificate search is not available")

// Existing is a certificate already present in Cert Manager.
type Existing struct {
	ID            string
	SerialNumber  string
	CommonName    string
	AltNames      string // as returned by Infisical, e.g. "DNS:a.example.lan, DNS:b.example.lan"
	NotAfter      time.Time
	HasPrivateKey bool
}

// FindCertificate returns the active certificate with this common name that expires last, or nil when
// there is none. applicationID restricts the search to one application when it is not empty.
func (c *Client) FindCertificate(ctx context.Context, commonName, applicationID string) (*Existing, error) {
	body := map[string]any{
		"commonName": commonName,
		"status":     []string{"active"},
		"limit":      100,
		"sortBy":     "notAfter",
		"sortOrder":  "desc",
	}
	if applicationID != "" {
		body["applicationIds"] = []string{applicationID}
	}
	for attempt := 0; ; attempt++ {
		tok, err := c.login(ctx)
		if err != nil {
			return nil, err
		}
		var out struct {
			Certificates []struct {
				ID            string    `json:"id"`
				SerialNumber  string    `json:"serialNumber"`
				CommonName    string    `json:"commonName"`
				AltNames      *string   `json:"altNames"`
				NotAfter      time.Time `json:"notAfter"`
				HasPrivateKey bool      `json:"hasPrivateKey"`
			} `json:"certificates"`
		}
		err = c.post(ctx, "/api/v1/cert-manager/certificates/search", tok, body, &out)
		var ae *apiError
		if errors.As(err, &ae) {
			switch ae.Status {
			case http.StatusUnauthorized:
				if attempt == 0 {
					c.invalidate()
					continue
				}
			case http.StatusForbidden, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
				return nil, fmt.Errorf("%w: %v", ErrSearchUnavailable, err)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("searching certificates: %w", err)
		}
		var found []Existing
		for _, x := range out.Certificates {
			if !strings.EqualFold(x.CommonName, commonName) {
				continue
			}
			e := Existing{ID: x.ID, SerialNumber: x.SerialNumber, CommonName: x.CommonName,
				NotAfter: x.NotAfter, HasPrivateKey: x.HasPrivateKey}
			if x.AltNames != nil {
				e.AltNames = *x.AltNames
			}
			found = append(found, e)
		}
		if len(found) == 0 {
			return nil, nil
		}
		sort.SliceStable(found, func(i, j int) bool { return found[i].NotAfter.After(found[j].NotAfter) })
		return &found[0], nil
	}
}

// DeleteCertificate deletes a certificate and its private key from Cert Manager (it stays in the inventory
// with a deleted status, and is not revoked). A certificate that is already gone counts as deleted.
// pending is true when an approval policy of the application holds the deletion until it is approved.
func (c *Client) DeleteCertificate(ctx context.Context, id string) (pending bool, err error) {
	for attempt := 0; ; attempt++ {
		tok, err := c.login(ctx)
		if err != nil {
			return false, err
		}
		status, err := c.request(ctx, http.MethodDelete, "/api/v1/cert-manager/certificates/"+url.PathEscape(id), tok, nil, nil)
		var ae *apiError
		if errors.As(err, &ae) {
			switch ae.Status {
			case http.StatusUnauthorized:
				if attempt == 0 {
					c.invalidate()
					continue
				}
			case http.StatusNotFound:
				return false, nil
			}
		}
		if err != nil {
			return false, fmt.Errorf("deleting certificate %s: %w", id, err)
		}
		return status == http.StatusAccepted, nil
	}
}
