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
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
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
		return &apiError{Status: resp.StatusCode, Message: msg}
	}
	return json.Unmarshal(data, out)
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
