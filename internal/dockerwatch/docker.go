// Package dockerwatch talks to the Docker API (Unix socket or TCP proxy) with the standard library only.
// Two calls are used, both read-only: GET /containers/json and GET /events.
package dockerwatch

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/forgelab-me/certweaver/internal/labels"
)

type Container struct {
	ID     string
	Name   string
	Labels map[string]string
}

type Client struct {
	base string
	http *http.Client // short requests
	hs   *http.Client // event stream, no global timeout
}

// New accepts unix:///path, tcp://host:port, http://host:port or https://host:port.
func New(host string) (*Client, error) {
	tr := &http.Transport{}
	var base string
	switch {
	case strings.HasPrefix(host, "unix://"):
		sock := strings.TrimPrefix(host, "unix://")
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}
		base = "http://docker"
	case strings.HasPrefix(host, "tcp://"):
		base = "http://" + strings.TrimPrefix(host, "tcp://")
	case strings.HasPrefix(host, "http://"), strings.HasPrefix(host, "https://"):
		base = host
	default:
		return nil, fmt.Errorf("unsupported DOCKER_HOST %q", host)
	}
	return &Client{
		base: strings.TrimRight(base, "/"),
		http: &http.Client{Transport: tr, Timeout: 20 * time.Second},
		hs:   &http.Client{Transport: tr},
	}, nil
}

// ListLabeled returns the running containers that may need a certificate: those with a
// certweaver.enable label or a Traefik router rule. Docker can only AND label filters, so the
// selection is done here.
func (c *Client) ListLabeled(ctx context.Context) ([]Container, error) {
	filters, _ := json.Marshal(map[string][]string{
		"status": {"running"},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.base+"/containers/json?"+url.Values{"filters": {string(filters)}}.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("docker: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker: GET /containers/json: HTTP %d", resp.StatusCode)
	}
	var raw []struct {
		ID     string
		Names  []string
		Labels map[string]string
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("docker: unreadable response: %w", err)
	}
	out := make([]Container, 0, len(raw))
	for _, r := range raw {
		name := r.ID
		if len(r.Names) > 0 {
			name = strings.TrimPrefix(r.Names[0], "/")
		}
		if !labels.Relevant(r.Labels) {
			continue
		}
		out = append(out, Container{ID: r.ID, Name: name, Labels: r.Labels})
	}
	return out, nil
}

// WatchEvents calls notify on every lifecycle event of a container that may need a certificate.
// It blocks until the stream fails or the context is cancelled (nil in that case).
func (c *Client) WatchEvents(ctx context.Context, notify func()) error {
	filters := `{"type":["container"],"event":["start","die","destroy","rename","update"]}`
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.base+"/events?"+url.Values{"filters": {filters}}.Encode(), nil)
	if err != nil {
		return err
	}
	resp, err := c.hs.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("docker: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("docker: GET /events: HTTP %d", resp.StatusCode)
	}
	dec := json.NewDecoder(resp.Body)
	for {
		var ev struct {
			Actor struct{ Attributes map[string]string }
		}
		if err := dec.Decode(&ev); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("docker: event stream interrupted: %w", err)
		}
		if labels.Relevant(ev.Actor.Attributes) {
			notify()
		}
	}
}
