package dockerwatch

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestListLabeled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/containers/json" {
			http.NotFound(w, r)
			return
		}
		if f := r.URL.Query().Get("filters"); !strings.Contains(f, "running") {
			t.Errorf("missing status filter: %s", f)
		}
		fmt.Fprint(w, `[
		 {"Id":"abc","Names":["/web"],"Labels":{"certweaver.enable":"true","certweaver.cn":"web.example.lan"}},
		 {"Id":"def","Names":["/app"],"Labels":{"traefik.http.routers.app.rule":"Host(`+"`app.lab.local`"+`)"}},
		 {"Id":"ghi","Names":["/db"],"Labels":{"traefik.enable":"true"}},
		 {"Id":"jkl","Names":["/other"],"Labels":{}}]`)
	}))
	defer srv.Close()

	c, err := New("tcp://" + strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.ListLabeled(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Only the containers that may need a certificate are returned.
	if len(got) != 2 || got[0].Name != "web" || got[0].Labels["certweaver.cn"] != "web.example.lan" || got[1].Name != "app" {
		t.Fatalf("got %+v", got)
	}
}

func TestWatchEventsNotifiesOnlyCertweaverContainers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, `{"Type":"container","Action":"start","Actor":{"ID":"1","Attributes":{"name":"other"}}}`)
		fmt.Fprintln(w, `{"Type":"container","Action":"start","Actor":{"ID":"2","Attributes":{"certweaver.enable":"true"}}}`)
		fmt.Fprintln(w, `{"Type":"container","Action":"start","Actor":{"ID":"3","Attributes":{"traefik.http.routers.a.rule":"Host(`+"`a.lab.local`"+`)"}}}`)
	}))
	defer srv.Close()

	c, _ := New(srv.URL)
	n := 0
	err := c.WatchEvents(context.Background(), func() { n++ })
	if err == nil {
		t.Fatal("expected an error when the stream ends (EOF)")
	}
	if n != 2 {
		t.Fatalf("notifications = %d, expected 2 (certweaver.enable and a Traefik rule)", n)
	}
}

func TestWatchEventsStopsOnCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()

	c, _ := New(srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.WatchEvents(ctx, func() {}) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil on cancellation, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("WatchEvents does not stop")
	}
}

func TestNewRejectsUnknownScheme(t *testing.T) {
	if _, err := New("ssh://x"); err == nil {
		t.Fatal("expected an error")
	}
}
