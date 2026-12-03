package state

import (
	"path/filepath"
	"testing"
	"time"
)

func TestPersistAndReload(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "state.json")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Get("a"); ok {
		t.Fatal("expected an empty state")
	}
	want := Entry{SpecHash: "h", CertificateID: "id", Serial: "01", NotAfter: time.Now().Add(time.Hour).UTC().Truncate(time.Second)}
	if err := s.Put("a", want); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s2.Get("a")
	if !ok || got.CertificateID != "id" || !got.NotAfter.Equal(want.NotAfter) {
		t.Fatalf("reloaded: %+v %v", got, ok)
	}
}
