package reconcile

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/forgelab-me/certweaver/internal/adcs"
)

const longWait = 5 * time.Second

func apiFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.r.Lister = nil
	f.r.Domains = []string{"example.lan"}
	f.r.Now = nil // the API compares with the real clock when it keeps results
	f.e.notAfter = time.Now().Add(90 * 24 * time.Hour)
	return f
}

func TestEnsureIssuesThenReuses(t *testing.T) {
	f := apiFixture(t)
	out := f.r.EnsureCertificate(t.Context(), "Login.Example.LAN", "", longWait)
	if out.State != StateReady || out.NotAfter.IsZero() {
		t.Fatalf("first call: %+v", out)
	}
	if f.e.calls != 1 || len(f.imp.reqs) != 1 {
		t.Fatalf("enroll=%d import=%d, expected 1/1", f.e.calls, len(f.imp.reqs))
	}
	if r := f.imp.reqs[0]; r.FriendlyName != "login.example.lan" || r.ApplicationID != "app-default" || r.PrivateKeyPEM == "" {
		t.Fatalf("unexpected import: %+v", r)
	}
	if f.e.lastCN != "login.example.lan" || len(f.e.lastDNS) != 1 || f.e.lastDNS[0] != "login.example.lan" {
		t.Fatalf("CSR = CN %q SAN %v", f.e.lastCN, f.e.lastDNS)
	}
	for i := 0; i < 3; i++ {
		if out := f.r.EnsureCertificate(t.Context(), "login.example.lan", "", longWait); out.State != StateReady {
			t.Fatalf("call %d: %+v", i, out)
		}
	}
	if f.e.calls != 1 {
		t.Fatalf("the AD CS was contacted %d times, expected once", f.e.calls)
	}
}

func TestEnsureAdoptsAnExistingCertificate(t *testing.T) {
	f := apiFixture(t)
	if out := f.r.EnsureCertificate(t.Context(), "login.example.lan", "", longWait); out.State != StateReady {
		t.Fatal(out)
	}
	f.restart() // a new process: only Cert Manager remembers
	f.r.Domains = []string{"example.lan"}
	f.r.Now = nil
	if out := f.r.EnsureCertificate(t.Context(), "login.example.lan", "", longWait); out.State != StateReady {
		t.Fatalf("%+v", out)
	}
	if f.e.calls != 1 {
		t.Fatalf("a certificate already in Cert Manager must not be issued again: %d enrollments", f.e.calls)
	}
}

func TestEnsureRefusesBeforeDoingAnything(t *testing.T) {
	f := apiFixture(t)
	f.r.AllowedApplications = []string{"app-default"}
	for name, c := range map[string]struct{ cn, app, want string }{
		"other domain":       {"login.example.com", "", "outside the domains"},
		"suffix trick":       {"login.badexample.lan", "", "outside the domains"},
		"empty":              {"  ", "", "required"},
		"ip address":         {"10.0.0.1", "", "IP addresses are not supported"},
		"invalid":            {"bad name.example.lan", "", "invalid name"},
		"foreign applicaton": {"login.example.lan", "other-app", "not one this certweaver may import into"},
	} {
		out := f.r.EnsureCertificate(t.Context(), c.cn, c.app, longWait)
		if out.State != StateRefused || !strings.Contains(out.Reason, c.want) {
			t.Errorf("%s: %+v, expected a refusal containing %q", name, out, c.want)
		}
	}
	if f.e.calls != 0 || f.imp.searches != 0 {
		t.Fatalf("a refused request reached the AD CS (%d) or Cert Manager (%d)", f.e.calls, f.imp.searches)
	}
}

func TestEnsureRefusesWithoutDomains(t *testing.T) {
	f := apiFixture(t)
	f.r.Domains = nil
	if out := f.r.EnsureCertificate(t.Context(), "login.example.lan", "", longWait); out.State != StateRefused {
		t.Fatalf("an empty DOMAINS must refuse everything: %+v", out)
	}
}

func TestEnsureWildcardWithinDomain(t *testing.T) {
	f := apiFixture(t)
	if out := f.r.EnsureCertificate(t.Context(), "*.example.lan", "", longWait); out.State != StateReady {
		t.Fatalf("%+v", out)
	}
}

func TestEnsureRequiresApplicationAndTemplate(t *testing.T) {
	f := apiFixture(t)
	f.r.DefaultApplication = ""
	if out := f.r.EnsureCertificate(t.Context(), "login.example.lan", "", longWait); out.State != StateRefused ||
		!strings.Contains(out.Reason, "application_id") {
		t.Fatalf("%+v", out)
	}
	if out := f.r.EnsureCertificate(t.Context(), "login.example.lan", "app-x", longWait); out.State != StateReady {
		t.Fatalf("an application given in the request must be enough: %+v", out)
	}
	f.r.DefaultTemplate = ""
	if out := f.r.EnsureCertificate(t.Context(), "other.example.lan", "app-x", longWait); out.State != StateRefused ||
		!strings.Contains(out.Reason, "template") {
		t.Fatalf("%+v", out)
	}
}

func TestEnsureFailureIsReportedAndNotHammered(t *testing.T) {
	f := apiFixture(t)
	f.e.err = errors.New("ADCS: denied by policy")
	out := f.r.EnsureCertificate(t.Context(), "login.example.lan", "", longWait)
	if out.State != StateFailed || !strings.Contains(out.Reason, "denied by policy") {
		t.Fatalf("%+v", out)
	}
	if f.e.calls != 1 {
		t.Fatalf("calls = %d", f.e.calls)
	}
	for i := 0; i < 3; i++ {
		out = f.r.EnsureCertificate(t.Context(), "login.example.lan", "", longWait)
		if out.State != StateFailed || !strings.Contains(out.Reason, "denied by policy") {
			t.Fatalf("call %d: %+v", i, out)
		}
	}
	if f.e.calls != 1 {
		t.Fatalf("the AD CS was asked again %d times during the retry delay", f.e.calls-1)
	}
}

// slowEnroller blocks until released, to see a call answer "pending" while the issuance goes on.
type slowEnroller struct {
	*fakeEnroller
	release chan struct{}
	started chan struct{}
	once    sync.Once
}

func (s *slowEnroller) Enroll(ctx context.Context, csr []byte, tpl string) (*adcs.Result, error) {
	s.once.Do(func() { close(s.started) })
	<-s.release
	return s.fakeEnroller.Enroll(ctx, csr, tpl)
}

func TestEnsurePendingThenReady(t *testing.T) {
	f := apiFixture(t)
	slow := &slowEnroller{fakeEnroller: f.e, release: make(chan struct{}), started: make(chan struct{})}
	f.r.Enroller = slow

	out := f.r.EnsureCertificate(t.Context(), "login.example.lan", "", 50*time.Millisecond)
	if out.State != StatePending {
		t.Fatalf("a slow issuance must answer pending: %+v", out)
	}
	<-slow.started
	// a second caller for the same name joins the issuance in progress
	if out := f.r.EnsureCertificate(t.Context(), "login.example.lan", "", 50*time.Millisecond); out.State != StatePending {
		t.Fatalf("%+v", out)
	}
	close(slow.release)
	deadline := time.Now().Add(5 * time.Second)
	for {
		out = f.r.EnsureCertificate(t.Context(), "login.example.lan", "", 200*time.Millisecond)
		if out.State == StateReady {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("never ready: %+v", out)
		}
	}
	if f.e.calls != 1 {
		t.Fatalf("enrollments = %d, expected one shared issuance", f.e.calls)
	}
}

func TestEnsureConcurrentCallsShareOneIssuance(t *testing.T) {
	f := apiFixture(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if out := f.r.EnsureCertificate(t.Context(), "login.example.lan", "", longWait); out.State != StateReady {
				t.Errorf("%+v", out)
			}
		}()
	}
	wg.Wait()
	if f.e.calls != 1 {
		t.Fatalf("enrollments = %d, expected 1", f.e.calls)
	}
}

func TestEnsureCancelledCallerDoesNotStopTheIssuance(t *testing.T) {
	f := apiFixture(t)
	slow := &slowEnroller{fakeEnroller: f.e, release: make(chan struct{}), started: make(chan struct{})}
	f.r.Enroller = slow
	ctx, cancel := context.WithCancel(t.Context())
	go func() { <-slow.started; cancel() }()
	if out := f.r.EnsureCertificate(ctx, "login.example.lan", "", longWait); out.State != StatePending {
		t.Fatalf("%+v", out)
	}
	close(slow.release)
	deadline := time.Now().Add(5 * time.Second)
	for {
		out := f.r.EnsureCertificate(t.Context(), "login.example.lan", "", 200*time.Millisecond)
		if out.State == StateReady {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the issuance did not go on after the caller left: %+v", out)
		}
	}
	if f.e.calls != 1 {
		t.Fatalf("enrollments = %d, expected the one that was running", f.e.calls)
	}
}
