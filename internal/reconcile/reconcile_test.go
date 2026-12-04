package reconcile

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/forgelab-me/certweaver/internal/adcs"
	"github.com/forgelab-me/certweaver/internal/dockerwatch"
	"github.com/forgelab-me/certweaver/internal/infisical"
	"github.com/forgelab-me/certweaver/internal/labels"
)

type fakeLister struct{ containers []dockerwatch.Container }

func (f *fakeLister) ListLabeled(context.Context) ([]dockerwatch.Container, error) {
	return append([]dockerwatch.Container(nil), f.containers...), nil
}

type fakeEnroller struct {
	calls    int
	notAfter time.Time
	err      error
	lastTpl  string
	lastCN   string
	lastDNS  []string
}

func (f *fakeEnroller) Enroll(_ context.Context, csrPEM []byte, tpl string) (*adcs.Result, error) {
	f.calls++
	f.lastTpl = tpl
	if f.err != nil {
		return nil, f.err
	}
	block, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	f.lastCN, f.lastDNS = csr.Subject.CommonName, csr.DNSNames
	return &adcs.Result{CertPEM: "CERT", ChainPEM: "CHAIN", NotAfter: f.notAfter, Serial: "01"}, nil
}

// fakeCM is a Cert Manager in memory: what it holds is what Reconciler sees on its next pass, as with the
// real one, since certweaver keeps no state of its own.
type fakeCM struct {
	e        *fakeEnroller
	reqs     []infisical.ImportRequest
	certs    []infisical.Existing
	apps     map[string]string // certificate ID -> application
	err      error             // import failure
	findErr  error
	searches int
	deleted  []string
	delFail  map[string]bool
	pending  bool
}

func (f *fakeCM) ImportCertificate(_ context.Context, r infisical.ImportRequest) (*infisical.ImportResult, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.reqs = append(f.reqs, r)
	id := fmt.Sprintf("cert-%d", len(f.reqs))
	alt := make([]string, len(f.e.lastDNS))
	for i, n := range f.e.lastDNS {
		alt[i] = "DNS:" + n
	}
	f.certs = append(f.certs, infisical.Existing{
		ID: id, CommonName: r.FriendlyName, AltNames: strings.Join(alt, ", "),
		NotAfter: f.e.notAfter, HasPrivateKey: r.PrivateKeyPEM != "",
	})
	if f.apps == nil {
		f.apps = map[string]string{}
	}
	f.apps[id] = r.ApplicationID
	return &infisical.ImportResult{CertificateID: id}, nil
}

func (f *fakeCM) FindCertificates(_ context.Context, cn, app string) ([]infisical.Existing, error) {
	f.searches++
	if f.findErr != nil {
		return nil, f.findErr
	}
	var out []infisical.Existing
	for _, c := range f.certs {
		if strings.EqualFold(c.CommonName, cn) && (app == "" || f.apps[c.ID] == app || f.apps[c.ID] == "") {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].NotAfter.After(out[j].NotAfter) })
	return out, nil
}

func (f *fakeCM) DeleteCertificate(_ context.Context, id string) (bool, error) {
	if f.delFail[id] {
		return false, errors.New("Infisical HTTP 500")
	}
	f.deleted = append(f.deleted, id)
	if f.pending {
		return true, nil
	}
	for i, c := range f.certs {
		if c.ID == id {
			f.certs = append(f.certs[:i], f.certs[i+1:]...)
			break
		}
	}
	return false, nil
}

type fixture struct {
	r   *Reconciler
	l   *fakeLister
	e   *fakeEnroller
	imp *fakeCM
	now time.Time
}

func newFixture(t *testing.T, containers ...dockerwatch.Container) *fixture {
	t.Helper()
	f := &fixture{
		l:   &fakeLister{containers: containers},
		e:   &fakeEnroller{},
		now: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
	}
	f.imp = &fakeCM{e: f.e}
	f.e.notAfter = f.now.Add(90 * 24 * time.Hour)
	f.r = &Reconciler{
		Lister: f.l, Enroller: f.e, Importer: f.imp, Finder: f.imp,
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		DefaultTemplate: "WebServer", DefaultApplication: "app-default",
		RenewBefore: 30 * 24 * time.Hour, RetryAfter: 10 * time.Minute,
		Now: func() time.Time { return f.now },
	}
	return f
}

// restart simulates a new process: nothing is remembered, only Cert Manager knows what exists.
func (f *fixture) restart() {
	old := f.r
	f.r = &Reconciler{
		Lister: old.Lister, Sources: old.Sources, Enroller: old.Enroller, Importer: old.Importer,
		Finder: old.Finder, Deleter: old.Deleter, Log: old.Log, Domains: old.Domains,
		DefaultTemplate: old.DefaultTemplate, DefaultApplication: old.DefaultApplication,
		RenewBefore: old.RenewBefore, RetryAfter: old.RetryAfter, DryRun: old.DryRun, Now: old.Now,
	}
}

func web(name, cn string, extra map[string]string) dockerwatch.Container {
	l := map[string]string{"certweaver.enable": "true", "certweaver.cn": cn}
	for k, v := range extra {
		l[k] = v
	}
	return dockerwatch.Container{ID: name, Name: name, Labels: l}
}

func TestIssuesOnceThenNoop(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	for i := 0; i < 3; i++ {
		if err := f.r.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if f.e.calls != 1 || len(f.imp.reqs) != 1 {
		t.Fatalf("enroll=%d import=%d, expected 1/1", f.e.calls, len(f.imp.reqs))
	}
	req := f.imp.reqs[0]
	if req.CertificatePEM != "CERT" || req.ChainPEM != "CHAIN" || req.ApplicationID != "app-default" || req.FriendlyName != "web.example.lan" {
		t.Fatalf("unexpected import: %+v", req)
	}
	if req.PrivateKeyPEM == "" {
		t.Fatal("the private key must be sent to Infisical")
	}
	if f.e.lastTpl != "WebServer" {
		t.Fatalf("template = %q", f.e.lastTpl)
	}
}

func TestLabelOverridesDefaults(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", map[string]string{
		"certweaver.template": "Other", "certweaver.application": "app-x",
	}))
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.e.lastTpl != "Other" || f.imp.reqs[0].ApplicationID != "app-x" {
		t.Fatalf("overrides ignored: tpl=%q req=%+v", f.e.lastTpl, f.imp.reqs[0])
	}
}

func TestRenewsWhenNearExpiry(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.r.Run(t.Context())
	f.now = f.now.Add(61 * 24 * time.Hour) // 29 days left, below the 30-day threshold
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.e.calls != 2 {
		t.Fatalf("enroll=%d, a renewal was expected", f.e.calls)
	}
}

func TestReissuesWhenSpecChanges(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.r.Run(t.Context())
	f.l.containers = []dockerwatch.Container{web("web", "web.example.lan", map[string]string{"certweaver.san": "alias.example.lan"})}
	f.r.Run(t.Context())
	if f.e.calls != 2 {
		t.Fatalf("enroll=%d, a new certificate was expected after a SAN change", f.e.calls)
	}
}

func TestDuplicateCNIssuedOnce(t *testing.T) {
	f := newFixture(t, web("a", "web.example.lan", nil), web("b", "WEB.example.lan", nil))
	f.r.Run(t.Context())
	if f.e.calls != 1 {
		t.Fatalf("enroll=%d, one certificate per CN expected", f.e.calls)
	}
}

func TestFailureBacksOffThenRetries(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.e.err = errors.New("CA unavailable")
	if err := f.r.Run(t.Context()); err == nil {
		t.Fatal("expected an error")
	}
	f.r.Run(t.Context()) // immediately: paused
	if f.e.calls != 1 {
		t.Fatalf("enroll=%d, no retry expected before RetryAfter", f.e.calls)
	}
	f.now = f.now.Add(11 * time.Minute)
	f.e.err = nil
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.e.calls != 2 || len(f.imp.reqs) != 1 {
		t.Fatalf("enroll=%d import=%d", f.e.calls, len(f.imp.reqs))
	}
}

func TestImportFailureLeavesNothingBehind(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.imp.err = errors.New("403")
	if err := f.r.Run(t.Context()); err == nil {
		t.Fatal("expected an error")
	}
	if len(f.imp.certs) != 0 {
		t.Fatal("nothing may be recorded when the import fails")
	}
	f.now = f.now.Add(11 * time.Minute)
	f.imp.err = nil
	if err := f.r.Run(t.Context()); err != nil || len(f.imp.certs) != 1 {
		t.Fatalf("the next pass must issue it: %v, %d", err, len(f.imp.certs))
	}
}

func TestDryRunMakesNoCalls(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.r.DryRun = true
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.e.calls != 0 || len(f.imp.reqs) != 0 {
		t.Fatal("no call expected in dry-run mode")
	}
}

func TestInvalidLabelsSkippedOthersContinue(t *testing.T) {
	bad := dockerwatch.Container{Name: "bad", Labels: map[string]string{"certweaver.enable": "true"}} // missing CN
	f := newFixture(t, bad, web("web", "web.example.lan", nil))
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.e.calls != 1 {
		t.Fatalf("enroll=%d, the valid container must be handled", f.e.calls)
	}
}

func TestNoTemplateSkips(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.r.DefaultTemplate = ""
	f.r.Run(t.Context())
	if f.e.calls != 0 {
		t.Fatal("no template: nothing to issue")
	}
}

type fakeSource struct {
	wants []Want
	err   error
}

func (f *fakeSource) Name() string                           { return "fake" }
func (f *fakeSource) Wanted(context.Context) ([]Want, error) { return f.wants, f.err }

func gitWant(cn string) Want {
	return Want{Origin: "git stacks:web/compose.yaml#web", Spec: labels.Spec{CN: cn, DNSNames: []string{cn}}}
}

func TestSourceWithoutDockerIssuesBeforeAnyContainerExists(t *testing.T) {
	f := newFixture(t)
	f.r.Lister = nil
	f.r.Sources = []Source{&fakeSource{wants: []Want{gitWant("a.example.lan"), gitWant("b.example.lan")}}}
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(f.imp.reqs) != 2 || f.e.lastTpl != "WebServer" || f.imp.reqs[0].ApplicationID != "app-default" {
		t.Fatalf("expected 2 certificates with the defaults: %+v", f.imp.reqs)
	}
	// Second pass: nothing to do.
	if err := f.r.Run(t.Context()); err != nil || len(f.imp.reqs) != 2 {
		t.Fatalf("second pass: %v, %d imports", err, len(f.imp.reqs))
	}
}

func TestGitAndDockerAskingTheSameNameIssueOnce(t *testing.T) {
	f := newFixture(t, web("web", "a.example.lan", nil))
	f.r.Sources = []Source{&fakeSource{wants: []Want{gitWant("a.example.lan")}}}
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(f.imp.reqs) != 1 {
		t.Fatalf("imports = %d, expected 1", len(f.imp.reqs))
	}
}

func TestFailingSourceDoesNotBlockTheOthers(t *testing.T) {
	f := newFixture(t, web("web", "docker.example.lan", nil))
	f.r.Sources = []Source{&fakeSource{err: errors.New("git unreachable")}}
	err := f.r.Run(t.Context())
	if err == nil || !strings.Contains(err.Error(), "git unreachable") {
		t.Fatalf("the source failure must be reported: %v", err)
	}
	if len(f.imp.reqs) != 1 {
		t.Fatalf("the Docker certificate must still be issued: %d", len(f.imp.reqs))
	}
}

func TestSourceReturningWantsAndAnErrorKeepsTheWants(t *testing.T) {
	f := newFixture(t)
	f.r.Lister = nil
	f.r.Sources = []Source{&fakeSource{wants: []Want{gitWant("a.example.lan")}, err: errors.New("fetch failed, stale checkout")}}
	if err := f.r.Run(t.Context()); err == nil {
		t.Fatal("expected the fetch error")
	}
	if len(f.imp.reqs) != 1 {
		t.Fatalf("stale checkout wants must still be honoured: %d", len(f.imp.reqs))
	}
}

func TestContainerWithoutCNUsesTraefikHosts(t *testing.T) {
	f := newFixture(t, dockerwatch.Container{ID: "web", Name: "web", Labels: map[string]string{
		"certweaver.enable":             "true",
		"traefik.http.routers.w.rule":   "Host(`a.example.lan`) || Host(`b.example.lan`)",
		"certweaver.template":           "Other",
		"traefik.http.routers.w.tls":    "true",
		"traefik.http.routers.w2.rule":  "HostRegexp(`{x:.+}.example.lan`)",
		"traefik.http.services.w.port":  "80",
		"traefik.http.routers.w.entryp": "websecure",
	}})
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(f.imp.reqs) != 2 || f.e.lastTpl != "Other" {
		t.Fatalf("expected one certificate per Traefik host: %+v", f.imp.reqs)
	}
}

func TestContainerWithoutCNNorHostIsIgnored(t *testing.T) {
	f := newFixture(t,
		dockerwatch.Container{ID: "x", Name: "x", Labels: map[string]string{"certweaver.enable": "true"}},
		web("ok", "ok.example.lan", nil))
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(f.imp.reqs) != 1 {
		t.Fatalf("the invalid container must be skipped, the other issued: %d", len(f.imp.reqs))
	}
}

func TestContainerWithOnlyTraefikRuleFollowsDomains(t *testing.T) {
	traefikOnly := func(name, host string) dockerwatch.Container {
		return dockerwatch.Container{ID: name, Name: name, Labels: map[string]string{
			"traefik.http.routers." + name + ".rule": "Host(`" + host + "`)",
		}}
	}
	f := newFixture(t, traefikOnly("a", "a.example.lan"), traefikOnly("pub", "www.example.com"))
	f.r.Domains = []string{"example.lan"}
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(f.imp.reqs) != 1 {
		t.Fatalf("only the name under DOMAINS must be requested: %d", len(f.imp.reqs))
	}

	// Without DOMAINS nothing is deduced from a bare Traefik rule.
	g := newFixture(t, traefikOnly("a", "a.example.lan"))
	if err := g.r.Run(t.Context()); err != nil || len(g.imp.reqs) != 0 {
		t.Fatalf("%v %d", err, len(g.imp.reqs))
	}
}

func TestOptOutByContainer(t *testing.T) {
	f := newFixture(t, dockerwatch.Container{ID: "a", Name: "a", Labels: map[string]string{
		"certweaver.enable":           "false",
		"traefik.http.routers.a.rule": "Host(`a.example.lan`)",
	}})
	f.r.Domains = []string{"example.lan"}
	if err := f.r.Run(t.Context()); err != nil || len(f.imp.reqs) != 0 {
		t.Fatalf("%v %d", err, len(f.imp.reqs))
	}
}

func seed(f *fixture, id, cn string, validFor time.Duration) {
	f.imp.certs = append(f.imp.certs, infisical.Existing{
		ID: id, SerialNumber: "0d", CommonName: cn, HasPrivateKey: true,
		AltNames: "DNS:" + cn, NotAfter: f.now.Add(validFor),
	})
}

func TestUsesTheCertificateAlreadyInCertManager(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	seed(f, "existing-1", "web.example.lan", 400*24*time.Hour)
	for i := 0; i < 3; i++ {
		if err := f.r.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if f.e.calls != 0 || len(f.imp.reqs) != 0 {
		t.Fatal("nothing may be issued when a valid certificate already exists")
	}
	if f.imp.searches != 1 {
		t.Fatalf("searches=%d: a certificate found valid is not searched again before it must be renewed", f.imp.searches)
	}
}

func TestIsIdempotentAcrossRestarts(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	if err := f.r.Run(t.Context()); err != nil || f.e.calls != 1 {
		t.Fatalf("first pass: %v issued=%d", err, f.e.calls)
	}
	for i := 0; i < 3; i++ {
		f.restart() // no state file: the new process finds the certificate in Cert Manager
		if err := f.r.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if f.e.calls != 1 || len(f.imp.certs) != 1 {
		t.Fatalf("issued=%d certificates=%d, the passes after the first must change nothing", f.e.calls, len(f.imp.certs))
	}
}

func TestIssuesAgainWhenTheCertificateCannotBeUsed(t *testing.T) {
	cases := map[string]func(*infisical.Existing){
		"expires soon":   func(e *infisical.Existing) { e.NotAfter = e.NotAfter.Add(-395 * 24 * time.Hour) },
		"no private key": func(e *infisical.Existing) { e.HasPrivateKey = false },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, web("web", "web.example.lan", nil))
			seed(f, "existing-1", "web.example.lan", 400*24*time.Hour)
			mutate(&f.imp.certs[0])
			if err := f.r.Run(t.Context()); err != nil {
				t.Fatal(err)
			}
			if f.e.calls != 1 || len(f.imp.reqs) != 1 {
				t.Fatalf("a new certificate must be issued, issued=%d", f.e.calls)
			}
		})
	}
}

func TestIssuesAgainWhenANameIsAdded(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", map[string]string{"certweaver.san": "alias.example.lan"}))
	seed(f, "existing-1", "web.example.lan", 400*24*time.Hour) // covers web.example.lan only
	if err := f.r.Run(t.Context()); err != nil || f.e.calls != 1 {
		t.Fatalf("issued=%d err=%v", f.e.calls, err)
	}
	if len(f.e.lastDNS) != 2 {
		t.Fatalf("the new certificate must carry both names: %v", f.e.lastDNS)
	}
	// And it is stable afterwards.
	f.restart()
	if err := f.r.Run(t.Context()); err != nil || f.e.calls != 1 {
		t.Fatalf("second pass issued again: %d %v", f.e.calls, err)
	}
}

func TestOnlyTheCertificatesOfTheSameNameAndApplicationCount(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	seed(f, "other-name", "other.example.lan", 400*24*time.Hour)
	if err := f.r.Run(t.Context()); err != nil || f.e.calls != 1 {
		t.Fatalf("issued=%d err=%v", f.e.calls, err)
	}
	if f.imp.certs[1].CommonName != "web.example.lan" {
		t.Fatalf("unexpected certificates: %+v", f.imp.certs)
	}
}

func TestSearchErrorIssuesNothing(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.imp.findErr = errors.New("Infisical HTTP 500")
	if err := f.r.Run(t.Context()); err == nil {
		t.Fatal("the failure must be reported")
	}
	if f.e.calls != 0 || len(f.imp.reqs) != 0 {
		t.Fatal("nothing may be issued when we cannot know whether the certificate exists")
	}
}

func TestSearchNotAllowedIsAnErrorNotADuplicate(t *testing.T) {
	f := newFixture(t, web("a", "a.example.lan", nil))
	f.imp.findErr = fmt.Errorf("%w: 403", infisical.ErrSearchUnavailable)
	err := f.r.Run(t.Context())
	if err == nil || !strings.Contains(err.Error(), "read access") {
		t.Fatalf("expected an explicit error, got %v", err)
	}
	if f.e.calls != 0 {
		t.Fatal("without the search every pass would issue a new certificate")
	}
}

func TestDryRunWithCertManagerReportsWithoutChanging(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil), web("other", "other.example.lan", nil))
	seed(f, "existing-1", "web.example.lan", 400*24*time.Hour)
	f.r.DryRun = true
	f.r.Deleter = f.imp
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.e.calls != 0 || len(f.imp.reqs) != 0 || len(f.imp.deleted) != 0 {
		t.Fatal("a dry-run changes nothing")
	}
}

func TestDryRunWithoutCertManagerCredentials(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.r.DryRun, f.r.Finder = true, nil
	if err := f.r.Run(t.Context()); err != nil || f.e.calls != 0 {
		t.Fatalf("err=%v issued=%d", err, f.e.calls)
	}
}

func TestCoversNames(t *testing.T) {
	ex := &infisical.Existing{CommonName: "a.example.lan", AltNames: "DNS:a.example.lan, DNS:B.example.lan, IP Address:10.0.0.1"}
	ok := labels.Spec{CN: "a.example.lan", DNSNames: []string{"a.example.lan", "b.example.lan"}, IPs: []net.IP{net.ParseIP("10.0.0.1")}}
	if !coversNames(ex, ok) {
		t.Fatal("all names are carried")
	}
	if coversNames(ex, labels.Spec{CN: "a.example.lan", DNSNames: []string{"c.example.lan"}}) {
		t.Fatal("c.example.lan is not carried")
	}
	if !coversNames(&infisical.Existing{CommonName: "a.example.lan"}, labels.Spec{CN: "a.example.lan", DNSNames: []string{"a.example.lan"}}) {
		t.Fatal("without SAN data the common name alone is covered")
	}
}

// renewed issues a certificate, moves the clock into the renewal window and runs another pass.
func renewed(t *testing.T, f *fixture) {
	t.Helper()
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(70 * 24 * time.Hour)
	f.e.notAfter = f.now.Add(90 * 24 * time.Hour) // the renewed certificate is valid again
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestRenewalKeepsTheOldCertificateByDefault(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	renewed(t, f)
	if len(f.imp.certs) != 2 || len(f.imp.deleted) != 0 {
		t.Fatalf("certificates=%d deleted=%v", len(f.imp.certs), f.imp.deleted)
	}
}

func TestRenewalDeletesTheReplacedCertificate(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.r.Deleter = f.imp
	renewed(t, f)
	if len(f.imp.reqs) != 2 {
		t.Fatalf("expected a renewal, imports=%d", len(f.imp.reqs))
	}
	if len(f.imp.deleted) != 1 || f.imp.deleted[0] != "cert-1" {
		t.Fatalf("the first certificate must be deleted, got %v", f.imp.deleted)
	}
	if len(f.imp.certs) != 1 || f.imp.certs[0].ID != "cert-2" {
		t.Fatalf("only the new certificate remains: %+v", f.imp.certs)
	}
}

func TestFailedDeletionIsRetriedNextPass(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.r.Deleter = f.imp
	f.imp.delFail = map[string]bool{"cert-1": true}
	renewed(t, f)
	if len(f.imp.certs) != 2 {
		t.Fatal("the failed deletion leaves the old certificate, the new one stays in use")
	}
	f.imp.delFail = nil
	f.now = f.now.Add(time.Minute)
	f.restart() // nothing is remembered: the old certificate is simply found again
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(f.imp.certs) != 1 || f.imp.certs[0].ID != "cert-2" || len(f.imp.reqs) != 2 {
		t.Fatalf("retry: certificates=%+v imports=%d", f.imp.certs, len(f.imp.reqs))
	}
}

func TestDeletionWaitingForApprovalIsNotAskedTwice(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.r.Deleter = f.imp
	f.imp.pending = true
	renewed(t, f)
	f.now = f.now.Add(61 * 24 * time.Hour) // the second certificate is due too: another pass searches again
	f.e.notAfter = f.now.Add(90 * 24 * time.Hour)
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, id := range f.imp.deleted {
		seen[id]++
	}
	if seen["cert-1"] != 1 {
		t.Fatalf("the request for cert-1 is already made, it must not be sent again: %v", f.imp.deleted)
	}
}

func TestDuplicatesAreCleanedWhenACertificateIsInUse(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.r.Deleter = f.imp
	seed(f, "old", "web.example.lan", 100*24*time.Hour)
	seed(f, "newest", "web.example.lan", 400*24*time.Hour)
	seed(f, "other", "other.example.lan", 400*24*time.Hour)
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.e.calls != 0 {
		t.Fatal("a valid certificate exists: nothing to issue")
	}
	if len(f.imp.deleted) != 1 || f.imp.deleted[0] != "old" {
		t.Fatalf("only the older duplicate of the same name goes: %v", f.imp.deleted)
	}
}

func TestNothingIsDeletedWhenNoCertificateIsUsable(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.r.Deleter = f.imp
	f.e.err = errors.New("CA unavailable")
	seed(f, "expiring", "web.example.lan", 5*24*time.Hour)
	if err := f.r.Run(t.Context()); err == nil {
		t.Fatal("expected the issuance error")
	}
	if len(f.imp.deleted) != 0 {
		t.Fatalf("the only certificate left must stay when the renewal fails: %v", f.imp.deleted)
	}
}
