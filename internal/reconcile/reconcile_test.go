package reconcile

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/forgelab-me/certweaver/internal/adcs"
	"github.com/forgelab-me/certweaver/internal/dockerwatch"
	"github.com/forgelab-me/certweaver/internal/infisical"
	"github.com/forgelab-me/certweaver/internal/labels"
	"github.com/forgelab-me/certweaver/internal/state"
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
}

func (f *fakeEnroller) Enroll(_ context.Context, csr []byte, tpl string) (*adcs.Result, error) {
	f.calls++
	f.lastTpl = tpl
	if f.err != nil {
		return nil, f.err
	}
	return &adcs.Result{CertPEM: "CERT", ChainPEM: "CHAIN", NotAfter: f.notAfter, Serial: "01"}, nil
}

type fakeImporter struct {
	reqs []infisical.ImportRequest
	err  error
}

func (f *fakeImporter) ImportCertificate(_ context.Context, r infisical.ImportRequest) (*infisical.ImportResult, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.reqs = append(f.reqs, r)
	return &infisical.ImportResult{CertificateID: "cert-" + string(rune('0'+len(f.reqs)))}, nil
}

type fixture struct {
	r   *Reconciler
	l   *fakeLister
	e   *fakeEnroller
	imp *fakeImporter
	now time.Time
}

func newFixture(t *testing.T, containers ...dockerwatch.Container) *fixture {
	t.Helper()
	st, err := state.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{
		l:   &fakeLister{containers: containers},
		e:   &fakeEnroller{},
		imp: &fakeImporter{},
		now: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
	}
	f.e.notAfter = f.now.Add(90 * 24 * time.Hour)
	f.r = &Reconciler{
		Lister: f.l, Enroller: f.e, Importer: f.imp, State: st,
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		DefaultTemplate: "WebServer", DefaultApplication: "app-default",
		RenewBefore: 30 * 24 * time.Hour, RetryAfter: 10 * time.Minute,
		Now: func() time.Time { return f.now },
	}
	return f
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

func TestImportFailureDoesNotRecordState(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.imp.err = errors.New("403")
	if err := f.r.Run(t.Context()); err == nil {
		t.Fatal("expected an error")
	}
	if _, ok := f.r.State.Get("web.example.lan"); ok {
		t.Fatal("the state must not be recorded when the import fails")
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

type fakeFinder struct {
	found *infisical.Existing
	err   error
	calls int
	cn    string
	app   string
}

func (f *fakeFinder) FindCertificate(_ context.Context, cn, app string) (*infisical.Existing, error) {
	f.calls++
	f.cn, f.app = cn, app
	return f.found, f.err
}

func existing(f *fixture, cn string, validFor time.Duration) *infisical.Existing {
	return &infisical.Existing{
		ID: "existing-1", SerialNumber: "0d", CommonName: cn, HasPrivateKey: true,
		AltNames: "DNS:" + cn, NotAfter: f.now.Add(validFor),
	}
}

func TestAdoptsACertificateAlreadyInCertManager(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	fd := &fakeFinder{found: existing(f, "web.example.lan", 400*24*time.Hour)}
	f.r.Finder = fd
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.e.calls != 0 || len(f.imp.reqs) != 0 {
		t.Fatal("nothing may be issued when a valid certificate already exists")
	}
	if fd.cn != "web.example.lan" || fd.app != "app-default" {
		t.Fatalf("searched %q in %q", fd.cn, fd.app)
	}
	e, ok := f.r.State.Get("web.example.lan")
	if !ok || e.CertificateID != "existing-1" {
		t.Fatalf("the certificate must be recorded in the state: %+v", e)
	}
	// Recorded: the next pass does not even search again.
	if err := f.r.Run(t.Context()); err != nil || fd.calls != 1 || f.e.calls != 0 {
		t.Fatalf("second pass: calls=%d issued=%d err=%v", fd.calls, f.e.calls, err)
	}
}

func TestDoesNotAdoptWhatCannotBeReused(t *testing.T) {
	cases := map[string]func(*infisical.Existing){
		"expires soon":        func(e *infisical.Existing) { e.NotAfter = e.NotAfter.Add(-395 * 24 * time.Hour) },
		"no private key":      func(e *infisical.Existing) { e.HasPrivateKey = false },
		"other names covered": func(e *infisical.Existing) { e.CommonName, e.AltNames = "other.example.lan", "DNS:other.example.lan" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, web("web", "web.example.lan", nil))
			ex := existing(f, "web.example.lan", 400*24*time.Hour)
			mutate(ex)
			f.r.Finder = &fakeFinder{found: ex}
			if err := f.r.Run(t.Context()); err != nil {
				t.Fatal(err)
			}
			if f.e.calls != 1 || len(f.imp.reqs) != 1 {
				t.Fatalf("a new certificate must be issued, issued=%d", f.e.calls)
			}
		})
	}
}

func TestIssuesWhenNothingExistsInCertManager(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.r.Finder = &fakeFinder{}
	if err := f.r.Run(t.Context()); err != nil || f.e.calls != 1 {
		t.Fatalf("issued=%d err=%v", f.e.calls, err)
	}
}

func TestSearchErrorSkipsInsteadOfDuplicating(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.r.Finder = &fakeFinder{err: errors.New("Infisical HTTP 500")}
	if err := f.r.Run(t.Context()); err == nil {
		t.Fatal("the failure must be reported")
	}
	if f.e.calls != 0 || len(f.imp.reqs) != 0 {
		t.Fatal("nothing may be issued when we cannot know whether the certificate exists")
	}
}

func TestSearchNotAllowedFallsBackToIssuing(t *testing.T) {
	f := newFixture(t, web("a", "a.example.lan", nil), web("b", "b.example.lan", nil))
	fd := &fakeFinder{err: fmt.Errorf("%w: 403", infisical.ErrSearchUnavailable)}
	f.r.Finder = fd
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.e.calls != 2 || fd.calls != 1 {
		t.Fatalf("issued=%d searches=%d (the search must be abandoned after the first refusal)", f.e.calls, fd.calls)
	}
}

func TestDryRunReportsWhatWouldBeAdoptedWithoutRecording(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	f.r.DryRun = true
	f.r.Finder = &fakeFinder{found: existing(f, "web.example.lan", 400*24*time.Hour)}
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.r.State.Get("web.example.lan"); ok {
		t.Fatal("a dry-run must not write the state")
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

type fakeDeleter struct {
	deleted []string
	fail    map[string]bool
	pending bool
}

func (f *fakeDeleter) DeleteCertificate(_ context.Context, id string) (bool, error) {
	if f.fail[id] {
		return false, errors.New("Infisical HTTP 500")
	}
	f.deleted = append(f.deleted, id)
	return f.pending, nil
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

func TestRenewalDeletesTheReplacedCertificate(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	d := &fakeDeleter{}
	f.r.Deleter = d
	renewed(t, f)
	if len(f.imp.reqs) != 2 {
		t.Fatalf("expected a renewal, imports=%d", len(f.imp.reqs))
	}
	if len(d.deleted) != 1 || d.deleted[0] != "cert-1" {
		t.Fatalf("the first certificate must be deleted, got %v", d.deleted)
	}
	e, _ := f.r.State.Get("web.example.lan")
	if e.CertificateID != "cert-2" || len(e.Replaced) != 0 {
		t.Fatalf("state after deletion: %+v", e)
	}
}

func TestNothingIsDeletedWithoutTheOption(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	renewed(t, f)
	e, _ := f.r.State.Get("web.example.lan")
	if len(e.Replaced) != 0 {
		t.Fatalf("no list of replaced certificates without DELETE_REPLACED: %+v", e)
	}
}

func TestFailedDeletionIsRetriedNextPass(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	d := &fakeDeleter{fail: map[string]bool{"cert-1": true}}
	f.r.Deleter = d
	renewed(t, f)
	e, _ := f.r.State.Get("web.example.lan")
	if e.CertificateID != "cert-2" || len(e.Replaced) != 1 || e.Replaced[0] != "cert-1" {
		t.Fatalf("the failed deletion must stay in the state, the new certificate stays in use: %+v", e)
	}
	d.fail = nil
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	e, _ = f.r.State.Get("web.example.lan")
	if len(d.deleted) != 1 || d.deleted[0] != "cert-1" || len(e.Replaced) != 0 {
		t.Fatalf("retry: deleted=%v state=%+v", d.deleted, e)
	}
	if len(f.imp.reqs) != 2 {
		t.Fatal("a failed deletion must not cause a new issuance")
	}
}

func TestDeletionWaitingForApprovalIsNotRetried(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	d := &fakeDeleter{pending: true}
	f.r.Deleter = d
	renewed(t, f)
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(d.deleted) != 1 {
		t.Fatalf("the request is already made, it must not be sent again: %v", d.deleted)
	}
}

func TestAdoptedCertificateIsDeletedWhenItIsReplaced(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	d := &fakeDeleter{}
	f.r.Deleter = d
	f.r.Finder = &fakeFinder{found: existing(f, "web.example.lan", 45*24*time.Hour+time.Hour)}
	renewed(t, f)
	if len(d.deleted) != 1 || d.deleted[0] != "existing-1" {
		t.Fatalf("the adopted certificate is replaced then deleted: %v", d.deleted)
	}
}

func TestDryRunNeverDeletes(t *testing.T) {
	f := newFixture(t, web("web", "web.example.lan", nil))
	d := &fakeDeleter{}
	f.r.Deleter = d
	if err := f.r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.r.DryRun = true
	f.now = f.now.Add(70 * 24 * time.Hour)
	if err := f.r.Run(t.Context()); err != nil || len(d.deleted) != 0 {
		t.Fatalf("deleted=%v err=%v", d.deleted, err)
	}
}
