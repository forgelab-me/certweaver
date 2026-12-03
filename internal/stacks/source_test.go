package stacks

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/forgelab-me/certweaver/internal/labels"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp/capability"
	"github.com/go-git/go-git/v5/plumbing/transport"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// fakeSyncer writes files into the checkout instead of talking to a Git server.
type fakeSyncer struct {
	files map[string]string
	err   error
	calls int
}

func (f *fakeSyncer) Sync(_ context.Context, _ Repo, dir string) error {
	f.calls++
	if f.err != nil {
		return f.err
	}
	for p, c := range f.files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			return err
		}
	}
	return nil
}

const webCompose = "services:\n  web:\n    labels:\n      traefik.http.routers.w.rule: Host(`web.lab.local`)\n"

func newSource(t *testing.T, sy Syncer, repos ...Repo) *Source {
	return &Source{
		Repos: repos, Dir: t.TempDir(), Syncer: sy, Log: quiet(),
		Options: labels.Options{Domains: []string{"lab.local"}},
	}
}

func TestSourceReadsComposeFilesAndSkipsOthers(t *testing.T) {
	sy := &fakeSyncer{files: map[string]string{
		"stacks/web/compose.yaml":        webCompose,
		"stacks/db/docker-compose.yml":   "services:\n  db:\n    labels:\n      certweaver.enable: 'true'\n      certweaver.cn: db.lab.local\n",
		"stacks/web/compose.prod.yaml":   webCompose, // same name again: the reconciler dedupes it
		"stacks/web/values.yaml":         "services:\n  x:\n    labels: {certweaver.enable: 'true', certweaver.cn: nope.lab.local}\n",
		"stacks/broken/compose.yaml":     "services: [unclosed",
		".git/compose.yaml":              webCompose, // never read
		"stacks/web/notcompose.yaml.bak": webCompose,
	}}
	src := newSource(t, sy, Repo{URL: "git@example.lan:org/stacks.git"})
	wants, err := src.Wanted(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, w := range wants {
		got[w.Spec.CN]++
		if !strings.HasPrefix(w.Origin, "git stacks:") || !strings.Contains(w.Origin, "#") {
			t.Fatalf("origin: %q", w.Origin)
		}
	}
	if got["web.lab.local"] != 2 || got["db.lab.local"] != 1 || len(got) != 2 {
		t.Fatalf("got %v", got)
	}
}

func TestSourcePathRestrictsTheRead(t *testing.T) {
	sy := &fakeSyncer{files: map[string]string{
		"prod/web/compose.yaml": webCompose,
		"dev/db/compose.yaml":   strings.ReplaceAll(webCompose, "web.lab", "dev.lab"),
	}}
	src := newSource(t, sy, Repo{URL: "https://example.lan/stacks.git", Path: "prod"})
	wants, err := src.Wanted(t.Context())
	if err != nil || len(wants) != 1 || wants[0].Spec.CN != "web.lab.local" {
		t.Fatalf("%+v %v", wants, err)
	}
}

func TestSourceKeepsLastCheckoutWhenSyncFails(t *testing.T) {
	sy := &fakeSyncer{files: map[string]string{"compose.yaml": webCompose}}
	src := newSource(t, sy, Repo{URL: "https://example.lan/stacks.git"})
	src.MinInterval = time.Nanosecond
	if _, err := src.Wanted(t.Context()); err != nil {
		t.Fatal(err)
	}
	sy.err = errors.New("connection refused")
	wants, err := src.Wanted(t.Context())
	if err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("the failure must be reported: %v", err)
	}
	if len(wants) != 1 {
		t.Fatalf("certificates must not disappear during a Git outage: %+v", wants)
	}
}

func TestSourceThrottlesFetches(t *testing.T) {
	sy := &fakeSyncer{files: map[string]string{"compose.yaml": webCompose}}
	src := newSource(t, sy, Repo{URL: "https://example.lan/stacks.git"})
	for i := 0; i < 5; i++ {
		if _, err := src.Wanted(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if sy.calls != 1 {
		t.Fatalf("syncs = %d, expected 1 within MinInterval", sy.calls)
	}
}

func TestParseRepos(t *testing.T) {
	repos, err := ParseRepos("git@github.com:org/a.git;key=/run/secrets/k1;branch=main;path=/prod/ ,\n https://example.lan/b.git")
	if err != nil || len(repos) != 2 {
		t.Fatalf("%+v %v", repos, err)
	}
	a := repos[0]
	if a.URL != "git@github.com:org/a.git" || a.KeyFile != "/run/secrets/k1" || a.Branch != "main" || a.Path != "prod" || a.Name() != "a" {
		t.Fatalf("%+v", a)
	}
	if repos[1].Name() != "b" {
		t.Fatalf("%+v", repos[1])
	}
	for _, bad := range []string{"x;key", "x;color=red", "x;branch="} {
		if _, err := ParseRepos(bad); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
	if r, err := ParseRepos("  "); err != nil || len(r) != 0 {
		t.Fatalf("empty: %v %v", r, err)
	}
}

func TestSSHRemoteNeedsKeyAndKnownHosts(t *testing.T) {
	r := Repo{URL: "git@example.lan:org/stacks.git"}
	if _, err := (GoGit{}).auth(r); err == nil || !strings.Contains(err.Error(), "deploy key") {
		t.Fatalf("missing key: %v", err)
	}
	if _, err := (GoGit{DefaultKey: []byte("not a key")}).auth(r); err == nil || !strings.Contains(err.Error(), "known_hosts") {
		t.Fatalf("missing known_hosts must be refused, never silently skipped: %v", err)
	}
	if a, err := (GoGit{}).auth(Repo{URL: "https://example.lan/stacks.git"}); err != nil || a != nil {
		t.Fatalf("https needs no auth: %v %v", a, err)
	}
}

// commit writes files into a work repository and commits them.
func commit(t *testing.T, dir string, files map[string]string, msg string) {
	t.Helper()
	repo, err := git.PlainOpen(dir)
	if err != nil {
		repo, err = git.PlainInit(dir, false)
	}
	if err != nil {
		t.Fatal(err)
	}
	wt, _ := repo.Worktree()
	for p, c := range files {
		if err := os.WriteFile(filepath.Join(dir, p), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := wt.Add(p); err != nil {
			t.Fatal(err)
		}
	}
	_, err = wt.Commit(msg, &git.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@example.lan", When: time.Now()}})
	if err != nil {
		t.Fatal(err)
	}
}

// Real clone then fetch, against a local repository. go-git's local transport runs
// git-upload-pack, so this needs a git binary (present on CI and in the golang image).
func TestGoGitClonesThenFollowsNewCommits(t *testing.T) {
	if _, err := exec.LookPath("git-upload-pack"); err != nil {
		if _, err := exec.LookPath("git"); err != nil {
			t.Skip("git is not installed")
		}
	}
	origin := t.TempDir()
	commit(t, origin, map[string]string{"compose.yaml": webCompose}, "first")

	src := &Source{
		Repos: []Repo{{URL: origin}}, Dir: t.TempDir(), Syncer: GoGit{}, Log: quiet(),
		Options: labels.Options{Domains: []string{"lab.local"}}, MinInterval: time.Nanosecond,
	}
	wants, err := src.Wanted(t.Context())
	if err != nil || len(wants) != 1 || wants[0].Spec.CN != "web.lab.local" {
		t.Fatalf("clone: %+v %v", wants, err)
	}

	commit(t, origin, map[string]string{"compose.yaml": strings.ReplaceAll(webCompose, "web.lab", "new.lab")}, "second")
	wants, err = src.Wanted(t.Context())
	if err != nil || len(wants) != 1 || wants[0].Spec.CN != "new.lab.local" {
		t.Fatalf("fetch: %+v %v", wants, err)
	}

	// Nothing new: fetching again is not an error.
	if _, err := src.Wanted(t.Context()); err != nil {
		t.Fatalf("up to date: %v", err)
	}
}

// perRepoSyncer serves different files (or a failure) per repository URL.
type perRepoSyncer struct {
	files map[string]map[string]string
	err   map[string]error
}

func (p perRepoSyncer) Sync(ctx context.Context, r Repo, dir string) error {
	if err := p.err[r.URL]; err != nil {
		return err
	}
	return (&fakeSyncer{files: p.files[r.URL]}).Sync(ctx, r, dir)
}

func TestSeveralRepositoriesAreReadIndependently(t *testing.T) {
	repos, err := ParseRepos(`
		git@example.lan:org/prod.git;key=/run/secrets/key_prod;branch=main
		git@example.lan:org/media.git;key=/run/secrets/key_media;path=stacks
		git@example.lan:org/down.git`)
	if err != nil || len(repos) != 3 {
		t.Fatalf("%+v %v", repos, err)
	}
	sy := perRepoSyncer{
		files: map[string]map[string]string{
			repos[0].URL: {"web/compose.yaml": webCompose},
			repos[1].URL: {"stacks/tv/compose.yaml": strings.ReplaceAll(webCompose, "web.lab", "tv.lab"), "other/compose.yaml": webCompose},
		},
		err: map[string]error{repos[2].URL: errors.New("connection refused")},
	}
	src := newSource(t, sy, repos...)
	wants, err := src.Wanted(t.Context())

	got := map[string]string{}
	for _, w := range wants {
		got[w.Spec.CN] = w.Origin
	}
	if len(got) != 2 || !strings.HasPrefix(got["web.lab.local"], "git prod:") || !strings.HasPrefix(got["tv.lab.local"], "git media:") {
		t.Fatalf("each repository must contribute its own names (and path= must be honoured): %v", got)
	}
	// One repository down: reported, but the others are served.
	if err == nil || !strings.Contains(err.Error(), "down") || strings.Contains(err.Error(), "prod") {
		t.Fatalf("only the failing repository must be reported: %v", err)
	}
	// Each repository has its own checkout directory.
	if checkoutDir("/d", repos[0]) == checkoutDir("/d", repos[1]) {
		t.Fatal("checkouts must not collide")
	}
}

func TestComposeFileNames(t *testing.T) {
	for _, name := range []string{
		"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml",
		"compose.prod.yaml", "compose-prod.yml", "docker-compose.override.yml",
	} {
		if !composeFile.MatchString(name) {
			t.Errorf("%s must be read", name)
		}
	}
	for _, name := range []string{
		"stack.yml", "docker-stack.yml", "values.yaml", "compose.yaml.bak", "mycompose.yaml", "compose.json", "Compose.yaml",
	} {
		if composeFile.MatchString(name) {
			t.Errorf("%s must not be read", name)
		}
	}
}

func TestCustomComposeFilePatterns(t *testing.T) {
	cases := []struct {
		patterns []string
		rel      string
		want     bool
	}{
		{[]string{"*.yml"}, "stacks/web/stack.yml", true},
		{[]string{"*.yml"}, "stacks/web/compose.yaml", false}, // patterns replace the defaults
		{[]string{"stack.yaml", "app.yml"}, "x/app.yml", true},
		{[]string{"stacks/*/stack.yml"}, "stacks/web/stack.yml", true},
		{[]string{"stacks/*/stack.yml"}, "other/web/stack.yml", false},
		{[]string{"stacks/*/stack.yml"}, "stacks/a/b/stack.yml", false},
		{nil, "x/docker-compose.yaml", true},
		{nil, "x/stack.yml", false},
	}
	for _, c := range cases {
		if got := isComposeFile(c.patterns, c.rel); got != c.want {
			t.Errorf("%v %s: got %v", c.patterns, c.rel, got)
		}
	}
	if err := ValidatePatterns([]string{"*.yml", "[a-"}); err == nil {
		t.Fatal("an invalid pattern must be refused at startup")
	}
}

func TestSourceUsesCustomPatterns(t *testing.T) {
	sy := &fakeSyncer{files: map[string]string{
		"web/stack.yml":    webCompose,
		"web/compose.yaml": strings.ReplaceAll(webCompose, "web.lab", "ignored.lab"),
	}}
	src := newSource(t, sy, Repo{URL: "https://example.lan/stacks.git"})
	src.Files = []string{"stack.yml"}
	wants, err := src.Wanted(t.Context())
	if err != nil || len(wants) != 1 || wants[0].Spec.CN != "web.lab.local" {
		t.Fatalf("%+v %v", wants, err)
	}
}

func TestAzureDevOpsDetection(t *testing.T) {
	for url, want := range map[string]bool{
		"https://dev.azure.com/org/project/_git/repo":    true,
		"git@ssh.dev.azure.com:v3/org/project/repo":      true,
		"https://org.visualstudio.com/project/_git/repo": true,
		"https://github.com/org/repo.git":                false,
		"git@github.com:org/repo.git":                    false,
		"https://git.example.lan/dev.azure.com/repo.git": false,
	} {
		if got := azureHost(url); got != want {
			t.Errorf("%s: got %v", url, got)
		}
	}
}

func TestAzureQuirksAreAppliedThenRestored(t *testing.T) {
	before := append([]capability.Capability(nil), transport.UnsupportedCapabilities...)
	restore := applyQuirks("https://dev.azure.com/org/p/_git/r")
	if len(transport.UnsupportedCapabilities) != 1 || transport.UnsupportedCapabilities[0] != capability.ThinPack {
		t.Fatalf("multi_ack must be allowed for Azure DevOps: %v", transport.UnsupportedCapabilities)
	}
	restore()
	if !reflect.DeepEqual(transport.UnsupportedCapabilities, before) {
		t.Fatalf("restore: %v, expected %v", transport.UnsupportedCapabilities, before)
	}
	restore = applyQuirks("https://github.com/org/repo.git")
	if !reflect.DeepEqual(transport.UnsupportedCapabilities, before) {
		t.Fatalf("other hosts keep go-git's defaults: %v", transport.UnsupportedCapabilities)
	}
	restore()
}

func needGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
}

// A server that answers a shallow clone with a pack missing the commit ("object not found") must not
// leave certweaver without a checkout: it falls back to a full clone.
func TestShallowCloneRefusedFallsBackToFullClone(t *testing.T) {
	needGit(t)
	origin := t.TempDir()
	commit(t, origin, map[string]string{"compose.yaml": webCompose}, "first")

	var depths []int
	g := GoGit{Clone: func(ctx context.Context, path string, bare bool, o *git.CloneOptions) (*git.Repository, error) {
		depths = append(depths, o.Depth)
		if o.Depth == 1 {
			return nil, errors.New("invalid reset option: object not found")
		}
		return git.PlainCloneContext(ctx, path, bare, o)
	}}
	dir := filepath.Join(t.TempDir(), "checkout")
	if err := g.Sync(t.Context(), Repo{URL: origin}, dir); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(depths, []int{1, 0}) {
		t.Fatalf("expected a shallow attempt then a full clone: %v", depths)
	}
	if _, err := os.Stat(filepath.Join(dir, "compose.yaml")); err != nil {
		t.Fatalf("checkout missing: %v", err)
	}
	if _, err := os.Stat(dir + ".new"); err == nil {
		t.Fatal("the temporary clone must be cleaned up")
	}
}

func TestBothCloneAttemptsFailingLeavesNothingAndReportsBoth(t *testing.T) {
	needGit(t)
	origin := t.TempDir()
	commit(t, origin, map[string]string{"compose.yaml": webCompose}, "first")
	g := GoGit{Clone: func(context.Context, string, bool, *git.CloneOptions) (*git.Repository, error) {
		return nil, errors.New("object not found")
	}}
	dir := filepath.Join(t.TempDir(), "checkout")
	err := g.Sync(t.Context(), Repo{URL: origin}, dir)
	if err == nil || !strings.Contains(err.Error(), "depth 1") || !strings.Contains(err.Error(), "depth 0") {
		t.Fatalf("both attempts must be reported: %v", err)
	}
	if _, serr := os.Stat(dir); serr == nil {
		t.Fatal("no half checkout may remain")
	}
}

// The previous checkout survives an update that fails (server down): certificates keep being served.
func TestFailedUpdateKeepsThePreviousCheckout(t *testing.T) {
	needGit(t)
	origin := t.TempDir()
	commit(t, origin, map[string]string{"compose.yaml": webCompose}, "first")
	dir := filepath.Join(t.TempDir(), "checkout")
	g := GoGit{}
	if err := g.Sync(t.Context(), Repo{URL: origin}, dir); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(origin); err != nil { // the server disappears
		t.Fatal(err)
	}
	if err := g.Sync(t.Context(), Repo{URL: origin}, dir); err == nil {
		t.Fatal("the outage must be reported")
	}
	if b, err := os.ReadFile(filepath.Join(dir, "compose.yaml")); err != nil || string(b) != webCompose {
		t.Fatalf("the previous checkout must be intact: %v", err)
	}
}

// When the remote moved, a clean clone (or a fetch) brings the new content; when it did not, nothing is done.
func TestUpdateFollowsTheRemoteAndSkipsWhenUnchanged(t *testing.T) {
	needGit(t)
	origin := t.TempDir()
	commit(t, origin, map[string]string{"compose.yaml": webCompose}, "first")
	dir := filepath.Join(t.TempDir(), "checkout")
	clones := 0
	g := GoGit{Clone: func(ctx context.Context, path string, bare bool, o *git.CloneOptions) (*git.Repository, error) {
		clones++
		return git.PlainCloneContext(ctx, path, bare, o)
	}}
	for i := 0; i < 3; i++ {
		if err := g.Sync(t.Context(), Repo{URL: origin}, dir); err != nil {
			t.Fatal(err)
		}
	}
	if clones != 1 {
		t.Fatalf("an unchanged remote must not be cloned again: %d clones", clones)
	}
	commit(t, origin, map[string]string{"compose.yaml": strings.ReplaceAll(webCompose, "web.lab", "next.lab")}, "second")
	if err := g.Sync(t.Context(), Repo{URL: origin}, dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "compose.yaml")); !strings.Contains(string(b), "next.lab") {
		t.Fatalf("the new commit must be checked out: %s", b)
	}
}
