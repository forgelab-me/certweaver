package stacks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"unicode"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp/capability"
	"github.com/go-git/go-git/v5/plumbing/transport"
	gitssh "github.com/go-git/go-git/v5/plumbing/transport/ssh"
	"github.com/go-git/go-git/v5/storage/memory"
)

// Repo is a Git repository holding compose files.
type Repo struct {
	URL     string
	Branch  string // empty: the remote default branch
	KeyFile string // SSH private key for this repository; empty: the default key
	Path    string // only read compose files under this directory; empty: the whole repository
}

// Name is a short label for the logs.
func (r Repo) Name() string {
	n := strings.TrimSuffix(path.Base(strings.ReplaceAll(strings.TrimRight(r.URL, "/"), ":", "/")), ".git")
	if n == "" || n == "." || n == "/" {
		return r.URL
	}
	return n
}

// ParseRepos reads a list of repositories separated by commas or whitespace. Each entry is a
// URL optionally followed by ;key=value options: key (private key file), branch, path.
//
//	git@github.com:org/stacks.git;key=/run/secrets/stacks_key;branch=main;path=prod
func ParseRepos(spec string) ([]Repo, error) {
	var out []Repo
	for _, entry := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		parts := strings.Split(entry, ";")
		r := Repo{URL: parts[0]}
		if r.URL == "" {
			return nil, fmt.Errorf("empty repository URL in %q", entry)
		}
		for _, opt := range parts[1:] {
			k, v, ok := strings.Cut(opt, "=")
			if !ok || v == "" {
				return nil, fmt.Errorf("repository %s: invalid option %q (expected key=value)", r.URL, opt)
			}
			switch strings.ToLower(k) {
			case "key":
				r.KeyFile = v
			case "branch":
				r.Branch = v
			case "path":
				r.Path = strings.Trim(v, "/")
			default:
				return nil, fmt.Errorf("repository %s: unknown option %q (key, branch, path)", r.URL, k)
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// Syncer brings a local checkout of a repository up to date. It is an interface so tests do not
// need a Git server.
type Syncer interface {
	Sync(ctx context.Context, r Repo, dir string) error
}

// GoGit synchronises repositories with go-git: no git or ssh binary is needed, which keeps the
// image distroless. It is read-only towards the remote (clone and fetch only).
type GoGit struct {
	DefaultKey []byte // content of the default SSH deploy key
	KnownHosts string // known_hosts file; required for SSH remotes

	// Clone replaces git.PlainCloneContext (tests only).
	Clone func(ctx context.Context, path string, isBare bool, o *git.CloneOptions) (*git.Repository, error)
}

func (g GoGit) auth(r Repo) (transport.AuthMethod, error) {
	ep, err := transport.NewEndpoint(r.URL)
	if err != nil {
		return nil, fmt.Errorf("repository URL: %w", err)
	}
	if ep.Protocol != "ssh" {
		return nil, nil // https (public) or file
	}
	var key []byte
	switch {
	case r.KeyFile != "":
		if key, err = os.ReadFile(r.KeyFile); err != nil {
			return nil, fmt.Errorf("deploy key: %w", err)
		}
	case len(g.DefaultKey) > 0:
		key = g.DefaultKey
	default:
		return nil, errors.New("SSH repository without a deploy key (GIT_SSH_KEY_FILE or ;key=... option)")
	}
	if g.KnownHosts == "" {
		return nil, errors.New("SSH repository without GIT_KNOWN_HOSTS_FILE (create it with: ssh-keyscan <host> > known_hosts)")
	}
	user := ep.User
	if user == "" {
		user = "git"
	}
	pk, err := gitssh.NewPublicKeys(user, key, "")
	if err != nil {
		return nil, fmt.Errorf("deploy key: %w", err)
	}
	cb, err := gitssh.NewKnownHostsCallback(g.KnownHosts)
	if err != nil {
		return nil, fmt.Errorf("known_hosts: %w", err)
	}
	pk.HostKeyCallback = cb
	return pk, nil
}

// azureHost reports whether the repository lives on Azure DevOps, whose server needs go-git's
// multi_ack capabilities and does not follow incremental fetches reliably.
func azureHost(rawURL string) bool {
	ep, err := transport.NewEndpoint(rawURL)
	if err != nil {
		return false
	}
	h := strings.ToLower(ep.Host)
	return h == "dev.azure.com" || h == "ssh.dev.azure.com" || strings.HasSuffix(h, ".visualstudio.com")
}

var quirkMu sync.Mutex

// applyQuirks adapts go-git's global capability list to the server, and returns the function that
// restores it. Azure DevOps requires multi_ack and multi_ack_detailed, which go-git lists as
// unsupported by default (see go-git's Azure DevOps example).
func applyQuirks(rawURL string) (restore func()) {
	quirkMu.Lock()
	saved := transport.UnsupportedCapabilities
	if azureHost(rawURL) {
		transport.UnsupportedCapabilities = []capability.Capability{capability.ThinPack}
	}
	return func() {
		transport.UnsupportedCapabilities = saved
		quirkMu.Unlock()
	}
}

// Sync brings dir up to date with the remote branch. The last good checkout is never lost: a new
// clone is made next to it and only replaces it once complete.
func (g GoGit) Sync(ctx context.Context, r Repo, dir string) error {
	auth, err := g.auth(r)
	if err != nil {
		return err
	}
	restore := applyQuirks(r.URL)
	defer restore()

	repo, err := git.PlainOpen(dir)
	if err != nil {
		if !errors.Is(err, git.ErrRepositoryNotExists) {
			_ = os.RemoveAll(dir) // unreadable checkout: start again
		}
		return g.freshClone(ctx, r, auth, dir)
	}

	_, updErr := g.update(ctx, repo, r, auth)
	if updErr == nil {
		return nil
	}
	// Incremental updates are the fragile part (shallow history, some servers): a clean clone replaces
	// the checkout. If that fails too (server down), the previous checkout stays in place.
	if err := g.freshClone(ctx, r, auth, dir); err != nil {
		return fmt.Errorf("update: %v; fresh clone: %w", updErr, err)
	}
	return nil
}

// update fetches the branch checked out in repo, unless the remote did not move. On Azure DevOps it
// refuses to fetch incrementally (reported by go-git as unreliable) and asks for a fresh clone.
func (g GoGit) update(ctx context.Context, repo *git.Repository, r Repo, auth transport.AuthMethod) (bool, error) {
	head, err := repo.Head()
	if err != nil {
		return false, fmt.Errorf("checkout without HEAD: %w", err)
	}
	branch := head.Name()

	// One cheap round trip tells whether anything changed (the advertised refs, no negotiation).
	rem := git.NewRemote(memory.NewStorage(), &config.RemoteConfig{Name: "origin", URLs: []string{r.URL}})
	refs, err := rem.ListContext(ctx, &git.ListOptions{Auth: auth})
	if err != nil {
		return false, fmt.Errorf("list remote: %w", err)
	}
	var remoteHash plumbing.Hash
	for _, ref := range refs {
		if ref.Name() == branch {
			remoteHash = ref.Hash()
		}
	}
	if remoteHash.IsZero() {
		return false, fmt.Errorf("branch %s not found on the remote", branch.Short())
	}
	if remoteHash == head.Hash() {
		return true, nil
	}
	if azureHost(r.URL) {
		return false, errors.New("Azure DevOps: replacing the checkout instead of fetching")
	}

	remote := plumbing.NewRemoteReferenceName("origin", branch.Short())
	err = repo.FetchContext(ctx, &git.FetchOptions{
		RemoteName: "origin",
		RefSpecs:   []config.RefSpec{config.RefSpec(fmt.Sprintf("+%s:%s", branch, remote))},
		Depth:      1,
		Auth:       auth,
		Force:      true,
	})
	if err != nil && !errors.Is(err, git.NoErrAlreadyUpToDate) {
		return false, fmt.Errorf("fetch: %w", err)
	}
	ref, err := repo.Reference(remote, true)
	if err != nil {
		return false, fmt.Errorf("remote branch %s: %w", branch.Short(), err)
	}
	wt, err := repo.Worktree()
	if err != nil {
		return false, err
	}
	if err := wt.Reset(&git.ResetOptions{Commit: ref.Hash(), Mode: git.HardReset}); err != nil {
		return false, fmt.Errorf("update checkout: %w", err)
	}
	return false, nil
}

// freshClone clones into dir+".new" and swaps it in once complete. It tries a shallow clone first
// (small and fast) and a full one if the server cannot serve it (a shallow request some servers
// answer with a pack that lacks the commit: "object not found").
func (g GoGit) freshClone(ctx context.Context, r Repo, auth transport.AuthMethod, dir string) error {
	clone := g.Clone
	if clone == nil {
		clone = git.PlainCloneContext
	}
	tmp := dir + ".new"
	defer os.RemoveAll(tmp)

	var errs []error
	for _, depth := range []int{1, 0} {
		_ = os.RemoveAll(tmp)
		opts := &git.CloneOptions{URL: r.URL, Auth: auth, Depth: depth, SingleBranch: true}
		if r.Branch != "" {
			opts.ReferenceName = plumbing.NewBranchReferenceName(r.Branch)
		}
		if _, err := clone(ctx, tmp, false, opts); err != nil {
			errs = append(errs, fmt.Errorf("clone (depth %d): %w", depth, err))
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
			return err
		}
		_ = os.RemoveAll(dir)
		return os.Rename(tmp, dir)
	}
	return errors.Join(errs...)
}

// checkoutDir is a stable directory for a repository under base.
func checkoutDir(base string, r Repo) string {
	h := sha256.Sum256([]byte(r.URL + "\x00" + r.Branch))
	return filepath.Join(base, r.Name()+"-"+hex.EncodeToString(h[:4]))
}
