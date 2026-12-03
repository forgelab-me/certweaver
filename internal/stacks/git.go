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
	"unicode"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/transport"
	gitssh "github.com/go-git/go-git/v5/plumbing/transport/ssh"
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

func (g GoGit) Sync(ctx context.Context, r Repo, dir string) error {
	auth, err := g.auth(r)
	if err != nil {
		return err
	}
	repo, err := git.PlainOpen(dir)
	if errors.Is(err, git.ErrRepositoryNotExists) {
		opts := &git.CloneOptions{URL: r.URL, Auth: auth, Depth: 1, SingleBranch: true}
		if r.Branch != "" {
			opts.ReferenceName = plumbing.NewBranchReferenceName(r.Branch)
		}
		_, err = git.PlainCloneContext(ctx, dir, false, opts)
		if err != nil {
			_ = os.RemoveAll(dir) // do not leave a half clone behind
			return fmt.Errorf("clone: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("open checkout: %w", err)
	}

	head, err := repo.Head()
	if err != nil {
		return fmt.Errorf("checkout without HEAD: %w", err)
	}
	branch := head.Name()
	remote := plumbing.NewRemoteReferenceName("origin", branch.Short())
	err = repo.FetchContext(ctx, &git.FetchOptions{
		RemoteName: "origin",
		RefSpecs:   []config.RefSpec{config.RefSpec(fmt.Sprintf("+%s:%s", branch, remote))},
		Depth:      1,
		Auth:       auth,
		Force:      true,
	})
	if err != nil && !errors.Is(err, git.NoErrAlreadyUpToDate) {
		return fmt.Errorf("fetch: %w", err)
	}
	ref, err := repo.Reference(remote, true)
	if err != nil {
		return fmt.Errorf("remote branch %s: %w", branch.Short(), err)
	}
	wt, err := repo.Worktree()
	if err != nil {
		return err
	}
	if err := wt.Reset(&git.ResetOptions{Commit: ref.Hash(), Mode: git.HardReset}); err != nil {
		return fmt.Errorf("update checkout: %w", err)
	}
	return nil
}

// checkoutDir is a stable directory for a repository under base.
func checkoutDir(base string, r Repo) string {
	h := sha256.Sum256([]byte(r.URL + "\x00" + r.Branch))
	return filepath.Join(base, r.Name()+"-"+hex.EncodeToString(h[:4]))
}
