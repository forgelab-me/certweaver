package stacks

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/forgelab-me/certweaver/internal/labels"
	"github.com/forgelab-me/certweaver/internal/reconcile"
)

const maxComposeSize = 2 << 20

// composeFile is the default selection: compose.yaml, compose.yml, docker-compose.yaml,
// compose.prod.yml, docker-compose.override.yaml...
var composeFile = regexp.MustCompile(`^(docker-)?compose([.-].+)?\.ya?ml$`)

// ValidatePatterns checks the syntax of GIT_COMPOSE_FILES patterns.
func ValidatePatterns(patterns []string) error {
	for _, p := range patterns {
		if _, err := path.Match(p, ""); err != nil {
			return fmt.Errorf("GIT_COMPOSE_FILES: invalid pattern %q: %w", p, err)
		}
	}
	return nil
}

// isComposeFile decides whether a file is read. Without patterns, the default compose names are
// used. A pattern without "/" is matched against the file name; one with "/" against the path
// from the repository root (no "**": use the repository's path= option to narrow the search).
func isComposeFile(patterns []string, rel string) bool {
	name := path.Base(rel)
	if len(patterns) == 0 {
		return composeFile.MatchString(name)
	}
	for _, p := range patterns {
		target := name
		if strings.Contains(p, "/") {
			target = rel
		}
		if ok, _ := path.Match(p, target); ok {
			return true
		}
	}
	return false
}

// Source implements reconcile.Source over compose files stored in Git repositories.
type Source struct {
	Repos   []Repo
	Dir     string // where checkouts live (a volume: they are reused across restarts)
	Syncer  Syncer
	Options labels.Options
	// Files are glob patterns selecting the compose files (GIT_COMPOSE_FILES). Empty: the default
	// compose.y*ml / docker-compose.y*ml names.
	Files []string
	Log   *slog.Logger
	// MinInterval avoids fetching again when the reconciler runs several times in a row
	// (every Docker event triggers a pass). Zero means 15 seconds.
	MinInterval time.Duration

	mu       sync.Mutex
	lastSync map[string]time.Time
	lastErr  map[string]error
}

func (s *Source) Name() string { return "git" }

func (s *Source) minInterval() time.Duration {
	if s.MinInterval > 0 {
		return s.MinInterval
	}
	return 15 * time.Second
}

// Wanted fetches the repositories, then returns one want per name found in their compose files.
// When a repository cannot be fetched, the last checkout (if any) is still read and the error
// is returned along with the wants, so a Git outage never makes certificates disappear.
func (s *Source) Wanted(ctx context.Context) ([]reconcile.Want, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastSync == nil {
		s.lastSync, s.lastErr = map[string]time.Time{}, map[string]error{}
	}

	var wants []reconcile.Want
	var errs []error
	for _, repo := range s.Repos {
		dir := checkoutDir(s.Dir, repo)
		if time.Since(s.lastSync[repo.URL]) >= s.minInterval() {
			sctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			err := s.Syncer.Sync(sctx, repo, dir)
			cancel()
			s.lastSync[repo.URL], s.lastErr[repo.URL] = time.Now(), err
		}
		if err := s.lastErr[repo.URL]; err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", repo.Name(), err))
		}
		if _, statErr := os.Stat(dir); statErr != nil && s.lastErr[repo.URL] != nil {
			continue // never fetched and the fetch failed: the error above says why
		}
		w, err := s.read(repo, dir)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", repo.Name(), err))
		}
		wants = append(wants, w...)
	}
	return wants, errors.Join(errs...)
}

func (s *Source) read(repo Repo, dir string) ([]reconcile.Want, error) {
	root := dir
	if repo.Path != "" {
		root = filepath.Join(dir, filepath.FromSlash(repo.Path))
	}
	if _, err := os.Stat(root); err != nil {
		return nil, fmt.Errorf("nothing to read: %w", err)
	}

	var wants []reconcile.Want
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if !isComposeFile(s.Files, rel) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > maxComposeSize {
			s.Log.Warn("compose file skipped (unreadable or too large)", "repo", repo.Name(), "file", rel)
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		services, err := ParseCompose(data)
		if err != nil {
			s.Log.Warn("compose file skipped", "repo", repo.Name(), "file", rel, "err", err)
			return nil
		}
		for _, svc := range services {
			origin := fmt.Sprintf("git %s:%s#%s", repo.Name(), rel, svc.Name)
			specs, notes := labels.Specs(svc.Labels, s.Options)
			for _, n := range notes {
				s.Log.Warn("compose service", "origin", origin, "note", n)
			}
			for _, spec := range specs {
				wants = append(wants, reconcile.Want{Origin: origin, Spec: spec})
			}
		}
		return nil
	})
	if err != nil {
		return wants, err
	}
	// Stable order: the first declaration wins when two files ask for the same name.
	return wants, nil
}
