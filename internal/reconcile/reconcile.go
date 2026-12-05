// Package reconcile compares the certificates wanted (Docker labels, compose files read from
// Git) with those already issued (state) and issues or renews what is missing.
package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/forgelab-me/certweaver/internal/adcs"
	"github.com/forgelab-me/certweaver/internal/dockerwatch"
	"github.com/forgelab-me/certweaver/internal/infisical"
	"github.com/forgelab-me/certweaver/internal/labels"
	"github.com/forgelab-me/certweaver/internal/pki"
)

type Lister interface {
	ListLabeled(ctx context.Context) ([]dockerwatch.Container, error)
}

// Want is one certificate asked for by a source (a container, a compose file in Git...).
type Want struct {
	Origin string // human readable, for the logs: container name, repo:path#service
	Spec   labels.Spec
}

// Source yields the certificates wanted. Defaults (template, application) are applied by the
// reconciler.
type Source interface {
	Name() string
	Wanted(ctx context.Context) ([]Want, error)
}

type Enroller interface {
	Enroll(ctx context.Context, csrPEM []byte, template string) (*adcs.Result, error)
}

type Importer interface {
	ImportCertificate(ctx context.Context, r infisical.ImportRequest) (*infisical.ImportResult, error)
}

// Finder lists the active certificates of Cert Manager with a given common name. Cert Manager is the only
// record of what exists: certweaver keeps no state file, so every pass starts from what it finds there.
type Finder interface {
	FindCertificates(ctx context.Context, commonName, applicationID string) ([]infisical.Existing, error)
}

// Deleter removes a certificate from Cert Manager (optional, DELETE_REPLACED).
type Deleter interface {
	DeleteCertificate(ctx context.Context, id string) (pending bool, err error)
}

type Reconciler struct {
	Lister   Lister   // running containers carrying labels (optional)
	Sources  []Source // additional sources, e.g. compose files read from Git
	Enroller Enroller
	Importer Importer
	// Finder is required, except with DryRun (without Infisical credentials the dry-run cannot tell what
	// Cert Manager holds).
	Finder Finder
	// Deleter, when set, deletes the certificates replaced by the one in use: every other active certificate
	// with the same common name in the same application. A failed deletion is retried on the next passes.
	Deleter Deleter
	Log     *slog.Logger

	// Domains restricts the names deduced from Traefik rules of containers (and compose files)
	// that do not say certweaver.enable. Empty: nothing is deduced without certweaver.enable.
	Domains []string

	DefaultTemplate    string
	DefaultApplication string
	RenewBefore        time.Duration
	RetryAfter         time.Duration
	DryRun             bool
	Now                func() time.Time // replaceable in tests

	mu       sync.Mutex
	lastFail map[string]time.Time
	// fresh remembers, in memory only, until when a certificate was found valid, so that the events of a busy
	// host do not search Cert Manager again and again. Losing it only costs one search.
	fresh map[string]freshEntry
	// asked remembers the deletions that wait for an approval, so they are not requested again.
	asked map[string]bool
	// lastErr is why the last issuance of a key failed, for the API (see EnsureCertificate).
	lastErr map[string]string

	// AllowedApplications, when set, restricts the Cert Manager applications the API may target.
	AllowedApplications []string

	jobMu sync.Mutex
	jobs  map[string]*apiJob
}

// ensureResult is what ensureDetailed learned: whether Cert Manager holds a valid certificate for the key
// after the call (found or just issued), or why nothing was attempted.
type ensureResult struct {
	Valid     bool
	NotAfter  time.Time
	Throttled bool   // a recent failure: nothing was attempted
	Reason    string // the recent failure
}

type freshEntry struct {
	hash  string
	until time.Time
}

type desired struct {
	spec   labels.Spec
	origin string
}

func (r *Reconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Run does one full pass. An error on one certificate does not prevent the others. A pass is idempotent:
// running it twice in a row changes nothing the second time.
func (r *Reconciler) Run(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.initLocked()

	var errs []error
	var wants []Want
	if r.Lister != nil {
		containers, err := r.Lister.ListLabeled(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("docker: %w", err))
		} else {
			wants = append(wants, r.dockerWants(containers)...)
		}
	}
	for _, src := range r.Sources {
		w, err := src.Wanted(ctx)
		if err != nil {
			r.Log.Error("source unavailable", "source", src.Name(), "err", err)
			errs = append(errs, fmt.Errorf("%s: %w", src.Name(), err))
		}
		wants = append(wants, w...) // a source may return what it knows along with an error
	}
	if len(wants) == 0 && len(errs) > 0 {
		return errors.Join(errs...)
	}
	wanted := r.collect(wants)

	keys := make([]string, 0, len(wanted))
	for k := range wanted {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, key := range keys {
		d := wanted[key]
		if err := r.ensure(ctx, key, d.spec, r.Log.With("cn", d.spec.CN, "origin", d.origin)); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", d.spec.CN, err))
		}
	}
	return errors.Join(errs...)
}

// initLocked creates the maps. The caller holds r.mu.
func (r *Reconciler) initLocked() {
	if r.lastFail == nil {
		r.lastFail = map[string]time.Time{}
	}
	if r.fresh == nil {
		r.fresh = map[string]freshEntry{}
	}
	if r.asked == nil {
		r.asked = map[string]bool{}
	}
	if r.lastErr == nil {
		r.lastErr = map[string]string{}
	}
}

// ensure makes sure Cert Manager holds a valid certificate for the spec: it reuses the one it finds, or
// issues one, then (DELETE_REPLACED) deletes the others.
func (r *Reconciler) ensure(ctx context.Context, key string, spec labels.Spec, log *slog.Logger) error {
	_, err := r.ensureDetailed(ctx, key, spec, log)
	return err
}

// ensureDetailed is ensure, and tells what it found. The caller holds r.mu.
func (r *Reconciler) ensureDetailed(ctx context.Context, key string, spec labels.Spec, log *slog.Logger) (ensureResult, error) {
	now := r.now()
	if f, ok := r.fresh[key]; ok && f.hash == spec.Hash() && now.Before(f.until) {
		log.Debug("certificate up to date")
		return ensureResult{Valid: true, NotAfter: f.until.Add(r.RenewBefore)}, nil
	}
	if r.Finder == nil {
		if r.DryRun {
			log.Info("dry-run: Cert Manager is not consulted (no Infisical credentials), the certificate would be "+
				"looked up there and issued if missing", "template", spec.Template, "application", spec.Application)
			return ensureResult{}, nil
		}
		return ensureResult{}, errors.New("no way to look into Cert Manager")
	}

	found, err := r.Finder.FindCertificates(ctx, spec.CN, spec.Application)
	if errors.Is(err, infisical.ErrSearchUnavailable) {
		// Without the search we cannot know what exists, and issuing blindly would duplicate the certificate
		// on every pass.
		return ensureResult{}, fmt.Errorf("cannot look into Cert Manager: grant the Infisical identity certificate read access (%w)", err)
	}
	if err != nil {
		return ensureResult{}, err // transient: nothing is issued, the next pass retries
	}

	current, reason := pick(found, spec, now, r.RenewBefore)
	if current != nil {
		r.fresh[key] = freshEntry{hash: spec.Hash(), until: current.NotAfter.Add(-r.RenewBefore)}
		if r.DryRun {
			log.Info("dry-run: a valid certificate is in Cert Manager, nothing to issue",
				"certificate_id", current.ID, "not_after", current.NotAfter.Format("2006-01-02"))
			return ensureResult{Valid: true, NotAfter: current.NotAfter}, nil
		}
		log.Debug("certificate up to date", "certificate_id", current.ID)
		r.purge(ctx, current.ID, found, log)
		return ensureResult{Valid: true, NotAfter: current.NotAfter}, nil
	}

	if t, failed := r.lastFail[key]; failed && now.Sub(t) < r.RetryAfter {
		log.Debug("recent failure, retrying later", "retry_in", r.RetryAfter-now.Sub(t))
		return ensureResult{Throttled: true, Reason: r.lastErr[key]}, nil
	}
	if r.DryRun {
		log.Info("dry-run: a certificate is needed, no call made", "reason", reason,
			"template", spec.Template, "application", spec.Application)
		return ensureResult{}, nil
	}
	log.Info("issuing certificate", "reason", reason, "template", spec.Template)
	id, notAfter, err := r.issue(ctx, spec, log)
	if err != nil {
		r.lastFail[key] = now
		r.lastErr[key] = err.Error()
		log.Error("issuance failed", "err", err)
		return ensureResult{}, err
	}
	delete(r.lastFail, key)
	delete(r.lastErr, key)
	r.fresh[key] = freshEntry{hash: spec.Hash(), until: notAfter.Add(-r.RenewBefore)}
	r.purge(ctx, id, found, log)
	return ensureResult{Valid: true, NotAfter: notAfter}, nil
}

// pick returns the certificate to keep among those found: the valid one that expires last. Without one
// it says why a new certificate is needed.
func pick(found []infisical.Existing, spec labels.Spec, now time.Time, renewBefore time.Duration) (*infisical.Existing, string) {
	if len(found) == 0 {
		return nil, "no certificate in Cert Manager"
	}
	var best *infisical.Existing
	var why string
	for i := range found {
		c := &found[i]
		switch {
		case !c.HasPrivateKey:
			why = "the certificate in Cert Manager has no private key"
		case !coversNames(c, spec):
			why = "the certificate in Cert Manager does not cover the wanted names"
		case c.NotAfter.Sub(now) < renewBefore:
			why = fmt.Sprintf("expires on %s", c.NotAfter.Format("2006-01-02"))
		default:
			if best == nil || c.NotAfter.After(best.NotAfter) {
				best = c
			}
		}
	}
	return best, why
}

// dockerWants turns the labelled containers into wants (one certificate per container, the CN
// plus its SANs).
func (r *Reconciler) dockerWants(containers []dockerwatch.Container) []Want {
	sort.Slice(containers, func(i, j int) bool { return containers[i].Name < containers[j].Name })
	var out []Want
	for _, c := range containers {
		_, hasEnable := c.Labels[labels.LabelEnable]
		if !hasEnable || strings.TrimSpace(c.Labels[labels.LabelCN]) == "" {
			// No certweaver.cn (or no certweaver.enable at all): the names come from the Traefik
			// Host(...) rules, one certificate per name, as for compose files read from Git.
			specs, notes := labels.Specs(c.Labels, labels.Options{Domains: r.Domains})
			for _, n := range notes {
				r.Log.Warn("container labels", "container", c.Name, "note", n)
			}
			if len(specs) == 0 && hasEnable && !strings.EqualFold(strings.TrimSpace(c.Labels[labels.LabelEnable]), "false") {
				r.Log.Error("certweaver.enable without certweaver.cn and without a usable Traefik Host() rule, container ignored",
					"container", c.Name)
			}
			for _, s := range specs {
				out = append(out, Want{Origin: "container " + c.Name, Spec: s})
			}
			continue
		}
		spec, enabled, err := labels.Parse(c.Labels)
		if !enabled {
			continue
		}
		if err != nil {
			r.Log.Error("invalid labels, container ignored", "container", c.Name, "err", err)
			continue
		}
		out = append(out, Want{Origin: "container " + c.Name, Spec: spec})
	}
	return out
}

// collect applies the defaults and merges the wants by CN.
func (r *Reconciler) collect(wants []Want) map[string]desired {
	out := map[string]desired{}
	for _, w := range wants {
		spec := w.Spec
		if spec.Template == "" {
			spec.Template = r.DefaultTemplate
		}
		if spec.Application == "" {
			spec.Application = r.DefaultApplication
		}
		if spec.Template == "" {
			r.Log.Error("no template (certweaver.template label or ADCS_TEMPLATE), ignored",
				"origin", w.Origin, "cn", spec.CN)
			continue
		}
		key := spec.Key()
		if prev, dup := out[key]; dup {
			if prev.spec.Hash() != spec.Hash() {
				r.Log.Warn("same CN with different parameters, the first one wins",
					"cn", spec.CN, "kept", prev.origin, "ignored", w.Origin)
			}
			continue
		}
		out[key] = desired{spec: spec, origin: w.Origin}
	}
	return out
}

func (r *Reconciler) issue(ctx context.Context, spec labels.Spec, log *slog.Logger) (string, time.Time, error) {
	keyPEM, csrPEM, err := pki.Generate(pki.Request{
		CommonName: spec.CN, DNSNames: spec.DNSNames, IPs: spec.IPs, KeyType: spec.KeyType,
	})
	if err != nil {
		return "", time.Time{}, err
	}
	res, err := r.Enroller.Enroll(ctx, csrPEM, spec.Template)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("ADCS enrollment: %w", err)
	}
	for _, w := range res.Warnings {
		log.Warn("ADCS warning", "msg", w)
	}
	imp, err := r.Importer.ImportCertificate(ctx, infisical.ImportRequest{
		CertificatePEM: res.CertPEM,
		PrivateKeyPEM:  string(keyPEM),
		ChainPEM:       res.ChainPEM,
		FriendlyName:   spec.CN,
		ApplicationID:  spec.Application,
	})
	if err != nil {
		return "", time.Time{}, err
	}
	log.Info("certificate issued and imported", "certificate_id", imp.CertificateID,
		"not_after", res.NotAfter.Format(time.RFC3339), "serial", res.Serial)
	return imp.CertificateID, res.NotAfter, nil
}

// purge deletes from Cert Manager every certificate of the list except the one in use: they are the
// certificates the one in use replaced (earlier renewals, duplicates). A failed deletion is retried on the
// next pass since the certificate is found again.
func (r *Reconciler) purge(ctx context.Context, keep string, found []infisical.Existing, log *slog.Logger) {
	if r.Deleter == nil || r.DryRun {
		return
	}
	for _, c := range found {
		if c.ID == keep || r.asked[c.ID] {
			continue
		}
		pending, err := r.Deleter.DeleteCertificate(ctx, c.ID)
		if err != nil {
			log.Warn("could not delete the replaced certificate, retrying later", "certificate_id", c.ID, "err", err)
			continue
		}
		if pending {
			r.asked[c.ID] = true
			log.Info("deletion of the replaced certificate waits for approval in Cert Manager", "certificate_id", c.ID)
			continue
		}
		log.Info("replaced certificate deleted from Cert Manager", "certificate_id", c.ID,
			"not_after", c.NotAfter.Format("2006-01-02"))
	}
}

// coversNames reports whether the existing certificate carries every name of the spec. Infisical returns
// the SANs as one string ("DNS:a, DNS:b"), so it is read leniently; a certificate without any SAN data
// only covers a spec made of its own common name.
func coversNames(ex *infisical.Existing, spec labels.Spec) bool {
	have := map[string]bool{strings.ToLower(ex.CommonName): true}
	for _, f := range strings.FieldsFunc(ex.AltNames, func(c rune) bool { return c == ',' || c == ';' }) {
		f = strings.ToLower(strings.TrimSpace(f))
		for _, pre := range []string{"dns:", "ip address:", "ip:"} {
			f = strings.TrimPrefix(f, pre)
		}
		if f != "" {
			have[f] = true
		}
	}
	for _, n := range spec.DNSNames {
		if !have[strings.ToLower(n)] {
			return false
		}
	}
	for _, ip := range spec.IPs {
		if !have[ip.String()] {
			return false
		}
	}
	return true
}
