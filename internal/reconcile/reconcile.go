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
	"github.com/forgelab-me/certweaver/internal/state"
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

// Deleter removes a certificate from Cert Manager (optional, DELETE_REPLACED).
type Deleter interface {
	DeleteCertificate(ctx context.Context, id string) (pending bool, err error)
}

// Finder looks for a certificate already present in Cert Manager (optional).
type Finder interface {
	FindCertificate(ctx context.Context, commonName, applicationID string) (*infisical.Existing, error)
}

type Reconciler struct {
	Lister   Lister   // running containers carrying labels (optional)
	Sources  []Source // additional sources, e.g. compose files read from Git
	Enroller Enroller
	Importer Importer
	// Finder lets a certificate missing from the state be adopted when Cert Manager already holds a
	// valid one (state lost, certificate imported by hand) instead of issuing a duplicate. Optional.
	Finder Finder
	// Deleter, when set, deletes the certificate a renewal replaces. A failed deletion is retried on the
	// next passes; it never prevents the new certificate from being used.
	Deleter Deleter
	State   *state.Store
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

	mu             sync.Mutex
	lastFail       map[string]time.Time
	searchDisabled bool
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

// Run does one full pass. An error on one certificate does not prevent the others.
func (r *Reconciler) Run(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lastFail == nil {
		r.lastFail = map[string]time.Time{}
	}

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

	now := r.now()
	for _, key := range keys {
		d := wanted[key]
		log := r.Log.With("cn", d.spec.CN, "origin", d.origin)

		r.purge(ctx, key, log)
		reason, need := r.needsIssue(key, d.spec, now)
		if !need {
			log.Debug("certificate up to date")
			continue
		}
		if reason == "new certificate" {
			adopted, err := r.adopt(ctx, key, d.spec, now, log)
			if err != nil {
				log.Error("looking for an existing certificate failed, retrying later", "err", err)
				errs = append(errs, fmt.Errorf("%s: %w", d.spec.CN, err))
				continue
			}
			if adopted {
				continue
			}
		}
		if t, failed := r.lastFail[key]; failed && now.Sub(t) < r.RetryAfter {
			log.Debug("recent failure, retrying later", "retry_in", r.RetryAfter-now.Sub(t))
			continue
		}
		if r.DryRun {
			log.Info("dry-run: a certificate is needed, no call made", "reason", reason,
				"template", d.spec.Template, "application", d.spec.Application)
			continue
		}
		log.Info("issuing certificate", "reason", reason, "template", d.spec.Template)
		if err := r.issue(ctx, key, d.spec, log); err != nil {
			r.lastFail[key] = now
			log.Error("issuance failed", "err", err)
			errs = append(errs, fmt.Errorf("%s: %w", d.spec.CN, err))
			continue
		}
		delete(r.lastFail, key)
	}
	return errors.Join(errs...)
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

func (r *Reconciler) needsIssue(key string, spec labels.Spec, now time.Time) (string, bool) {
	e, ok := r.State.Get(key)
	switch {
	case !ok:
		return "new certificate", true
	case e.SpecHash != spec.Hash():
		return "parameters changed", true
	case e.NotAfter.Sub(now) < r.RenewBefore:
		return fmt.Sprintf("expires on %s", e.NotAfter.Format("2006-01-02")), true
	}
	return "", false
}

func (r *Reconciler) issue(ctx context.Context, key string, spec labels.Spec, log *slog.Logger) error {
	keyPEM, csrPEM, err := pki.Generate(pki.Request{
		CommonName: spec.CN, DNSNames: spec.DNSNames, IPs: spec.IPs, KeyType: spec.KeyType,
	})
	if err != nil {
		return err
	}
	res, err := r.Enroller.Enroll(ctx, csrPEM, spec.Template)
	if err != nil {
		return fmt.Errorf("ADCS enrollment: %w", err)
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
		return err
	}

	entry := state.Entry{
		SpecHash: spec.Hash(), CertificateID: imp.CertificateID, Serial: res.Serial,
		NotAfter: res.NotAfter, IssuedAt: r.now(),
	}
	if old, ok := r.State.Get(key); ok {
		if r.Deleter != nil {
			entry.Replaced = old.Replaced
			if old.CertificateID != "" && old.CertificateID != imp.CertificateID {
				entry.Replaced = append(entry.Replaced, old.CertificateID)
			}
		} else if old.CertificateID != "" {
			log.Info("the previous certificate is still in Cert Manager, delete it if you no longer need it "+
				"(or set DELETE_REPLACED=true)", "old_certificate_id", old.CertificateID)
		}
	}
	if err := r.State.Put(key, entry); err != nil {
		// The certificate is already in Infisical: report it, the next pass will issue a new one.
		return fmt.Errorf("saving the state: %w", err)
	}
	log.Info("certificate issued and imported", "certificate_id", imp.CertificateID,
		"not_after", res.NotAfter.Format(time.RFC3339), "serial", res.Serial)
	r.purge(ctx, key, log)
	return nil
}

// purge deletes from Cert Manager the certificates replaced by the current one. Only certificates that
// certweaver itself issued or adopted and then replaced are ever deleted. Failures are logged and retried
// on the next pass.
func (r *Reconciler) purge(ctx context.Context, key string, log *slog.Logger) {
	if r.Deleter == nil || r.DryRun {
		return
	}
	e, ok := r.State.Get(key)
	if !ok || len(e.Replaced) == 0 {
		return
	}
	var left []string
	for _, id := range e.Replaced {
		if id == e.CertificateID {
			continue // never delete the certificate in use
		}
		pending, err := r.Deleter.DeleteCertificate(ctx, id)
		if err != nil {
			log.Warn("could not delete the replaced certificate, retrying later", "certificate_id", id, "err", err)
			left = append(left, id)
			continue
		}
		if pending {
			log.Info("deletion of the replaced certificate waits for approval in Cert Manager", "certificate_id", id)
			continue
		}
		log.Info("replaced certificate deleted from Cert Manager", "certificate_id", id)
	}
	e.Replaced = left
	if err := r.State.Put(key, e); err != nil {
		log.Warn("saving the state failed", "err", err)
	}
}

// adopt records a certificate already present in Cert Manager instead of issuing a new one. It returns
// true when the certificate is covered (so nothing must be issued). A failure other than "search not
// allowed" is returned: issuing blindly could duplicate a certificate that exists.
func (r *Reconciler) adopt(ctx context.Context, key string, spec labels.Spec, now time.Time, log *slog.Logger) (bool, error) {
	if r.Finder == nil || r.searchDisabled {
		return false, nil
	}
	ex, err := r.Finder.FindCertificate(ctx, spec.CN, spec.Application)
	if errors.Is(err, infisical.ErrSearchUnavailable) {
		r.searchDisabled = true
		log.Warn("cannot search Cert Manager, existing certificates will not be adopted "+
			"(grant the identity certificate read access, or set ADOPT_EXISTING=false)", "err", err)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if ex == nil {
		return false, nil
	}
	if !ex.HasPrivateKey {
		log.Info("a certificate exists in Cert Manager but without its private key, issuing a new one",
			"certificate_id", ex.ID)
		return false, nil
	}
	if !coversNames(ex, spec) {
		log.Info("a certificate exists in Cert Manager but does not cover the wanted names, issuing a new one",
			"certificate_id", ex.ID, "alt_names", ex.AltNames)
		return false, nil
	}
	if ex.NotAfter.Sub(now) < r.RenewBefore {
		log.Info("a certificate exists in Cert Manager but expires too soon, issuing a new one",
			"certificate_id", ex.ID, "not_after", ex.NotAfter.Format("2006-01-02"))
		return false, nil
	}
	if r.DryRun {
		log.Info("dry-run: already in Cert Manager, it would be adopted (no certificate issued)",
			"certificate_id", ex.ID, "not_after", ex.NotAfter.Format("2006-01-02"))
		return true, nil
	}
	err = r.State.Put(key, state.Entry{
		SpecHash: spec.Hash(), CertificateID: ex.ID, Serial: ex.SerialNumber,
		NotAfter: ex.NotAfter, IssuedAt: now,
	})
	if err != nil {
		return false, fmt.Errorf("saving the state: %w", err)
	}
	log.Info("certificate already in Cert Manager, adopted (nothing issued)",
		"certificate_id", ex.ID, "not_after", ex.NotAfter.Format(time.RFC3339), "serial", ex.SerialNumber)
	return true, nil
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
