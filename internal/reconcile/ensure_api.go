package reconcile

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/forgelab-me/certweaver/internal/labels"
)

// State is where a certificate asked through EnsureCertificate stands.
type State string

const (
	StateReady   State = "ready"   // Cert Manager holds a valid certificate
	StatePending State = "pending" // being issued: ask again
	StateFailed  State = "failed"  // the issuance failed; not retried before RetryAfter
	StateRefused State = "refused" // the request itself is not allowed
)

// Outcome is the answer of EnsureCertificate.
type Outcome struct {
	State    State
	NotAfter time.Time // StateReady
	Reason   string    // StateFailed, StateRefused
}

const (
	// jobTimeout bounds one issuance started by the API: the AD CS and Cert Manager calls each have their own
	// shorter limits, this only keeps a stuck call from holding the reconciler forever.
	jobTimeout = 5 * time.Minute
	// jobKeep is how long the result of a finished job is still served to a caller that comes back for it.
	jobKeep = time.Minute
	// maxReason bounds the error text given back to a caller.
	maxReason = 500
)

// apiJob is one issuance running (or just finished) for a name asked through the API.
type apiJob struct {
	done     chan struct{}
	finished time.Time
	res      ensureResult
	err      error
}

// EnsureCertificate makes sure Cert Manager holds a valid certificate for a name, for the API: the same
// look-up-then-issue as a pass of the reconciler, on demand, for one name (the certificate carries that name as
// its CN and its only SAN). It is idempotent and safe to call again and again: concurrent calls for the same
// name share one issuance, a certificate that exists is reused and not even the AD CS is contacted.
//
// It answers within about wait: StateReady when the certificate is there, StatePending when the issuance is
// still running (it goes on in the background; ask again). A name outside DOMAINS, an IP address, an
// application outside AllowedApplications are refused before anything else is done.
func (r *Reconciler) EnsureCertificate(ctx context.Context, commonName, application string, wait time.Duration) Outcome {
	spec, refused := r.apiSpec(commonName, application)
	if refused != "" {
		return Outcome{State: StateRefused, Reason: refused}
	}
	key := spec.Key() + "@" + strings.ToLower(spec.Application)

	r.jobMu.Lock()
	if r.jobs == nil {
		r.jobs = map[string]*apiJob{}
	}
	j := r.jobs[key]
	if j != nil && !j.finished.IsZero() && time.Since(j.finished) > jobKeep {
		j = nil // too old to still be the truth
	}
	if j == nil {
		j = &apiJob{done: make(chan struct{})}
		r.jobs[key] = j
		go r.runJob(key, spec, j)
	}
	r.jobMu.Unlock()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-j.done:
	case <-timer.C:
		return Outcome{State: StatePending}
	case <-ctx.Done():
		return Outcome{State: StatePending}
	}

	// The result is served to the callers that were waiting for it, then forgotten: the next call looks again.
	r.jobMu.Lock()
	if r.jobs[key] == j {
		delete(r.jobs, key)
	}
	res, err := j.res, j.err
	r.jobMu.Unlock()
	return outcomeOf(res, err)
}

// apiSpec builds the spec of a name asked through the API, or says why it is refused.
func (r *Reconciler) apiSpec(commonName, application string) (labels.Spec, string) {
	name := strings.TrimSpace(commonName)
	if name == "" {
		return labels.Spec{}, "common_name is required"
	}
	spec, err := labels.ForName(name, nil)
	if err != nil {
		return labels.Spec{}, err.Error()
	}
	if len(spec.IPs) > 0 {
		return labels.Spec{}, "IP addresses are not supported: ask for a DNS name"
	}
	if !(labels.Options{Domains: r.Domains}).Allows(spec.CN) {
		return labels.Spec{}, fmt.Sprintf("%q is outside the domains this certweaver issues for", spec.CN)
	}
	app := strings.TrimSpace(application)
	if app == "" {
		app = r.DefaultApplication
	}
	if app == "" {
		return labels.Spec{}, "application_id is required (no default application is configured)"
	}
	if len(r.AllowedApplications) > 0 && !containsFold(r.AllowedApplications, app) {
		return labels.Spec{}, fmt.Sprintf("application %q is not one this certweaver may import into", app)
	}
	spec.Application = app
	spec.Template = r.DefaultTemplate
	if spec.Template == "" {
		return labels.Spec{}, "no template is configured (ADCS_TEMPLATE)"
	}
	return spec, ""
}

func (r *Reconciler) runJob(key string, spec labels.Spec, j *apiJob) {
	ctx, cancel := context.WithTimeout(context.Background(), jobTimeout)
	defer cancel()
	log := r.Log.With("cn", spec.CN, "origin", "api")
	r.mu.Lock() // one issuance at a time, and never during a pass
	r.initLocked()
	res, err := r.ensureDetailed(ctx, key, spec, log)
	r.mu.Unlock()
	r.jobMu.Lock()
	j.res, j.err, j.finished = res, err, time.Now()
	r.jobMu.Unlock()
	close(j.done)
}

func outcomeOf(res ensureResult, err error) Outcome {
	switch {
	case err != nil:
		return Outcome{State: StateFailed, Reason: truncate(err.Error())}
	case res.Throttled:
		reason := res.Reason
		if reason == "" {
			reason = "the last issuance failed"
		}
		return Outcome{State: StateFailed, Reason: truncate("recent failure, not retried yet: " + reason)}
	case res.Valid:
		return Outcome{State: StateReady, NotAfter: res.NotAfter}
	}
	return Outcome{State: StateFailed, Reason: "nothing was issued (dry-run)"}
}

func truncate(s string) string {
	if len(s) > maxReason {
		return s[:maxReason] + "..."
	}
	return s
}

func containsFold(list []string, v string) bool {
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), v) {
			return true
		}
	}
	return false
}
