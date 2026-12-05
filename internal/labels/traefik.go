package labels

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Options controls how names are deduced.
type Options struct {
	// Domains restricts the names deduced from Traefik rules to these suffixes (e.g. "lab.local"
	// matches "app.lab.local"). Empty means nothing is deduced from Traefik: only services that
	// say certweaver.enable=true get a certificate. This protects the internal CA from public
	// names that another resolver (Let's Encrypt...) handles.
	Domains []string
}

// Allows reports whether a name is one of Domains (or below one). With no Domains nothing is allowed.
func (o Options) Allows(name string) bool { return o.allowed(name) }

func (o Options) allowed(name string) bool {
	name = strings.ToLower(name)
	for _, d := range o.Domains {
		d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "."))
		if d != "" && (name == d || strings.HasSuffix(name, "."+d)) {
			return true
		}
	}
	return false
}

// Specs returns one certificate spec per name wanted by a service (a container or a compose service), plus notes about things
// that were skipped (unresolved variables, invalid names) for the logs.
//
// Rules:
//   - certweaver.enable=false: nothing.
//   - certweaver.enable=true: the Traefik hosts, plus certweaver.cn and certweaver.san.
//   - no certweaver.enable: the Traefik hosts that match Options.Domains, unless traefik.enable=false.
//
// certweaver.template, .application and .key apply to every name of the service.
func Specs(l map[string]string, opts Options) (specs []Spec, notes []string) {
	explicit := false
	if v, ok := l[LabelEnable]; ok {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return nil, []string{fmt.Sprintf("%s: invalid value %q", LabelEnable, v)}
		}
		if !b {
			return nil, nil
		}
		explicit = true
	}
	if !explicit {
		if v := strings.TrimSpace(l["traefik.enable"]); strings.EqualFold(v, "false") {
			return nil, nil
		}
	}

	for _, k := range []string{LabelTemplate, LabelApplication, LabelKey} {
		if strings.Contains(l[k], "$") {
			return nil, []string{fmt.Sprintf("%s uses a variable that cannot be resolved from Git: service skipped", k)}
		}
	}

	var names []string
	for _, h := range TraefikHosts(l) {
		name, ok := Expand(h)
		if !ok {
			notes = append(notes, fmt.Sprintf("host %q has an unresolved variable: skipped (set certweaver.cn to name it)", h))
			continue
		}
		if explicit || opts.allowed(name) {
			names = append(names, name)
		}
	}
	if explicit {
		for _, k := range []string{LabelCN, LabelSAN} {
			for _, e := range strings.Split(l[k], ",") {
				e = strings.TrimSpace(e)
				if e == "" {
					continue
				}
				name, ok := Expand(e)
				if !ok {
					notes = append(notes, fmt.Sprintf("%s %q has an unresolved variable: skipped", k, e))
					continue
				}
				names = append(names, name)
			}
		}
	}

	seen := map[string]bool{}
	for _, n := range names {
		spec, err := ForName(n, l)
		if err != nil {
			notes = append(notes, err.Error())
			continue
		}
		if seen[spec.Key()] {
			continue
		}
		seen[spec.Key()] = true
		specs = append(specs, spec)
	}
	return specs, notes
}

var (
	traefikRuleKey = regexp.MustCompile(`^traefik\.(http|tcp)\.routers\..+\.rule$`)
	hostCall       = regexp.MustCompile(`\bHost(?:SNI)?\(([^)]*)\)`)
	quotedArg      = regexp.MustCompile("[`\"']([^`\"']*)[`\"']")
)

// TraefikHosts returns the names found in the Host(...) and HostSNI(...) matchers of the router
// rules of a service, in order of appearance. Regular expression matchers are ignored.
func TraefikHosts(labels map[string]string) []string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		if traefikRuleKey.MatchString(k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		for _, m := range hostCall.FindAllStringSubmatch(labels[k], -1) {
			for _, q := range quotedArg.FindAllStringSubmatch(m[1], -1) {
				if h := strings.TrimSpace(q[1]); h != "" && h != "*" {
					out = append(out, h)
				}
			}
		}
	}
	return out
}

var varRef = regexp.MustCompile(`\$(\$|\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?-)([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))`)

// Expand resolves what compose interpolation can resolve without an environment:
// "$$" and the default forms ${VAR:-default} and ${VAR-default}. The bool is false when a
// variable remains unresolved (its value lives in the deployment tool, not in Git).
func Expand(s string) (string, bool) {
	ok := true
	out := varRef.ReplaceAllStringFunc(s, func(m string) string {
		sub := varRef.FindStringSubmatch(m)
		switch {
		case sub[1] == "$":
			return "$"
		case sub[3] != "": // ${VAR:-default} / ${VAR-default}: the variable is unset here
			return sub[4]
		default:
			ok = false
			return m
		}
	})
	return out, ok
}

// Relevant reports whether a container may need a certificate: it says certweaver.enable, or it
// has a Traefik router rule (names then follow the DOMAINS filter).
func Relevant(l map[string]string) bool {
	if _, ok := l[LabelEnable]; ok {
		return true
	}
	for k := range l {
		if traefikRuleKey.MatchString(k) {
			return true
		}
	}
	return false
}
