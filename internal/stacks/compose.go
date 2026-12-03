// Package stacks reads Docker Compose files from Git repositories and derives the certificates
// they need, before any container exists. Names come from Traefik router rules (Host(...)) and
// from certweaver.* labels; every name gets its own certificate.
package stacks

import (
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Service is a compose service reduced to what certweaver needs.
type Service struct {
	Name   string
	Labels map[string]string
}

// ParseCompose reads the services of a compose file. Labels may be a map or a list of
// "key=value" strings, on the service or under deploy (Swarm).
func ParseCompose(data []byte) ([]Service, error) {
	var doc struct {
		Services map[string]struct {
			Labels any `yaml:"labels"`
			Deploy struct {
				Labels any `yaml:"labels"`
			} `yaml:"deploy"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid compose file: %w", err)
	}
	names := make([]string, 0, len(doc.Services))
	for n := range doc.Services {
		names = append(names, n)
	}
	sort.Strings(names)

	out := make([]Service, 0, len(names))
	for _, n := range names {
		s := doc.Services[n]
		l := map[string]string{}
		for k, v := range toLabels(s.Deploy.Labels) {
			l[k] = v
		}
		for k, v := range toLabels(s.Labels) { // service labels win over deploy labels
			l[k] = v
		}
		out = append(out, Service{Name: n, Labels: l})
	}
	return out, nil
}

func toLabels(v any) map[string]string {
	out := map[string]string{}
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if val == nil {
				out[k] = ""
				continue
			}
			out[k] = fmt.Sprint(val)
		}
	case []any:
		for _, item := range t {
			s := fmt.Sprint(item)
			k, val, _ := strings.Cut(s, "=")
			out[strings.TrimSpace(k)] = val
		}
	}
	return out
}
