// Package labels interprets the certweaver.* Docker labels of a container.
package labels

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/forgelab-me/certweaver/internal/pki"
)

const (
	Prefix           = "certweaver."
	LabelEnable      = Prefix + "enable"
	LabelCN          = Prefix + "cn"
	LabelSAN         = Prefix + "san"
	LabelTemplate    = Prefix + "template"
	LabelApplication = Prefix + "application"
	LabelKey         = Prefix + "key"
)

var dnsRe = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9_]([A-Za-z0-9_.-]*[A-Za-z0-9_])?$`)

// Spec describes the certificate a container asks for.
type Spec struct {
	CN          string
	DNSNames    []string
	IPs         []net.IP
	Template    string // empty = the default template from the configuration
	Application string // empty = the default Infisical application
	KeyType     pki.KeyType
}

// Key identifies the certificate (one certificate per CN).
func (s Spec) Key() string { return strings.ToLower(s.CN) }

// Hash changes as soon as a parameter that requires a new certificate changes.
func (s Spec) Hash() string {
	ips := make([]string, len(s.IPs))
	for i, ip := range s.IPs {
		ips[i] = ip.String()
	}
	h := sha256.Sum256([]byte(strings.Join([]string{
		s.Key(), strings.Join(s.DNSNames, ","), strings.Join(ips, ","),
		s.Template, s.Application, string(s.KeyType),
	}, "|")))
	return hex.EncodeToString(h[:])[:16]
}

// Parse reads the labels of a container that gives certweaver.cn: one certificate carrying the CN and
// the SANs. enabled=false (without an error) means the container is not concerned. Without a
// certweaver.cn, callers use Specs, which reads the Traefik Host(...) rules instead.
func Parse(l map[string]string) (spec Spec, enabled bool, err error) {
	raw, ok := l[LabelEnable]
	if !ok {
		return Spec{}, false, nil
	}
	on, perr := strconv.ParseBool(strings.TrimSpace(raw))
	if perr != nil {
		return Spec{}, false, fmt.Errorf("%s: invalid value %q", LabelEnable, raw)
	}
	if !on {
		return Spec{}, false, nil
	}

	cn := strings.TrimSpace(l[LabelCN])
	if cn == "" {
		return Spec{}, true, fmt.Errorf("label %s is missing", LabelCN)
	}
	kt, err := pki.ParseKeyType(l[LabelKey])
	if err != nil {
		return Spec{}, true, fmt.Errorf("%s: %w", LabelKey, err)
	}

	spec = Spec{
		CN:          cn,
		Template:    strings.TrimSpace(l[LabelTemplate]),
		Application: strings.TrimSpace(l[LabelApplication]),
		KeyType:     kt,
	}

	// The CN is always added to the SANs (browsers ignore a CN on its own).
	entries := []string{cn}
	entries = append(entries, strings.Split(l[LabelSAN], ",")...)
	seenDNS := map[string]bool{}
	seenIP := map[string]bool{}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if ip := net.ParseIP(e); ip != nil {
			if !seenIP[ip.String()] {
				seenIP[ip.String()] = true
				spec.IPs = append(spec.IPs, ip)
			}
			continue
		}
		if !dnsRe.MatchString(e) {
			return Spec{}, true, fmt.Errorf("invalid CN or SAN %q", e)
		}
		name := strings.ToLower(e)
		if !seenDNS[name] {
			seenDNS[name] = true
			spec.DNSNames = append(spec.DNSNames, name)
		}
	}
	sort.Strings(spec.DNSNames)
	sort.Slice(spec.IPs, func(i, j int) bool { return spec.IPs[i].String() < spec.IPs[j].String() })
	return spec, true, nil
}

// ForName builds the Spec of a certificate for exactly one name (a DNS name, possibly a
// wildcard, or an IP address), taking the template, application and key type from labels.
// This is the "one certificate per name" model used when names are read from compose files.
func ForName(name string, l map[string]string) (Spec, error) {
	name = strings.TrimSpace(name)
	kt, err := pki.ParseKeyType(l[LabelKey])
	if err != nil {
		return Spec{}, fmt.Errorf("%s: %w", LabelKey, err)
	}
	spec := Spec{
		CN:          strings.ToLower(name),
		Template:    strings.TrimSpace(l[LabelTemplate]),
		Application: strings.TrimSpace(l[LabelApplication]),
		KeyType:     kt,
	}
	if ip := net.ParseIP(name); ip != nil {
		spec.CN = ip.String()
		spec.IPs = []net.IP{ip}
		return spec, nil
	}
	if !dnsRe.MatchString(name) {
		return Spec{}, fmt.Errorf("invalid name %q", name)
	}
	spec.DNSNames = []string{spec.CN}
	return spec, nil
}
