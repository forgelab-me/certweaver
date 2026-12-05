// Package config loads the configuration from environment variables.
// The secrets (ADCS_PASSWORD, INFISICAL_CLIENT_SECRET and GIT_SSH_KEY) also accept the
// Docker secrets convention: ADCS_PASSWORD_FILE=/run/secrets/adcs_password.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// minAPITokenLen is the shortest API token accepted: a short one can be guessed.
const minAPITokenLen = 24

type Config struct {
	DockerEnabled bool // watch running containers (default true)
	DockerHost    string

	// Compose files read from Git (optional): names are known before the containers exist.
	GitRepos      string // GIT_REPOS: URLs with optional ;key=...;branch=...;path=... options
	GitSSHKey     string // default SSH deploy key (content), secret: GIT_SSH_KEY or GIT_SSH_KEY_FILE
	GitKnownHosts string // known_hosts file, required for SSH remotes

	// Certificates declared in a file or a directory of files (optional), see docs/certificates-file.md.
	CertificatesPath         string        // CERTIFICATES_PATH
	CertificatesPollInterval time.Duration // CERTIFICATES_POLL_INTERVAL: how often the files are checked for a change

	// Domains restricts the names deduced from Traefik rules when a container or a service does not
	// say certweaver.enable. DOMAINS, or GIT_DOMAINS (older name, still read).
	Domains         []string
	GitPollInterval time.Duration
	GitComposeFiles []string // GIT_COMPOSE_FILES: glob patterns selecting the compose files
	GitDir          string

	InfisicalURL          string
	InfisicalClientID     string
	InfisicalClientSecret string
	InfisicalApplication  string // default application (can be overridden by a label)

	ADCSURL      string
	ADCSUser     string
	ADCSPassword string
	ADCSCABundle string // PEM file with your CA certificate, to trust the HTTPS of /certsrv
	ADCSTemplate string // default template (can be overridden by a label)
	ADCSAuth     string // "ntlm" (default) or "basic" (HTTPS only, must be enabled in IIS)

	// The API: another program asks for a certificate by name (API_ENABLED).
	APIEnabled      bool
	APIListen       string        // API_LISTEN
	APIToken        string        // secret: API_TOKEN or API_TOKEN_FILE
	APITLSCertFile  string        // API_TLS_CERT_FILE, with API_TLS_KEY_FILE: HTTPS instead of HTTP
	APITLSKeyFile   string        // API_TLS_KEY_FILE
	APIApplications []string      // API_APPLICATIONS: applications it may import into (default: INFISICAL_APPLICATION_ID)
	APIWait         time.Duration // API_WAIT: how long a call waits for an issuance before answering "pending"

	// Warnings are things worth logging that do not stop the start (a secret file missing while the
	// plain variable is set, ...).
	Warnings []string

	RenewBefore    time.Duration
	ResyncInterval time.Duration
	RetryAfter     time.Duration
	DryRun         bool
	DeleteReplaced bool // delete the certificate a renewal replaces from Cert Manager
	LogLevel       string
}

// Load reads the configuration. getenv can be replaced in tests.
func Load(getenv func(string) string) (*Config, error) {
	var errs []error
	get := func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}
	var warnings []string
	// secret reads KEY_FILE (a Docker secret) when set, and KEY otherwise. The *_FILE variable wins
	// when both are present and the file exists. If the file is missing (or is the empty directory
	// Docker creates for a missing bind source) and KEY is set, KEY is used, with a warning.
	secret := func(key string) string {
		if path := strings.TrimSpace(getenv(key + "_FILE")); path != "" {
			fi, statErr := os.Stat(path)
			missing := errors.Is(statErr, fs.ErrNotExist) || (statErr == nil && fi.IsDir())
			if missing && getenv(key) != "" {
				warnings = append(warnings, fmt.Sprintf("%s_FILE (%s) does not exist: using %s from the environment", key, path, key))
				return getenv(key)
			}
			if fi, err := os.Stat(path); err == nil && fi.IsDir() {
				errs = append(errs, fmt.Errorf("%s_FILE: %s is a directory, not a file: the source file does not exist on the "+
					"host (Docker creates a directory for a missing bind source). Create the file, remove the directory, "+
					"and recreate the container", key, path))
				return ""
			}
			b, err := os.ReadFile(path)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s_FILE: %w", key, err))
				return ""
			}
			return strings.TrimRight(string(b), "\r\n")
		}
		return getenv(key)
	}
	dur := func(key, def string) time.Duration {
		d, err := ParseDuration(get(key, def))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", key, err))
		}
		return d
	}

	c := &Config{
		DockerHost:            get("DOCKER_HOST", "unix:///var/run/docker.sock"),
		InfisicalURL:          strings.TrimRight(get("INFISICAL_URL", "https://app.infisical.com"), "/"),
		InfisicalClientID:     get("INFISICAL_CLIENT_ID", ""),
		InfisicalClientSecret: secret("INFISICAL_CLIENT_SECRET"),
		InfisicalApplication:  get("INFISICAL_APPLICATION_ID", ""),
		ADCSURL:               strings.TrimRight(get("ADCS_URL", ""), "/"),
		ADCSUser:              get("ADCS_USERNAME", ""),
		ADCSPassword:          secret("ADCS_PASSWORD"),
		ADCSCABundle:          get("ADCS_CA_BUNDLE", ""),
		ADCSTemplate:          get("ADCS_TEMPLATE", ""),
		ADCSAuth:              strings.ToLower(get("ADCS_AUTH", "ntlm")),
		RenewBefore:           dur("RENEW_BEFORE", "30d"),
		ResyncInterval:        dur("RESYNC_INTERVAL", "1h"),
		RetryAfter:            dur("RETRY_AFTER", "10m"),
		LogLevel:              get("LOG_LEVEL", "info"),

		GitRepos:        strings.TrimSpace(getenv("GIT_REPOS")),
		GitSSHKey:       secret("GIT_SSH_KEY"),
		GitKnownHosts:   get("GIT_KNOWN_HOSTS_FILE", ""),
		GitPollInterval: dur("GIT_POLL_INTERVAL", "1m"),
		GitDir:          get("GIT_DIR", "/data/git"),
		GitComposeFiles: splitList(getenv("GIT_COMPOSE_FILES")),

		CertificatesPath:         get("CERTIFICATES_PATH", ""),
		CertificatesPollInterval: dur("CERTIFICATES_POLL_INTERVAL", "30s"),
	}
	c.Warnings = warnings
	for _, name := range []string{"STATE_PATH", "ADOPT_EXISTING"} {
		if getenv(name) != "" {
			c.Warnings = append(c.Warnings, name+" is no longer used: certweaver keeps no state file, Cert Manager is its record")
		}
	}
	c.Domains = splitList(getenv("DOMAINS"))
	if len(c.Domains) == 0 {
		c.Domains = splitList(getenv("GIT_DOMAINS"))
	}
	c.DockerEnabled = true
	if v := get("DOCKER_ENABLED", ""); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("DOCKER_ENABLED: invalid value %q", v))
		}
		c.DockerEnabled = b
	}
	if v := get("API_ENABLED", ""); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("API_ENABLED: invalid value %q", v))
		}
		c.APIEnabled = b
	}
	if !c.DockerEnabled && c.GitRepos == "" && c.CertificatesPath == "" && !c.APIEnabled {
		errs = append(errs, errors.New("nothing to watch: DOCKER_ENABLED=false, and GIT_REPOS, CERTIFICATES_PATH and API_ENABLED are not set"))
	}
	if c.APIEnabled {
		c.APIListen = get("API_LISTEN", ":8088")
		c.APIToken = secret("API_TOKEN")
		c.APITLSCertFile = get("API_TLS_CERT_FILE", "")
		c.APITLSKeyFile = get("API_TLS_KEY_FILE", "")
		c.APIWait = dur("API_WAIT", "2s")
		c.APIApplications = splitList(getenv("API_APPLICATIONS"))
		if len(c.APIApplications) == 0 && c.InfisicalApplication != "" {
			c.APIApplications = []string{c.InfisicalApplication}
		}
		if len(c.APIToken) < minAPITokenLen {
			errs = append(errs, fmt.Errorf("API_TOKEN (or API_TOKEN_FILE) is required with API_ENABLED, at least %d characters "+
				"(for example the output of: openssl rand -hex 32)", minAPITokenLen))
		}
		if (c.APITLSCertFile == "") != (c.APITLSKeyFile == "") {
			errs = append(errs, errors.New("API_TLS_CERT_FILE and API_TLS_KEY_FILE go together"))
		}
		if len(c.Domains) == 0 {
			errs = append(errs, errors.New("DOMAINS is required with API_ENABLED: it is the list of names the API may issue for"))
		}
		if c.ADCSTemplate == "" {
			errs = append(errs, errors.New("ADCS_TEMPLATE is required with API_ENABLED: the API has no label to take a template from"))
		}
	}
	if c.ADCSAuth != "ntlm" && c.ADCSAuth != "basic" {
		errs = append(errs, fmt.Errorf("ADCS_AUTH: invalid value %q (ntlm or basic)", c.ADCSAuth))
	}
	if v := get("DELETE_REPLACED", ""); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("DELETE_REPLACED: invalid value %q", v))
		}
		c.DeleteReplaced = b
	}
	if v := get("DRY_RUN", ""); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("DRY_RUN: invalid value %q", v))
		}
		c.DryRun = b
	}
	if c.DryRun && c.APIEnabled {
		errs = append(errs, errors.New("API_ENABLED and DRY_RUN cannot be used together: the API exists to issue"))
	}

	// In dry-run mode neither the CA nor Infisical is contacted, so their settings are not required.
	if !c.DryRun {
		for name, val := range map[string]string{
			"INFISICAL_CLIENT_ID":     c.InfisicalClientID,
			"INFISICAL_CLIENT_SECRET": c.InfisicalClientSecret,
			"ADCS_URL":                c.ADCSURL,
			"ADCS_USERNAME":           c.ADCSUser,
			"ADCS_PASSWORD":           c.ADCSPassword,
		} {
			if val == "" {
				errs = append(errs, fmt.Errorf("%s is required (secrets also accept %s_FILE)", name, name))
			}
		}
	}
	return c, errors.Join(errs...)
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
}

// ParseDuration accepts the "d" (days) suffix on top of time.ParseDuration, e.g. "30d".
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}
