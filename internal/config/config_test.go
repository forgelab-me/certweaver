package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestParseDuration(t *testing.T) {
	cases := map[string]time.Duration{
		"30d": 30 * 24 * time.Hour, "1h": time.Hour, "90m": 90 * time.Minute, "0.5d": 12 * time.Hour,
	}
	for in, want := range cases {
		got, err := ParseDuration(in)
		if err != nil || got != want {
			t.Errorf("%s: got %v, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "abc", "-1d", "xd"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
}

func TestLoadRequiresCredentials(t *testing.T) {
	if _, err := Load(env(nil)); err == nil {
		t.Fatal("expected an error: required settings are missing")
	}
}

func TestLoadDryRunNeedsNothing(t *testing.T) {
	c, err := Load(env(map[string]string{"DRY_RUN": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	if !c.DryRun || c.RenewBefore != 30*24*time.Hour || c.InfisicalURL != "https://app.infisical.com" {
		t.Fatalf("unexpected config: %+v", c)
	}
}

func TestLoadADCSAuthMode(t *testing.T) {
	c, err := Load(env(map[string]string{"DRY_RUN": "true"}))
	if err != nil || c.ADCSAuth != "ntlm" {
		t.Fatalf("expected the ntlm default: %+v %v", c, err)
	}
	c, err = Load(env(map[string]string{"DRY_RUN": "true", "ADCS_AUTH": "BASIC"}))
	if err != nil || c.ADCSAuth != "basic" {
		t.Fatalf("expected basic: %+v %v", c, err)
	}
	if _, err := Load(env(map[string]string{"DRY_RUN": "true", "ADCS_AUTH": "kerberos"})); err == nil {
		t.Fatal("expected an error for an unknown mode")
	}
}

func TestLoadSecretsFromFiles(t *testing.T) {
	dir := t.TempDir()
	pw, sec := filepath.Join(dir, "pw"), filepath.Join(dir, "sec")
	if err := os.WriteFile(pw, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sec, []byte("client-secret\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(env(map[string]string{
		"INFISICAL_CLIENT_ID": "id", "INFISICAL_CLIENT_SECRET_FILE": sec,
		"ADCS_URL": "https://ca.example.lan/certsrv/", "ADCS_USERNAME": `EXAMPLE\svc`, "ADCS_PASSWORD_FILE": pw,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.ADCSPassword != "s3cret" || c.InfisicalClientSecret != "client-secret" || c.ADCSURL != "https://ca.example.lan/certsrv" {
		t.Fatalf("unexpected config: %+v", c)
	}
}

func TestSecretFileWinsOverPlainVariable(t *testing.T) {
	pw := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pw, []byte("from-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(env(map[string]string{
		"INFISICAL_CLIENT_ID": "id", "INFISICAL_CLIENT_SECRET": "x",
		"ADCS_URL": "https://ca/certsrv", "ADCS_USERNAME": "u",
		"ADCS_PASSWORD": "from-env", "ADCS_PASSWORD_FILE": pw,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.ADCSPassword != "from-file" {
		t.Fatalf("the *_FILE variable must win, got %q", c.ADCSPassword)
	}
}

func TestPlainSecretVariableStillWorks(t *testing.T) {
	c, err := Load(env(map[string]string{
		"INFISICAL_CLIENT_ID": "id", "INFISICAL_CLIENT_SECRET": "x",
		"ADCS_URL": "https://ca/certsrv", "ADCS_USERNAME": "u", "ADCS_PASSWORD": "plain",
	}))
	if err != nil || c.ADCSPassword != "plain" {
		t.Fatalf("got %+v %v", c, err)
	}
}

func TestUnreadableSecretFileIsAnError(t *testing.T) {
	_, err := Load(env(map[string]string{
		"INFISICAL_CLIENT_ID": "id", "INFISICAL_CLIENT_SECRET": "x",
		"ADCS_URL": "https://ca/certsrv", "ADCS_USERNAME": "u",
		"ADCS_PASSWORD_FILE": filepath.Join(t.TempDir(), "missing"),
	}))
	if err == nil || !strings.Contains(err.Error(), "ADCS_PASSWORD_FILE") {
		t.Fatalf("expected an ADCS_PASSWORD_FILE error, got %v", err)
	}
}

func TestGitSettings(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "deploy_key")
	if err := os.WriteFile(keyFile, []byte("PRIVATE KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(env(map[string]string{
		"DRY_RUN": "true", "GIT_REPOS": "git@example.lan:org/stacks.git;branch=main",
		"GIT_SSH_KEY_FILE": keyFile, "GIT_KNOWN_HOSTS_FILE": "/kh",
		"GIT_DOMAINS": "lab.local, example.lan\nother.lan", "GIT_POLL_INTERVAL": "30s", "DOCKER_ENABLED": "false",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.DockerEnabled || c.GitSSHKey != "PRIVATE KEY" || c.GitKnownHosts != "/kh" || c.GitPollInterval != 30*time.Second ||
		strings.Join(c.Domains, "|") != "lab.local|example.lan|other.lan" || c.GitDir != "/data/git" {
		t.Fatalf("%+v", c)
	}
}

func apiEnv(extra map[string]string) map[string]string {
	m := map[string]string{
		"API_ENABLED": "true", "API_TOKEN": strings.Repeat("t", 32), "DOMAINS": "example.lan",
		"DOCKER_ENABLED": "false", "ADCS_TEMPLATE": "WebServer", "INFISICAL_APPLICATION_ID": "app-1",
		"INFISICAL_CLIENT_ID": "id", "INFISICAL_CLIENT_SECRET": "secret",
		"ADCS_URL": "https://ca.example.lan/certsrv", "ADCS_USERNAME": "svc", "ADCS_PASSWORD": "pw",
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func TestAPIAlone(t *testing.T) {
	c, err := Load(env(apiEnv(nil)))
	if err != nil {
		t.Fatal(err)
	}
	if !c.APIEnabled || c.APIListen != ":8088" || c.APIWait != 2*time.Second ||
		len(c.APIApplications) != 1 || c.APIApplications[0] != "app-1" {
		t.Fatalf("%+v", c)
	}
	if c, err = Load(env(apiEnv(map[string]string{"API_APPLICATIONS": "a, b", "API_LISTEN": ":9000", "API_WAIT": "5s"}))); err != nil ||
		len(c.APIApplications) != 2 || c.APIListen != ":9000" || c.APIWait != 5*time.Second {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestAPIIsOffByDefault(t *testing.T) {
	c, err := Load(env(map[string]string{"DRY_RUN": "true"}))
	if err != nil || c.APIEnabled || c.APIToken != "" {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestAPIRefusesAnUnsafeSetup(t *testing.T) {
	for name, c := range map[string]struct {
		extra map[string]string
		want  string
	}{
		"no token":        {map[string]string{"API_TOKEN": ""}, "API_TOKEN"},
		"short token":     {map[string]string{"API_TOKEN": "short"}, "at least"},
		"no domains":      {map[string]string{"DOMAINS": ""}, "DOMAINS is required"},
		"no template":     {map[string]string{"ADCS_TEMPLATE": ""}, "ADCS_TEMPLATE is required"},
		"tls cert only":   {map[string]string{"API_TLS_CERT_FILE": "/c.pem"}, "go together"},
		"dry run":         {map[string]string{"DRY_RUN": "true"}, "DRY_RUN"},
		"invalid enabled": {map[string]string{"API_ENABLED": "maybe"}, "API_ENABLED"},
	} {
		_, err := Load(env(apiEnv(c.extra)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, expected an error containing %q", name, err, c.want)
		}
	}
}

func TestAPITokenFromFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(strings.Repeat("f", 40)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(env(apiEnv(map[string]string{"API_TOKEN": "", "API_TOKEN_FILE": p})))
	if err != nil || c.APIToken != strings.Repeat("f", 40) {
		t.Fatalf("%q %v", c.APIToken, err)
	}
}

func TestDockerEnabledByDefaultAndNothingToWatch(t *testing.T) {
	c, err := Load(env(map[string]string{"DRY_RUN": "true"}))
	if err != nil || !c.DockerEnabled || c.GitPollInterval != time.Minute {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := Load(env(map[string]string{"DRY_RUN": "true", "DOCKER_ENABLED": "false"})); err == nil ||
		!strings.Contains(err.Error(), "nothing to watch") {
		t.Fatalf("expected a nothing-to-watch error: %v", err)
	}
	if _, err := Load(env(map[string]string{"DRY_RUN": "true", "DOCKER_ENABLED": "perhaps"})); err == nil {
		t.Fatal("expected an error")
	}
}

func TestCertificatesPathIsASourceOnItsOwn(t *testing.T) {
	c, err := Load(env(map[string]string{"DRY_RUN": "true", "DOCKER_ENABLED": "false", "CERTIFICATES_PATH": "/etc/certweaver/certificates.yaml"}))
	if err != nil {
		t.Fatalf("a declaration file is enough to watch: %v", err)
	}
	if c.CertificatesPath != "/etc/certweaver/certificates.yaml" || c.CertificatesPollInterval != 30*time.Second {
		t.Fatalf("%+v", c)
	}
	if _, err := Load(env(map[string]string{"DRY_RUN": "true", "DOCKER_ENABLED": "false", "CERTIFICATES_PATH": "/x", "CERTIFICATES_POLL_INTERVAL": "soon"})); err == nil {
		t.Fatal("an invalid poll interval must be refused")
	}
}

func TestDomainsAndLegacyGitDomains(t *testing.T) {
	c, err := Load(env(map[string]string{"DRY_RUN": "true", "DOMAINS": "lab.local,example.lan"}))
	if err != nil || strings.Join(c.Domains, "|") != "lab.local|example.lan" {
		t.Fatalf("%+v %v", c.Domains, err)
	}
	c, _ = Load(env(map[string]string{"DRY_RUN": "true", "GIT_DOMAINS": "old.lan"}))
	if strings.Join(c.Domains, "|") != "old.lan" {
		t.Fatalf("legacy name: %v", c.Domains)
	}
	c, _ = Load(env(map[string]string{"DRY_RUN": "true", "DOMAINS": "new.lan", "GIT_DOMAINS": "old.lan"}))
	if strings.Join(c.Domains, "|") != "new.lan" {
		t.Fatalf("DOMAINS must win: %v", c.Domains)
	}
}

func TestGitComposeFiles(t *testing.T) {
	c, err := Load(env(map[string]string{"DRY_RUN": "true", "GIT_COMPOSE_FILES": "*.yml, stack.yaml\nstacks/*/app.yml"}))
	if err != nil || strings.Join(c.GitComposeFiles, "|") != "*.yml|stack.yaml|stacks/*/app.yml" {
		t.Fatalf("%v %v", c.GitComposeFiles, err)
	}
	if c, _ := Load(env(map[string]string{"DRY_RUN": "true"})); len(c.GitComposeFiles) != 0 {
		t.Fatalf("default must be empty: %v", c.GitComposeFiles)
	}
}

func TestSecretFileThatIsADirectoryGivesAHint(t *testing.T) {
	dir := t.TempDir() // what Docker leaves behind when the host file is missing
	_, err := Load(env(map[string]string{"DRY_RUN": "true", "ADCS_PASSWORD_FILE": dir}))
	if err == nil || !strings.Contains(err.Error(), "is a directory") || !strings.Contains(err.Error(), "does not exist on the host") {
		t.Fatalf("expected an explicit hint: %v", err)
	}
}

func TestPlainSecretIsUsedWhenTheFileIsMissing(t *testing.T) {
	base := map[string]string{
		"DRY_RUN": "true", "ADCS_PASSWORD": "from-env",
		"ADCS_PASSWORD_FILE": filepath.Join(t.TempDir(), "nope"),
	}
	c, err := Load(env(base))
	if err != nil || c.ADCSPassword != "from-env" || len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "ADCS_PASSWORD_FILE") {
		t.Fatalf("%q %v %v", c.ADCSPassword, c.Warnings, err)
	}
	// The empty directory Docker creates for a missing bind source counts as missing too.
	base["ADCS_PASSWORD_FILE"] = t.TempDir()
	if c, err := Load(env(base)); err != nil || c.ADCSPassword != "from-env" {
		t.Fatalf("directory: %q %v", c.ADCSPassword, err)
	}
	// No plain value to fall back on: still an error.
	delete(base, "ADCS_PASSWORD")
	if _, err := Load(env(base)); err == nil {
		t.Fatal("expected an error")
	}
	// An existing file still wins over the plain variable, with no warning.
	f := filepath.Join(t.TempDir(), "pw")
	_ = os.WriteFile(f, []byte("from-file\n"), 0o600)
	c, err = Load(env(map[string]string{"DRY_RUN": "true", "ADCS_PASSWORD": "from-env", "ADCS_PASSWORD_FILE": f}))
	if err != nil || c.ADCSPassword != "from-file" || len(c.Warnings) != 0 {
		t.Fatalf("%q %v %v", c.ADCSPassword, c.Warnings, err)
	}
}

func TestRemovedSettingsAreReportedNotSilentlyIgnored(t *testing.T) {
	c, err := Load(env(map[string]string{"DRY_RUN": "true", "STATE_PATH": "/data/state.json", "ADOPT_EXISTING": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(c.Warnings, "\n")
	for _, name := range []string{"STATE_PATH", "ADOPT_EXISTING"} {
		if !strings.Contains(joined, name+" is no longer used") {
			t.Errorf("no warning for %s: %q", name, joined)
		}
	}
}
