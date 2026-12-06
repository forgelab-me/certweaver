package declared

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/forgelab-me/certweaver/internal/pki"
)

const blog = `apiVersion: certweaver/v1
kind: Certificate
metadata:
  name: blog
spec:
  commonName: Blog.Example.LAN
  dnsNames: [www.blog.example.lan]
  ipAddresses: ["10.0.0.5"]
  template: WebServer
  application: 863bc017-be9f-4325-9674-f5c180094d29
  keyType: ecdsa-p256
`

const shop = `apiVersion: certweaver/v1
kind: Certificate
metadata:
  name: shop
spec:
  commonName: shop.example.lan
`

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestACertificateIsDeclaredLikeAKubernetesObject(t *testing.T) {
	path := write(t, t.TempDir(), "certificates.yaml", blog)
	wants, err := (&Source{Path: path}).Wanted(t.Context())
	if err != nil || len(wants) != 1 {
		t.Fatalf("%v %v", wants, err)
	}
	s := wants[0].Spec
	if s.CN != "Blog.Example.LAN" || s.Key() != "blog.example.lan" {
		t.Errorf("CN %q key %q", s.CN, s.Key())
	}
	// the common name is always among the names the certificate carries
	if got := strings.Join(s.DNSNames, ","); got != "blog.example.lan,www.blog.example.lan" {
		t.Errorf("DNS names = %q", got)
	}
	if len(s.IPs) != 1 || s.IPs[0].String() != "10.0.0.5" {
		t.Errorf("IPs = %v", s.IPs)
	}
	if s.Template != "WebServer" || s.Application != "863bc017-be9f-4325-9674-f5c180094d29" || s.KeyType != pki.ECDSAP256 {
		t.Errorf("%+v", s)
	}
	if !strings.Contains(wants[0].Origin, "certificates.yaml#blog") {
		t.Errorf("origin = %q", wants[0].Origin)
	}
}

func TestOnlyTheCommonNameIsRequired(t *testing.T) {
	path := write(t, t.TempDir(), "c.yaml", shop)
	wants, err := (&Source{Path: path}).Wanted(t.Context())
	if err != nil || len(wants) != 1 {
		t.Fatalf("%v %v", wants, err)
	}
	if s := wants[0].Spec; s.Template != "" || s.Application != "" || s.KeyType != pki.RSA2048 || len(s.DNSNames) != 1 {
		t.Fatalf("defaults are applied later by the reconciler: %+v", s)
	}
}

func TestSeveralDocumentsAndFilesAreRead(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.yaml", blog+"---\n"+shop)
	write(t, dir, "sub/b.yml", strings.ReplaceAll(strings.ReplaceAll(shop, "shop", "api"), "name: api", "name: api"))
	write(t, dir, "notes.txt", "not yaml, not read")
	write(t, dir, "..data/hidden.yaml", blog) // the target of a ConfigMap-style mount
	wants, err := (&Source{Path: dir}).Wanted(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var cns []string
	for _, w := range wants {
		cns = append(cns, w.Spec.Key())
	}
	if got := strings.Join(cns, ","); got != "blog.example.lan,shop.example.lan,api.example.lan" {
		t.Fatalf("read %q", got)
	}
}

func TestAWrongDocumentIsReportedAndTheOthersAreStillRead(t *testing.T) {
	dir := t.TempDir()
	broken := strings.Replace(shop, "name: shop", "name: bad", 1)
	broken = strings.Replace(broken, "shop.example.lan", "not a name", 1)
	path := write(t, dir, "c.yaml", blog+"---\n"+broken+"---\n"+strings.ReplaceAll(shop, "shop", "api"))
	wants, err := (&Source{Path: path}).Wanted(t.Context())
	if len(wants) != 2 {
		t.Fatalf("the valid documents must survive: %v", wants)
	}
	if err == nil || !strings.Contains(err.Error(), "document 2") || !strings.Contains(err.Error(), "invalid CN or SAN") {
		t.Fatalf("the error should say which document: %v", err)
	}
}

func TestMistakesAreRefused(t *testing.T) {
	for name, c := range map[string]struct{ doc, want string }{
		"no version":        {strings.Replace(shop, "apiVersion: certweaver/v1\n", "", 1), "apiVersion must be"},
		"other version":     {strings.Replace(shop, "certweaver/v1", "certweaver/v2", 1), "apiVersion must be"},
		"other kind":        {strings.Replace(shop, "Certificate", "Issuer", 1), "kind must be"},
		"no name":           {strings.Replace(shop, "  name: shop\n", "", 1), "metadata.name is required"},
		"name with space":   {strings.Replace(shop, "name: shop", `name: "my shop"`, 1), "metadata.name is required"},
		"no common name":    {strings.Replace(shop, "  commonName: shop.example.lan\n", "  template: T\n", 1), "commonName is required"},
		"bad key type":      {shop + "  keyType: dsa\n", "unknown key type"},
		"bad dns name":      {shop + "  dnsNames: [\"a b\"]\n", "not a single name"},
		"bad ip":            {shop + "  ipAddresses: [\"10.0.0\"]\n", "is not an IP address"},
		"misspelled field":  {shop + "  commonname: x.example.lan\n", "field commonname not found"},
		"unknown spec":      {shop + "  renewBefore: 10d\n", "field renewBefore not found"},
		"not yaml":          {"spec: [unclosed", "did not find expected"},
		"several in a line": {shop + "  dnsNames: [\"a.example.lan,b.example.lan\"]\n", "not a single name"},
	} {
		path := write(t, t.TempDir(), "c.yaml", c.doc)
		wants, err := (&Source{Path: path}).Wanted(t.Context())
		if len(wants) != 0 || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: wants=%d err=%v, want an error with %q", name, len(wants), err, c.want)
		}
	}
}

func TestADuplicateIsRefused(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.yaml", shop)
	write(t, dir, "b.yaml", shop)                                                  // same name
	write(t, dir, "c.yaml", strings.Replace(shop, "name: shop", "name: other", 1)) // same commonName
	wants, err := (&Source{Path: dir}).Wanted(t.Context())
	if len(wants) != 1 {
		t.Fatalf("the first declaration wins: %v", wants)
	}
	if err == nil || !strings.Contains(err.Error(), `the name "shop" is already used`) || !strings.Contains(err.Error(), "already declared") {
		t.Fatalf("%v", err)
	}
}

func TestCommentsAndEmptyDocumentsAreSkipped(t *testing.T) {
	path := write(t, t.TempDir(), "c.yaml", "# the certificates of the lab\n---\n---\n# nothing here\n---\n"+shop)
	wants, err := (&Source{Path: path}).Wanted(t.Context())
	if err != nil || len(wants) != 1 {
		t.Fatalf("%v %v", wants, err)
	}
}

func TestAMissingPathIsAnError(t *testing.T) {
	wants, err := (&Source{Path: filepath.Join(t.TempDir(), "nope.yaml")}).Wanted(t.Context())
	if len(wants) != 0 || err == nil || !strings.Contains(err.Error(), "nothing to read") {
		t.Fatalf("%v %v", wants, err)
	}
}

func TestTheDigestChangesWithTheFiles(t *testing.T) {
	dir := t.TempDir()
	src := &Source{Path: dir}
	empty, err := src.Digest()
	if err != nil {
		t.Fatal(err)
	}
	p := write(t, dir, "a.yaml", shop)
	one, _ := src.Digest()
	again, _ := src.Digest()
	if one == empty || one != again {
		t.Fatalf("a new file must change it, and only that: %q %q %q", empty, one, again)
	}
	if err := os.WriteFile(p, []byte(shop+"  template: T\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if edited, _ := src.Digest(); edited == one {
		t.Fatal("an edit must change it")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if gone, _ := src.Digest(); gone != empty {
		t.Fatal("removing the file must bring it back")
	}
}

func TestAFileTooLargeIsRefused(t *testing.T) {
	path := write(t, t.TempDir(), "c.yaml", "# "+strings.Repeat("x", maxFileSize)+"\n")
	_, err := (&Source{Path: path}).Wanted(t.Context())
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("%v", err)
	}
}

func TestTheNumberOfCertificatesReadIsLogged(t *testing.T) {
	var buf strings.Builder
	log := slog.New(slog.NewTextHandler(&buf, nil))
	dir := t.TempDir()
	src := &Source{Path: dir, Log: log}

	// a directory with no certificate in it (a missing file mounted as a directory) is said out loud
	src.Wanted(t.Context())
	if out := buf.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "count=0") {
		t.Fatalf("nothing read must be a warning: %q", out)
	}

	buf.Reset()
	write(t, dir, "a.yaml", blog+"---\n"+shop)
	src.Wanted(t.Context())
	if out := buf.String(); !strings.Contains(out, "level=INFO") || !strings.Contains(out, "count=2") {
		t.Fatalf("%q", out)
	}

	buf.Reset()
	src.Wanted(t.Context()) // same count: no new line on every pass
	if buf.Len() != 0 {
		t.Fatalf("an unchanged count must not be logged again: %q", buf.String())
	}
}
