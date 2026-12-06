// Package declared reads the certificates a file (or a directory of files) declares, in the
// manner of Kubernetes objects:
//
//	apiVersion: certweaver/v1
//	kind: Certificate
//	metadata:
//	  name: blog
//	spec:
//	  commonName: blog.example.lan
//	  dnsNames: [www.blog.example.lan]
//
// The declaration is the whole policy: certweaver issues what the file lists, nothing deduced from
// containers or Git is involved, and the DOMAINS filter (which exists to tame names guessed from
// Traefik rules) does not apply to names someone wrote down on purpose.
package declared

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/forgelab-me/certweaver/internal/labels"
	"github.com/forgelab-me/certweaver/internal/reconcile"
)

const (
	// APIVersion is the only version of the format.
	APIVersion = "certweaver/v1"
	// KindCertificate is the only kind.
	KindCertificate = "Certificate"

	maxFileSize = 1 << 20
)

type document struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec struct {
		CommonName  string   `yaml:"commonName"`
		DNSNames    []string `yaml:"dnsNames"`
		IPAddresses []string `yaml:"ipAddresses"`
		Template    string   `yaml:"template"`
		Application string   `yaml:"application"`
		KeyType     string   `yaml:"keyType"`
	} `yaml:"spec"`
}

func (d document) empty() bool {
	return d.APIVersion == "" && d.Kind == "" && d.Metadata.Name == "" &&
		d.Spec.CommonName == "" && len(d.Spec.DNSNames) == 0 && len(d.Spec.IPAddresses) == 0 &&
		d.Spec.Template == "" && d.Spec.Application == "" && d.Spec.KeyType == ""
}

// Source implements reconcile.Source over a file, or over every .yaml / .yml file of a directory
// (searched recursively, in name order).
type Source struct {
	Path string
	Log  *slog.Logger

	lastCount int // how many certificates the last read found, -1 before the first read
	read1     bool
}

func (s *Source) Name() string { return "file" }

// Wanted reads the declarations again at every pass. A document that is wrong is reported in the
// error and skipped, and the valid ones are still returned: one typo never stops the others from
// being issued or renewed.
func (s *Source) Wanted(_ context.Context) ([]reconcile.Want, error) {
	wants, err := s.read()
	// Say how many certificates were found whenever that changes (and on the first read): an empty
	// file, or a directory Docker made in place of a missing file, would otherwise read as "nothing
	// to do" and be indistinguishable from "everything is up to date".
	if s.Log != nil && (!s.read1 || s.lastCount != len(wants)) {
		level := slog.LevelInfo
		if len(wants) == 0 {
			level = slog.LevelWarn
		}
		s.Log.Log(context.Background(), level, "certificates declared", "path", s.Path, "count", len(wants))
	}
	s.read1, s.lastCount = true, len(wants)
	return wants, err
}

// Digest changes when a declaration file is added, removed or edited: the caller uses it to run a
// pass as soon as the file changes, instead of waiting for the next resync.
func (s *Source) Digest() (string, error) {
	files, err := s.files()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, f := range files {
		data, err := readLimited(f)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(h, "%s\x00%d\x00", f, len(data))
		h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Source) files() ([]string, error) {
	info, err := os.Stat(s.Path)
	if err != nil {
		return nil, fmt.Errorf("nothing to read: %w", err)
	}
	if !info.IsDir() {
		return []string{s.Path}, nil
	}
	var out []string
	err = filepath.WalkDir(s.Path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// ConfigMap-style mounts keep their data under hidden "..data" directories: only the
			// visible entries are the files.
			if p != s.Path && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if ext := strings.ToLower(filepath.Ext(d.Name())); ext == ".yaml" || ext == ".yml" {
			out = append(out, p)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, maxFileSize)
	}
	return data, nil
}

func (s *Source) read() ([]reconcile.Want, error) {
	files, err := s.files()
	if err != nil {
		return nil, err
	}
	var (
		wants []reconcile.Want
		errs  []error
		names = map[string]string{} // metadata.name -> where it was declared
		cns   = map[string]string{} // lowercased commonName -> where
	)
	for _, file := range files {
		data, err := readLimited(file)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true) // a misspelled field would otherwise silently do nothing
		for i := 1; ; i++ {
			var doc document
			err := dec.Decode(&doc)
			if errors.Is(err, io.EOF) {
				break
			}
			where := fmt.Sprintf("%s (document %d)", file, i)
			if err != nil {
				// the stream cannot be read past a syntax error
				errs = append(errs, fmt.Errorf("%s: %w", where, err))
				break
			}
			if doc.empty() {
				continue
			}
			spec, err := doc.toSpec()
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", where, err))
				continue
			}
			name := doc.Metadata.Name
			if prev, dup := names[name]; dup {
				errs = append(errs, fmt.Errorf("%s: the name %q is already used by %s", where, name, prev))
				continue
			}
			key := spec.Key()
			if prev, dup := cns[key]; dup {
				errs = append(errs, fmt.Errorf("%s: %q: commonName %q is already declared by %s", where, name, spec.CN, prev))
				continue
			}
			names[name], cns[key] = where, where
			wants = append(wants, reconcile.Want{Origin: fmt.Sprintf("file %s#%s", file, name), Spec: spec})
		}
	}
	return wants, errors.Join(errs...)
}

func (d document) toSpec() (labels.Spec, error) {
	if d.APIVersion != APIVersion {
		return labels.Spec{}, fmt.Errorf("apiVersion must be %q, not %q", APIVersion, d.APIVersion)
	}
	if d.Kind != KindCertificate {
		return labels.Spec{}, fmt.Errorf("kind must be %q, not %q", KindCertificate, d.Kind)
	}
	if strings.TrimSpace(d.Metadata.Name) == "" || strings.IndexFunc(d.Metadata.Name, unicode.IsSpace) >= 0 {
		return labels.Spec{}, errors.New("metadata.name is required, without spaces")
	}
	if strings.TrimSpace(d.Spec.CommonName) == "" {
		return labels.Spec{}, fmt.Errorf("%s: spec.commonName is required", d.Metadata.Name)
	}
	// The names go through the parser of the Docker labels, which knows what a name, an address and a
	// key type may be, and always adds the common name to the names the certificate carries.
	for _, a := range d.Spec.IPAddresses {
		if net.ParseIP(strings.TrimSpace(a)) == nil {
			return labels.Spec{}, fmt.Errorf("%s: ipAddresses: %q is not an IP address", d.Metadata.Name, a)
		}
	}
	var sans []string
	for _, n := range append(append([]string{}, d.Spec.DNSNames...), d.Spec.IPAddresses...) {
		if strings.ContainsAny(n, ", \t") {
			return labels.Spec{}, fmt.Errorf("%s: %q is not a single name", d.Metadata.Name, n)
		}
		sans = append(sans, n)
	}
	spec, _, err := labels.Parse(map[string]string{
		labels.LabelEnable:      "true",
		labels.LabelCN:          d.Spec.CommonName,
		labels.LabelSAN:         strings.Join(sans, ","),
		labels.LabelTemplate:    d.Spec.Template,
		labels.LabelApplication: d.Spec.Application,
		labels.LabelKey:         d.Spec.KeyType,
	})
	if err != nil {
		return labels.Spec{}, fmt.Errorf("%s: %w", d.Metadata.Name, err)
	}
	return spec, nil
}
