package labels

import (
	"reflect"
	"strings"
	"testing"
)

func TestTraefikHosts(t *testing.T) {
	web := map[string]string{
		"traefik.http.routers.web.rule": "Host(`app.lab.local`) || Host(`www.lab.local`, `alt.lab.local`)",
	}
	if got, want := TraefikHosts(web), []string{"app.lab.local", "www.lab.local", "alt.lab.local"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("web: %v", got)
	}
	// HostSNI is read, HostRegexp is not.
	tcp := map[string]string{
		"traefik.tcp.routers.t.rule":  "HostSNI(`mq.lab.local`)",
		"traefik.http.routers.r.rule": "HostRegexp(`{h:.+}.lab.local`)",
	}
	if got, want := TraefikHosts(tcp), []string{"mq.lab.local"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("tcp: %v", got)
	}
	if got := TraefikHosts(map[string]string{"traefik.http.routers.x.rule": "HostSNI(`*`)"}); len(got) != 0 {
		t.Fatalf("wildcard SNI: %v", got)
	}
	if got := TraefikHosts(map[string]string{"traefik.http.routers.my.app.rule": "Host(\"quoted.lab.local\")"}); len(got) != 1 || got[0] != "quoted.lab.local" {
		t.Fatalf("dotted router name / double quotes: %v", got)
	}
}

func TestExpand(t *testing.T) {
	cases := []struct {
		in   string
		out  string
		full bool
	}{
		{"app.lab.local", "app.lab.local", true},
		{"app.${DOMAIN:-lab.local}", "app.lab.local", true},
		{"app.${DOMAIN-lab.local}", "app.lab.local", true},
		{"app.${DOMAIN}", "app.${DOMAIN}", false},
		{"app.$DOMAIN", "app.$DOMAIN", false},
		{"cost$$", "cost$", true},
	}
	for _, c := range cases {
		out, ok := Expand(c.in)
		if out != c.out || ok != c.full {
			t.Errorf("%q -> %q,%v (expected %q,%v)", c.in, out, ok, c.out, c.full)
		}
	}
}

func cns(specs []Spec) string {
	var out []string
	for _, s := range specs {
		out = append(out, s.CN)
	}
	return strings.Join(out, ",")
}

func TestOneCertificatePerTraefikHost(t *testing.T) {
	l := map[string]string{
		"traefik.http.routers.a.rule": "Host(`a.lab.local`) || Host(`b.lab.local`)",
		"certweaver.template":         "WebServer",
		"certweaver.key":              "ecdsa-p256",
	}
	specs, notes := Specs(l, Options{Domains: []string{"lab.local"}})
	if len(notes) != 0 || len(specs) != 2 {
		t.Fatalf("%v %v", specs, notes)
	}
	for _, s := range specs {
		if len(s.DNSNames) != 1 || s.DNSNames[0] != s.CN || s.Template != "WebServer" || s.KeyType != "ecdsa-p256" {
			t.Fatalf("a certificate must carry a single name and the labels: %+v", s)
		}
	}
}

func TestDomainsFilterAndDefaultIsSafe(t *testing.T) {
	l := map[string]string{
		"traefik.http.routers.a.rule": "Host(`a.lab.local`) || Host(`public.example.com`) || Host(`lab.local`)",
	}
	if specs, _ := Specs(l, Options{Domains: []string{"lab.local"}}); cns(specs) != "a.lab.local,lab.local" {
		t.Fatalf("got %q", cns(specs))
	}
	if specs, _ := Specs(l, Options{Domains: []string{".LAB.local"}}); cns(specs) != "a.lab.local,lab.local" {
		t.Fatalf("case and leading dot: %q", cns(specs))
	}
	// Without Domains nothing is deduced: the internal CA must not be asked for public names.
	if specs, _ := Specs(l, Options{}); len(specs) != 0 {
		t.Fatalf("got %q", cns(specs))
	}
}

func TestExplicitEnableBypassesFilterAndAddsNames(t *testing.T) {
	l := map[string]string{
		"certweaver.enable":           "true",
		"certweaver.cn":               "main.other.lan",
		"certweaver.san":              "alias.other.lan, 10.0.0.5, main.other.lan",
		"traefik.http.routers.a.rule": "Host(`a.other.lan`)",
	}
	specs, notes := Specs(l, Options{})
	if cns(specs) != "a.other.lan,main.other.lan,alias.other.lan,10.0.0.5" || len(notes) != 0 {
		t.Fatalf("got %q %v", cns(specs), notes)
	}
	last := specs[len(specs)-1]
	if len(last.IPs) != 1 || len(last.DNSNames) != 0 {
		t.Fatalf("IP spec: %+v", last)
	}
}

func TestOptOut(t *testing.T) {
	rule := "Host(`a.lab.local`)"
	for name, l := range map[string]map[string]string{
		"certweaver.enable=false": {"certweaver.enable": "false", "traefik.http.routers.a.rule": rule},
		"traefik.enable=false":    {"traefik.enable": "false", "traefik.http.routers.a.rule": rule},
	} {
		if specs, _ := Specs(l, Options{Domains: []string{"lab.local"}}); len(specs) != 0 {
			t.Errorf("%s: got %q", name, cns(specs))
		}
	}
	// certweaver.enable=true wins over traefik.enable=false.
	l := map[string]string{"certweaver.enable": "true", "traefik.enable": "false", "certweaver.cn": "x.lab.local"}
	if specs, _ := Specs(l, Options{}); cns(specs) != "x.lab.local" {
		t.Fatalf("got %q", cns(specs))
	}
}

func TestUnresolvedVariablesAreSkippedWithANote(t *testing.T) {
	l := map[string]string{
		"traefik.http.routers.a.rule": "Host(`app.${DOMAIN}`) || Host(`ok.${DOMAIN:-lab.local}`)",
	}
	specs, notes := Specs(l, Options{Domains: []string{"lab.local"}})
	if len(specs) != 1 || specs[0].CN != "ok.lab.local" || len(notes) != 1 || !strings.Contains(notes[0], "unresolved") {
		t.Fatalf("%+v %v", specs, notes)
	}
	l2 := map[string]string{"certweaver.enable": "true", "certweaver.cn": "x.lab.local", "certweaver.template": "${T}"}
	if specs, notes := Specs(l2, Options{}); len(specs) != 0 || len(notes) != 1 {
		t.Fatalf("template with a variable: %+v %v", specs, notes)
	}
}

func TestInvalidNamesAndEnable(t *testing.T) {
	l := map[string]string{"certweaver.enable": "true", "certweaver.cn": "ok.lab.local", "certweaver.san": "bad name!"}
	specs, notes := Specs(l, Options{})
	if len(specs) != 1 || len(notes) != 1 {
		t.Fatalf("%+v %v", specs, notes)
	}
	if _, notes := Specs(map[string]string{"certweaver.enable": "maybe"}, Options{}); len(notes) != 1 {
		t.Fatalf("notes: %v", notes)
	}
}
