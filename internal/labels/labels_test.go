package labels

import "testing"

func TestParseNotEnabled(t *testing.T) {
	for _, l := range []map[string]string{
		nil,
		{"other": "x"},
		{LabelEnable: "false", LabelCN: "a.example.lan"},
	} {
		_, enabled, err := Parse(l)
		if enabled || err != nil {
			t.Fatalf("expected (disabled, no error) for %v, got %v %v", l, enabled, err)
		}
	}
}

func TestParseFull(t *testing.T) {
	spec, enabled, err := Parse(map[string]string{
		LabelEnable:      "true",
		LabelCN:          "App.Example.Lan",
		LabelSAN:         "app, 10.0.0.5 , app.example.lan, *.apps.example.lan",
		LabelTemplate:    "WebServer",
		LabelApplication: "uuid-1",
		LabelKey:         "ecdsa-p256",
	})
	if err != nil || !enabled {
		t.Fatal(enabled, err)
	}
	if spec.CN != "App.Example.Lan" || spec.Key() != "app.example.lan" {
		t.Fatalf("unexpected CN/Key: %q %q", spec.CN, spec.Key())
	}
	want := []string{"*.apps.example.lan", "app", "app.example.lan"}
	if len(spec.DNSNames) != len(want) {
		t.Fatalf("DNS = %v", spec.DNSNames)
	}
	for i := range want {
		if spec.DNSNames[i] != want[i] {
			t.Fatalf("DNS = %v, want %v", spec.DNSNames, want)
		}
	}
	if len(spec.IPs) != 1 || spec.IPs[0].String() != "10.0.0.5" {
		t.Fatalf("IPs = %v", spec.IPs)
	}
	if spec.Template != "WebServer" || spec.Application != "uuid-1" || spec.KeyType != "ecdsa-p256" {
		t.Fatalf("spec = %+v", spec)
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string]map[string]string{
		"missing cn":  {LabelEnable: "true"},
		"bad enable":  {LabelEnable: "maybe", LabelCN: "a"},
		"bad san":     {LabelEnable: "true", LabelCN: "a.example.lan", LabelSAN: "bad name!"},
		"unknown key": {LabelEnable: "true", LabelCN: "a.example.lan", LabelKey: "dsa"},
	}
	for name, l := range cases {
		if _, _, err := Parse(l); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestHashStableAndSensitive(t *testing.T) {
	base := map[string]string{LabelEnable: "true", LabelCN: "a.example.lan", LabelSAN: "b.example.lan,c.example.lan"}
	s1, _, _ := Parse(base)
	reordered := map[string]string{LabelEnable: "true", LabelCN: "a.example.lan", LabelSAN: "c.example.lan, b.example.lan"}
	s2, _, _ := Parse(reordered)
	if s1.Hash() != s2.Hash() {
		t.Fatal("the order of the SANs must not change the hash")
	}
	s3, _, _ := Parse(map[string]string{LabelEnable: "true", LabelCN: "a.example.lan", LabelSAN: "b.example.lan,d.example.lan"})
	if s1.Hash() == s3.Hash() {
		t.Fatal("a different SAN must change the hash")
	}
}

func TestForName(t *testing.T) {
	s, err := ForName(" App.Lab.Local ", map[string]string{
		"certweaver.template": "T", "certweaver.application": "app", "certweaver.key": "ecdsa-p256",
		"certweaver.san": "ignored.lab.local",
	})
	if err != nil || s.CN != "app.lab.local" || len(s.DNSNames) != 1 || s.DNSNames[0] != "app.lab.local" ||
		s.Template != "T" || s.Application != "app" || s.KeyType != "ecdsa-p256" {
		t.Fatalf("%+v %v", s, err)
	}
	ip, err := ForName("10.0.0.5", nil)
	if err != nil || len(ip.IPs) != 1 || len(ip.DNSNames) != 0 || ip.CN != "10.0.0.5" {
		t.Fatalf("%+v %v", ip, err)
	}
	if w, err := ForName("*.lab.local", nil); err != nil || w.CN != "*.lab.local" {
		t.Fatalf("wildcard: %+v %v", w, err)
	}
	if _, err := ForName("bad name!", nil); err == nil {
		t.Fatal("expected an error")
	}
	if _, err := ForName("a.lab.local", map[string]string{"certweaver.key": "dsa"}); err == nil {
		t.Fatal("expected a key type error")
	}
	// One name = one hash: the same name with another template must be reissued.
	a, _ := ForName("a.lab.local", nil)
	b, _ := ForName("a.lab.local", map[string]string{"certweaver.template": "X"})
	if a.Hash() == b.Hash() {
		t.Fatal("template must change the hash")
	}
}
