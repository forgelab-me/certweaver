package stacks

import "testing"

const sampleCompose = `
x-common: &common
  restart: unless-stopped
services:
  web:
    <<: *common
    image: nginx
    labels:
      traefik.enable: "true"
      traefik.http.routers.web.rule: Host(` + "`app.lab.local`" + `) || Host(` + "`www.lab.local`" + `, ` + "`alt.lab.local`" + `)
      certweaver.template: WebServer
  db:
    image: postgres
    labels:
      - "traefik.enable=false"
      - "certweaver.enable=true"
      - "certweaver.cn=db.lab.local"
  tcp:
    image: x
    deploy:
      labels:
        traefik.tcp.routers.t.rule: HostSNI(` + "`mq.lab.local`" + `)
        traefik.http.routers.r.rule: HostRegexp(` + "`{h:.+}.lab.local`" + `)
  plain:
    image: busybox
`

func TestParseComposeLabelsAsMapAndList(t *testing.T) {
	svcs, err := ParseCompose([]byte(sampleCompose))
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Service{}
	for _, s := range svcs {
		by[s.Name] = s
	}
	if len(svcs) != 4 {
		t.Fatalf("services = %d", len(svcs))
	}
	if by["db"].Labels["certweaver.cn"] != "db.lab.local" || by["db"].Labels["traefik.enable"] != "false" {
		t.Fatalf("list labels: %v", by["db"].Labels)
	}
	if by["web"].Labels["certweaver.template"] != "WebServer" || by["web"].Labels["traefik.enable"] != "true" {
		t.Fatalf("map labels: %v", by["web"].Labels)
	}
	if len(by["plain"].Labels) != 0 {
		t.Fatalf("plain: %v", by["plain"].Labels)
	}
	if _, ok := by["tcp"].Labels["traefik.tcp.routers.t.rule"]; !ok {
		t.Fatalf("deploy.labels not read: %v", by["tcp"].Labels)
	}
}

func TestParseComposeInvalid(t *testing.T) {
	if _, err := ParseCompose([]byte("services: [unclosed")); err == nil {
		t.Fatal("expected an error")
	}
	svcs, err := ParseCompose([]byte("name: only-a-name\n"))
	if err != nil || len(svcs) != 0 {
		t.Fatalf("got %v %v", svcs, err)
	}
}
