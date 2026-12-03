package adcs

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// traceTransport logs every HTTP round trip of the NTLM exchange. It only writes the
// authentication scheme names (Negotiate, NTLM, Basic) and the status codes: never tokens,
// passwords or response bodies.
type traceTransport struct {
	rt http.RoundTripper
	w  io.Writer
}

func (t traceTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	sent := "none"
	if a := req.Header.Get("Authorization"); a != "" {
		sent = strings.SplitN(a, " ", 2)[0]
	}
	resp, err := t.rt.RoundTrip(req)
	if err != nil {
		fmt.Fprintf(t.w, "  > %s %s  [sends: %s]  -> ERROR: %v\n", req.Method, req.URL.Path, sent, err)
		return resp, err
	}
	offered := []string{}
	for _, v := range resp.Header.Values("Www-Authenticate") {
		name := strings.SplitN(v, " ", 2)[0]
		if len(v) > len(name) {
			name += "(+token)"
		}
		offered = append(offered, name)
	}
	tlsInfo := ""
	if resp.TLS != nil {
		tlsInfo = "  TLS=" + tls.VersionName(resp.TLS.Version)
	}
	fmt.Fprintf(t.w, "  > %s %s  [sends: %s]  -> HTTP %d  server offers: %v%s\n",
		req.Method, req.URL.Path, sent, resp.StatusCode, offered, tlsInfo)
	return resp, nil
}
