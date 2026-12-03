package adcs

import (
	"context"
	"html"
	"regexp"
	"strings"
)

var optionRe = regexp.MustCompile(`(?is)<option[^>]*?value\s*=\s*["']?([^"'>]*?)["']?\s*(?:selected[^>]*)?>\s*([^<]*)`)

// CheckResult is what Check found. No certificate request is created.
type CheckResult struct {
	Templates     []string // templates offered to the account (value + label)
	TemplateFound bool     // true if the requested template is in the list
}

// Check verifies authentication and template visibility without issuing anything: it loads
// the "submit a request" page of /certsrv, which is only served to an authenticated account,
// and reads the list of templates this account may enroll on.
func (c *Client) Check(ctx context.Context, template string) (*CheckResult, error) {
	page, err := c.do(ctx, "GET", "/certrqxt.asp", nil)
	if err != nil {
		return nil, err
	}
	res := &CheckResult{}
	want := normalize(template)
	seen := map[string]bool{}
	for _, m := range optionRe.FindAllStringSubmatch(string(page), -1) {
		value := strings.TrimSpace(html.UnescapeString(m[1]))
		label := strings.TrimSpace(html.UnescapeString(m[2]))
		if name, display, ok := parseTemplateValue(value); ok {
			value = name
			if label == "" || label == name {
				label = display
			}
		}
		if value == "" && label == "" {
			continue
		}
		entry := value
		if label != "" && label != value {
			entry = value + " (" + label + ")"
		}
		if seen[entry] {
			continue
		}
		seen[entry] = true
		res.Templates = append(res.Templates, entry)
		if want != "" {
			// The value looks like "CertificateTemplate:WebServer" or "WebServer"; the label like "Web Server".
			v := value
			if i := strings.LastIndex(v, ":"); i >= 0 {
				v = v[i+1:]
			}
			if normalize(v) == want || normalize(label) == want {
				res.TemplateFound = true
			}
		}
	}
	return res, nil
}

// parseTemplateValue reads the compact form certsrv uses on some servers, for example
// "O;WebServer;1;0;0;0;1;0;Microsoft RSA SChannel Cryptographic Provider;;;;;Web Server (Web Server)":
// the template name is the second field and the display name the last one.
func parseTemplateValue(v string) (name, display string, ok bool) {
	parts := strings.Split(v, ";")
	if len(parts) < 8 || len(parts[0]) != 1 || parts[1] == "" {
		return "", "", false
	}
	display = strings.TrimSpace(parts[len(parts)-1])
	// "Web Server (Web Server)": keep the readable name once.
	if i := strings.LastIndex(display, " ("); i > 0 && strings.HasSuffix(display, ")") && display[:i] == display[i+2:len(display)-1] {
		display = display[:i]
	}
	return parts[1], display, true
}

func normalize(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
}
