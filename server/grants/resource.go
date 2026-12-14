package grants

import (
	"net/url"
	"strings"
)

// validResource reports whether resource is an absolute URI without a fragment
// (RFC 8707 §2). Upstream defines it next to ID-JAG issuance, which this fork
// does not carry yet; drop this file when the fork syncs with upstream.
func validResource(resource string) bool {
	u, err := url.Parse(resource)
	return err == nil && u.IsAbs() && u.Fragment == "" && !strings.Contains(resource, "#")
}
