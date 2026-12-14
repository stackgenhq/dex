package cimd

import (
	"net/url"
	"strings"
)

// IsClientIDURL reports whether clientID has the form of a Client ID Metadata
// Document URL: an https URL with a host and a path, and no fragment, user
// info or dot segments (draft-ietf-oauth-client-id-metadata-document §3).
//
// Static and stored clients never have ids of this shape in practice, so a
// lookup only goes to the network for ids that match.
func IsClientIDURL(clientID string) bool {
	if !strings.HasPrefix(clientID, "https://") {
		return false
	}
	u, err := url.Parse(clientID)
	if err != nil {
		return false
	}
	if u.Scheme != "https" || u.Host == "" || u.Hostname() == "" {
		return false
	}
	if u.User != nil || u.Fragment != "" || strings.Contains(clientID, "#") {
		return false
	}
	// The path must name a document, not the bare origin.
	if u.Path == "" || u.Path == "/" {
		return false
	}
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}
