package cimd

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/dexidp/dex/v2/storage"
)

// Document is the subset of the RFC 7591 client metadata that dex reads from a
// Client ID Metadata Document. Unknown fields are ignored.
type Document struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	ClientURI               string   `json:"client_uri"`
	LogoURI                 string   `json:"logo_uri"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	// TokenEndpointAuthMethods is the plural form the draft prefers (§5).
	TokenEndpointAuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	// JWKS and JWKSURI are read only to check the draft's rules on keys
	// (§4.1): dex does not support private_key_jwt for these clients yet.
	JWKS    *jwkSet `json:"jwks"`
	JWKSURI string  `json:"jwks_uri"`

	// A metadata document is public, so it must never carry a shared secret
	// (draft-ietf-oauth-client-id-metadata-document §4.1). These are read only
	// to refuse a document that sets them.
	ClientSecret          string `json:"client_secret"`
	ClientSecretExpiresAt *int64 `json:"client_secret_expires_at"`
}

// grant and response types a metadata-document client may use. Dex treats
// these clients as public clients, so anything that needs a client secret
// (client_credentials, password) is out. A document may list others: the
// draft has the server use the intersection (§6).
var (
	allowedGrantTypes    = []string{"authorization_code", "refresh_token"}
	allowedResponseTypes = []string{"code"}
)

// authMethodNone is the only token endpoint authentication dex accepts from a
// metadata-document client.
const authMethodNone = "none"

// sharedSecretAuthMethods may never appear in a metadata document (§4.1).
var sharedSecretAuthMethods = []string{"client_secret_basic", "client_secret_post", "client_secret_jwt"}

// privateJWKMembers are JWK members that carry private key material (RFC 7518
// §6.2.2, §6.3.2, §6.4.1), which a public document must not publish (§4.1).
var privateJWKMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// jwkSet is a JWK Set kept as raw members, enough to look for private keys.
type jwkSet struct {
	Keys []map[string]any `json:"keys"`
}

// Validate checks the document fetched from clientID. Every failure is an
// ErrInvalidDocument (or ErrClientIDMismatch) so the caller can label it.
func (d Document) Validate(clientID string) error {
	if d.ClientID != clientID {
		return fmt.Errorf("%w: document client_id does not match the URL it was fetched from", ErrClientIDMismatch)
	}
	if d.ClientSecret != "" || d.ClientSecretExpiresAt != nil {
		return fmt.Errorf("%w: a client metadata document must not carry a client secret", ErrInvalidDocument)
	}
	if err := d.validateAuthentication(); err != nil {
		return err
	}
	if len(d.RedirectURIs) == 0 {
		return fmt.Errorf("%w: redirect_uris is required", ErrInvalidDocument)
	}
	for _, ru := range d.RedirectURIs {
		if err := validateRedirectURI(ru, clientID); err != nil {
			return err
		}
	}
	// §6: use the intersection with what dex supports; refuse the client when
	// it is empty. The code grant is what these clients sign in with, so a
	// document whose grant types leave it out has nothing dex can serve.
	if len(d.GrantTypes) > 0 && !slices.Contains(d.GrantTypes, "authorization_code") {
		return fmt.Errorf("%w: grant_types %q has no grant dex supports for metadata-document clients (%q)", ErrInvalidDocument, d.GrantTypes, allowedGrantTypes)
	}
	if len(d.ResponseTypes) > 0 && !slices.ContainsFunc(d.ResponseTypes, func(rt string) bool { return slices.Contains(allowedResponseTypes, rt) }) {
		return fmt.Errorf("%w: response_types %q has no response type dex supports (%q)", ErrInvalidDocument, d.ResponseTypes, allowedResponseTypes)
	}
	return nil
}

// validateRedirectURI applies OAuth 2.1 §2.3.1 and RFC 8252 §7 to one
// redirect URI: https; http only to a loopback address; or a private-use
// scheme in reverse domain name form (com.example.app:/callback) for the
// domain the client_id is hosted on. Anything else (http to a remote host,
// javascript:, data:, file:, a bare custom scheme) is refused.
//
// http://localhost is accepted alongside loopback IP literals. RFC 8252 §8.3
// only recommends against it, and widely used MCP clients register it; dex
// never resolves the name, the user's browser does.
func validateRedirectURI(ru, clientID string) error {
	u, err := url.Parse(ru)
	if err != nil || !u.IsAbs() {
		return fmt.Errorf("%w: redirect_uri %q is not an absolute URI", ErrInvalidDocument, ru)
	}
	if u.Fragment != "" || strings.Contains(ru, "#") {
		return fmt.Errorf("%w: redirect_uri %q has a fragment", ErrInvalidDocument, ru)
	}
	if u.User != nil {
		return fmt.Errorf("%w: redirect_uri %q carries user info", ErrInvalidDocument, ru)
	}
	switch scheme := strings.ToLower(u.Scheme); {
	case scheme == "https":
		if u.Hostname() == "" {
			return fmt.Errorf("%w: redirect_uri %q has no host", ErrInvalidDocument, ru)
		}
	case scheme == "http":
		if !isLoopbackIP(u.Hostname()) && !strings.EqualFold(u.Hostname(), "localhost") {
			return fmt.Errorf("%w: redirect_uri %q uses http to a host that is not loopback", ErrInvalidDocument, ru)
		}
	case isPrivateUseScheme(scheme):
		// RFC 8252 §7.1: scheme, a colon, a single slash, and a path.
		if u.Opaque != "" || u.Host != "" || !strings.HasPrefix(u.Path, "/") {
			return fmt.Errorf("%w: redirect_uri %q must have the form %s:/path", ErrInvalidDocument, ru, u.Scheme)
		}
		if !schemeMatchesClientDomain(scheme, clientID) {
			return fmt.Errorf("%w: redirect_uri scheme %q is not a reverse domain name of the client_id's domain", ErrInvalidDocument, u.Scheme)
		}
	default:
		return fmt.Errorf("%w: redirect_uri %q must use https, http to a loopback address, or a private-use scheme such as com.example.app", ErrInvalidDocument, ru)
	}
	return nil
}

// isLoopbackIP reports whether host is a literal loopback IP address.
func isLoopbackIP(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// schemeMatchesClientDomain reports whether a private-use scheme, read as a
// reversed domain name, is under the same registrable domain as the
// client_id's host (RFC 8252 §7.1: a domain the client controls). So
// https://app.example.com/client.json may use com.example.app or
// com.example.mobile, but not com.other.app.
func schemeMatchesClientDomain(scheme, clientID string) bool {
	u, err := url.Parse(clientID)
	if err != nil {
		return false
	}
	labels := strings.Split(scheme, ".")
	slices.Reverse(labels)
	schemeSite, err1 := publicsuffix.EffectiveTLDPlusOne(strings.Join(labels, "."))
	clientSite, err2 := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(u.Hostname()))
	return err1 == nil && err2 == nil && schemeSite == clientSite
}

// isPrivateUseScheme reports whether scheme is in the reverse domain name
// form RFC 8252 §7.1 requires: at least one dot, with non-empty labels.
func isPrivateUseScheme(scheme string) bool {
	if !strings.Contains(scheme, ".") {
		return false
	}
	for _, label := range strings.Split(scheme, ".") {
		if label == "" {
			return false
		}
	}
	return true
}

// validateAuthentication applies the draft's client authentication rules
// (§4.1, §5). Dex accepts only "none" from these clients; it is assumed when
// the document names no method, and it must be one of the methods named.
func (d Document) validateAuthentication() error {
	all := append(slices.Clone(d.TokenEndpointAuthMethods), d.TokenEndpointAuthMethod)
	for _, m := range all {
		if slices.Contains(sharedSecretAuthMethods, m) {
			return fmt.Errorf("%w: a client metadata document must not use shared-secret authentication (%q)", ErrInvalidDocument, m)
		}
	}
	if d.TokenEndpointAuthMethod != "" && len(d.TokenEndpointAuthMethods) > 0 && !slices.Contains(d.TokenEndpointAuthMethods, d.TokenEndpointAuthMethod) {
		return fmt.Errorf("%w: token_endpoint_auth_method %q is not in token_endpoint_auth_methods_supported", ErrInvalidDocument, d.TokenEndpointAuthMethod)
	}
	switch {
	case len(d.TokenEndpointAuthMethods) > 0:
		if !slices.Contains(d.TokenEndpointAuthMethods, authMethodNone) {
			return fmt.Errorf("%w: token_endpoint_auth_methods_supported %q has no method dex supports, only %q", ErrInvalidDocument, d.TokenEndpointAuthMethods, authMethodNone)
		}
	case d.TokenEndpointAuthMethod != "" && d.TokenEndpointAuthMethod != authMethodNone:
		return fmt.Errorf("%w: token_endpoint_auth_method %q is not supported, only %q", ErrInvalidDocument, d.TokenEndpointAuthMethod, authMethodNone)
	}

	if d.JWKS != nil && d.JWKSURI != "" {
		return fmt.Errorf("%w: jwks and jwks_uri must not both be present", ErrInvalidDocument)
	}
	if d.JWKS != nil {
		for _, key := range d.JWKS.Keys {
			for _, member := range privateJWKMembers {
				if _, ok := key[member]; ok {
					return fmt.Errorf("%w: jwks carries private key material (%q)", ErrInvalidDocument, member)
				}
			}
		}
	}
	return nil
}

// Client turns a validated document into the public client dex works with.
func (d Document) Client() storage.Client {
	name := d.ClientName
	if name == "" {
		name = d.ClientID
	}
	return storage.Client{
		ID:                       d.ClientID,
		Public:                   true,
		RedirectURIs:             slices.Clone(d.RedirectURIs),
		Name:                     name,
		ClientIDMetadataDocument: true,
	}
}

// DisplayName is the name to show a user approving client. A metadata-document
// client chooses its own name, so its host is shown with it (§10.6): a
// document calling itself "StackGen" on another host cannot pass for it.
func DisplayName(client storage.Client) string {
	if !client.ClientIDMetadataDocument {
		return client.Name
	}
	u, err := url.Parse(client.ID)
	if err != nil || u.Host == "" {
		return client.ID
	}
	if client.Name == "" || client.Name == client.ID {
		return u.Host
	}
	return fmt.Sprintf("%s (%s)", client.Name, u.Host)
}
