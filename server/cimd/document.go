package cimd

import (
	"fmt"
	"net/url"
	"slices"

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

	// A metadata document is public, so it must never carry a shared secret
	// (draft-ietf-oauth-client-id-metadata-document §4.1). These are read only
	// to refuse a document that sets them.
	ClientSecret          string `json:"client_secret"`
	ClientSecretExpiresAt *int64 `json:"client_secret_expires_at"`
}

// grant and response types a metadata-document client may ask for. Dex treats
// these clients as public clients, so anything that needs a client secret
// (client_credentials, password) is out.
var (
	allowedGrantTypes    = []string{"authorization_code", "refresh_token"}
	allowedResponseTypes = []string{"code"}
)

// Validate checks the document fetched from clientID. Every failure is an
// ErrInvalidDocument (or ErrClientIDMismatch) so the caller can label it.
func (d Document) Validate(clientID string) error {
	if d.ClientID != clientID {
		return fmt.Errorf("%w: document client_id does not match the URL it was fetched from", ErrClientIDMismatch)
	}
	if d.ClientSecret != "" || d.ClientSecretExpiresAt != nil {
		return fmt.Errorf("%w: a client metadata document must not carry a client secret", ErrInvalidDocument)
	}
	switch d.TokenEndpointAuthMethod {
	case "", "none":
	default:
		return fmt.Errorf("%w: token_endpoint_auth_method %q is not supported, only \"none\"", ErrInvalidDocument, d.TokenEndpointAuthMethod)
	}
	if len(d.RedirectURIs) == 0 {
		return fmt.Errorf("%w: redirect_uris is required", ErrInvalidDocument)
	}
	for _, ru := range d.RedirectURIs {
		u, err := url.Parse(ru)
		if err != nil || !u.IsAbs() {
			return fmt.Errorf("%w: redirect_uri %q is not an absolute URI", ErrInvalidDocument, ru)
		}
		if (u.Scheme == "http" || u.Scheme == "https") && u.Host == "" {
			return fmt.Errorf("%w: redirect_uri %q has no host", ErrInvalidDocument, ru)
		}
		if u.Fragment != "" {
			return fmt.Errorf("%w: redirect_uri %q has a fragment", ErrInvalidDocument, ru)
		}
	}
	for _, gt := range d.GrantTypes {
		if !slices.Contains(allowedGrantTypes, gt) {
			return fmt.Errorf("%w: grant_type %q is not allowed for a metadata-document client", ErrInvalidDocument, gt)
		}
	}
	for _, rt := range d.ResponseTypes {
		if !slices.Contains(allowedResponseTypes, rt) {
			return fmt.Errorf("%w: response_type %q is not allowed for a metadata-document client", ErrInvalidDocument, rt)
		}
	}
	return nil
}

// Client turns a validated document into the public client dex works with.
func (d Document) Client() storage.Client {
	logo := ""
	if u, err := url.Parse(d.LogoURI); err == nil && u.Scheme == "https" {
		logo = d.LogoURI
	}
	name := d.ClientName
	if name == "" {
		name = d.ClientID
	}
	return storage.Client{
		ID:                       d.ClientID,
		Public:                   true,
		RedirectURIs:             slices.Clone(d.RedirectURIs),
		Name:                     name,
		LogoURL:                  logo,
		ClientIDMetadataDocument: true,
	}
}
