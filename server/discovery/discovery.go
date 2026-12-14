package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/dexidp/dex/v2/server/oauth2"
	"github.com/dexidp/dex/v2/server/router"
	"github.com/dexidp/dex/v2/server/signer"
	"github.com/dexidp/dex/v2/server/templates"
)

// Handler serves the discovery document and the JWKS. Like every other domain
// handler it takes the issuer URL and the templates directly, so it can be
// built without a Server.
type Handler struct {
	IssuerURL       oauth2.IssuerURL
	Templates       *templates.Templates
	Signer          signer.Signer
	Logger          *slog.Logger
	ResponseTypes   map[string]bool
	GrantTypes      []string
	PKCEMethods     []string
	SessionsEnabled bool
	// ClientIDMetadataDocuments advertises that client_id may be the https URL
	// of a Client ID Metadata Document (client_id_metadata_document_supported),
	// and that such a public client authenticates at /token with "none".
	ClientIDMetadataDocuments bool
	// IDJAGBearerEnabled advertises that dex accepts ID-JAGs through the JWT
	// bearer grant (authorization_grant_profiles_supported).
	IDJAGBearerEnabled bool

	docOnce sync.Once
	docData []byte
	docErr  error

	oauthDocOnce sync.Once
	oauthDocData []byte
	oauthDocErr  error
}

// renderError renders a user-facing HTML error page.
func (h *Handler) renderError(r *http.Request, w http.ResponseWriter, status int, description string) {
	templates.RenderError(h.Templates, h.Logger, r, w, status, description)
}

// Mount registers the discovery routes.
func (h *Handler) Mount(m router.Mux) {
	m.HandleCORS("/.well-known/openid-configuration", h.serveDocument)
	m.HandleCORS("/keys", h.Keys)

	// RFC 8414 OAuth 2.0 Authorization Server Metadata, used by clients that
	// do not speak OIDC (e.g. MCP clients). The path-insertion form is served
	// as well, so issuers with a path component are discoverable: issuer
	// "https://example.com/auth" also serves
	// "/.well-known/oauth-authorization-server/auth".
	m.HandleCORS("/.well-known/oauth-authorization-server", h.serveOAuth2Document)
	if issuerPath := strings.Trim(h.IssuerURL.Path, "/"); issuerPath != "" {
		m.HandleCORS("/.well-known/oauth-authorization-server/"+issuerPath, h.serveOAuth2Document)
	}
}

// Document is the OIDC discovery document.
type Document struct {
	Issuer         string `json:"issuer"`
	Auth           string `json:"authorization_endpoint"`
	Token          string `json:"token_endpoint"`
	Keys           string `json:"jwks_uri"`
	UserInfo       string `json:"userinfo_endpoint"`
	DeviceEndpoint string `json:"device_authorization_endpoint"`
	Introspect     string `json:"introspection_endpoint"`
	Registration   string `json:"registration_endpoint,omitempty"`
	EndSession     string `json:"end_session_endpoint,omitempty"`
	// BackchannelLogout and BackchannelLogoutSession advertise OIDC Back-Channel
	// Logout 1.0. Both are omitted rather than sent as false when sessions are off,
	// matching how end_session_endpoint disappears with them.
	BackchannelLogout        bool     `json:"backchannel_logout_supported,omitempty"`
	BackchannelLogoutSession bool     `json:"backchannel_logout_session_supported,omitempty"`
	GrantTypes               []string `json:"grant_types_supported"`
	ResponseTypes            []string `json:"response_types_supported"`
	Subjects                 []string `json:"subject_types_supported"`
	IDTokenAlgs              []string `json:"id_token_signing_alg_values_supported"`
	CodeChallengeAlgs        []string `json:"code_challenge_methods_supported"`
	// IssParameterSupported advertises RFC 9207: authorization responses carry iss.
	IssParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
	Scopes                []string `json:"scopes_supported"`
	AuthMethods           []string `json:"token_endpoint_auth_methods_supported"`
	Claims                []string `json:"claims_supported"`
	// ClientIDMetadataDocumentSupported is omitted, rather than sent as false,
	// when resolution is off.
	ClientIDMetadataDocumentSupported bool `json:"client_id_metadata_document_supported,omitempty"`
	// AuthorizationGrantProfiles advertises accepting ID-JAGs as a Resource
	// Authorization Server (draft-ietf-oauth-identity-assertion-authz-grant §7.2).
	// It names no trusted issuer: which IdPs are trusted is not disclosed.
	AuthorizationGrantProfiles []string `json:"authorization_grant_profiles_supported,omitempty"`
}

// OAuth2Metadata is the RFC 8414 OAuth 2.0 Authorization Server Metadata
// document served at /.well-known/oauth-authorization-server. It carries the
// endpoint information shared with the OIDC discovery document but omits the
// OIDC-specific fields, and is what MCP and other pure-OAuth2 clients use to
// discover dex.
type OAuth2Metadata struct {
	Issuer            string   `json:"issuer"`
	Auth              string   `json:"authorization_endpoint"`
	Token             string   `json:"token_endpoint"`
	Keys              string   `json:"jwks_uri"`
	DeviceEndpoint    string   `json:"device_authorization_endpoint,omitempty"`
	Introspect        string   `json:"introspection_endpoint,omitempty"`
	Registration      string   `json:"registration_endpoint,omitempty"`
	GrantTypes        []string `json:"grant_types_supported"`
	ResponseTypes     []string `json:"response_types_supported"`
	CodeChallengeAlgs []string `json:"code_challenge_methods_supported,omitempty"`
	// IssParameterSupported advertises RFC 9207: authorization responses carry iss.
	IssParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
	Scopes                []string `json:"scopes_supported,omitempty"`
	AuthMethods           []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	// ClientIDMetadataDocumentSupported tells MCP clients they may use the URL
	// of their metadata document as client_id instead of registering.
	ClientIDMetadataDocumentSupported bool `json:"client_id_metadata_document_supported,omitempty"`
	// AuthorizationGrantProfiles advertises accepting ID-JAGs as a Resource
	// Authorization Server (draft-ietf-oauth-identity-assertion-authz-grant §7.2).
	// It names no trusted issuer: which IdPs are trusted is not disclosed.
	AuthorizationGrantProfiles []string `json:"authorization_grant_profiles_supported,omitempty"`
}

// Keys serves the JSON Web Key Set.
func (h *Handler) Keys(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	// TODO(ericchiang): Cache this.
	keys, err := h.Signer.ValidationKeys(ctx)
	if err != nil {
		h.Logger.ErrorContext(ctx, "failed to get keys", "err", err)
		h.renderError(r, w, http.StatusInternalServerError, "Internal server error.")
		return
	}

	if len(keys) == 0 {
		h.Logger.ErrorContext(ctx, "no public keys found.")
		h.renderError(r, w, http.StatusInternalServerError, "Internal server error.")
		return
	}

	jwks := jose.JSONWebKeySet{
		Keys: make([]jose.JSONWebKey, len(keys)),
	}
	for i, key := range keys {
		jwks.Keys[i] = *key
	}

	data, err := json.MarshalIndent(jwks, "", "  ")
	if err != nil {
		h.Logger.ErrorContext(ctx, "failed to marshal discovery data", "err", err)
		h.renderError(r, w, http.StatusInternalServerError, "Internal server error.")
		return
	}

	// We don't have NextRotation info from Signer interface easily,
	// so we'll just set a reasonable default cache time.
	maxAge := time.Minute * 10

	w.Header().Set("Cache-Control", fmt.Sprintf("max-age=%d, must-revalidate", int(maxAge.Seconds())))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Write(data)
}

// serveDocument serves the discovery document, marshaling it once on first use.
func (h *Handler) serveDocument(w http.ResponseWriter, r *http.Request) {
	h.docOnce.Do(func() {
		h.docData, h.docErr = json.MarshalIndent(h.Construct(r.Context()), "", "  ")
	})
	if h.docErr != nil {
		h.Logger.ErrorContext(r.Context(), "failed to marshal discovery data", "err", h.docErr)
		h.renderError(r, w, http.StatusInternalServerError, "Internal server error.")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(h.docData)))
	w.Write(h.docData)
}

// serveOAuth2Document serves the RFC 8414 metadata document, marshaling it
// once on first use.
func (h *Handler) serveOAuth2Document(w http.ResponseWriter, r *http.Request) {
	h.oauthDocOnce.Do(func() {
		h.oauthDocData, h.oauthDocErr = json.MarshalIndent(h.ConstructOAuth2Metadata(), "", "  ")
	})
	if h.oauthDocErr != nil {
		h.Logger.ErrorContext(r.Context(), "failed to marshal oauth authorization server metadata", "err", h.oauthDocErr)
		h.renderError(r, w, http.StatusInternalServerError, "Internal server error.")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(h.oauthDocData)))
	w.Write(h.oauthDocData)
}

// Construct builds the discovery document from the current configuration.
func (h *Handler) Construct(ctx context.Context) Document {
	d := Document{
		Issuer:                h.IssuerURL.String(),
		Auth:                  h.IssuerURL.AbsURL("/auth"),
		Token:                 h.IssuerURL.AbsURL("/token"),
		Keys:                  h.IssuerURL.AbsURL("/keys"),
		UserInfo:              h.IssuerURL.AbsURL("/userinfo"),
		DeviceEndpoint:        h.IssuerURL.AbsURL("/device/code"),
		Introspect:            h.IssuerURL.AbsURL("/token/introspect"),
		Registration:          h.IssuerURL.AbsURL("/register"),
		Subjects:              []string{"public"},
		IDTokenAlgs:           []string{string(jose.RS256)},
		CodeChallengeAlgs:     h.PKCEMethods,
		IssParameterSupported: true,
		Scopes:                []string{"openid", "email", "groups", "profile", "offline_access"},
		AuthMethods:           []string{"client_secret_basic", "client_secret_post"},
		Claims: []string{
			"iss", "sub", "aud", "iat", "exp", "email", "email_verified",
			"locale", "name", "preferred_username", "at_hash", "groups",
			"federated_claims",
		},
	}

	// Determine signing algorithm from signer.
	signingAlg, err := h.Signer.Algorithm(ctx)
	if err != nil {
		h.Logger.Error("failed to get signing algorithm", "err", err)
	} else {
		d.IDTokenAlgs = []string{string(signingAlg)}
	}

	for responseType := range h.ResponseTypes {
		d.ResponseTypes = append(d.ResponseTypes, responseType)
	}
	sort.Strings(d.ResponseTypes)

	d.GrantTypes = h.GrantTypes

	if h.ClientIDMetadataDocuments {
		d.ClientIDMetadataDocumentSupported = true
		d.AuthMethods = append(d.AuthMethods, "none")
	}
	if h.IDJAGBearerEnabled {
		d.AuthorizationGrantProfiles = []string{oauth2.GrantProfileIDJAG}
	}

	if h.SessionsEnabled {
		d.EndSession = h.IssuerURL.AbsURL("/logout")
		d.BackchannelLogout = true
		// Dex always puts a sid in its logout tokens, so clients never need to set
		// backchannel_logout_session_required to get one.
		d.BackchannelLogoutSession = true
		d.Claims = append(d.Claims, "sid")
	}

	return d
}

// ConstructOAuth2Metadata builds the RFC 8414 OAuth 2.0 Authorization Server
// Metadata document, mirroring the OIDC discovery document minus the
// OIDC-specific fields.
func (h *Handler) ConstructOAuth2Metadata() OAuth2Metadata {
	d := OAuth2Metadata{
		Issuer:                h.IssuerURL.String(),
		Auth:                  h.IssuerURL.AbsURL("/auth"),
		Token:                 h.IssuerURL.AbsURL("/token"),
		Keys:                  h.IssuerURL.AbsURL("/keys"),
		DeviceEndpoint:        h.IssuerURL.AbsURL("/device/code"),
		Introspect:            h.IssuerURL.AbsURL("/token/introspect"),
		Registration:          h.IssuerURL.AbsURL("/register"),
		CodeChallengeAlgs:     h.PKCEMethods,
		IssParameterSupported: true,
		Scopes:                []string{"offline_access"},
		AuthMethods:           []string{"client_secret_basic", "client_secret_post"},
	}
	if h.IDJAGBearerEnabled {
		d.AuthorizationGrantProfiles = []string{oauth2.GrantProfileIDJAG}
	}

	for responseType := range h.ResponseTypes {
		d.ResponseTypes = append(d.ResponseTypes, responseType)
	}
	sort.Strings(d.ResponseTypes)

	d.GrantTypes = h.GrantTypes

	if h.ClientIDMetadataDocuments {
		d.ClientIDMetadataDocumentSupported = true
		d.AuthMethods = append(d.AuthMethods, "none")
	}

	return d
}
