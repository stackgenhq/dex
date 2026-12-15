package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/stretchr/testify/require"
	xoauth2 "golang.org/x/oauth2"

	"github.com/dexidp/dex/v2/server/cimd"
	"github.com/dexidp/dex/v2/server/discovery"
)

// TestClientIDMetadataDocumentFlow signs in with a client that was never
// registered: its client_id is the https URL of its metadata document.
func TestClientIDMetadataDocumentFlow(t *testing.T) {
	verifier := "test-code-verifier-with-enough-entropy-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(sum[:])

	// serve starts the client's callback server and the server hosting its
	// metadata document, which lists listedRedirect (the callback when empty).
	serve := func(t *testing.T, listedRedirect string, onCallback func(*oauth2Client, *http.Request)) (*oauth2Client, string, *httptest.Server) {
		var c oauth2Client
		c.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/callback" {
				http.Redirect(w, r, c.config.AuthCodeURL("state",
					xoauth2.SetAuthURLParam("code_challenge", codeChallenge),
					xoauth2.SetAuthURLParam("code_challenge_method", "S256"),
				), http.StatusSeeOther)
				return
			}
			onCallback(&c, r)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(c.server.Close)
		if listedRedirect == "" {
			listedRedirect = c.server.URL + "/callback"
		}

		var docURL string
		docs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(cimd.Document{
				ClientID:                docURL,
				ClientName:              "Test MCP client",
				RedirectURIs:            []string{listedRedirect},
				TokenEndpointAuthMethod: "none",
			})
		}))
		t.Cleanup(docs.Close)
		docURL = docs.URL + "/oauth/client-metadata.json"
		return &c, docURL, docs
	}

	startDex := func(t *testing.T, docs *httptest.Server) *httptest.Server {
		httpServer, _ := newTestServer(t, func(c *Config) {
			c.ClientIDMetadataDocuments = cimd.Config{
				Enabled: true,
				// The document server is a local TLS test server.
				Transport: docs.Client().Transport,
			}
		})
		t.Cleanup(httpServer.Close)
		return httpServer
	}

	t.Run("signs in and exchanges the code with no registration", func(t *testing.T) {
		ctx := t.Context()
		called := false
		var idVerifier *oidc.IDTokenVerifier
		var issuer string
		client, docURL, docs := serve(t, "", func(c *oauth2Client, r *http.Request) {
			called = true
			q := r.URL.Query()
			require.Empty(t, q.Get("error"), q.Get("error_description"))
			require.Equal(t, issuer, q.Get("iss"), "RFC 9207 iss in the authorization response (CIMD §7)")
			token, err := c.config.Exchange(ctx, q.Get("code"), xoauth2.SetAuthURLParam("code_verifier", verifier))
			require.NoError(t, err)
			require.NotEmpty(t, token.AccessToken)

			rawID, _ := token.Extra("id_token").(string)
			require.NotEmpty(t, rawID)
			idToken, err := idVerifier.Verify(ctx, rawID)
			require.NoError(t, err)
			require.Equal(t, []string{c.config.ClientID}, idToken.Audience, "the token is bound to the metadata-document client")
		})
		httpServer := startDex(t, docs)
		issuer = httpServer.URL

		p, err := oidc.NewProvider(ctx, httpServer.URL)
		require.NoError(t, err)
		idVerifier = p.Verifier(&oidc.Config{ClientID: docURL})
		client.config = &xoauth2.Config{
			ClientID:    docURL,
			Endpoint:    p.Endpoint(),
			Scopes:      []string{oidc.ScopeOpenID, "email"},
			RedirectURL: client.server.URL + "/callback",
		}

		// The test server skips the approval screen, but not for a client anyone
		// could have published: the user approves it, seeing its host (§10.6).
		resp, err := http.Get(client.server.URL + "/login")
		require.NoError(t, err)
		page, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		require.NoError(t, err)
		require.False(t, called, "no code before the user approves")
		docHost := strings.TrimPrefix(docs.URL, "https://")
		require.Contains(t, string(page), "Test MCP client ("+docHost+")")

		approvalURL := resp.Request.URL
		require.Contains(t, approvalURL.Path, "/approval")
		resp, err = http.PostForm(approvalURL.String(), url.Values{"req": {approvalURL.Query().Get("req")}, "approval": {"approve"}})
		require.NoError(t, err)
		resp.Body.Close()
		require.True(t, called, "the client's callback was reached")
	})

	t.Run("refuses client credentials from a metadata-document client", func(t *testing.T) {
		_, docURL, docs := serve(t, "http://127.0.0.1/callback", func(*oauth2Client, *http.Request) {})
		httpServer := startDex(t, docs)
		resp, err := http.PostForm(httpServer.URL+"/token", url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {"whatever"},
			"client_id":     {docURL},
			"client_secret": {"not-a-real-secret"},
			"redirect_uri":  {"http://127.0.0.1/callback"},
		})
		require.NoError(t, err)
		var body map[string]any
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		resp.Body.Close()
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		require.Equal(t, "invalid_client", body["error"], "CIMD §5: a client using none must not send credentials")
	})

	t.Run("refuses a redirect the document does not list", func(t *testing.T) {
		ctx := t.Context()
		client, docURL, docs := serve(t, "https://app.example.com/oauth/callback", func(*oauth2Client, *http.Request) {
			t.Fatal("dex must not redirect to an unlisted URI")
		})
		httpServer := startDex(t, docs)

		p, err := oidc.NewProvider(ctx, httpServer.URL)
		require.NoError(t, err)
		client.config = &xoauth2.Config{
			ClientID:    docURL,
			Endpoint:    p.Endpoint(),
			Scopes:      []string{oidc.ScopeOpenID},
			RedirectURL: client.server.URL + "/callback",
		}

		resp, err := http.Get(client.server.URL + "/login")
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	})

	t.Run("without the feature a URL client_id is unknown", func(t *testing.T) {
		ctx := t.Context()
		client, docURL, _ := serve(t, "", func(*oauth2Client, *http.Request) {
			t.Fatal("dex must not redirect for an unknown client")
		})
		httpServer, _ := newTestServer(t, nil)
		t.Cleanup(httpServer.Close)

		p, err := oidc.NewProvider(ctx, httpServer.URL)
		require.NoError(t, err)
		client.config = &xoauth2.Config{
			ClientID:    docURL,
			Endpoint:    p.Endpoint(),
			Scopes:      []string{oidc.ScopeOpenID},
			RedirectURL: client.server.URL + "/callback",
		}

		resp, err := http.Get(client.server.URL + "/login")
		require.NoError(t, err)
		resp.Body.Close()
		require.GreaterOrEqual(t, resp.StatusCode, 400, "an unknown client is refused")
		require.Less(t, resp.StatusCode, 500)
	})

	t.Run("requires S256 PKCE and the code flow at /auth", func(t *testing.T) {
		const redirect = "http://127.0.0.1/callback"
		_, docURL, docs := serve(t, redirect, func(*oauth2Client, *http.Request) {})
		// Enable the implicit and hybrid flows for registered clients, so the
		// refusal comes from the metadata-document rule.
		httpServer, server := newTestServer(t, func(c *Config) {
			c.SupportedResponseTypes = []string{"code", "id_token", "token"}
			c.ClientIDMetadataDocuments = cimd.Config{Enabled: true, Transport: docs.Client().Transport}
		})
		t.Cleanup(httpServer.Close)

		authorize := func(t *testing.T, params map[string]string) *url.URL {
			t.Helper()
			q := url.Values{"client_id": {docURL}, "redirect_uri": {redirect}, "scope": {"openid"}, "state": {"st"}, "nonce": {"n"}}
			for k, v := range params {
				q.Set(k, v)
			}
			rr := httptest.NewRecorder()
			server.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, httpServer.URL+"/auth/mock?"+q.Encode(), nil))
			loc, err := url.Parse(rr.Header().Get("Location"))
			require.NoError(t, err)
			return loc
		}

		for name, tc := range map[string]struct {
			params  map[string]string
			wantErr string
		}{
			"plain PKCE":            {map[string]string{"response_type": "code", "code_challenge": verifier, "code_challenge_method": "plain"}, "invalid_request"},
			"PKCE method defaulted": {map[string]string{"response_type": "code", "code_challenge": verifier}, "invalid_request"},
			"no PKCE":               {map[string]string{"response_type": "code"}, "invalid_request"},
			"implicit":              {map[string]string{"response_type": "id_token token", "code_challenge": codeChallenge, "code_challenge_method": "S256"}, "unsupported_response_type"},
			"hybrid":                {map[string]string{"response_type": "code id_token", "code_challenge": codeChallenge, "code_challenge_method": "S256"}, "unsupported_response_type"},
		} {
			t.Run(name, func(t *testing.T) {
				loc := authorize(t, tc.params)
				require.Equal(t, redirect, loc.Scheme+"://"+loc.Host+loc.Path, "the error goes back to the client")
				require.Equal(t, tc.wantErr, loc.Query().Get("error"), loc.Query().Get("error_description"))
				require.Contains(t, loc.Query().Get("error_description"), "metadata document", "refused by the metadata-document rule, not a generic one")
			})
		}

		loc := authorize(t, map[string]string{"response_type": "code", "code_challenge": codeChallenge, "code_challenge_method": "S256"})
		require.Empty(t, loc.Query().Get("error"), "S256 with response_type=code proceeds to sign-in")
		require.NotEqual(t, redirect, loc.Scheme+"://"+loc.Host+loc.Path, "no redirect to the client before sign-in: %s", loc)
	})

	t.Run("only authorization_code and refresh_token at the token endpoint", func(t *testing.T) {
		_, docURL, docs := serve(t, "http://127.0.0.1/callback", func(*oauth2Client, *http.Request) {})
		// Enable the password grant too, so each grant reaches the client check
		// instead of stopping at unsupported_grant_type.
		httpServer, _ := newTestServer(t, func(c *Config) {
			c.PasswordConnector = "mock"
			c.ClientIDMetadataDocuments = cimd.Config{Enabled: true, Transport: docs.Client().Transport}
		})
		t.Cleanup(httpServer.Close)

		for _, grant := range []string{"password", "client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"} {
			form := url.Values{
				"grant_type":           {grant},
				"client_id":            {docURL},
				"username":             {"user"},
				"password":             {"pass"},
				"scope":                {"openid"},
				"subject_token":        {"x"},
				"subject_token_type":   {"urn:ietf:params:oauth:token-type:id_token"},
				"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
				"connector_id":         {"mock"},
			}
			resp, err := http.PostForm(httpServer.URL+"/token", form)
			require.NoError(t, err)
			var body map[string]any
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
			resp.Body.Close()
			require.Equal(t, http.StatusBadRequest, resp.StatusCode, grant)
			require.Equal(t, "unauthorized_client", body["error"], grant)
		}
	})
}

func TestDiscoveryAdvertisesClientIDMetadataDocuments(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		httpServer, server := newTestServer(t, func(c *Config) {
			c.ClientIDMetadataDocuments.Enabled = enabled
		})
		defer httpServer.Close()

		for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
			rr := httptest.NewRecorder()
			server.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
			require.Equal(t, http.StatusOK, rr.Code, path)

			var raw map[string]any
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw), path)
			_, present := raw["client_id_metadata_document_supported"]
			require.Equal(t, enabled, present, path)

			var doc discovery.OAuth2Metadata
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &doc), path)
			require.Equal(t, enabled, doc.ClientIDMetadataDocumentSupported, path)
			require.Equal(t, enabled, slices.Contains(doc.AuthMethods, "none"), path)
			require.Equal(t, true, raw["authorization_response_iss_parameter_supported"], path+": RFC 9207")
		}
	}
}
