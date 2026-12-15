package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/v2/server/discovery"
	"github.com/dexidp/dex/v2/server/grants"
	"github.com/dexidp/dex/v2/server/internal"
	"github.com/dexidp/dex/v2/server/oauth2"
	"github.com/dexidp/dex/v2/server/signer"
	"github.com/dexidp/dex/v2/server/tokens"
	"github.com/dexidp/dex/v2/storage"
	"github.com/dexidp/dex/v2/storage/memory"
)

const idJAGBearerResource = "https://mcp.example/mcp"

// idJAGBearerSetup is two dex servers: one plays the enterprise IdP, issuing
// ID-JAGs, the other the Resource Authorization Server that accepts them.
type idJAGBearerSetup struct {
	idp, ras             *httptest.Server
	idpServer, rasServer *Server
	registry             *prometheus.Registry
}

func newIDJAGBearerSetup(t *testing.T, mutate func(*grants.IDJAGTrustedIssuer)) *idJAGBearerSetup {
	t.Helper()
	ctx := t.Context()
	st := &idJAGBearerSetup{registry: prometheus.NewRegistry()}
	st.idp, st.idpServer = newTestServer(t, nil)
	t.Cleanup(st.idp.Close)

	trusted := grants.IDJAGTrustedIssuer{
		Issuer:           st.idp.URL,
		ConnectorID:      "mock",
		AllowedResources: []string{idJAGBearerResource},
	}
	if mutate != nil {
		mutate(&trusted)
	}
	st.ras, st.rasServer = newTestServer(t, func(c *Config) {
		require.NoError(t, c.Storage.CreateClient(ctx, storage.Client{ID: "harness", Secret: "harness-secret"}))
		require.NoError(t, c.Storage.CreateClient(ctx, storage.Client{ID: "other", Secret: "other-secret"}))
		require.NoError(t, c.Storage.CreateClient(ctx, storage.Client{ID: "public-harness", Public: true}))
		c.AllowedGrantTypes = append(c.AllowedGrantTypes, oauth2.GrantTypeJWTBearer)
		c.IDJAGBearer = &grants.IDJAGBearerConfig{TrustedIssuers: []grants.IDJAGTrustedIssuer{trusted}}
		c.PrometheusRegistry = st.registry
	})
	t.Cleanup(st.ras.Close)
	return st
}

// idJAGClaims are the claims of a valid ID-JAG for the harness client.
func (st *idJAGBearerSetup) idJAGClaims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss":            st.idp.URL,
		"sub":            "00u1abcd",
		"aud":            st.ras.URL,
		"client_id":      "harness",
		"jti":            storage.NewID(),
		"iat":            now.Unix(),
		"exp":            now.Add(5 * time.Minute).Unix(),
		"scope":          "openid email chat.read",
		"email":          "kilgore@kilgore.trout",
		"email_verified": true,
		"resource":       idJAGBearerResource,
	}
}

// sign signs claims with the IdP's key, as an ID-JAG unless typ says otherwise.
func signIDJAGBearer(t *testing.T, claims map[string]any, typ string) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ))
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: testKey}, opts)
	require.NoError(t, err)
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	jws, err := sig.Sign(payload)
	require.NoError(t, err)
	token, err := jws.CompactSerialize()
	require.NoError(t, err)
	return token
}

func (st *idJAGBearerSetup) post(t *testing.T, clientID, secret, assertion string, extra url.Values) (int, map[string]any) {
	t.Helper()
	vals := url.Values{}
	vals.Set("grant_type", oauth2.GrantTypeJWTBearer)
	vals.Set("assertion", assertion)
	vals.Set("client_id", clientID)
	if secret != "" {
		vals.Set("client_secret", secret)
	}
	for k, v := range extra {
		vals[k] = v
	}
	rr := postToken(t, st.rasServer, st.ras, vals)
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
	return rr.Code, body
}

func accessTokenClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.RS256})
	require.NoError(t, err)
	payload, err := jws.Verify(&testKey.PublicKey)
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	return claims
}

func TestJWTBearerIDJAG(t *testing.T) {
	t.Run("a valid ID-JAG is accepted", func(t *testing.T) {
		st := newIDJAGBearerSetup(t, nil)
		// This fork does not issue ID-JAGs yet (upstream does, DEP 4600), so the
		// IdP's ID-JAG is signed here with the IdP's key.
		c := st.idJAGClaims()
		c["scope"] = "openid email"
		assertion := signIDJAGBearer(t, c, oauth2.JWTTypeIDJAG)

		code, body := st.post(t, "harness", "harness-secret", assertion, nil)
		require.Equal(t, http.StatusOK, code, body)
		require.Equal(t, "bearer", body["token_type"])
		require.InDelta(t, time.Hour.Seconds(), body["expires_in"], 5, "an hour, not the 24h ID token lifetime")
		require.Equal(t, "openid email", body["scope"], "the granted scope is returned")
		require.Nil(t, body["refresh_token"], "no refresh token (draft §4.4.4)")
		require.Nil(t, body["id_token"])

		claims := accessTokenClaims(t, body["access_token"].(string))
		require.Equal(t, st.ras.URL, claims["iss"])
		require.Equal(t, idJAGBearerResource, claims["aud"], "bound to the resource the ID-JAG names")
		require.Equal(t, "harness", claims["azp"], "the client is the authorized party")
		require.Equal(t, "kilgore@kilgore.trout", claims["email"])

		var sub internal.IDTokenSubject
		require.NoError(t, internal.Unmarshal(claims["sub"].(string), &sub))
		require.Equal(t, "00u1abcd", sub.UserId, "the user is the IdP's subject")
		require.Equal(t, "mock", sub.ConnId, "through the issuer's connector, as an interactive login would be")

		require.Equal(t, 1.0, st.idJAGBearerRequests("issued"))
	})

	t.Run("a resource binds the access token's audience", func(t *testing.T) {
		st := newIDJAGBearerSetup(t, nil)
		c := st.idJAGClaims()
		c["resource"] = idJAGBearerResource

		code, body := st.post(t, "harness", "harness-secret", signIDJAGBearer(t, c, oauth2.JWTTypeIDJAG), nil)
		require.Equal(t, http.StatusOK, code, body)
		claims := accessTokenClaims(t, body["access_token"].(string))
		require.Equal(t, idJAGBearerResource, claims["aud"])
		require.Equal(t, "harness", claims["azp"], "the client is the authorized party")
	})

	t.Run("groups are copied only when the issuer opts in", func(t *testing.T) {
		for _, include := range []bool{false, true} {
			st := newIDJAGBearerSetup(t, func(ti *grants.IDJAGTrustedIssuer) { ti.IncludeGroups = include })
			c := st.idJAGClaims()
			c["scope"] = "openid groups"
			c["groups"] = []string{"platform-admins"}
			code, body := st.post(t, "harness", "harness-secret", signIDJAGBearer(t, c, oauth2.JWTTypeIDJAG), url.Values{"scope": {"openid groups"}})
			require.Equal(t, http.StatusOK, code, body)
			claims := accessTokenClaims(t, body["access_token"].(string))
			if include {
				require.Equal(t, []any{"platform-admins"}, claims["groups"])
			} else {
				require.Nil(t, claims["groups"], "an ID-JAG cannot grant groups unless the issuer is trusted for them")
			}
		}
	})

	t.Run("a pinned tenant is accepted", func(t *testing.T) {
		st := newIDJAGBearerSetup(t, func(ti *grants.IDJAGTrustedIssuer) { ti.Tenant = "acme" })
		c := st.idJAGClaims()
		c["tenant"] = "acme"
		code, body := st.post(t, "harness", "harness-secret", signIDJAGBearer(t, c, oauth2.JWTTypeIDJAG), nil)
		require.Equal(t, http.StatusOK, code, body)
	})

	t.Run("a requested scope narrows the grant", func(t *testing.T) {
		st := newIDJAGBearerSetup(t, nil)
		code, body := st.post(t, "harness", "harness-secret", signIDJAGBearer(t, st.idJAGClaims(), oauth2.JWTTypeIDJAG), url.Values{"scope": {"openid"}})
		require.Equal(t, http.StatusOK, code, body)
		require.Equal(t, "openid", body["scope"])
	})

	refusals := []struct {
		name      string
		client    string
		secret    string
		mutate    func(st *idJAGBearerSetup, c map[string]any)
		typ       string
		trusted   func(*grants.IDJAGTrustedIssuer)
		extra     url.Values
		wantCode  int
		wantError string
		reason    string
	}{
		{name: "expired", mutate: func(_ *idJAGBearerSetup, c map[string]any) {
			c["iat"] = time.Now().Add(-10 * time.Minute).Unix()
			c["exp"] = time.Now().Add(-5 * time.Minute).Unix()
		}, wantError: oauth2.InvalidGrant, reason: "expired"},
		{name: "issued in the future", mutate: func(_ *idJAGBearerSetup, c map[string]any) {
			c["iat"] = time.Now().Add(5 * time.Minute).Unix()
			c["exp"] = time.Now().Add(9 * time.Minute).Unix()
		}, wantError: oauth2.InvalidGrant, reason: "not_yet_valid"},
		{name: "lifetime too long", mutate: func(_ *idJAGBearerSetup, c map[string]any) {
			c["exp"] = time.Now().Add(2 * time.Hour).Unix()
		}, wantError: oauth2.InvalidGrant, reason: "lifetime_too_long"},
		{name: "wrong audience", mutate: func(_ *idJAGBearerSetup, c map[string]any) {
			c["aud"] = "https://other-as.example"
		}, wantError: oauth2.InvalidGrant, reason: "wrong_audience"},
		{name: "two audiences", mutate: func(st *idJAGBearerSetup, c map[string]any) {
			c["aud"] = []string{st.ras.URL, "https://other-as.example"}
		}, wantError: oauth2.InvalidGrant, reason: "wrong_audience"},
		{name: "issued to another client", mutate: func(_ *idJAGBearerSetup, c map[string]any) {
			c["client_id"] = "other"
		}, wantError: oauth2.InvalidGrant, reason: "client_mismatch"},
		{name: "untrusted issuer", mutate: func(_ *idJAGBearerSetup, c map[string]any) {
			c["iss"] = "https://evil.example"
		}, wantError: oauth2.InvalidGrant, reason: "untrusted_issuer"},
		{name: "not an ID-JAG", typ: "JWT", wantError: oauth2.InvalidGrant, reason: "wrong_typ"},
		{name: "resource not governed here", mutate: func(_ *idJAGBearerSetup, c map[string]any) {
			c["resource"] = []string{idJAGBearerResource, "https://elsewhere.example/api"}
		}, wantError: oauth2.InvalidGrant, reason: "resource_not_allowed"},
		{name: "sender-constrained", mutate: func(_ *idJAGBearerSetup, c map[string]any) {
			c["cnf"] = map[string]any{"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}
		}, wantError: oauth2.InvalidGrant, reason: "unsupported_cnf"},
		{name: "missing jti", mutate: func(_ *idJAGBearerSetup, c map[string]any) {
			delete(c, "jti")
		}, wantError: oauth2.InvalidGrant, reason: "missing_claim"},
		{name: "scope beyond the assertion", extra: url.Values{"scope": {"openid groups"}}, wantError: oauth2.InvalidScope, reason: "scope_not_granted"},
		{name: "client outside the issuer's allow-list", trusted: func(ti *grants.IDJAGTrustedIssuer) {
			ti.AllowedClientIDs = []string{"other"}
		}, wantError: oauth2.AccessDenied, reason: "client_not_allowed"},
		{name: "public client", client: "public-harness", mutate: func(_ *idJAGBearerSetup, c map[string]any) {
			c["client_id"] = "public-harness"
		}, wantCode: http.StatusUnauthorized, wantError: oauth2.InvalidClient, reason: "client_not_authenticated"},
		{name: "wrong client secret", secret: "nope", wantCode: http.StatusUnauthorized, wantError: oauth2.InvalidClient},
		{name: "malformed", mutate: nil, wantError: oauth2.InvalidGrant, reason: "malformed"},
		{name: "before its nbf (RFC 7523 §3)", mutate: func(_ *idJAGBearerSetup, c map[string]any) {
			c["nbf"] = time.Now().Add(5 * time.Minute).Unix()
		}, wantError: oauth2.InvalidGrant, reason: "not_yet_valid"},
		{name: "another tenant of a pinned issuer", trusted: func(ti *grants.IDJAGTrustedIssuer) {
			ti.Tenant = "acme"
		}, mutate: func(_ *idJAGBearerSetup, c map[string]any) {
			c["tenant"] = "evil-corp"
		}, wantError: oauth2.InvalidGrant, reason: "wrong_tenant"},
		{name: "no tenant from a pinned issuer", trusted: func(ti *grants.IDJAGTrustedIssuer) {
			ti.Tenant = "acme"
		}, wantError: oauth2.InvalidGrant, reason: "wrong_tenant"},
		{name: "authorization_details not an array", mutate: func(_ *idJAGBearerSetup, c map[string]any) {
			c["authorization_details"] = map[string]any{"type": "payment"}
		}, wantError: oauth2.InvalidGrant, reason: "malformed"},
	}
	for _, tc := range refusals {
		t.Run("refuses: "+tc.name, func(t *testing.T) {
			st := newIDJAGBearerSetup(t, tc.trusted)
			c := st.idJAGClaims()
			if tc.mutate != nil {
				tc.mutate(st, c)
			}
			typ := tc.typ
			if typ == "" {
				typ = oauth2.JWTTypeIDJAG
			}
			assertion := signIDJAGBearer(t, c, typ)
			if tc.name == "malformed" {
				assertion = "not.a.jwt"
			}
			client, secret := "harness", "harness-secret"
			if tc.client != "" {
				client, secret = tc.client, ""
			}
			if tc.secret != "" {
				secret = tc.secret
			}

			code, body := st.post(t, client, secret, assertion, tc.extra)
			wantCode := tc.wantCode
			if wantCode == 0 {
				wantCode = http.StatusBadRequest
			}
			require.Equal(t, wantCode, code, body)
			require.Equal(t, tc.wantError, body["error"], body)
			require.Nil(t, body["access_token"])
			if tc.reason != "" {
				require.Equal(t, 1.0, st.idJAGBearerRejections(tc.reason), tc.reason)
			}
		})
	}

	t.Run("refuses: a key the issuer does not publish", func(t *testing.T) {
		st := newIDJAGBearerSetup(t, nil)
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: other}, (&jose.SignerOptions{}).WithType(oauth2.JWTTypeIDJAG))
		require.NoError(t, err)
		payload, _ := json.Marshal(st.idJAGClaims())
		jws, err := sig.Sign(payload)
		require.NoError(t, err)
		assertion, _ := jws.CompactSerialize()

		code, body := st.post(t, "harness", "harness-secret", assertion, nil)
		require.Equal(t, http.StatusBadRequest, code)
		require.Equal(t, oauth2.InvalidGrant, body["error"])
	})

	t.Run("refuses: a replayed ID-JAG", func(t *testing.T) {
		st := newIDJAGBearerSetup(t, nil)
		assertion := signIDJAGBearer(t, st.idJAGClaims(), oauth2.JWTTypeIDJAG)

		code, body := st.post(t, "harness", "harness-secret", assertion, nil)
		require.Equal(t, http.StatusOK, code, body)
		code, body = st.post(t, "harness", "harness-secret", assertion, nil)
		require.Equal(t, http.StatusBadRequest, code)
		require.Equal(t, oauth2.InvalidGrant, body["error"])
	})
}

func (st *idJAGBearerSetup) idJAGBearerRequests(result string) float64 {
	return counterValue(st.registry, "dex_id_jag_bearer_requests_total", "result", result)
}

func (st *idJAGBearerSetup) idJAGBearerRejections(reason string) float64 {
	return counterValue(st.registry, "dex_id_jag_bearer_rejections_total", "reason", reason)
}

// counterValue reads one labeled series of a counter registered with reg.
func counterValue(reg *prometheus.Registry, name, label, value string) float64 {
	families, _ := reg.Gather()
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == label && l.GetValue() == value {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

func TestJWTBearerIDJAGDiscovery(t *testing.T) {
	st := newIDJAGBearerSetup(t, nil)
	rr := httptest.NewRecorder()
	st.rasServer.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	var doc discovery.Document
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &doc))
	require.Equal(t, []string{oauth2.GrantProfileIDJAG}, doc.AuthorizationGrantProfiles)
	require.Contains(t, doc.GrantTypes, oauth2.GrantTypeJWTBearer, "a profile requires its grant type (draft §7.2)")
	require.NotContains(t, rr.Body.String(), st.idp.URL, "trusted issuers are not disclosed")

	// MCP clients read the RFC 8414 document, so it advertises the profile too.
	rr = httptest.NewRecorder()
	st.rasServer.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
	var meta discovery.OAuth2Metadata
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &meta))
	require.Equal(t, []string{oauth2.GrantProfileIDJAG}, meta.AuthorizationGrantProfiles)
	require.Contains(t, meta.GrantTypes, oauth2.GrantTypeJWTBearer)

	// The IdP has no trusted issuers, so it advertises neither.
	rr = httptest.NewRecorder()
	st.idpServer.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	require.NotContains(t, rr.Body.String(), "authorization_grant_profiles_supported")
	require.NotContains(t, rr.Body.String(), oauth2.GrantTypeJWTBearer)
}

func TestJWTBearerIDJAGNeedsTheGrantType(t *testing.T) {
	c := Config{
		Issuer:            "https://dex.example",
		AllowedGrantTypes: []string{oauth2.GrantTypeAuthorizationCode},
		IDJAGBearer: &grants.IDJAGBearerConfig{TrustedIssuers: []grants.IDJAGTrustedIssuer{
			{Issuer: "https://idp.example", ConnectorID: "okta", AllowedResources: []string{idJAGBearerResource}},
		}},
		Web:     WebConfig{Dir: "../web"},
		Storage: memory.New(newLogger(t)),
		Logger:  newLogger(t),
	}
	_, err := normalizeConfig(&c)
	require.ErrorContains(t, err, oauth2.GrantTypeJWTBearer)
}

func TestJWTBearerIDJAGRefusesOwnIssuer(t *testing.T) {
	c := Config{
		Issuer:            "https://dex.example/dex",
		AllowedGrantTypes: []string{oauth2.GrantTypeAuthorizationCode, oauth2.GrantTypeJWTBearer},
		IDJAGBearer: &grants.IDJAGBearerConfig{TrustedIssuers: []grants.IDJAGTrustedIssuer{
			{Issuer: "https://dex.example/dex/", ConnectorID: "okta", AllowedResources: []string{idJAGBearerResource}},
		}},
		Web:     WebConfig{Dir: "../web"},
		Storage: memory.New(newLogger(t)),
		Logger:  newLogger(t),
	}
	_, err := normalizeConfig(&c)
	require.ErrorContains(t, err, "dex's own issuer", "draft §9.4: an IdP does not redeem its own ID-JAGs")
}

func TestValidateIDJAGBearerConfig(t *testing.T) {
	ok := grants.IDJAGTrustedIssuer{Issuer: "https://idp.example", ConnectorID: "okta", AllowedResources: []string{idJAGBearerResource}}
	require.NoError(t, grants.ValidateIDJAGBearerConfig(nil))
	require.NoError(t, grants.ValidateIDJAGBearerConfig(&grants.IDJAGBearerConfig{TrustedIssuers: []grants.IDJAGTrustedIssuer{ok}}))

	for name, ti := range map[string]grants.IDJAGTrustedIssuer{
		"http issuer":       {Issuer: "http://idp.example", ConnectorID: "okta"},
		"no connector":      {Issuer: "https://idp.example"},
		"unknown alg":       {Issuer: "https://idp.example", ConnectorID: "okta", SigningAlgs: []string{"HS256"}},
		"relative resource": {Issuer: "https://idp.example", ConnectorID: "okta", AllowedResources: []string{"/mcp"}},
		"no resource":       {Issuer: "https://idp.example", ConnectorID: "okta"},
	} {
		require.Error(t, grants.ValidateIDJAGBearerConfig(&grants.IDJAGBearerConfig{TrustedIssuers: []grants.IDJAGTrustedIssuer{ti}}), name)
	}
	require.Error(t, grants.ValidateIDJAGBearerConfig(&grants.IDJAGBearerConfig{TrustedIssuers: []grants.IDJAGTrustedIssuer{ok, ok}}), "duplicate")
	other := grants.IDJAGTrustedIssuer{Issuer: "https://other-idp.example", ConnectorID: "okta", AllowedResources: []string{idJAGBearerResource}}
	require.ErrorContains(t, grants.ValidateIDJAGBearerConfig(&grants.IDJAGBearerConfig{TrustedIssuers: []grants.IDJAGTrustedIssuer{ok, other}}),
		"share connector", "two IdPs on one connector could issue tokens for each other's users")
	require.Error(t, grants.ValidateIDJAGBearerConfig(&grants.IDJAGBearerConfig{}), "empty")
}

// postToken posts vals to the token endpoint of s. Upstream has the same helper
// in its ID-JAG issuance tests, which this fork does not carry yet.
func postToken(t *testing.T, s *Server, httpServer *httptest.Server, vals url.Values) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, httpServer.URL+"/token", strings.NewReader(vals.Encode()))
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	s.ServeHTTP(rr, req)
	return rr
}

func TestJWTBearerIDJAGRefusesUnknownConnector(t *testing.T) {
	logger := newLogger(t)
	sig, err := signer.NewMockSigner(testKey)
	require.NoError(t, err)
	st := memory.New(logger)
	require.NoError(t, st.CreateConnector(t.Context(), mockConnector("mock")))
	_, err = newServer(t.Context(), Config{
		Issuer:            "https://dex.example",
		AllowedGrantTypes: []string{oauth2.GrantTypeAuthorizationCode, oauth2.GrantTypeJWTBearer},
		IDJAGBearer: &grants.IDJAGBearerConfig{TrustedIssuers: []grants.IDJAGTrustedIssuer{
			{Issuer: "https://idp.example", ConnectorID: "okta", AllowedResources: []string{idJAGBearerResource}},
		}},
		Web:     WebConfig{Dir: "../web"},
		Storage: st,
		Logger:  logger,
		Signer:  sig,
	})
	require.ErrorContains(t, err, `connector "okta", which does not exist`)
}

// idJAGIssuerStub is a trusted issuer whose discovery and JWKS endpoints the
// test controls, counting the requests each gets.
type idJAGIssuerStub struct {
	*httptest.Server
	discoveryHits, jwksHits atomic.Int64
	// handler answers both paths when set; otherwise discovery points at
	// /keys, which serves testKey's public key under kid "k1".
	handler http.HandlerFunc
	// discoveredIssuer overrides the issuer the discovery document names.
	discoveredIssuer string
}

func newIDJAGIssuerStub(t *testing.T, handler http.HandlerFunc) *idJAGIssuerStub {
	t.Helper()
	st := &idJAGIssuerStub{handler: handler}
	st.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			st.discoveryHits.Add(1)
		case "/keys":
			st.jwksHits.Add(1)
		}
		if st.handler != nil {
			st.handler(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			iss := st.URL
			if st.discoveredIssuer != "" {
				iss = st.discoveredIssuer
			}
			json.NewEncoder(w).Encode(map[string]string{"issuer": iss, "jwks_uri": st.URL + "/keys"})
		case "/keys":
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &testKey.PublicKey, KeyID: "k1", Algorithm: string(jose.RS256), Use: "sig"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(st.Close)
	return st
}

// newIDJAGStubRAS starts a Resource Authorization Server trusting issuer.
func newIDJAGStubRAS(t *testing.T, trusted grants.IDJAGTrustedIssuer, fetchTimeout time.Duration) (*httptest.Server, *Server) {
	t.Helper()
	if trusted.ConnectorID == "" {
		trusted.ConnectorID = "mock"
	}
	if trusted.AllowedResources == nil {
		trusted.AllowedResources = []string{idJAGBearerResource}
	}
	ras, rasServer := newTestServer(t, func(c *Config) {
		require.NoError(t, c.Storage.CreateClient(t.Context(), storage.Client{ID: "harness", Secret: "harness-secret"}))
		require.NoError(t, c.Storage.CreateClient(t.Context(), storage.Client{ID: "other", Secret: "other-secret"}))
		c.AllowedGrantTypes = append(c.AllowedGrantTypes, oauth2.GrantTypeJWTBearer)
		c.IDJAGBearer = &grants.IDJAGBearerConfig{TrustedIssuers: []grants.IDJAGTrustedIssuer{trusted}, FetchTimeout: fetchTimeout}
	})
	t.Cleanup(ras.Close)
	return ras, rasServer
}

// signIDJAGWithKey signs an ID-JAG for client harness from iss with key and kid.
func signIDJAGWithKey(t *testing.T, key *rsa.PrivateKey, kid, iss, aud, clientID string) string {
	t.Helper()
	now := time.Now()
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(oauth2.JWTTypeIDJAG))
	if kid != "" {
		opts = opts.WithHeader(jose.HeaderKey("kid"), kid)
	}
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, opts)
	require.NoError(t, err)
	payload, err := json.Marshal(map[string]any{
		"iss": iss, "sub": "u1", "aud": aud, "client_id": clientID,
		"jti": storage.NewID(), "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"resource": idJAGBearerResource,
	})
	require.NoError(t, err)
	jws, err := sig.Sign(payload)
	require.NoError(t, err)
	out, err := jws.CompactSerialize()
	require.NoError(t, err)
	return out
}

func redeemIDJAG(t *testing.T, ctx context.Context, s *Server, ras *httptest.Server, clientID, assertion string) int {
	t.Helper()
	vals := url.Values{
		"grant_type":    {oauth2.GrantTypeJWTBearer},
		"assertion":     {assertion},
		"client_id":     {clientID},
		"client_secret": {clientID + "-secret"},
	}
	rr := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, ras.URL+"/token", strings.NewReader(vals.Encode()))
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	s.ServeHTTP(rr, req)
	return rr.Code
}

// TestJWTBearerIDJAGHungIssuer checks that an IdP that never answers cannot
// hold up the token endpoint: fetches are bounded by the fetch timeout,
// concurrent requests share one fetch instead of queueing behind a lock, and an
// unreachable IdP is a 503, not invalid_grant.
func TestJWTBearerIDJAGHungIssuer(t *testing.T) {
	const timeout = 400 * time.Millisecond
	for _, tc := range []struct {
		name     string
		jwksPath string
	}{
		{"discovery", ""},
		{"signing keys", "/keys"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release := make(chan struct{})
			hung := newIDJAGIssuerStub(t, func(_ http.ResponseWriter, r *http.Request) {
				select {
				case <-release:
				case <-r.Context().Done():
				}
			})
			t.Cleanup(func() { close(release) })
			trusted := grants.IDJAGTrustedIssuer{Issuer: hung.URL, AllowedResources: []string{idJAGBearerResource}}
			if tc.jwksPath != "" {
				trusted.JWKSURI = hung.URL + tc.jwksPath
			}
			ras, rasServer := newIDJAGStubRAS(t, trusted, timeout)

			start := time.Now()
			codes := make(chan int, 8)
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					codes <- redeemIDJAG(t, t.Context(), rasServer, ras, "harness", signIDJAGWithKey(t, testKey, "k1", hung.URL, ras.URL, "harness"))
				})
			}
			wg.Wait()
			close(codes)
			for code := range codes {
				require.Equal(t, http.StatusServiceUnavailable, code, "an unreachable IdP is temporarily_unavailable")
			}
			// Eight requests queued behind one lock would take 8 timeouts.
			require.Less(t, time.Since(start), 3*timeout, "concurrent requests share one bounded fetch")

			// Within the backoff, requests fail at once without another fetch.
			start = time.Now()
			require.Equal(t, http.StatusServiceUnavailable, redeemIDJAG(t, t.Context(), rasServer, ras, "harness", signIDJAGWithKey(t, testKey, "k1", hung.URL, ras.URL, "harness")))
			require.Less(t, time.Since(start), timeout)
		})
	}
}

// TestJWTBearerIDJAGRequestCancelStopsWaiting checks that a request stops
// waiting for the IdP when its own context ends, whatever the fetch timeout.
func TestJWTBearerIDJAGRequestCancelStopsWaiting(t *testing.T) {
	release := make(chan struct{})
	hung := newIDJAGIssuerStub(t, func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	t.Cleanup(func() { close(release) })
	ras, rasServer := newIDJAGStubRAS(t, grants.IDJAGTrustedIssuer{Issuer: hung.URL, JWKSURI: hung.URL + "/keys"}, time.Minute)

	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	code := redeemIDJAG(t, ctx, rasServer, ras, "harness", signIDJAGWithKey(t, testKey, "k1", hung.URL, ras.URL, "harness"))
	require.Equal(t, http.StatusServiceUnavailable, code)
	require.Less(t, time.Since(start), 5*time.Second)
}

// TestJWTBearerIDJAGFetchBackoff checks that a failing IdP is not contacted on
// every request.
func TestJWTBearerIDJAGFetchBackoff(t *testing.T) {
	failing := newIDJAGIssuerStub(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	ras, rasServer := newIDJAGStubRAS(t, grants.IDJAGTrustedIssuer{Issuer: failing.URL}, 0)
	for range 20 {
		require.Equal(t, http.StatusServiceUnavailable, redeemIDJAG(t, t.Context(), rasServer, ras, "harness", signIDJAGWithKey(t, testKey, "k1", failing.URL, ras.URL, "harness")))
	}
	require.LessOrEqual(t, failing.discoveryHits.Load(), int64(2), "failures back off instead of refetching per request")
}

// TestJWTBearerIDJAGDiscoveryIssuerMismatch checks that a discovery document
// naming another issuer (here, without the configured trailing slash) is
// refused and reported as the IdP being unavailable, with a backoff.
func TestJWTBearerIDJAGDiscoveryIssuerMismatch(t *testing.T) {
	stub := newIDJAGIssuerStub(t, nil)
	stub.discoveredIssuer = stub.URL + "/other"
	ras, rasServer := newIDJAGStubRAS(t, grants.IDJAGTrustedIssuer{Issuer: stub.URL}, 0)
	for range 5 {
		require.Equal(t, http.StatusServiceUnavailable, redeemIDJAG(t, t.Context(), rasServer, ras, "harness", signIDJAGWithKey(t, testKey, "k1", stub.URL, ras.URL, "harness")))
	}
	require.Zero(t, stub.jwksHits.Load(), "keys are never read from a document for another issuer")
	require.LessOrEqual(t, stub.discoveryHits.Load(), int64(2))
}

// TestJWTBearerIDJAGUnknownKidDoesNotHammerTheIdP checks that assertions naming
// unknown keys, or meant for another client, cannot make dex refetch the IdP's
// keys on every request, and that a real key still verifies.
func TestJWTBearerIDJAGUnknownKidDoesNotHammerTheIdP(t *testing.T) {
	stub := newIDJAGIssuerStub(t, nil)
	ras, rasServer := newIDJAGStubRAS(t, grants.IDJAGTrustedIssuer{Issuer: stub.URL, JWKSURI: stub.URL + "/keys", AllowedClientIDs: []string{"harness"}}, 0)

	require.Equal(t, http.StatusOK, redeemIDJAG(t, t.Context(), rasServer, ras, "harness", signIDJAGWithKey(t, testKey, "k1", stub.URL, ras.URL, "harness")))

	forger, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	for i := range 20 {
		code := redeemIDJAG(t, t.Context(), rasServer, ras, "harness", signIDJAGWithKey(t, forger, fmt.Sprintf("forged-%d", i), stub.URL, ras.URL, "harness"))
		require.Equal(t, http.StatusBadRequest, code)
		// Refused before any fetch: the assertion names another client, or
		// the client is not allowed for this issuer.
		require.Equal(t, http.StatusBadRequest, redeemIDJAG(t, t.Context(), rasServer, ras, "harness", signIDJAGWithKey(t, forger, "x", stub.URL, ras.URL, "other")))
		require.Equal(t, http.StatusBadRequest, redeemIDJAG(t, t.Context(), rasServer, ras, "other", signIDJAGWithKey(t, forger, "x", stub.URL, ras.URL, "other")))
	}
	require.LessOrEqual(t, stub.jwksHits.Load(), int64(3), "unknown kids refetch at most once per refresh interval")
}

func TestValidateIDJAGBearerConfigJWKSAndIssuerForms(t *testing.T) {
	// An http jwksURI to a remote host would let a network attacker serve keys.
	err := grants.ValidateIDJAGBearerConfig(&grants.IDJAGBearerConfig{TrustedIssuers: []grants.IDJAGTrustedIssuer{
		{Issuer: "https://idp.example", ConnectorID: "okta", JWKSURI: "http://idp.example/keys", AllowedResources: []string{idJAGBearerResource}},
	}})
	require.ErrorContains(t, err, "jwksURI")
	err = grants.ValidateIDJAGBearerConfig(&grants.IDJAGBearerConfig{TrustedIssuers: []grants.IDJAGTrustedIssuer{
		{Issuer: "https://idp.example", ConnectorID: "a", AllowedResources: []string{idJAGBearerResource}},
		{Issuer: "https://idp.example/", ConnectorID: "b", AllowedResources: []string{idJAGBearerResource}},
	}})
	require.ErrorContains(t, err, "listed twice", "a trailing slash does not make another issuer")
}

func TestJWTBearerIDJAGRefusesConnectorForAnotherIdP(t *testing.T) {
	logger := newLogger(t)
	for name, tc := range map[string]struct {
		connIssuer string
		wantErr    string
	}{
		"other IdP":         {"https://idp-a.example", "another identity provider"},
		"same host":         {"https://idp-b.example/oauth2/default", ""},
		"no issuer in conf": {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			st := memory.New(logger)
			conn := mockConnector("okta")
			if tc.connIssuer != "" {
				conn.Config = []byte(`{"issuer":"` + tc.connIssuer + `"}`)
			}
			require.NoError(t, st.CreateConnector(t.Context(), conn))
			err := checkIDJAGConnectors(t.Context(), Config{
				Storage:     st,
				IDJAGBearer: &grants.IDJAGBearerConfig{TrustedIssuers: []grants.IDJAGTrustedIssuer{{Issuer: "https://idp-b.example", ConnectorID: "okta"}}},
			})
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

// TestJWTBearerIDJAGNeedsAResource checks that every access token the grant
// issues is bound to a resource: one bound to the client alone would pass for a
// token the user got by signing in to that client.
func TestJWTBearerIDJAGNeedsAResource(t *testing.T) {
	st := newIDJAGBearerSetup(t, nil)
	c := st.idJAGClaims()
	delete(c, "resource")

	code, body := st.post(t, "harness", "harness-secret", signIDJAGBearer(t, c, oauth2.JWTTypeIDJAG), nil)
	require.Equal(t, http.StatusBadRequest, code, body)
	require.Equal(t, "invalid_grant", body["error"])
	require.Equal(t, 1.0, st.idJAGBearerRejections("no_resource"))
}

// TestUserInfoRefusesResourceBoundTokens checks that /userinfo answers a token
// the user got by signing in, and not one bound to a resource: a relying party
// that resolves bearer tokens there must not take a token for another resource
// as a sign-in to itself.
func TestUserInfoRefusesResourceBoundTokens(t *testing.T) {
	st := newIDJAGBearerSetup(t, nil)
	code, body := st.post(t, "harness", "harness-secret", signIDJAGBearer(t, st.idJAGClaims(), oauth2.JWTTypeIDJAG), nil)
	require.Equal(t, http.StatusOK, code, body)

	userinfo := func(token string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, st.ras.URL+"/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		st.rasServer.ServeHTTP(rr, req)
		return rr
	}

	rr := userinfo(body["access_token"].(string))
	require.Equal(t, http.StatusUnauthorized, rr.Code, rr.Body.String())
	require.Contains(t, rr.Header().Get("WWW-Authenticate"), "invalid_token")
	require.Contains(t, rr.Body.String(), `"error":"invalid_token"`, "RFC 6750 §3.1")
	require.NotContains(t, rr.Body.String(), "kilgore@kilgore.trout", "no claims of the refused token")

	// A sign-in token is still answered: one with the client as its audience,
	// and one with the client as azp beside a cross-client peer that trusts it.
	require.NoError(t, st.rasServer.storage.CreateClient(t.Context(), storage.Client{ID: "peer", Secret: "peer-secret", TrustedPeers: []string{"harness"}}))
	client, err := st.rasServer.storage.GetClient(t.Context(), "harness")
	require.NoError(t, err)
	for name, scopes := range map[string][]string{
		"client only":         {"openid", "email"},
		"client and its peer": {"openid", "email", "audience:server:client_id:peer"},
	} {
		token, _, err := st.rasServer.issuer.SignAccessToken(t.Context(), tokens.Authorization{
			Client:      client,
			Claims:      storage.Claims{UserID: "u1", Email: "kilgore@kilgore.trout"},
			Scopes:      scopes,
			ConnectorID: "mock",
		})
		require.NoError(t, err)
		rr := userinfo(token)
		require.Equal(t, http.StatusOK, rr.Code, name+": "+rr.Body.String())
		require.Contains(t, rr.Body.String(), "kilgore@kilgore.trout", name)
	}
}

// TestJWTBearerIDJAGPinnedKeys checks an issuer whose keys are pinned in the
// config: its ID-JAGs verify with no fetch (the issuer's host does not even
// resolve), and an assertion signed with any other key is invalid_grant, never
// the 503 of an unreachable IdP.
func TestJWTBearerIDJAGPinnedKeys(t *testing.T) {
	const issuer = "https://idp.invalid"
	pinned, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ras, rasServer := newIDJAGStubRAS(t, grants.IDJAGTrustedIssuer{
		Issuer: issuer,
		JWKS: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &pinned.PublicKey, KeyID: "pinned", Algorithm: string(jose.RS256), Use: "sig"},
		}},
	}, time.Second)

	t.Run("a pinned key verifies with no fetch", func(t *testing.T) {
		require.Equal(t, http.StatusOK, redeemIDJAG(t, t.Context(), rasServer, ras, "harness", signIDJAGWithKey(t, pinned, "pinned", issuer, ras.URL, "harness")))
		require.Equal(t, http.StatusOK, redeemIDJAG(t, t.Context(), rasServer, ras, "harness", signIDJAGWithKey(t, pinned, "", issuer, ras.URL, "harness")), "no kid tries every pinned key")
	})
	t.Run("another key is refused, not unavailable", func(t *testing.T) {
		require.Equal(t, http.StatusBadRequest, redeemIDJAG(t, t.Context(), rasServer, ras, "harness", signIDJAGWithKey(t, other, "pinned", issuer, ras.URL, "harness")))
		require.Equal(t, http.StatusBadRequest, redeemIDJAG(t, t.Context(), rasServer, ras, "harness", signIDJAGWithKey(t, other, "unknown", issuer, ras.URL, "harness")))
	})
}

func TestValidateIDJAGBearerConfigPinnedKeys(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	public := jose.JSONWebKey{Key: &rsaKey.PublicKey, KeyID: "k", Algorithm: string(jose.RS256)}
	for name, tc := range map[string]struct {
		jwksURI string
		keys    []jose.JSONWebKey
		wantErr string
	}{
		"a public signing key":    {keys: []jose.JSONWebKey{public}},
		"jwks and jwksURI":        {jwksURI: "https://idp.example/keys", keys: []jose.JSONWebKey{public}, wantErr: "not both"},
		"an empty key set":        {keys: []jose.JSONWebKey{}, wantErr: "no keys"},
		"a private key":           {keys: []jose.JSONWebKey{{Key: rsaKey, KeyID: "k"}}, wantErr: "private key"},
		"an encryption key":       {keys: []jose.JSONWebKey{{Key: &rsaKey.PublicKey, KeyID: "k", Use: "enc"}}, wantErr: "not signing"},
		"a key with no key in it": {keys: []jose.JSONWebKey{{KeyID: "k"}}, wantErr: "not a valid"},
	} {
		t.Run(name, func(t *testing.T) {
			err := grants.ValidateIDJAGBearerConfig(&grants.IDJAGBearerConfig{TrustedIssuers: []grants.IDJAGTrustedIssuer{
				{Issuer: "https://idp.example", ConnectorID: "okta", JWKSURI: tc.jwksURI, JWKS: &jose.JSONWebKeySet{Keys: tc.keys}, AllowedResources: []string{idJAGBearerResource}},
			}})
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

// TestJWTBearerIDJAGResourceIsNotTheClient checks that an ID-JAG naming the
// client itself as its resource is refused: its token would have aud = azp =
// client, the shape of a sign-in token, and /userinfo would answer it.
func TestJWTBearerIDJAGResourceIsNotTheClient(t *testing.T) {
	const self = "https://agent.example/oauth/client"
	st := newIDJAGBearerSetup(t, func(ti *grants.IDJAGTrustedIssuer) {
		ti.AllowedResources = append(ti.AllowedResources, self)
	})
	// Created after startup, so the startup check does not catch it.
	require.NoError(t, st.rasServer.storage.CreateClient(t.Context(), storage.Client{ID: self, Secret: "self-secret"}))
	c := st.idJAGClaims()
	c["client_id"] = self
	c["resource"] = self

	code, body := st.post(t, self, "self-secret", signIDJAGBearer(t, c, oauth2.JWTTypeIDJAG), nil)
	require.Equal(t, http.StatusBadRequest, code, body)
	require.Equal(t, "invalid_grant", body["error"])
	require.Equal(t, 1.0, st.idJAGBearerRejections("resource_is_client"))
}

func TestJWTBearerIDJAGRefusesResourceThatIsAClient(t *testing.T) {
	logger := newLogger(t)
	st := memory.New(logger)
	require.NoError(t, st.CreateClient(t.Context(), storage.Client{ID: idJAGBearerResource, Secret: "s"}))
	err := checkIDJAGResources(t.Context(), Config{
		Storage: st,
		IDJAGBearer: &grants.IDJAGBearerConfig{TrustedIssuers: []grants.IDJAGTrustedIssuer{
			{Issuer: "https://idp.example", ConnectorID: "mock", AllowedResources: []string{idJAGBearerResource}},
		}},
	})
	require.ErrorContains(t, err, "is also a client ID")
}
