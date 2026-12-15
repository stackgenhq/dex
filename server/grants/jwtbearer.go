package grants

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/dexidp/dex/v2/connector"
	"github.com/dexidp/dex/v2/server/connectors"
	"github.com/dexidp/dex/v2/server/oauth2"
	"github.com/dexidp/dex/v2/server/tokens"
	"github.com/dexidp/dex/v2/storage"
)

// IDJAGTrustedIssuer is an identity provider whose ID-JAGs dex accepts through
// the JWT bearer grant, acting as the Resource Authorization Server of
// draft-ietf-oauth-identity-assertion-authz-grant.
type IDJAGTrustedIssuer struct {
	// Issuer is the IdP's issuer identifier, compared exactly with the iss claim.
	Issuer string
	// JWKSURI is where the IdP's signing keys are published. Empty means read
	// jwks_uri from the issuer's OpenID Connect discovery document.
	JWKSURI string
	// JWKS pins the issuer's public signing keys, so dex never fetches them.
	// Set it or JWKSURI, not both. Rotating a pinned key is a config change;
	// use it for an issuer that publishes no keys, such as a test issuer.
	JWKS *jose.JSONWebKeySet
	// ConnectorID is the connector the IdP's users sign in through. The ID-JAG's
	// sub becomes that connector's user ID, so the tokens dex issues name the
	// same user an interactive login through the connector would, and the
	// connector's grant types and the client's allowed connectors still apply.
	ConnectorID string
	// AllowedClientIDs, when set, limits the clients that may present this
	// issuer's ID-JAGs. A client outside the list gets access_denied.
	AllowedClientIDs []string
	// AllowedResources lists the resources (RFC 8707) dex governs for this
	// issuer, at least one. An ID-JAG must name a resource: one naming none,
	// or any other, is refused, and one naming allowed resources yields an
	// access token whose aud is those resources and azp the client.
	AllowedResources []string
	// SigningAlgs are the accepted signature algorithms. Defaults to RS256 and
	// ES256, as the draft requires and recommends.
	SigningAlgs []string
	// Tenant pins a multi-tenant issuer to one tenant: the ID-JAG must carry
	// this tenant claim (draft §4.4.1). Leave empty for a single-tenant issuer.
	Tenant string
	// IncludeGroups copies the ID-JAG's groups claim into the tokens. Off by
	// default: groups often decide authorization, and an interactive login
	// through the connector may filter or drop them, so an ID-JAG should not
	// carry more than that login would.
	IncludeGroups bool
}

// IDJAGBearerConfig enables the JWT bearer grant for ID-JAGs.
type IDJAGBearerConfig struct {
	TrustedIssuers []IDJAGTrustedIssuer
	// MaxAssertionLifetime refuses ID-JAGs whose exp is further than this past
	// their iat. Defaults to 10 minutes; the draft recommends the IdP issue
	// them for about 5.
	MaxAssertionLifetime time.Duration
	// ClockSkew tolerates small differences between the IdP's clock and dex's.
	// Defaults to 30 seconds.
	ClockSkew time.Duration
	// AccessTokenValidFor is the lifetime of the access tokens the grant
	// issues, capped by the ID token lifetime. Defaults to 1 hour: with no
	// refresh token, the client returns to the IdP for a new ID-JAG, and the
	// IdP's policy is applied again.
	AccessTokenValidFor time.Duration
	// FetchTimeout bounds each request to a trusted issuer: OpenID Connect
	// discovery and every signing-key fetch. Defaults to 10 seconds.
	FetchTimeout time.Duration
}

// defaultIDJAGFetchTimeout bounds calls to a trusted issuer when
// IDJAGBearerConfig.FetchTimeout is not set.
const defaultIDJAGFetchTimeout = 10 * time.Second

// ID-JAG bearer rejection reasons, used in logs and the rejection metric.
const (
	idJAGBearerMissingAssertion   = "missing_assertion"
	idJAGBearerMalformed          = "malformed"
	idJAGBearerWrongType          = "wrong_typ"
	idJAGBearerUntrustedIssuer    = "untrusted_issuer"
	idJAGBearerIssuerUnavailable  = "issuer_unavailable"
	idJAGBearerBadSignature       = "bad_signature"
	idJAGBearerWrongAudience      = "wrong_audience"
	idJAGBearerExpired            = "expired"
	idJAGBearerNotYetValid        = "not_yet_valid"
	idJAGBearerTooLong            = "lifetime_too_long"
	idJAGBearerMissingClaim       = "missing_claim"
	idJAGBearerReplayed           = "replayed"
	idJAGBearerClientMismatch     = "client_mismatch"
	idJAGBearerClientNotAllowed   = "client_not_allowed"
	idJAGBearerUnauthenticated    = "client_not_authenticated"
	idJAGBearerUnsupportedCnf     = "unsupported_cnf"
	idJAGBearerWrongTenant        = "wrong_tenant"
	idJAGBearerResourceNotAllowed = "resource_not_allowed"
	idJAGBearerNoResource         = "no_resource"
	idJAGBearerResourceIsClient   = "resource_is_client"
	idJAGBearerScopeNotGranted    = "scope_not_granted"
)

// IDJAGBearerMetrics counts ID-JAG bearer grant requests. A nil value records
// nothing.
type IDJAGBearerMetrics struct {
	requests   *prometheus.CounterVec
	rejections *prometheus.CounterVec
}

// NewIDJAGBearerMetrics creates the counters and registers them with reg.
func NewIDJAGBearerMetrics(reg prometheus.Registerer) *IDJAGBearerMetrics {
	m := &IDJAGBearerMetrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "dex_id_jag_bearer_requests_total",
			Help: "Total number of JWT bearer grant requests presenting an ID-JAG, by result.",
		}, []string{"result"}),
		rejections: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "dex_id_jag_bearer_rejections_total",
			Help: "Total number of refused ID-JAG bearer grant requests, by reason.",
		}, []string{"reason"}),
	}
	reg.MustRegister(m.requests, m.rejections)
	return m
}

func (m *IDJAGBearerMetrics) issued() {
	if m != nil {
		m.requests.WithLabelValues("issued").Inc()
	}
}

func (m *IDJAGBearerMetrics) rejected(reason string) {
	if m != nil {
		m.requests.WithLabelValues("rejected").Inc()
		m.rejections.WithLabelValues(reason).Inc()
	}
}

// stringOrList is a JWT claim that may be a single string or an array.
type stringOrList []string

func (s *stringOrList) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*s = stringOrList{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

// presentedIDJAG is the claim set of an ID-JAG presented to dex. It reads the
// fields a Resource Authorization Server acts on; aud and resource may be a
// string or an array.
type presentedIDJAG struct {
	Issuer        string          `json:"iss"`
	Subject       string          `json:"sub"`
	Audience      stringOrList    `json:"aud"`
	ClientID      string          `json:"client_id"`
	JWTID         string          `json:"jti"`
	Expiry        int64           `json:"exp"`
	IssuedAt      int64           `json:"iat"`
	Resource      stringOrList    `json:"resource"`
	Scope         string          `json:"scope"`
	Email         string          `json:"email"`
	EmailVerified *bool           `json:"email_verified"`
	Name          string          `json:"name"`
	PreferredUser string          `json:"preferred_username"`
	Groups        []string        `json:"groups"`
	AuthTime      int64           `json:"auth_time"`
	NotBefore     int64           `json:"nbf"`
	Tenant        string          `json:"tenant"`
	Confirmation  json.RawMessage `json:"cnf"`
	// AuthorizationDetails (RFC 9396) is checked for shape only: dex grants
	// none, which the draft allows (§4.4.1).
	AuthorizationDetails json.RawMessage `json:"authorization_details"`
}

// trustedIDJAGIssuer is a configured issuer with its signing keys.
type trustedIDJAGIssuer struct {
	IDJAGTrustedIssuer
	keys *issuerKeys
}

func (t *trustedIDJAGIssuer) algs() []jose.SignatureAlgorithm {
	names := t.SigningAlgs
	if len(names) == 0 {
		names = []string{string(jose.RS256), string(jose.ES256)}
	}
	algs := make([]jose.SignatureAlgorithm, len(names))
	for i, n := range names {
		algs[i] = jose.SignatureAlgorithm(n)
	}
	return algs
}

// replayCache remembers the ID-JAGs already redeemed until they expire. It is
// per process: replicas behind a load balancer do not share it, so a replay can
// still succeed once per replica within the assertion's lifetime.
type replayCache struct {
	mu        sync.Mutex
	seen      map[string]time.Time
	lastSweep time.Time
}

// replaySweepInterval is how often expired entries are dropped. Entries live
// no longer than the maximum assertion lifetime, so this bounds the cache
// without walking it on every request.
const replaySweepInterval = time.Minute

// firstUse records key until expiry and reports whether it was new.
func (c *replayCache) firstUse(key string, expiry, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.lastSweep) >= replaySweepInterval {
		for k, exp := range c.seen {
			if !now.Before(exp) {
				delete(c.seen, k)
			}
		}
		c.lastSweep = now
	}
	if exp, ok := c.seen[key]; ok && now.Before(exp) {
		return false
	}
	c.seen[key] = expiry
	return true
}

// forget drops key, so an assertion whose redemption failed on dex's side can
// be presented again.
func (c *replayCache) forget(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.seen, key)
}

// jwtBearer serves the JWT bearer grant (RFC 7523) for ID-JAGs issued by a
// trusted identity provider (draft-ietf-oauth-identity-assertion-authz-grant
// §4.4): the enterprise IdP vouches for the user and the client, and dex issues
// the access token without sending the user through its login.
type jwtBearer struct {
	issuer    *tokens.Issuer
	issuerURL string
	config    IDJAGBearerConfig
	trusted   map[string]*trustedIDJAGIssuer
	replays   *replayCache
	metrics   *IDJAGBearerMetrics
	now       func() time.Time
	logger    *slog.Logger
}

func newJWTBearer(config *IDJAGBearerConfig, issuer *tokens.Issuer, issuerURL string, metrics *IDJAGBearerMetrics, now func() time.Time, logger *slog.Logger) *jwtBearer {
	if config == nil {
		return nil
	}
	g := &jwtBearer{
		issuer:    issuer,
		issuerURL: issuerURL,
		config:    *config,
		trusted:   make(map[string]*trustedIDJAGIssuer, len(config.TrustedIssuers)),
		replays:   &replayCache{seen: map[string]time.Time{}},
		metrics:   metrics,
		now:       now,
		logger:    logger,
	}
	if g.config.MaxAssertionLifetime == 0 {
		g.config.MaxAssertionLifetime = 10 * time.Minute
	}
	if g.config.ClockSkew == 0 {
		g.config.ClockSkew = 30 * time.Second
	}
	if g.config.AccessTokenValidFor == 0 {
		g.config.AccessTokenValidFor = time.Hour
	}
	if g.config.FetchTimeout == 0 {
		g.config.FetchTimeout = defaultIDJAGFetchTimeout
	}
	if g.now == nil {
		g.now = time.Now
	}
	for _, t := range config.TrustedIssuers {
		g.trusted[t.Issuer] = &trustedIDJAGIssuer{IDJAGTrustedIssuer: t, keys: newIssuerKeys(t.Issuer, t.JWKSURI, t.pinnedKeys(), g.config.FetchTimeout)}
	}
	// Fetch every issuer's keys once now, so a misconfigured or unreachable
	// IdP shows up in the logs at startup rather than on the first request.
	for _, t := range g.trusted {
		go func() {
			if err := t.keys.refresh(context.Background()); err != nil {
				logger.Error("ID-JAG trusted issuer keys unavailable", "iss", t.Issuer, "err", err)
			}
		}()
	}
	return g
}

func (g *jwtBearer) GrantType() string { return oauth2.GrantTypeJWTBearer }

// RequiresClientAuth is true: the draft requires the Resource Authorization
// Server to reject an ID-JAG presented without client authentication unless it
// is sender-constrained, which dex does not support.
func (g *jwtBearer) RequiresClientAuth() bool { return true }

// Scopes are checked against the ID-JAG in Authorize, where the grant is known.
func (g *jwtBearer) ScopePolicy() ScopePolicy { return ScopePolicy{} }

// ConnectorID is the connector of the ID-JAG's issuer, read before the
// signature is checked so the endpoint can enforce the connector rules. An
// unknown or unreadable issuer yields no connector; Authorize then refuses the
// assertion.
func (g *jwtBearer) ConnectorID(_ context.Context, req *Request, _ storage.Client) (string, *oauth2.Error) {
	jws, err := jose.ParseSignedCompact(req.Assertion, allIDJAGAlgs)
	if err != nil {
		return "", nil
	}
	var claims struct {
		Issuer string `json:"iss"`
	}
	if err := json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &claims); err != nil {
		return "", nil
	}
	if t, ok := g.trusted[claims.Issuer]; ok {
		return t.ConnectorID, nil
	}
	return "", nil
}

// allIDJAGAlgs are the algorithms the parser accepts; each issuer narrows them.
var allIDJAGAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384, jose.ES512, jose.EdDSA,
}

func (g *jwtBearer) Authorize(ctx context.Context, req *Request, client storage.Client, _ connectors.Connector) (Responder, error) {
	logAttrs := []any{"client_id", client.ID}
	reject := func(reason string, oerr *oauth2.Error, attrs ...any) error {
		g.logger.InfoContext(ctx, "ID-JAG bearer grant rejected", append(append(logAttrs, "reason", reason), attrs...)...)
		g.metrics.rejected(reason)
		return oerr
	}
	invalidGrant := func(desc string) *oauth2.Error {
		return &oauth2.Error{Type: oauth2.InvalidGrant, Description: desc, Status: http.StatusBadRequest}
	}

	// A public client, or one without a secret, has not authenticated.
	if client.Public || client.Secret == "" {
		return nil, reject(idJAGBearerUnauthenticated, &oauth2.Error{Type: oauth2.InvalidClient, Description: "Client authentication is required.", Status: http.StatusUnauthorized})
	}
	if req.Assertion == "" {
		return nil, reject(idJAGBearerMissingAssertion, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Missing assertion.", Status: http.StatusBadRequest})
	}

	jws, err := jose.ParseSignedCompact(req.Assertion, allIDJAGAlgs)
	if err != nil || len(jws.Signatures) != 1 {
		return nil, reject(idJAGBearerMalformed, invalidGrant("The assertion is not a signed JWT."))
	}
	if typ, _ := jws.Signatures[0].Protected.ExtraHeaders[jose.HeaderType].(string); !isIDJAGType(typ) {
		return nil, reject(idJAGBearerWrongType, invalidGrant("The assertion is not an ID-JAG."), "typ", typ)
	}

	var unverified presentedIDJAG
	if err := json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &unverified); err != nil {
		return nil, reject(idJAGBearerMalformed, invalidGrant("The assertion's claims are malformed."))
	}
	trusted, ok := g.trusted[unverified.Issuer]
	if !ok {
		return nil, reject(idJAGBearerUntrustedIssuer, invalidGrant("The assertion's issuer is not trusted."), "iss", unverified.Issuer)
	}
	logAttrs = append(logAttrs, "iss", trusted.Issuer, "connector_id", trusted.ConnectorID)

	if !slices.Contains(trusted.algs(), jose.SignatureAlgorithm(jws.Signatures[0].Protected.Algorithm)) {
		return nil, reject(idJAGBearerBadSignature, invalidGrant("The assertion's signature algorithm is not accepted."), "alg", jws.Signatures[0].Protected.Algorithm)
	}
	// Checks on the claims that need no network come before the keys are
	// fetched, so a client cannot make dex contact the IdP for an assertion
	// it would refuse anyway. They are repeated on the verified claims below.
	if unverified.ClientID != client.ID {
		return nil, reject(idJAGBearerClientMismatch, invalidGrant("The assertion was issued to another client."), "assertion_client_id", unverified.ClientID)
	}
	if len(trusted.AllowedClientIDs) > 0 && !slices.Contains(trusted.AllowedClientIDs, client.ID) {
		return nil, reject(idJAGBearerClientNotAllowed, &oauth2.Error{Type: oauth2.AccessDenied, Description: "This client may not use assertions from this issuer.", Status: http.StatusBadRequest})
	}

	payload, err := trusted.keys.verify(ctx, jws)
	if errors.Is(err, errIssuerUnavailable) {
		g.logger.ErrorContext(ctx, "ID-JAG issuer keys unavailable", append(logAttrs, "err", err)...)
		g.metrics.rejected(idJAGBearerIssuerUnavailable)
		return nil, &oauth2.Error{Type: oauth2.TemporarilyUnavailable, Description: "The assertion's issuer cannot be reached.", Status: http.StatusServiceUnavailable}
	}
	if err != nil {
		return nil, reject(idJAGBearerBadSignature, invalidGrant("The assertion's signature is invalid."), "err", err)
	}
	var claims presentedIDJAG
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, reject(idJAGBearerMalformed, invalidGrant("The assertion's claims are malformed."))
	}
	logAttrs = append(logAttrs, "sub", claims.Subject, "jti", claims.JWTID)

	// aud MUST be dex's issuer identifier, and only that (draft §4.4).
	if len(claims.Audience) != 1 || claims.Audience[0] != g.issuerURL {
		return nil, reject(idJAGBearerWrongAudience, invalidGrant("The assertion is not intended for this authorization server."), "aud", []string(claims.Audience))
	}
	if claims.Subject == "" || claims.ClientID == "" || claims.JWTID == "" || claims.Expiry == 0 || claims.IssuedAt == 0 {
		return nil, reject(idJAGBearerMissingClaim, invalidGrant("The assertion lacks a required claim (sub, client_id, jti, exp or iat)."))
	}
	now := g.now()
	expiry, issuedAt := time.Unix(claims.Expiry, 0), time.Unix(claims.IssuedAt, 0)
	if !now.Before(expiry.Add(g.config.ClockSkew)) {
		return nil, reject(idJAGBearerExpired, invalidGrant("The assertion has expired."))
	}
	if issuedAt.After(now.Add(g.config.ClockSkew)) {
		return nil, reject(idJAGBearerNotYetValid, invalidGrant("The assertion was issued in the future."))
	}
	// RFC 7523 §3 item 5: an assertion is not accepted before its nbf.
	if claims.NotBefore != 0 && time.Unix(claims.NotBefore, 0).After(now.Add(g.config.ClockSkew)) {
		return nil, reject(idJAGBearerNotYetValid, invalidGrant("The assertion is not valid yet."))
	}
	if expiry.Sub(issuedAt) > g.config.MaxAssertionLifetime {
		return nil, reject(idJAGBearerTooLong, invalidGrant("The assertion's lifetime is longer than allowed."))
	}
	// A key-bound ID-JAG needs proof of possession, which dex cannot check.
	if len(claims.Confirmation) > 0 && string(claims.Confirmation) != "null" {
		return nil, reject(idJAGBearerUnsupportedCnf, invalidGrant("Sender-constrained assertions are not supported."))
	}
	// A multi-tenant issuer is trusted for one tenant only (draft §4.4.1).
	if trusted.Tenant != "" && claims.Tenant != trusted.Tenant {
		return nil, reject(idJAGBearerWrongTenant, invalidGrant("The assertion is from a tenant this server does not trust."), "tenant", claims.Tenant)
	}
	if len(claims.AuthorizationDetails) > 0 && string(claims.AuthorizationDetails) != "null" {
		var details []json.RawMessage
		if err := json.Unmarshal(claims.AuthorizationDetails, &details); err != nil {
			return nil, reject(idJAGBearerMalformed, invalidGrant("The assertion's authorization_details is not a JSON array."))
		}
	}
	// The client_id claim must name the authenticated client (draft §4.4).
	if claims.ClientID != client.ID {
		return nil, reject(idJAGBearerClientMismatch, invalidGrant("The assertion was issued to another client."), "assertion_client_id", claims.ClientID)
	}
	if len(trusted.AllowedClientIDs) > 0 && !slices.Contains(trusted.AllowedClientIDs, client.ID) {
		return nil, reject(idJAGBearerClientNotAllowed, &oauth2.Error{Type: oauth2.AccessDenied, Description: "This client may not use assertions from this issuer.", Status: http.StatusBadRequest})
	}
	// The access token is bound to the resources the assertion names (RFC
	// 8707), never to the client alone: a token with the client as its
	// audience would look like one the user got by signing in, and be taken
	// for one by /userinfo and by any relying party of the client.
	if len(claims.Resource) == 0 {
		return nil, reject(idJAGBearerNoResource, invalidGrant("The assertion names no resource."))
	}
	for _, r := range claims.Resource {
		// A token whose resource is the client itself has aud = azp = client:
		// the shape of a token the user got by signing in to that client, so
		// /userinfo and the client's relying parties would take it for one.
		if r == client.ID {
			return nil, reject(idJAGBearerResourceIsClient, invalidGrant("The assertion names the client itself as its resource."), "resource", r)
		}
		if !slices.Contains(trusted.AllowedResources, r) {
			return nil, reject(idJAGBearerResourceNotAllowed, invalidGrant("The assertion names a resource this server does not govern."), "resource", r)
		}
	}

	scopes, oerr := grantedIDJAGScopes(req.Scopes, claims.Scope)
	if oerr != nil {
		return nil, reject(idJAGBearerScopeNotGranted, oerr, "requested_scope", req.Scopes, "assertion_scope", claims.Scope)
	}

	// Redeem once. Checked last, so an assertion refused for another reason
	// can still be fixed and retried by the client.
	replayKey := trusted.Issuer + "\x00" + claims.JWTID
	if !g.replays.firstUse(replayKey, expiry.Add(g.config.ClockSkew), now) {
		return nil, reject(idJAGBearerReplayed, invalidGrant("The assertion has already been used."))
	}

	identity := connector.Identity{
		UserID:            claims.Subject,
		Username:          claims.Name,
		PreferredUsername: claims.PreferredUser,
		Email:             claims.Email,
	}
	if trusted.IncludeGroups {
		identity.Groups = claims.Groups
	}
	if claims.EmailVerified != nil {
		identity.EmailVerified = *claims.EmailVerified
	}
	auth := tokens.Authorization{
		Client:      client,
		Claims:      tokens.ClaimsFromIdentity(identity),
		Scopes:      scopes,
		ConnectorID: trusted.ConnectorID,
		Resources:   claims.Resource,
		ValidFor:    g.config.AccessTokenValidFor,
	}
	if claims.AuthTime != 0 {
		auth.AuthTime = time.Unix(claims.AuthTime, 0)
	}

	// The draft says a Resource Authorization Server SHOULD NOT return a refresh
	// token: the client gets a fresh ID-JAG from the IdP, which can re-evaluate
	// its policy. No ID token either: the user did not sign in here.
	accessToken, accessExpiry, err := g.issuer.SignAccessToken(ctx, auth)
	if err != nil {
		g.logger.ErrorContext(ctx, "ID-JAG bearer grant failed to sign the access token", append(logAttrs, "err", err)...)
		// Not the client's fault: let it present the assertion again.
		g.replays.forget(replayKey)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	g.metrics.issued()
	g.logger.InfoContext(ctx, "ID-JAG bearer grant issued an access token", append(logAttrs, "scope", scopes, "resource", []string(claims.Resource))...)

	return tokens.Response{
		AccessToken: accessToken,
		TokenType:   "bearer",
		ExpiresIn:   int(accessExpiry.Sub(g.now()).Seconds()),
		// The draft requires the granted scope in the response.
		Scope: strings.Join(scopes, " "),
	}, nil
}

// isIDJAGType accepts the ID-JAG typ, case-insensitively and with the
// "application/" prefix RFC 7515 §4.1.9 allows.
func isIDJAGType(typ string) bool {
	typ = strings.ToLower(typ)
	return typ == oauth2.JWTTypeIDJAG || typ == "application/"+oauth2.JWTTypeIDJAG
}

// idJAGGrantableScopes are the scopes dex itself can grant. Other scopes in an
// ID-JAG (an API's own scopes) mean something only to that API, so dex does not
// put them in its token.
var idJAGGrantableScopes = []string{
	tokens.ScopeOpenID, tokens.ScopeEmail, tokens.ScopeProfile, tokens.ScopeGroups, tokens.ScopeFederatedID,
}

// grantedIDJAGScopes decides the token's scopes. A requested scope must be in the
// ID-JAG's scope claim, when there is one; with no scope requested, the ID-JAG's
// scopes are used. Only scopes dex can grant are kept.
func grantedIDJAGScopes(requested []string, assertionScope string) ([]string, *oauth2.Error) {
	assertion := strings.Fields(assertionScope)
	if len(requested) == 0 {
		requested = assertion
	} else if assertionScope != "" {
		for _, s := range requested {
			if !slices.Contains(assertion, s) {
				return nil, &oauth2.Error{Type: oauth2.InvalidScope, Description: fmt.Sprintf("Scope %q is not granted by the assertion.", s), Status: http.StatusBadRequest}
			}
		}
	}
	var granted []string
	for _, s := range requested {
		if slices.Contains(idJAGGrantableScopes, s) && !slices.Contains(granted, s) {
			granted = append(granted, s)
		}
	}
	return granted, nil
}

// ValidateIDJAGBearerConfig checks a configuration before the server starts.
func ValidateIDJAGBearerConfig(c *IDJAGBearerConfig) error {
	if c == nil {
		return nil
	}
	if len(c.TrustedIssuers) == 0 {
		return errors.New("ID-JAG bearer grant: at least one trusted issuer is required")
	}
	seen := map[string]bool{}
	// connectorOwner maps each connector to the issuer that uses it. The
	// ID-JAG's sub becomes a user ID of that connector, so two IdPs sharing one
	// would let either issue tokens for the other's users.
	connectorOwner := map[string]string{}
	for _, t := range c.TrustedIssuers {
		u, err := url.Parse(t.Issuer)
		if err != nil || u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname())) || u.Host == "" {
			return fmt.Errorf("ID-JAG bearer grant: trusted issuer %q must be an https URL", t.Issuer)
		}
		// iss is matched exactly, but https://idp and https://idp/ name the same
		// IdP: listing both is a mistake, and one of them never matches.
		normalized := strings.TrimSuffix(t.Issuer, "/")
		if seen[normalized] {
			return fmt.Errorf("ID-JAG bearer grant: trusted issuer %q is listed twice", t.Issuer)
		}
		seen[normalized] = true
		if t.JWKS != nil {
			if t.JWKSURI != "" {
				return fmt.Errorf("ID-JAG bearer grant: trusted issuer %q: set jwks or jwksURI, not both", t.Issuer)
			}
			if err := validatePinnedKeys(t.JWKS); err != nil {
				return fmt.Errorf("ID-JAG bearer grant: trusted issuer %q: jwks: %w", t.Issuer, err)
			}
		}
		if t.JWKSURI != "" {
			if ju, err := url.Parse(t.JWKSURI); err != nil || !secureFetchURL(ju) {
				return fmt.Errorf("ID-JAG bearer grant: trusted issuer %q: jwksURI %q must be an https URL", t.Issuer, t.JWKSURI)
			}
		}
		if t.ConnectorID == "" {
			return fmt.Errorf("ID-JAG bearer grant: trusted issuer %q needs a connectorID", t.Issuer)
		}
		if other, ok := connectorOwner[t.ConnectorID]; ok {
			return fmt.Errorf("ID-JAG bearer grant: trusted issuers %q and %q share connector %q; each issuer needs a connector of its own", other, t.Issuer, t.ConnectorID)
		}
		connectorOwner[t.ConnectorID] = t.Issuer
		for _, alg := range t.SigningAlgs {
			if !slices.Contains(allIDJAGAlgs, jose.SignatureAlgorithm(alg)) {
				return fmt.Errorf("ID-JAG bearer grant: trusted issuer %q: unsupported signing algorithm %q", t.Issuer, alg)
			}
		}
		if len(t.AllowedResources) == 0 {
			return fmt.Errorf("ID-JAG bearer grant: trusted issuer %q needs allowedResources: its access tokens are only ever for the resources listed", t.Issuer)
		}
		for _, r := range t.AllowedResources {
			if !validResource(r) {
				return fmt.Errorf("ID-JAG bearer grant: trusted issuer %q: resource %q must be an absolute URI without a fragment", t.Issuer, r)
			}
		}
	}
	return nil
}

func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// pinnedKeys are the issuer's configured public signing keys, or nil when its
// keys are fetched.
func (t IDJAGTrustedIssuer) pinnedKeys() []jose.JSONWebKey {
	if t.JWKS == nil {
		return nil
	}
	keys := make([]jose.JSONWebKey, 0, len(t.JWKS.Keys))
	for _, key := range t.JWKS.Keys {
		keys = append(keys, key.Public())
	}
	return keys
}

// validatePinnedKeys accepts a key set of public signing keys only. A private
// key in the config is refused rather than silently stripped: whoever put it
// there has exposed it, and should know.
func validatePinnedKeys(set *jose.JSONWebKeySet) error {
	if len(set.Keys) == 0 {
		return errors.New("the key set has no keys")
	}
	for i, key := range set.Keys {
		switch {
		case !key.Valid():
			return fmt.Errorf("key %d is not a valid JSON Web Key", i)
		case !key.IsPublic():
			return fmt.Errorf("key %d (kid %q) is a private key; pin only the public key", i, key.KeyID)
		case key.Use != "" && key.Use != "sig":
			return fmt.Errorf("key %d (kid %q) is for %q, not signing", i, key.KeyID, key.Use)
		}
	}
	return nil
}
