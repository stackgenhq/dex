package server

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
	"sync/atomic"
	"time"

	"github.com/gorilla/mux"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/dexidp/dex/v2/pkg/featureflags"
	"github.com/dexidp/dex/v2/server/authflow"
	"github.com/dexidp/dex/v2/server/backchannel"
	"github.com/dexidp/dex/v2/server/cimd"
	"github.com/dexidp/dex/v2/server/connectors"
	"github.com/dexidp/dex/v2/server/consent"
	"github.com/dexidp/dex/v2/server/device"
	"github.com/dexidp/dex/v2/server/discovery"
	"github.com/dexidp/dex/v2/server/grants"
	"github.com/dexidp/dex/v2/server/home"
	"github.com/dexidp/dex/v2/server/introspection"
	"github.com/dexidp/dex/v2/server/logout"
	"github.com/dexidp/dex/v2/server/mfa"
	"github.com/dexidp/dex/v2/server/oauth2"
	"github.com/dexidp/dex/v2/server/router"
	"github.com/dexidp/dex/v2/server/session"
	"github.com/dexidp/dex/v2/server/templates"
	"github.com/dexidp/dex/v2/server/tokens"
	"github.com/dexidp/dex/v2/server/userinfo"
	"github.com/dexidp/dex/v2/storage"
)

// Server is the top level object.
type Server struct {
	issuerURL oauth2.IssuerURL

	// In-memory cache of opened connectors.
	connectors *connectors.Cache

	storage storage.Storage

	mux http.Handler

	templates *templates.Templates

	logger *slog.Logger

	// issuer turns an Authorization into a TokenSet.
	issuer *tokens.Issuer

	// sessions owns the session cookie, SSO and auth-session CRUD. Built before the
	// issuer because the issuer reads it to resolve the "sid" claim.
	sessions *session.Manager

	// discovery is built once from config and shared by the mounted HTTP handler
	// and the gRPC API's Discovery accessor.
	discovery *discovery.Handler

	// backchannel notifies relying parties that a session ended. Shared with the
	// gRPC API, which ends sessions too.
	backchannel *backchannel.Notifier
}

// Connectors is the server's connector cache. The gRPC API needs it to
// invalidate the cache on connector CRUD.
func (s *Server) Connectors() *connectors.Cache { return s.connectors }

// Discovery is the handler that builds the OIDC discovery document. The gRPC
// API serves the same handler that is mounted for HTTP, so both return an
// identical document.
func (s *Server) Discovery() *discovery.Handler { return s.discovery }

// Backchannel notifies a session's relying parties that it has ended. The gRPC
// API terminates sessions as well, and an RP cannot tell — and has no reason to
// care — whether a session ended by logout or by an operator's hand.
func (s *Server) Backchannel() *backchannel.Notifier { return s.backchannel }

// NewServer constructs a server from the provided config.
func NewServer(ctx context.Context, c Config) (*Server, error) {
	return newServer(ctx, c)
}

func newServer(ctx context.Context, c Config) (*Server, error) {
	rc, err := normalizeConfig(&c)
	if err != nil {
		return nil, err
	}

	backing := c.Storage
	if c.ClientIDMetadataDocuments.Enabled {
		cimdConfig := c.ClientIDMetadataDocuments
		cimdConfig.IssuerURL = c.Issuer
		resolver, err := cimd.NewResolver(cimdConfig, c.Logger, prometheusRegisterer(c.PrometheusRegistry), rc.now)
		if err != nil {
			return nil, err
		}
		backing = cimd.WithClientIDMetadataDocuments(backing, resolver)
	}

	s := &Server{
		issuerURL: rc.issuerURL,
		storage:   newKeyCacher(backing, rc.now),
		templates: rc.templates,
		logger:    c.Logger,
	}
	s.sessions = &session.Manager{
		Storage:   s.storage,
		Config:    c.SessionConfig,
		Now:       rc.now,
		Logger:    s.logger,
		IssuerURL: s.issuerURL,
	}
	s.issuer = tokens.NewIssuer(s.storage, c.Signer, s.issuerURL.URL, rc.idTokensValidFor, rc.now, s.logger)
	s.connectors = connectors.NewCache(s.storage, connectors.Resolver(s.storage, s.logger, ConnectorsConfig))
	s.backchannel = &backchannel.Notifier{
		Storage:   s.storage,
		Signer:    c.Signer,
		IssuerURL: s.issuerURL,
		Logger:    s.logger,
		Now:       rc.now,
	}
	// Build the discovery handler once from config; both the mounted HTTP route
	// and the gRPC API (via Discovery) serve this same handler.
	s.discovery = &discovery.Handler{
		IssuerURL:       s.issuerURL,
		Templates:       s.templates,
		Signer:          c.Signer,
		Logger:          s.logger,
		ResponseTypes:   rc.responseTypes,
		GrantTypes:      rc.grantTypes,
		PKCEMethods:     c.PKCE.CodeChallengeMethodsSupported,
		SessionsEnabled: c.SessionConfig != nil,

		ClientIDMetadataDocuments: c.ClientIDMetadataDocuments.Enabled,
	}
	s.discovery.IDJAGBearerEnabled = slices.Contains(rc.grantTypes, oauth2.GrantTypeJWTBearer)

	if err := s.openConnectors(ctx, c); err != nil {
		return nil, err
	}
	if err := checkIDJAGConnectors(ctx, c); err != nil {
		return nil, err
	}
	if err := checkIDJAGResources(ctx, c); err != nil {
		return nil, err
	}

	if featureflags.SessionsEnabled.Enabled() {
		s.logger.InfoContext(ctx, "sessions feature flag is enabled")
	}

	r := mux.NewRouter().SkipClean(true).UseEncodedPath()
	r.NotFoundHandler = http.NotFoundHandler()
	s.mount(router.New(router.Config{
		Router:       r,
		IssuerPath:   s.issuerURL.Path,
		Headers:      c.Headers,
		RealIPHeader: c.RealIPHeader,
		Instrument:   instrumentHandler(c.PrometheusRegistry),
		RealIP:       router.ParseRealIP(c.RealIPHeader, c.TrustedRealIPCIDRs),
		CORSOrigins:  c.AllowedOrigins,
		CORSHeaders:  c.AllowedHeaders,
	}), c, rc)
	s.mux = r

	c.Signer.Start(ctx)
	s.startGarbageCollection(ctx, value(c.GCFrequency, 5*time.Minute), rc.now)

	return s, nil
}

// checkIDJAGResources refuses an ID-JAG allowed resource that is also a
// client's ID. A token for that resource has aud = that client: the shape of a
// token the user got by signing in to it, which its relying parties (and
// /userinfo, when the client is the one redeeming) would take for a sign-in.
// Clients the API creates later are refused those IDs (see
// apiserver.WithReservedClientIDs).
func checkIDJAGResources(ctx context.Context, c Config) error {
	if c.IDJAGBearer == nil {
		return nil
	}
	clients, err := c.Storage.ListClients(ctx)
	if err != nil {
		return fmt.Errorf("server: failed to list clients: %v", err)
	}
	for _, t := range c.IDJAGBearer.TrustedIssuers {
		for _, r := range t.AllowedResources {
			if slices.ContainsFunc(clients, func(cl storage.Client) bool { return cl.ID == r }) {
				return fmt.Errorf("server: ID-JAG trusted issuer %q: allowed resource %q is also a client ID; a token for it would pass for a sign-in to that client", t.Issuer, r)
			}
		}
	}
	return nil
}

// IDJAGResources lists every resource an ID-JAG trusted issuer allows, for
// keeping them apart from client IDs.
func IDJAGResources(c *grants.IDJAGBearerConfig) []string {
	if c == nil {
		return nil
	}
	var out []string
	for _, t := range c.TrustedIssuers {
		out = append(out, t.AllowedResources...)
	}
	return out
}

// checkIDJAGConnectors refuses an ID-JAG trusted issuer whose connector does
// not exist: its users would get tokens naming a connector nobody signs in
// through, and one added later under that ID would inherit them.
func checkIDJAGConnectors(ctx context.Context, c Config) error {
	if c.IDJAGBearer == nil {
		return nil
	}
	conns, err := c.Storage.ListConnectors(ctx)
	if err != nil {
		return fmt.Errorf("server: failed to list connectors: %v", err)
	}
	for _, t := range c.IDJAGBearer.TrustedIssuers {
		i := slices.IndexFunc(conns, func(conn storage.Connector) bool { return conn.ID == t.ConnectorID })
		if i < 0 {
			return fmt.Errorf("server: ID-JAG trusted issuer %q names connector %q, which does not exist", t.Issuer, t.ConnectorID)
		}
		if err := idJAGConnectorMatchesIssuer(t.Issuer, conns[i]); err != nil {
			return fmt.Errorf("server: ID-JAG trusted issuer %q: %w", t.Issuer, err)
		}
	}
	return nil
}

// idJAGConnectorMatchesIssuer refuses a connector whose upstream is another
// identity provider. An ID-JAG's sub becomes a user ID of the connector, so
// mapping IdP B onto a connector for IdP A would let B issue tokens for A's
// users. Only connectors that name their upstream with an issuer (oidc and
// similar) can be checked; the host must match, since one IdP may publish
// ID-JAGs and logins under different paths (an Okta org and its custom
// authorization servers, say).
func idJAGConnectorMatchesIssuer(issuer string, conn storage.Connector) error {
	var cfg struct {
		Issuer string `json:"issuer"`
	}
	if len(conn.Config) == 0 || json.Unmarshal(conn.Config, &cfg) != nil || cfg.Issuer == "" {
		return nil
	}
	want, err1 := url.Parse(issuer)
	got, err2 := url.Parse(cfg.Issuer)
	if err1 != nil || err2 != nil || !strings.EqualFold(want.Hostname(), got.Hostname()) {
		return fmt.Errorf("connector %q signs users in through %q, another identity provider; each ID-JAG issuer needs a connector for that same provider", conn.ID, cfg.Issuer)
	}
	return nil
}

// openConnectors opens every connector in storage into the cache. Nothing is
// served without at least one, so an empty set is an error; so is a single
// failure, unless the server is configured to start on a subset.
func (s *Server) openConnectors(ctx context.Context, c Config) error {
	// This list includes the static connectors defined in the ConfigMap and
	// dynamic connectors retrieved from the storage.
	storageConnectors, err := c.Storage.ListConnectors(ctx)
	if err != nil {
		return fmt.Errorf("server: failed to list connector objects from storage: %v", err)
	}

	if len(storageConnectors) == 0 && s.connectors.Len() == 0 {
		return errors.New("server: no connectors specified")
	}

	var failedCount int
	for _, conn := range storageConnectors {
		if _, err := s.connectors.Open(conn); err != nil {
			failedCount++
			if c.ContinueOnConnectorFailure {
				s.logger.Error("server: Failed to open connector", "id", conn.ID, "err", err)
				continue
			}
			return fmt.Errorf("server: Failed to open connector %s: %v", conn.ID, err)
		}
	}

	if c.ContinueOnConnectorFailure && failedCount == len(storageConnectors) {
		return fmt.Errorf("server: failed to open all connectors (%d/%d)", failedCount, len(storageConnectors))
	}

	return nil
}

// instrumentHandler returns the per-route metrics wrapper the mux applies. With
// no registry it is the identity wrapper, so metrics stay opt-in.
func instrumentHandler(registry *prometheus.Registry) func(string, http.Handler) http.HandlerFunc {
	if registry == nil {
		return func(_ string, handler http.Handler) http.HandlerFunc { return handler.ServeHTTP }
	}

	requestCounter := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "http_requests_total",
		Help: "Count of all HTTP requests.",
	}, []string{"code", "method", "handler"})

	durationHist := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "request_duration_seconds",
		Help:    "A histogram of latencies for requests.",
		Buckets: []float64{.25, .5, 1, 2.5, 5, 10},
	}, []string{"code", "method", "handler"})

	sizeHist := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "response_size_bytes",
		Help:    "A histogram of response sizes for requests.",
		Buckets: []float64{200, 500, 900, 1500},
	}, []string{"code", "method", "handler"})

	registry.MustRegister(requestCounter, durationHist, sizeHist)

	return func(handlerName string, handler http.Handler) http.HandlerFunc {
		return promhttp.InstrumentHandlerDuration(durationHist.MustCurryWith(prometheus.Labels{"handler": handlerName}),
			promhttp.InstrumentHandlerCounter(requestCounter.MustCurryWith(prometheus.Labels{"handler": handlerName}),
				promhttp.InstrumentHandlerResponseSize(sizeHist.MustCurryWith(prometheus.Labels{"handler": handlerName}), handler),
			),
		)
	}
}

// idJAGBearerMetrics registers the ID-JAG bearer counters only when the grant
// is configured.
func idJAGBearerMetrics(c Config) *grants.IDJAGBearerMetrics {
	if c.IDJAGBearer == nil || c.PrometheusRegistry == nil {
		return nil
	}
	return grants.NewIDJAGBearerMetrics(c.PrometheusRegistry)
}

// mount wires every domain onto routes. Self-contained domains mount their own
// routes through the router.Mux abstraction; this is the only place they are
// wired in.
func (s *Server) mount(routes router.Mux, c Config, rc resolvedConfig) {
	// sessions is shared infrastructure (session cookie, SSO, auth-session CRUD)
	// referenced by the flow steps mounted below. The steps themselves hold no
	// reference to one another; the /auth dispatcher decides MFA and consent from
	// persisted state and config, so mfa and consent are mounted inline like the
	// rest.
	sessions := s.sessions

	for _, h := range []router.Handler{
		s.discovery,
		&grants.Handler{
			Issuer:              s.issuer,
			Storage:             s.storage,
			Connectors:          s.connectors,
			Now:                 rc.now,
			Logger:              s.logger,
			PasswordConnector:   c.PasswordConnector,
			RefreshPolicy:       c.RefreshTokenPolicy,
			Sessions:            sessions,
			SessionsEnabled:     c.SessionConfig != nil,
			SupportedGrantTypes: rc.grantTypes,
			IDJAGBearer:         c.IDJAGBearer,
			IDJAGBearerMetrics:  idJAGBearerMetrics(c),
			IssuerURL:           s.issuerURL.String(),
		},
		&userinfo.Handler{
			Issuer: s.issuerURL.String(),
			Signer: c.Signer,
			Logger: s.logger,
		},
		&introspection.Handler{
			Issuer:        s.issuerURL.String(),
			Signer:        c.Signer,
			Storage:       s.storage,
			Logger:        s.logger,
			RefreshPolicy: c.RefreshTokenPolicy,
			Sessions:      sessions,
		},
		&device.Handler{
			IssuerURL:        s.issuerURL,
			Storage:          s.storage,
			Templates:        s.templates,
			Now:              rc.now,
			RequestsValidFor: rc.deviceRequestsValidFor,
			Logger:           s.logger,
			Issuer:           s.issuer,
			Connectors:       s.connectors,
		},
		&home.Handler{
			IssuerURL: s.issuerURL,
			Storage:   s.storage,
			Templates: s.templates,
			Logger:    s.logger,
			Sessions:  sessions,
		},
		&authflow.Handler{
			IssuerURL:              s.issuerURL,
			Connectors:             s.connectors,
			Storage:                s.storage,
			Templates:              s.templates,
			Signer:                 c.Signer,
			Now:                    rc.now,
			Logger:                 s.logger,
			AlwaysShowLogin:        c.AlwaysShowLoginScreen,
			SupportedResponseTypes: rc.responseTypes,
			PKCE:                   c.PKCE,
			AuthRequestsValidFor:   rc.authRequestsValidFor,
			Sessions:               sessions,
			Issuer:                 s.issuer,
			MFAEnabled:             len(c.MFAProviders) > 0,
			DefaultMFAChain:        c.DefaultMFAChain,
			SkipApproval:           c.SkipApprovalScreen,
		},
		&mfa.Handler{
			Storage:         s.storage,
			Templates:       s.templates,
			Logger:          s.logger,
			IssuerURL:       s.issuerURL,
			MFAProviders:    c.MFAProviders,
			DefaultMFAChain: c.DefaultMFAChain,
			Now:             rc.now,
			Connectors:      s.connectors,
		},
		&consent.Handler{
			Storage:      s.storage,
			Templates:    s.templates,
			Logger:       s.logger,
			IssuerURL:    s.issuerURL,
			Sessions:     sessions,
			SkipApproval: c.SkipApprovalScreen,
		},
		&logout.Handler{
			Storage:     s.storage,
			Templates:   s.templates,
			Logger:      s.logger,
			Sessions:    sessions,
			Connectors:  s.connectors,
			Issuer:      s.issuer,
			Signer:      c.Signer,
			IssuerURL:   s.issuerURL,
			Now:         rc.now,
			Backchannel: s.backchannel,
		},
	} {
		h.Mount(routes)
	}

	routes.Handle("/healthz", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !c.HealthChecker.IsHealthy() {
			s.renderError(r, w, http.StatusInternalServerError, "Health check failed.")
			return
		}
		fmt.Fprintf(w, "Health check passed")
	}))

	routes.HandlePrefix("/static", rc.static)
	routes.HandlePrefix("/theme", rc.theme)
	routes.HandleFunc("/robots.txt", rc.robots)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// newKeyCacher returns a storage which caches keys so long as the next
func newKeyCacher(s storage.Storage, now func() time.Time) storage.Storage {
	if now == nil {
		now = time.Now
	}
	return &keyCacher{Storage: s, now: now}
}

type keyCacher struct {
	storage.Storage

	now  func() time.Time
	keys atomic.Value // Always holds nil or type *storage.Keys.
}

func (k *keyCacher) GetKeys(ctx context.Context) (storage.Keys, error) {
	keys, ok := k.keys.Load().(*storage.Keys)
	if ok && keys != nil && k.now().Before(keys.NextRotation) {
		return *keys, nil
	}

	storageKeys, err := k.Storage.GetKeys(ctx)
	if err != nil {
		return storageKeys, err
	}

	if k.now().Before(storageKeys.NextRotation) {
		k.keys.Store(&storageKeys)
	}
	return storageKeys, nil
}

func (s *Server) startGarbageCollection(ctx context.Context, frequency time.Duration, now func() time.Time) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(frequency):
				if r, err := s.storage.GarbageCollect(ctx, now()); err != nil {
					s.logger.ErrorContext(ctx, "garbage collection failed", "err", err)
				} else if !r.IsEmpty() {
					s.logger.InfoContext(ctx, "garbage collection run, delete auth",
						"requests", r.AuthRequests, "auth_codes", r.AuthCodes,
						"device_requests", r.DeviceRequests, "device_tokens", r.DeviceTokens,
						"auth_sessions", r.AuthSessions)
				}
			}
		}
	}()
}

// renderError renders a user-facing error page for the non-flow endpoints the
// server still serves directly (e.g. /healthz).
func (s *Server) renderError(r *http.Request, w http.ResponseWriter, status int, description string) {
	templates.RenderError(s.templates, s.logger, r, w, status, description)
}

// prometheusRegisterer keeps a nil *Registry from becoming a non-nil interface.
func prometheusRegisterer(r *prometheus.Registry) prometheus.Registerer {
	if r == nil {
		return nil
	}
	return r
}
