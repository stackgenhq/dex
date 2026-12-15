package cimd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/idna"
	"golang.org/x/sync/singleflight"
	"golang.org/x/time/rate"

	"github.com/dexidp/dex/v2/storage"
)

// Defaults for Config fields left at their zero value.
const (
	// DefaultMaxDocumentBytes follows the draft's recommendation that an
	// authorization server cap the document at 5 KB.
	DefaultMaxDocumentBytes = 5 * 1024
	DefaultFetchTimeout     = 5 * time.Second
	DefaultCacheTTL         = 5 * time.Minute
	DefaultMinCacheTTL      = time.Minute
	DefaultMaxCacheTTL      = 24 * time.Hour
	// DefaultFailureRetryInterval rate-limits refetching a document whose last
	// fetch failed (§6.2 allows rate limiting; failures are never cached as
	// results).
	DefaultFailureRetryInterval = 10 * time.Second
	DefaultMaxCacheEntries      = 1024
	// DefaultMaxFetchesPerSecond caps document fetches across all hosts.
	// Fetches happen only on cache misses, so this bounds how fast an
	// unauthenticated caller can make dex reach out, whatever URLs it uses.
	DefaultMaxFetchesPerSecond = 10
	// DefaultMaxFetchesPerHostPerMinute caps fetches from one host, so random
	// paths on a single host do not get around the per-URL retry interval.
	DefaultMaxFetchesPerHostPerMinute = 60
)

// Errors a resolution can end in. Each maps to one Outcome label.
var (
	ErrHostNotAllowed     = errors.New("client metadata document host is not allowed")
	ErrBlockedAddress     = errors.New("client metadata document host resolves to a non-public address")
	ErrUnreachable        = errors.New("client metadata document is unreachable")
	ErrHTTPStatus         = errors.New("client metadata document request did not return 200")
	ErrOversized          = errors.New("client metadata document is larger than the limit")
	ErrInvalidContentType = errors.New("client metadata document is not JSON")
	ErrInvalidDocument    = errors.New("client metadata document is invalid")
	ErrClientIDMismatch   = errors.New("client metadata document client_id mismatch")
	ErrFetchLimited       = errors.New("client metadata document fetch rate limit exceeded")

	// errTransient marks a failure the draft calls transient (§6.1): the
	// network, a timeout, a 5xx or a 429. A transient failure keeps serving a
	// document fetched earlier instead of dropping the client.
	errTransient = errors.New("transient")
)

// Outcome is the label a resolution is counted under.
type Outcome string

// Outcomes of a resolution.
const (
	OutcomeCacheHit           Outcome = "cache_hit"
	OutcomeFetched            Outcome = "fetched"
	OutcomeRateLimited        Outcome = "rate_limited"
	OutcomeFetchLimited       Outcome = "fetch_limited"
	OutcomeStaleServed        Outcome = "stale_served"
	OutcomeHostNotAllowed     Outcome = "host_not_allowed"
	OutcomeBlockedAddress     Outcome = "blocked_address"
	OutcomeUnreachable        Outcome = "unreachable"
	OutcomeHTTPStatus         Outcome = "http_status"
	OutcomeOversized          Outcome = "oversized"
	OutcomeInvalidContentType Outcome = "invalid_content_type"
	OutcomeInvalidDocument    Outcome = "invalid_document"
	OutcomeClientIDMismatch   Outcome = "client_id_mismatch"
)

// outcomeOf maps a fetch error to its label.
func outcomeOf(err error) Outcome {
	switch {
	case err == nil:
		return OutcomeFetched
	case errors.Is(err, ErrFetchLimited):
		return OutcomeFetchLimited
	case errors.Is(err, ErrHostNotAllowed):
		return OutcomeHostNotAllowed
	case errors.Is(err, ErrBlockedAddress):
		return OutcomeBlockedAddress
	case errors.Is(err, ErrHTTPStatus):
		return OutcomeHTTPStatus
	case errors.Is(err, ErrOversized):
		return OutcomeOversized
	case errors.Is(err, ErrInvalidContentType):
		return OutcomeInvalidContentType
	case errors.Is(err, ErrClientIDMismatch):
		return OutcomeClientIDMismatch
	case errors.Is(err, ErrInvalidDocument):
		return OutcomeInvalidDocument
	default:
		return OutcomeUnreachable
	}
}

// Config says whether and how dex resolves Client ID Metadata Documents.
type Config struct {
	// Enabled turns resolution on. When false, https client_ids are looked up
	// in storage like any other id.
	Enabled bool

	// AllowedHosts, when set, limits the hosts a document may be fetched from
	// (exact host names, or "*.example.com" for any subdomain). Empty means any
	// host that resolves to a public address.
	AllowedHosts []string

	// MaxDocumentBytes caps the document size. Defaults to DefaultMaxDocumentBytes.
	MaxDocumentBytes int64
	// FetchTimeout bounds one fetch. Defaults to DefaultFetchTimeout.
	FetchTimeout time.Duration
	// CacheTTL is how long a document is cached when its response carries no
	// max-age. Defaults to DefaultCacheTTL.
	CacheTTL time.Duration
	// MinCacheTTL and MaxCacheTTL clamp the max-age a document asks for.
	MinCacheTTL time.Duration
	MaxCacheTTL time.Duration
	// FailureRetryInterval is how soon a document whose fetch failed may be
	// fetched again. Requests in between are refused without a fetch, so a
	// client retrying a broken sign-in cannot make dex hammer its host.
	// Defaults to DefaultFailureRetryInterval.
	FailureRetryInterval time.Duration
	// IssuerURL is dex's own issuer. A client_id on the same origin is refused
	// (§10.1): dex must not fetch from itself or be confused with its own
	// endpoints.
	IssuerURL string
	// MaxCacheEntries bounds the cache. Defaults to DefaultMaxCacheEntries.
	MaxCacheEntries int
	// MaxFetchesPerSecond caps document fetches across all hosts. A cache
	// miss over the limit is refused without a fetch (a cached copy past its
	// max-age is still served). Defaults to DefaultMaxFetchesPerSecond.
	MaxFetchesPerSecond float64
	// MaxFetchesPerHostPerMinute caps document fetches from one host.
	// Defaults to DefaultMaxFetchesPerHostPerMinute.
	MaxFetchesPerHostPerMinute int

	// AllowPrivateNetworks lets documents be fetched from loopback, private
	// and link-local addresses. Only for tests and local development: in a
	// cluster it would let any caller make dex request internal services.
	AllowPrivateNetworks bool

	// Transport replaces the guarded transport. Tests only; when set, the
	// address checks are the transport's own business.
	Transport http.RoundTripper
}

// withDefaults fills zero fields.
func (c Config) withDefaults() Config {
	if c.MaxDocumentBytes <= 0 {
		c.MaxDocumentBytes = DefaultMaxDocumentBytes
	}
	if c.FetchTimeout <= 0 {
		c.FetchTimeout = DefaultFetchTimeout
	}
	if c.CacheTTL <= 0 {
		c.CacheTTL = DefaultCacheTTL
	}
	if c.MinCacheTTL <= 0 {
		c.MinCacheTTL = DefaultMinCacheTTL
	}
	if c.MaxCacheTTL <= 0 {
		c.MaxCacheTTL = DefaultMaxCacheTTL
	}
	if c.MaxCacheTTL < c.MinCacheTTL {
		c.MaxCacheTTL = c.MinCacheTTL
	}
	if c.FailureRetryInterval <= 0 {
		c.FailureRetryInterval = DefaultFailureRetryInterval
	}
	if c.MaxCacheEntries <= 0 {
		c.MaxCacheEntries = DefaultMaxCacheEntries
	}
	if c.MaxFetchesPerSecond <= 0 {
		c.MaxFetchesPerSecond = DefaultMaxFetchesPerSecond
	}
	if c.MaxFetchesPerHostPerMinute <= 0 {
		c.MaxFetchesPerHostPerMinute = DefaultMaxFetchesPerHostPerMinute
	}
	// Keep the limiter arithmetic in range.
	c.MaxFetchesPerSecond = min(c.MaxFetchesPerSecond, 1<<20)
	c.MaxFetchesPerHostPerMinute = min(c.MaxFetchesPerHostPerMinute, 1<<20)
	return c
}

// hostAllowed applies AllowedHosts to a canonical host.
func (c Config) hostAllowed(host string) bool {
	if len(c.AllowedHosts) == 0 {
		return true
	}
	for _, pattern := range c.AllowedHosts {
		pattern = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pattern)), ".")
		if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
			if strings.HasSuffix(host, "."+suffix) {
				return true
			}
			continue
		}
		if host == pattern {
			return true
		}
	}
	return false
}

// sameOriginAsIssuer reports whether u (with a canonical host) is on dex's own
// scheme, host and port, comparing hosts in canonical form and filling in
// default ports.
func (c Config) sameOriginAsIssuer(u *url.URL, host string) bool {
	if c.IssuerURL == "" {
		return false
	}
	iss, err := url.Parse(c.IssuerURL)
	if err != nil {
		return false
	}
	issHost, ok := canonicalHost(iss.Hostname())
	if !ok {
		issHost = strings.ToLower(iss.Hostname())
	}
	return strings.EqualFold(iss.Scheme, u.Scheme) && issHost == host && effectivePort(iss) == effectivePort(u)
}

// effectivePort is u's port, or the scheme's default.
func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// canonicalHost is host as dex compares and rate-limits it: lowercase ASCII
// (IDNA lookup mapping, as the HTTP client applies before dialing), with no
// trailing dot, and an IP literal in its canonical form (an IPv4-mapped IPv6
// address as IPv4). ok is false for a host that cannot be mapped.
func canonicalHost(host string) (string, bool) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().WithZone("").String(), true
	}
	ascii, err := idna.Lookup.ToASCII(strings.TrimSuffix(host, "."))
	if err != nil || ascii == "" {
		return "", false
	}
	return strings.ToLower(ascii), true
}

// cacheTTL picks how long to keep a document from its Cache-Control header.
func (c Config) cacheTTL(header http.Header) time.Duration {
	ttl := c.CacheTTL
	for _, directive := range strings.Split(header.Get("Cache-Control"), ",") {
		directive = strings.ToLower(strings.TrimSpace(directive))
		switch {
		case directive == "no-store" || directive == "no-cache":
			return c.MinCacheTTL
		case strings.HasPrefix(directive, "max-age="):
			if secs, err := strconv.Atoi(strings.TrimPrefix(directive, "max-age=")); err == nil && secs >= 0 {
				ttl = time.Duration(secs) * time.Second
			}
		}
	}
	return min(max(ttl, c.MinCacheTTL), c.MaxCacheTTL)
}

// cacheEntry is a validated document, or the time a failed fetch may be
// retried. A document stays usable until expires, and past that, until
// staleUntil, only while refetching it fails transiently (§6.1).
type cacheEntry struct {
	client     storage.Client
	err        error
	expires    time.Time
	staleUntil time.Time
	// lastUsed is when the entry last answered a lookup, for evicting the
	// least recently used document when the cache is full.
	lastUsed time.Time
}

// usableUntil is when the entry can be dropped.
func (e cacheEntry) usableUntil() time.Time {
	if e.staleUntil.After(e.expires) {
		return e.staleUntil
	}
	return e.expires
}

// Resolver fetches, validates and caches Client ID Metadata Documents.
type Resolver struct {
	cfg     Config
	client  *http.Client
	now     func() time.Time
	logger  *slog.Logger
	results *prometheus.CounterVec
	latency prometheus.Histogram

	group singleflight.Group

	mu    sync.Mutex
	cache map[string]cacheEntry

	// fetchLimit caps fetches across all hosts; hostLimits caps them per host.
	fetchLimit *rate.Limiter
	limitMu    sync.Mutex
	hostLimits map[string]*hostLimit
}

// hostLimit is one host's fetch budget.
type hostLimit struct {
	limiter  *rate.Limiter
	lastUsed time.Time
}

// NewResolver builds a resolver. registry may be nil; now defaults to time.Now.
func NewResolver(cfg Config, logger *slog.Logger, registry prometheus.Registerer, now func() time.Time) (*Resolver, error) {
	if logger == nil {
		return nil, errors.New("cimd: logger is required")
	}
	if now == nil {
		now = time.Now
	}
	cfg = cfg.withDefaults()

	transport := cfg.Transport
	if transport == nil {
		transport = guardedTransport(cfg)
	}
	r := &Resolver{
		cfg: cfg,
		client: &http.Client{
			Transport: transport,
			Timeout:   cfg.FetchTimeout,
			// The document must live at the client_id URL itself; following a
			// redirect would let it come from somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now:    now,
		logger: logger,
		results: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "dex_client_metadata_document_resolutions_total",
			Help: "Client ID Metadata Document lookups, by outcome.",
		}, []string{"outcome"}),
		latency: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "dex_client_metadata_document_fetch_duration_seconds",
			Help:    "Time to fetch and validate a Client ID Metadata Document (cache misses only).",
			Buckets: []float64{.01, .025, .05, .1, .25, .5, 1, 2.5, 5},
		}),
		cache:      make(map[string]cacheEntry),
		fetchLimit: rate.NewLimiter(rate.Limit(cfg.MaxFetchesPerSecond), int(min(max(1, 2*cfg.MaxFetchesPerSecond), 1<<20))),
		hostLimits: make(map[string]*hostLimit),
	}
	if registry != nil {
		for _, c := range []prometheus.Collector{r.results, r.latency} {
			if err := registry.Register(c); err != nil {
				return nil, fmt.Errorf("cimd: register metrics: %w", err)
			}
		}
	}
	return r, nil
}

// Resolve returns the client a metadata-document client_id describes.
func (r *Resolver) Resolve(ctx context.Context, clientID string) (storage.Client, error) {
	// Checks that need no network come before the cache: a URL refused by
	// configuration is refused on every request, so remembering it would only
	// let a caller fill the cache and push out real clients' documents.
	host, err := r.checkURL(clientID)
	if err != nil {
		r.results.WithLabelValues(string(outcomeOf(err))).Inc()
		r.logger.DebugContext(ctx, "client metadata document refused", "client_id", clientID, "outcome", string(outcomeOf(err)), "err", err)
		return storage.Client{}, err
	}

	entry, ok := r.cached(clientID)
	if ok && r.now().Before(entry.expires) {
		if entry.err != nil {
			r.results.WithLabelValues(string(OutcomeRateLimited)).Inc()
			return storage.Client{}, entry.err
		}
		r.results.WithLabelValues(string(OutcomeCacheHit)).Inc()
		return entry.client, nil
	}
	// stale is the document fetched earlier, still usable if refetching
	// fails transiently.
	stale, haveStale := entry, ok && entry.err == nil && r.now().Before(entry.staleUntil)

	v, err, _ := r.group.Do(clientID, func() (any, error) {
		// Detach from the caller: a canceled sign-in must not poison the
		// result every concurrent caller waits on.
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.cfg.FetchTimeout)
		defer cancel()

		// A fetch that finished between the cache check and here has
		// already stored its result: use it rather than fetch again.
		if fresh, ok := r.cached(clientID); ok && r.now().Before(fresh.expires) {
			if fresh.err != nil {
				return storage.Client{}, fresh.err
			}
			return fresh.client, nil
		}

		var (
			client storage.Client
			ttl    time.Duration
			err    error
		)
		// Refetching a document dex accepted before does not draw on the
		// global budget, so callers using it up with junk URLs cannot keep
		// known clients from being refreshed. The host's budget still applies.
		if r.allowFetch(host, haveStale) {
			start := r.now()
			client, ttl, err = r.fetch(fetchCtx, clientID)
			r.latency.Observe(r.now().Sub(start).Seconds())
		} else {
			// Over the fetch budget. Transient: a copy fetched earlier is
			// still served, and nothing is remembered for this URL.
			err = fmt.Errorf("%w: %w", ErrFetchLimited, errTransient)
		}
		r.results.WithLabelValues(string(outcomeOf(err))).Inc()

		if err != nil {
			if haveStale && errors.Is(err, errTransient) {
				// §6.1: a transient failure does not invalidate a document
				// fetched before. Retry after the rate-limit interval.
				r.logger.WarnContext(ctx, "client metadata document refetch failed, serving the cached copy", "client_id", clientID, "outcome", string(outcomeOf(err)), "err", err)
				r.results.WithLabelValues(string(OutcomeStaleServed)).Inc()
				stale.expires = r.now().Add(r.cfg.FailureRetryInterval)
				r.store(clientID, stale)
				return stale.client, nil
			}
			if errors.Is(err, ErrFetchLimited) {
				// Counted in the metrics; a log line per refused request
				// would let the caller flood the logs as well.
				r.logger.DebugContext(ctx, "client metadata document refused", "client_id", clientID, "outcome", string(OutcomeFetchLimited))
				return storage.Client{}, err
			}
			r.logger.WarnContext(ctx, "client metadata document refused", "client_id", clientID, "outcome", string(outcomeOf(err)), "err", err)
			// Not a cached result (§6.2 forbids caching errors): a rate limit
			// on refetching, so the next fetch happens after the interval.
			r.store(clientID, cacheEntry{err: err, expires: r.now().Add(r.cfg.FailureRetryInterval)})
			return storage.Client{}, err
		}
		now := r.now()
		r.store(clientID, cacheEntry{client: client, expires: now.Add(ttl), staleUntil: now.Add(ttl + r.cfg.MaxCacheTTL)})
		return client, nil
	})
	if err != nil {
		return storage.Client{}, err
	}
	return v.(storage.Client), nil
}

func (r *Resolver) cached(clientID string) (cacheEntry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.cache[clientID]
	if !ok {
		return cacheEntry{}, false
	}
	now := r.now()
	if !now.Before(entry.usableUntil()) {
		delete(r.cache, clientID)
		return cacheEntry{}, false
	}
	entry.lastUsed = now
	r.cache[clientID] = entry
	return entry, true
}

// store caches entry. When the cache is full it makes room by dropping, in
// order, expired entries, failed fetches, and then (only for a document) the
// least recently used document. A failure never pushes out a document: anyone
// can make dex try a URL that fails, so failures must not be able to evict
// real clients.
func (r *Resolver) store(clientID string, entry cacheEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	entry.lastUsed = now
	if _, exists := r.cache[clientID]; exists || len(r.cache) < r.cfg.MaxCacheEntries {
		r.cache[clientID] = entry
		return
	}
	for id, e := range r.cache {
		if !now.Before(e.usableUntil()) {
			delete(r.cache, id)
		}
	}
	for id, e := range r.cache {
		if len(r.cache) < r.cfg.MaxCacheEntries {
			break
		}
		if e.err != nil {
			delete(r.cache, id)
		}
	}
	if len(r.cache) >= r.cfg.MaxCacheEntries {
		if entry.err != nil {
			// Full of documents: leave them. The fetch budget limits how
			// often this URL is tried instead.
			return
		}
		var oldest string
		for id, e := range r.cache {
			if oldest == "" || e.lastUsed.Before(r.cache[oldest].lastUsed) {
				oldest = id
			}
		}
		delete(r.cache, oldest)
	}
	r.cache[clientID] = entry
}

// allowFetch takes one fetch from the host's budget and, unless known (a
// refetch of a document accepted before), from the global budget. A fetch
// refused by either takes nothing from the other.
func (r *Resolver) allowFetch(host string, known bool) bool {
	now := r.now()

	r.limitMu.Lock()
	defer r.limitMu.Unlock()
	hl, tracked := r.hostLimits[host]
	if !tracked {
		if len(r.hostLimits) >= r.cfg.MaxCacheEntries {
			// A budget idle for a minute has refilled: forgetting it
			// changes nothing.
			for h, l := range r.hostLimits {
				if now.Sub(l.lastUsed) >= time.Minute {
					delete(r.hostLimits, h)
				}
			}
			if len(r.hostLimits) >= r.cfg.MaxCacheEntries {
				// Every tracked host fetched within the last minute.
				// Refuse rather than forget their budgets.
				return false
			}
		}
		perHost := r.cfg.MaxFetchesPerHostPerMinute
		hl = &hostLimit{limiter: rate.NewLimiter(rate.Limit(float64(perHost)/60), max(1, perHost/6))}
	}
	if hl.limiter.TokensAt(now) < 1 {
		return false
	}
	if !known && !r.fetchLimit.AllowN(now, 1) {
		return false
	}
	hl.limiter.AllowN(now, 1)
	hl.lastUsed = now
	r.hostLimits[host] = hl
	return true
}

// checkURL applies the checks that need no fetch: the URL parses, its host is
// in canonical form and allowed, and it is not dex's own origin. It returns
// the host, which keys the per-host fetch budget.
//
// A host must already be canonical: lowercase or not, but with no trailing
// dot, no Unicode (use punycode), and an IP literal written the canonical way.
// Other spellings reach the same server, so accepting them would give one
// host many budgets and let dex's own origin pass as another.
func (r *Resolver) checkURL(clientID string) (string, error) {
	u, err := url.Parse(clientID)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidDocument, err)
	}
	host, ok := canonicalHost(u.Hostname())
	if !ok || host != strings.ToLower(u.Hostname()) {
		return "", fmt.Errorf("%w: %q is not a canonical host name", ErrHostNotAllowed, u.Hostname())
	}
	if !r.cfg.hostAllowed(host) {
		return "", fmt.Errorf("%w: %s", ErrHostNotAllowed, host)
	}
	if r.cfg.sameOriginAsIssuer(u, host) {
		return "", fmt.Errorf("%w: %s is dex's own origin", ErrHostNotAllowed, u.Host)
	}
	return host, nil
}

// fetch retrieves and validates one document. The caller has run checkURL.
func (r *Resolver) fetch(ctx context.Context, clientID string) (storage.Client, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return storage.Client{}, 0, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := r.client.Do(req)
	if err != nil {
		if errors.Is(err, ErrBlockedAddress) {
			return storage.Client{}, 0, ErrBlockedAddress
		}
		return storage.Client{}, 0, fmt.Errorf("%w: %w: %v", ErrUnreachable, errTransient, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return storage.Client{}, 0, fmt.Errorf("%w: %w: status %d", ErrHTTPStatus, errTransient, resp.StatusCode)
		}
		return storage.Client{}, 0, fmt.Errorf("%w: status %d", ErrHTTPStatus, resp.StatusCode)
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || !isJSONMediaType(mt) {
		return storage.Client{}, 0, fmt.Errorf("%w: content type %q", ErrInvalidContentType, resp.Header.Get("Content-Type"))
	}
	if resp.ContentLength > r.cfg.MaxDocumentBytes {
		return storage.Client{}, 0, fmt.Errorf("%w: %d bytes", ErrOversized, resp.ContentLength)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, r.cfg.MaxDocumentBytes+1))
	if err != nil {
		return storage.Client{}, 0, fmt.Errorf("%w: %w: reading body: %v", ErrUnreachable, errTransient, err)
	}
	if int64(len(body)) > r.cfg.MaxDocumentBytes {
		return storage.Client{}, 0, fmt.Errorf("%w: more than %d bytes", ErrOversized, r.cfg.MaxDocumentBytes)
	}

	var doc Document
	if err := json.Unmarshal(body, &doc); err != nil {
		return storage.Client{}, 0, fmt.Errorf("%w: %v", ErrInvalidDocument, err)
	}
	if err := doc.Validate(clientID); err != nil {
		return storage.Client{}, 0, err
	}
	return doc.Client(), r.cfg.cacheTTL(resp.Header), nil
}

func isJSONMediaType(mt string) bool {
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

// guardedTransport dials only public addresses unless the config allows
// private ones. The check runs on the resolved IP at connect time, so a DNS
// name that points at an internal address is refused too.
func guardedTransport(cfg Config) http.RoundTripper {
	dialer := &net.Dialer{
		Timeout: cfg.FetchTimeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			if cfg.AllowPrivateNetworks {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return ErrBlockedAddress
			}
			ip := net.ParseIP(host)
			if ip == nil || !isPublicIP(ip) {
				return ErrBlockedAddress
			}
			return nil
		},
	}
	return &http.Transport{
		// No proxy: the address check must see the document host, not a proxy.
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   cfg.FetchTimeout,
		ResponseHeaderTimeout: cfg.FetchTimeout,
	}
}

// specialUsePrefixes are the special-purpose ranges of the IANA IPv4 and IPv6
// Special-Purpose Address Registries (RFC 6890 and its updates). The draft
// forbids fetching a document from any of them (§10.7). An IPv4-mapped or
// IPv4-compatible IPv6 address is checked as the IPv4 address it carries, and
// the ranges that embed an IPv4 address (6to4, Teredo, NAT64) are refused
// outright, since the embedded address can be internal.
var specialUsePrefixes = func() []netip.Prefix {
	ranges := []string{
		// IPv4
		"0.0.0.0/8",       // "this network"
		"10.0.0.0/8",      // private
		"100.64.0.0/10",   // shared address space (CGNAT)
		"127.0.0.0/8",     // loopback
		"169.254.0.0/16",  // link local (cloud metadata)
		"172.16.0.0/12",   // private
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // documentation (TEST-NET-1)
		"192.31.196.0/24", // AS112-v4
		"192.52.193.0/24", // AMT
		"192.88.99.0/24",  // 6to4 relay anycast
		"192.168.0.0/16",  // private
		"192.175.48.0/24", // direct delegation AS112
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // documentation (TEST-NET-2)
		"203.0.113.0/24",  // documentation (TEST-NET-3)
		"224.0.0.0/4",     // multicast
		"240.0.0.0/4",     // reserved, and the limited broadcast address
		// IPv6
		"::/128",         // unspecified
		"::1/128",        // loopback
		"::ffff:0:0/96",  // IPv4-mapped (checked as IPv4 first)
		"64:ff9b::/96",   // NAT64 well-known prefix
		"64:ff9b:1::/48", // local-use NAT64
		"100::/64",       // discard only
		"2001::/23",      // IETF protocol assignments, Teredo, benchmarking, ORCHID
		"2001:db8::/32",  // documentation
		"2002::/16",      // 6to4
		"3fff::/20",      // documentation
		"5f00::/16",      // segment routing SIDs
		"fc00::/7",       // unique local
		"fe80::/10",      // link local
		"fec0::/10",      // deprecated site local
		"ff00::/8",       // multicast
	}
	out := make([]netip.Prefix, 0, len(ranges))
	for _, p := range ranges {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// isPublicIP reports whether ip is outside every special-use range.
func isPublicIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	// An IPv4 address written as IPv6 (::ffff:a.b.c.d, or the deprecated
	// ::a.b.c.d) is judged by the IPv4 address it reaches.
	if addr.Is4In6() {
		addr = addr.Unmap()
	} else if addr.Is6() && addr.As16()[0] == 0 && netip.PrefixFrom(addr, 96).Masked().Addr() == netip.IPv6Unspecified() && addr != netip.IPv6Unspecified() && addr != netip.IPv6Loopback() {
		b := addr.As16()
		addr = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	addr = addr.WithZone("")
	return !slices.ContainsFunc(specialUsePrefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
}
