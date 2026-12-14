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
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/singleflight"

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
	DefaultNegativeCacheTTL = 30 * time.Second
	DefaultMaxCacheEntries  = 1024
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
)

// Outcome is the label a resolution is counted under.
type Outcome string

// Outcomes of a resolution.
const (
	OutcomeCacheHit           Outcome = "cache_hit"
	OutcomeFetched            Outcome = "fetched"
	OutcomeNegativeCacheHit   Outcome = "negative_cache_hit"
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
	// NegativeCacheTTL is how long a failed resolution is remembered, so a
	// client retrying a broken sign-in does not refetch on every request.
	NegativeCacheTTL time.Duration
	// MaxCacheEntries bounds the cache. Defaults to DefaultMaxCacheEntries.
	MaxCacheEntries int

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
	if c.NegativeCacheTTL <= 0 {
		c.NegativeCacheTTL = DefaultNegativeCacheTTL
	}
	if c.MaxCacheEntries <= 0 {
		c.MaxCacheEntries = DefaultMaxCacheEntries
	}
	return c
}

// hostAllowed applies AllowedHosts.
func (c Config) hostAllowed(host string) bool {
	if len(c.AllowedHosts) == 0 {
		return true
	}
	host = strings.ToLower(host)
	for _, pattern := range c.AllowedHosts {
		pattern = strings.ToLower(strings.TrimSpace(pattern))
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

type cacheEntry struct {
	client  storage.Client
	err     error
	expires time.Time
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
		cache: make(map[string]cacheEntry),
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
	if entry, ok := r.cached(clientID); ok {
		if entry.err != nil {
			r.results.WithLabelValues(string(OutcomeNegativeCacheHit)).Inc()
			return storage.Client{}, entry.err
		}
		r.results.WithLabelValues(string(OutcomeCacheHit)).Inc()
		return entry.client, nil
	}

	v, err, _ := r.group.Do(clientID, func() (any, error) {
		// Detach from the caller: a cancelled sign-in must not poison the
		// result every concurrent caller waits on.
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.cfg.FetchTimeout)
		defer cancel()

		start := r.now()
		client, ttl, err := r.fetch(fetchCtx, clientID)
		r.latency.Observe(r.now().Sub(start).Seconds())
		r.results.WithLabelValues(string(outcomeOf(err))).Inc()

		if err != nil {
			r.logger.WarnContext(ctx, "client metadata document refused", "client_id", clientID, "outcome", string(outcomeOf(err)), "err", err)
			r.store(clientID, cacheEntry{err: err, expires: r.now().Add(r.cfg.NegativeCacheTTL)})
			return storage.Client{}, err
		}
		r.store(clientID, cacheEntry{client: client, expires: r.now().Add(ttl)})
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
	if !r.now().Before(entry.expires) {
		delete(r.cache, clientID)
		return cacheEntry{}, false
	}
	return entry, true
}

func (r *Resolver) store(clientID string, entry cacheEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.cache[clientID]; !exists && len(r.cache) >= r.cfg.MaxCacheEntries {
		now := r.now()
		for id, e := range r.cache {
			if !now.Before(e.expires) {
				delete(r.cache, id)
			}
		}
		// Still full: drop an arbitrary entry. A miss only costs a refetch.
		for id := range r.cache {
			if len(r.cache) < r.cfg.MaxCacheEntries {
				break
			}
			delete(r.cache, id)
		}
	}
	r.cache[clientID] = entry
}

// fetch retrieves and validates one document.
func (r *Resolver) fetch(ctx context.Context, clientID string) (storage.Client, time.Duration, error) {
	u, err := url.Parse(clientID)
	if err != nil {
		return storage.Client{}, 0, fmt.Errorf("%w: %v", ErrInvalidDocument, err)
	}
	if !r.cfg.hostAllowed(u.Hostname()) {
		return storage.Client{}, 0, fmt.Errorf("%w: %s", ErrHostNotAllowed, u.Hostname())
	}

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
		return storage.Client{}, 0, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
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
		return storage.Client{}, 0, fmt.Errorf("%w: reading body: %v", ErrUnreachable, err)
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

// non-public ranges that IsPrivate and friends do not cover.
var extraBlockedPrefixes = []*net.IPNet{
	mustCIDR("100.64.0.0/10"), // carrier-grade NAT
	mustCIDR("192.0.0.0/24"),  // IETF protocol assignments
	mustCIDR("198.18.0.0/15"), // benchmarking
	mustCIDR("64:ff9b::/96"),  // NAT64, can reach IPv4 internals
}

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

func isPublicIP(ip net.IP) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false
	}
	return !slices.ContainsFunc(extraBlockedPrefixes, func(n *net.IPNet) bool { return n.Contains(ip) })
}
