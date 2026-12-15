package cimd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/v2/storage"
	"github.com/dexidp/dex/v2/storage/memory"
)

// docServer serves one metadata document per path, built from the URL the
// client used, so client_id always matches unless a test overrides it.
type docServer struct {
	*httptest.Server
	hits atomic.Int64

	mu       sync.Mutex
	handlers map[string]http.HandlerFunc
}

func newDocServer(t testing.TB) *docServer {
	t.Helper()
	ds := &docServer{handlers: map[string]http.HandlerFunc{}}
	ds.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ds.hits.Add(1)
		ds.mu.Lock()
		h, ok := ds.handlers[r.URL.Path]
		ds.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	}))
	t.Cleanup(ds.Close)
	return ds
}

func (ds *docServer) handle(path string, h http.HandlerFunc) string {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.handlers[path] = h
	return ds.URL + path
}

// serveDoc serves doc as JSON with the given extra headers. An empty
// doc.ClientID is filled with the document's own URL.
func (ds *docServer) serveDoc(path string, doc Document, headers map[string]string) string {
	id := ds.URL + path
	if doc.ClientID == "" {
		doc.ClientID = id
	}
	body, _ := json.Marshal(doc)
	return ds.handle(path, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		w.Write(body)
	})
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newTestResolver(t testing.TB, ds *docServer, mutate func(*Config)) (*Resolver, *clock, *prometheus.Registry) {
	t.Helper()
	cfg := Config{Enabled: true, Transport: ds.Client().Transport}
	if mutate != nil {
		mutate(&cfg)
	}
	clk := &clock{now: time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)}
	reg := prometheus.NewRegistry()
	r, err := NewResolver(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), reg, clk.Now)
	require.NoError(t, err)
	return r, clk, reg
}

func outcomeCount(r *Resolver, o Outcome) float64 {
	return testutil.ToFloat64(r.results.WithLabelValues(string(o)))
}

var goodDoc = Document{
	ClientName:              "Example MCP client",
	RedirectURIs:            []string{"http://127.0.0.1/callback", "https://app.example.com/oauth/callback"},
	GrantTypes:              []string{"authorization_code", "refresh_token"},
	ResponseTypes:           []string{"code"},
	TokenEndpointAuthMethod: "none",
}

func TestResolveValidDocument(t *testing.T) {
	ds := newDocServer(t)
	id := ds.serveDoc("/client.json", goodDoc, nil)
	r, _, _ := newTestResolver(t, ds, nil)

	client, err := r.Resolve(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, id, client.ID)
	require.True(t, client.Public)
	require.True(t, client.ClientIDMetadataDocument)
	require.Empty(t, client.Secret)
	require.Equal(t, goodDoc.RedirectURIs, client.RedirectURIs)
	require.Equal(t, "Example MCP client", client.Name)
	require.Equal(t, 1.0, outcomeCount(r, OutcomeFetched))
}

func TestResolveRefusals(t *testing.T) {
	big := goodDoc
	big.ClientName = strings.Repeat("x", DefaultMaxDocumentBytes)

	tests := []struct {
		name    string
		setup   func(ds *docServer) string
		wantErr error
		outcome Outcome
	}{
		{
			name:    "unreachable: 404",
			setup:   func(ds *docServer) string { return ds.URL + "/missing.json" },
			wantErr: ErrHTTPStatus,
			outcome: OutcomeHTTPStatus,
		},
		{
			name: "unreachable: connection refused",
			setup: func(ds *docServer) string {
				dead := httptest.NewTLSServer(http.NotFoundHandler())
				url := dead.URL + "/client.json"
				dead.Close()
				return url
			},
			wantErr: ErrUnreachable,
			outcome: OutcomeUnreachable,
		},
		{
			name:    "oversized document",
			setup:   func(ds *docServer) string { return ds.serveDoc("/big.json", big, nil) },
			wantErr: ErrOversized,
			outcome: OutcomeOversized,
		},
		{
			name: "oversized without content-length",
			setup: func(ds *docServer) string {
				return ds.handle("/stream.json", func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.(http.Flusher).Flush() // forces chunked encoding
					w.Write([]byte(`{"client_id":"` + strings.Repeat("a", 2*DefaultMaxDocumentBytes) + `"}`))
				})
			},
			wantErr: ErrOversized,
			outcome: OutcomeOversized,
		},
		{
			name: "client_id mismatch",
			setup: func(ds *docServer) string {
				d := goodDoc
				d.ClientID = "https://attacker.example.com/client.json"
				return ds.serveDoc("/mismatch.json", d, nil)
			},
			wantErr: ErrClientIDMismatch,
			outcome: OutcomeClientIDMismatch,
		},
		{
			name: "not JSON",
			setup: func(ds *docServer) string {
				return ds.handle("/page.html", func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					w.Write([]byte("<html></html>"))
				})
			},
			wantErr: ErrInvalidContentType,
			outcome: OutcomeInvalidContentType,
		},
		{
			name: "redirect is not followed",
			setup: func(ds *docServer) string {
				target := ds.serveDoc("/real.json", goodDoc, nil)
				return ds.handle("/moved.json", func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, target, http.StatusFound)
				})
			},
			wantErr: ErrHTTPStatus,
			outcome: OutcomeHTTPStatus,
		},
		{
			name: "carries a client secret",
			setup: func(ds *docServer) string {
				d := goodDoc
				d.ClientSecret = "not-allowed"
				return ds.serveDoc("/secret.json", d, nil)
			},
			wantErr: ErrInvalidDocument,
			outcome: OutcomeInvalidDocument,
		},
		{
			name: "confidential auth method",
			setup: func(ds *docServer) string {
				d := goodDoc
				d.TokenEndpointAuthMethod = "client_secret_basic"
				return ds.serveDoc("/confidential.json", d, nil)
			},
			wantErr: ErrInvalidDocument,
			outcome: OutcomeInvalidDocument,
		},
		{
			name: "no redirect_uris",
			setup: func(ds *docServer) string {
				d := goodDoc
				d.RedirectURIs = nil
				return ds.serveDoc("/noredirect.json", d, nil)
			},
			wantErr: ErrInvalidDocument,
			outcome: OutcomeInvalidDocument,
		},
		{
			name: "client_credentials grant",
			setup: func(ds *docServer) string {
				d := goodDoc
				d.GrantTypes = []string{"client_credentials"}
				return ds.serveDoc("/cc.json", d, nil)
			},
			wantErr: ErrInvalidDocument,
			outcome: OutcomeInvalidDocument,
		},
		{
			name: "malformed JSON",
			setup: func(ds *docServer) string {
				return ds.handle("/broken.json", func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.Write([]byte(`{"client_id":`))
				})
			},
			wantErr: ErrInvalidDocument,
			outcome: OutcomeInvalidDocument,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ds := newDocServer(t)
			id := tc.setup(ds)
			r, _, _ := newTestResolver(t, ds, nil)

			_, err := r.Resolve(t.Context(), id)
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, 1.0, outcomeCount(r, tc.outcome))
		})
	}
}

func TestResolveSlowDocumentTimesOut(t *testing.T) {
	ds := newDocServer(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	id := ds.handle("/slow.json", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	r, _, _ := newTestResolver(t, ds, func(c *Config) { c.FetchTimeout = 100 * time.Millisecond })

	start := time.Now()
	_, err := r.Resolve(t.Context(), id)
	require.ErrorIs(t, err, ErrUnreachable)
	require.Less(t, time.Since(start), 2*time.Second, "the fetch timeout bounds the sign-in")
}

func TestResolveHostNotAllowed(t *testing.T) {
	ds := newDocServer(t)
	id := ds.serveDoc("/client.json", goodDoc, nil)
	r, _, _ := newTestResolver(t, ds, func(c *Config) { c.AllowedHosts = []string{"*.example.com", "claude.ai"} })

	_, err := r.Resolve(t.Context(), id)
	require.ErrorIs(t, err, ErrHostNotAllowed)
	require.Zero(t, ds.hits.Load(), "a disallowed host must not be fetched")
}

func TestResolveBlocksPrivateAddresses(t *testing.T) {
	ds := newDocServer(t)
	id := ds.serveDoc("/client.json", goodDoc, nil)
	// No Transport override: the guarded transport refuses the loopback
	// address the test server listens on before any request is sent.
	r, err := NewResolver(Config{Enabled: true}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil)
	require.NoError(t, err)

	for _, u := range []string{id, strings.Replace(id, "127.0.0.1", "localhost", 1)} {
		_, err := r.Resolve(t.Context(), u)
		require.ErrorIs(t, err, ErrBlockedAddress, u)
	}
	require.Zero(t, ds.hits.Load())
}

func TestIsPublicIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"8.8.8.8":         true,
		"2606:4700::1111": true,
		"127.0.0.1":       false,
		"10.1.2.3":        false,
		"172.16.0.1":      false,
		"192.168.1.1":     false,
		"169.254.169.254": false, // cloud metadata
		"100.64.0.1":      false,
		"0.0.0.0":         false,
		"::1":             false,
		"fd00::1":         false,
		"fe80::1":         false,
		"64:ff9b::a00:1":  false,
		// Ranges net.IP's own helpers call global unicast.
		"0.1.2.3":                false, // "this network": reaches the host on Linux
		"192.0.2.10":             false, // documentation
		"198.51.100.1":           false,
		"203.0.113.7":            false,
		"240.0.0.1":              false, // reserved
		"255.255.255.255":        false,
		"224.0.0.1":              false, // multicast
		"192.88.99.1":            false, // 6to4 relay
		"::ffff:10.0.0.1":        false, // IPv4-mapped private
		"::ffff:8.8.8.8":         true,  // IPv4-mapped public
		"::10.0.0.1":             false, // IPv4-compatible private
		"::ffff:169.254.169.254": false,
		"2002:a00:1::1":          false, // 6to4 embedding 10.0.0.1
		"2001:0:a00:1::1":        false, // Teredo
		"2001:db8::1":            false, // documentation
		"ff02::1":                false, // multicast
		"fec0::1":                false, // site local
	} {
		require.Equal(t, want, isPublicIP(mustParseIP(t, ip)), ip)
	}
}

func TestResolveCaching(t *testing.T) {
	t.Run("hit within the TTL, refetch after it", func(t *testing.T) {
		ds := newDocServer(t)
		id := ds.serveDoc("/client.json", goodDoc, map[string]string{"Cache-Control": "max-age=600"})
		r, clk, _ := newTestResolver(t, ds, nil)

		for range 3 {
			_, err := r.Resolve(t.Context(), id)
			require.NoError(t, err)
		}
		require.EqualValues(t, 1, ds.hits.Load())
		require.Equal(t, 2.0, outcomeCount(r, OutcomeCacheHit))

		clk.Advance(601 * time.Second)
		_, err := r.Resolve(t.Context(), id)
		require.NoError(t, err)
		require.EqualValues(t, 2, ds.hits.Load())
	})

	t.Run("failures are remembered briefly", func(t *testing.T) {
		ds := newDocServer(t)
		id := ds.URL + "/missing.json"
		r, clk, _ := newTestResolver(t, ds, nil)

		for range 3 {
			_, err := r.Resolve(t.Context(), id)
			require.ErrorIs(t, err, ErrHTTPStatus)
		}
		require.EqualValues(t, 1, ds.hits.Load())
		require.Equal(t, 2.0, outcomeCount(r, OutcomeRateLimited))

		clk.Advance(DefaultFailureRetryInterval)
		ds.serveDoc("/missing.json", goodDoc, nil)
		_, err := r.Resolve(t.Context(), id)
		require.NoError(t, err)
	})

	t.Run("concurrent misses share one fetch", func(t *testing.T) {
		ds := newDocServer(t)
		release := make(chan struct{})
		body, _ := json.Marshal(Document{ClientID: ds.URL + "/slow.json", RedirectURIs: []string{"http://127.0.0.1/cb"}})
		id := ds.handle("/slow.json", func(w http.ResponseWriter, _ *http.Request) {
			<-release
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		})
		r, _, _ := newTestResolver(t, ds, nil)

		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() {
				_, err := r.Resolve(context.Background(), id)
				require.NoError(t, err)
			})
		}
		time.Sleep(50 * time.Millisecond)
		close(release)
		wg.Wait()
		require.EqualValues(t, 1, ds.hits.Load())
	})

	t.Run("cache is bounded", func(t *testing.T) {
		ds := newDocServer(t)
		r, _, _ := newTestResolver(t, ds, func(c *Config) { c.MaxCacheEntries = 2 })
		for _, p := range []string{"/a.json", "/b.json", "/c.json"} {
			_, err := r.Resolve(t.Context(), ds.serveDoc(p, goodDoc, nil))
			require.NoError(t, err)
		}
		require.Len(t, r.cache, 2)
	})
}

func TestCacheTTL(t *testing.T) {
	cfg := Config{}.withDefaults()
	for header, want := range map[string]time.Duration{
		"":                      DefaultCacheTTL,
		"max-age=600":           10 * time.Minute,
		"public, max-age=5":     DefaultMinCacheTTL,
		"max-age=9999999":       DefaultMaxCacheTTL,
		"no-store":              DefaultMinCacheTTL,
		"max-age=600, no-cache": DefaultMinCacheTTL,
		"max-age=not-a-number":  DefaultCacheTTL,
	} {
		h := http.Header{}
		h.Set("Cache-Control", header)
		require.Equal(t, want, cfg.cacheTTL(h), header)
	}
}

func TestStorageDecorator(t *testing.T) {
	ds := newDocServer(t)
	id := ds.serveDoc("/client.json", goodDoc, nil)
	r, _, _ := newTestResolver(t, ds, nil)

	backing := memory.New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	s := WithClientIDMetadataDocuments(backing, r)
	ctx := t.Context()

	t.Run("resolves an unregistered URL client_id", func(t *testing.T) {
		c, err := s.GetClient(ctx, id)
		require.NoError(t, err)
		require.True(t, c.ClientIDMetadataDocument)
	})

	t.Run("a stored client with the same id wins", func(t *testing.T) {
		pinned := ds.URL + "/pinned.json"
		require.NoError(t, backing.CreateClient(ctx, storage.Client{ID: pinned, Secret: "s", Name: "pinned"}))
		c, err := s.GetClient(ctx, pinned)
		require.NoError(t, err)
		require.Equal(t, "pinned", c.Name)
		require.False(t, c.ClientIDMetadataDocument)
	})

	t.Run("plain ids never go to the network", func(t *testing.T) {
		before := ds.hits.Load()
		_, err := s.GetClient(ctx, "example-app")
		require.True(t, errors.Is(err, storage.ErrNotFound))
		require.Equal(t, before, ds.hits.Load())
	})

	t.Run("an unusable document reads as not found", func(t *testing.T) {
		_, err := s.GetClient(ctx, ds.URL+"/missing.json")
		require.ErrorIs(t, err, storage.ErrNotFound)
	})
}

func TestIsClientIDURL(t *testing.T) {
	for id, want := range map[string]bool{
		"https://app.example.com/oauth/client-metadata.json": true,
		"https://app.example.com:8443/client":                true,
		"https://app.example.com/client?v=1":                 true,
		"http://app.example.com/client.json":                 false,
		"https://app.example.com":                            false,
		"https://app.example.com/":                           false,
		"https://app.example.com/client#frag":                false,
		"https://user:pass@app.example.com/client":           false,
		"https://app.example.com/a/../client":                false,
		"https://app.example.com/./client":                   false,
		"https://app.example.com/a/%2e%2e/client":            false,
		"https://app.example.com/%2E/client":                 false,
		"https://app.example.com/a/.%2e/client":              false,
		"example-app":                                        false,
		"":                                                   false,
	} {
		require.Equal(t, want, IsClientIDURL(id), id)
	}
}

func TestDocumentClient(t *testing.T) {
	d := goodDoc
	d.ClientID = "https://app.example.com/client.json"
	d.LogoURI = "https://cdn.example.com/logo.png"
	c := d.Client()
	require.Empty(t, c.LogoURL, "dex does not prefetch logos, so it shows none (§10.9)")

	d.ClientName = ""
	require.Equal(t, d.ClientID, d.Client().Name, "the URL names a client that gives no name")
}

func BenchmarkResolve(b *testing.B) {
	b.Run("fetch", func(b *testing.B) {
		ds := newDocServer(b)
		id := ds.serveDoc("/client.json", goodDoc, nil)
		r, clk, _ := newTestResolver(b, ds, nil)
		ctx := context.Background()
		b.ReportAllocs()
		for b.Loop() {
			// Step past the TTL so every iteration is a miss.
			clk.Advance(DefaultMaxCacheTTL + time.Second)
			if _, err := r.Resolve(ctx, id); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("cache_hit", func(b *testing.B) {
		ds := newDocServer(b)
		id := ds.serveDoc("/client.json", goodDoc, nil)
		r, _, _ := newTestResolver(b, ds, nil)
		ctx := context.Background()
		if _, err := r.Resolve(ctx, id); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		for b.Loop() {
			if _, err := r.Resolve(ctx, id); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func mustParseIP(t *testing.T, s string) net.IP {
	t.Helper()
	ip := net.ParseIP(s)
	require.NotNil(t, ip, s)
	return ip
}

func TestDocumentValidate(t *testing.T) {
	const id = "https://app.example.com/client.json"
	base := goodDoc
	base.ClientID = id

	tests := []struct {
		name   string
		mutate func(*Document)
		ok     bool
	}{
		{"valid", func(*Document) {}, true},
		{"none in the plural list", func(d *Document) { d.TokenEndpointAuthMethods = []string{"private_key_jwt", "none"} }, true},
		{"only methods dex lacks (§5: invalid_client)", func(d *Document) { d.TokenEndpointAuthMethods = []string{"private_key_jwt"} }, false},
		{"shared secret in the plural list (§4.1)", func(d *Document) { d.TokenEndpointAuthMethods = []string{"none", "client_secret_basic"} }, false},
		{"shared secret singular (§4.1)", func(d *Document) { d.TokenEndpointAuthMethod = "client_secret_post" }, false},
		{"singular not in plural (§5)", func(d *Document) {
			d.TokenEndpointAuthMethod = "none"
			d.TokenEndpointAuthMethods = []string{"private_key_jwt"}
		}, false},
		{"jwks and jwks_uri together (§4.1)", func(d *Document) {
			d.JWKS = &jwkSet{Keys: []map[string]any{{"kty": "EC"}}}
			d.JWKSURI = "https://app.example.com/jwks.json"
		}, false},
		{"private key in jwks (§4.1)", func(d *Document) {
			d.JWKS = &jwkSet{Keys: []map[string]any{{"kty": "EC", "crv": "P-256", "x": "a", "y": "b", "d": "secret"}}}
		}, false},
		{"public key in jwks", func(d *Document) {
			d.JWKS = &jwkSet{Keys: []map[string]any{{"kty": "EC", "crv": "P-256", "x": "a", "y": "b"}}}
		}, true},
		{"extra grant types are ignored (§6 intersection)", func(d *Document) {
			d.GrantTypes = []string{"authorization_code", "refresh_token", "client_credentials", "urn:ietf:params:oauth:grant-type:device_code"}
		}, true},
		{"no grant dex serves (§6 empty intersection)", func(d *Document) { d.GrantTypes = []string{"client_credentials"} }, false},
		{"extra response types are ignored", func(d *Document) { d.ResponseTypes = []string{"code", "token"} }, true},
		{"no response type dex serves", func(d *Document) { d.ResponseTypes = []string{"token"} }, false},
		{"https redirect", func(d *Document) { d.RedirectURIs = []string{"https://app.example.com/cb"} }, true},
		{"http loopback redirects (RFC 8252 §7.3)", func(d *Document) {
			d.RedirectURIs = []string{"http://127.0.0.1:8080/cb", "http://[::1]/cb", "http://localhost/cb"}
		}, true},
		{"private-use scheme redirect (RFC 8252 §7.1)", func(d *Document) { d.RedirectURIs = []string{"com.example.app:/oauth2redirect"} }, true},
		{"http to a remote host", func(d *Document) { d.RedirectURIs = []string{"http://app.example.com/cb"} }, false},
		{"javascript: redirect", func(d *Document) { d.RedirectURIs = []string{"javascript:alert(1)"} }, false},
		{"data: redirect", func(d *Document) { d.RedirectURIs = []string{"data:text/html,hi"} }, false},
		{"file: redirect", func(d *Document) { d.RedirectURIs = []string{"file:///etc/passwd"} }, false},
		{"custom scheme without a dot", func(d *Document) { d.RedirectURIs = []string{"myapp://cb"} }, false},
		{"private-use scheme without a path", func(d *Document) { d.RedirectURIs = []string{"com.example.app:cb"} }, false},
		{"https without a host", func(d *Document) { d.RedirectURIs = []string{"https:///cb"} }, false},
		{"redirect with user info", func(d *Document) { d.RedirectURIs = []string{"https://user@app.example.com/cb"} }, false},
		{"redirect with a fragment", func(d *Document) { d.RedirectURIs = []string{"https://app.example.com/cb#x"} }, false},
		{"private-use scheme of a sibling app (same site)", func(d *Document) { d.RedirectURIs = []string{"com.example.mobile:/cb"} }, true},
		{"private-use scheme of another domain (§7.1)", func(d *Document) { d.RedirectURIs = []string{"com.other.app:/cb"} }, false},
		{"private-use scheme with no path", func(d *Document) { d.RedirectURIs = []string{"com.example.app:"} }, false},
		{"private-use scheme with only a query", func(d *Document) { d.RedirectURIs = []string{"com.example.app:?x=1"} }, false},
		{"private-use scheme with a host", func(d *Document) { d.RedirectURIs = []string{"com.example.app://evil.com/cb"} }, false},
		{"private-use scheme on a public suffix only", func(d *Document) { d.RedirectURIs = []string{"com.app:/cb"} }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := base
			tc.mutate(&d)
			err := d.Validate(id)
			if tc.ok {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInvalidDocument)
		})
	}
}

func TestResolveRefusesOwnOrigin(t *testing.T) {
	ds := newDocServer(t)
	id := ds.serveDoc("/client.json", goodDoc, nil)
	r, _, _ := newTestResolver(t, ds, func(c *Config) { c.IssuerURL = ds.URL + "/dex" })
	_, err := r.Resolve(t.Context(), id)
	require.ErrorIs(t, err, ErrHostNotAllowed)
	require.Zero(t, ds.hits.Load(), "dex never fetches from its own origin")
}

func TestResolveServesCachedCopyOnTransientFailure(t *testing.T) {
	ds := newDocServer(t)
	id := ds.serveDoc("/client.json", goodDoc, map[string]string{"Cache-Control": "max-age=60"})
	r, clk, _ := newTestResolver(t, ds, nil)
	_, err := r.Resolve(t.Context(), id)
	require.NoError(t, err)

	// The host now fails with a 503: a transient failure keeps the client (§6.1).
	ds.handle("/client.json", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	clk.Advance(2 * time.Minute)
	c, err := r.Resolve(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, id, c.ID)
	require.Equal(t, 1.0, outcomeCount(r, OutcomeStaleServed))

	// A terminal failure drops it: the document is gone.
	ds.handle("/client.json", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	clk.Advance(DefaultFailureRetryInterval)
	_, err = r.Resolve(t.Context(), id)
	require.ErrorIs(t, err, ErrHTTPStatus)

	// And the copy fetched earlier is not served again.
	ds.handle("/client.json", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	clk.Advance(DefaultFailureRetryInterval)
	_, err = r.Resolve(t.Context(), id)
	require.ErrorIs(t, err, ErrHTTPStatus)
}

func TestResolveStaleCopyHasALimit(t *testing.T) {
	ds := newDocServer(t)
	id := ds.serveDoc("/client.json", goodDoc, map[string]string{"Cache-Control": "max-age=60"})
	r, clk, _ := newTestResolver(t, ds, nil)
	_, err := r.Resolve(t.Context(), id)
	require.NoError(t, err)

	ds.handle("/client.json", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	clk.Advance(time.Minute + DefaultMaxCacheTTL + time.Second)
	_, err = r.Resolve(t.Context(), id)
	require.ErrorIs(t, err, ErrHTTPStatus, "past max-age plus maxCacheTTL the copy is not served")
}

func TestResolveRefusedHostsAreNotCached(t *testing.T) {
	ds := newDocServer(t)
	r, _, _ := newTestResolver(t, ds, func(c *Config) {
		c.AllowedHosts = []string{"claude.ai"}
		c.MaxCacheEntries = 4
	})
	for i := range 50 {
		_, err := r.Resolve(t.Context(), fmt.Sprintf("%s/random-%d.json", ds.URL, i))
		require.ErrorIs(t, err, ErrHostNotAllowed)
	}
	require.Empty(t, r.cache, "a URL refused by configuration takes no cache entry")
	require.Zero(t, ds.hits.Load())
	require.Equal(t, 50.0, outcomeCount(r, OutcomeHostNotAllowed))
}

func TestResolveFailuresDoNotEvictDocuments(t *testing.T) {
	ds := newDocServer(t)
	r, _, _ := newTestResolver(t, ds, func(c *Config) {
		c.MaxCacheEntries = 2
		c.MaxFetchesPerHostPerMinute = 6000
		c.MaxFetchesPerSecond = 1000
	})
	a := ds.serveDoc("/a.json", goodDoc, nil)
	b := ds.serveDoc("/b.json", goodDoc, nil)
	for _, id := range []string{a, b} {
		_, err := r.Resolve(t.Context(), id)
		require.NoError(t, err)
	}
	for i := range 20 {
		_, err := r.Resolve(t.Context(), fmt.Sprintf("%s/missing-%d.json", ds.URL, i))
		require.ErrorIs(t, err, ErrHTTPStatus)
	}
	require.Len(t, r.cache, 2)
	require.Contains(t, r.cache, a)
	require.Contains(t, r.cache, b)

	hits := ds.hits.Load()
	for _, id := range []string{a, b} {
		_, err := r.Resolve(t.Context(), id)
		require.NoError(t, err)
	}
	require.Equal(t, hits, ds.hits.Load(), "real clients are still served from the cache")
}

func TestResolveEvictsFailuresBeforeDocuments(t *testing.T) {
	ds := newDocServer(t)
	r, _, _ := newTestResolver(t, ds, func(c *Config) { c.MaxCacheEntries = 2 })
	a := ds.serveDoc("/a.json", goodDoc, nil)
	_, err := r.Resolve(t.Context(), a)
	require.NoError(t, err)
	missing := ds.URL + "/missing.json"
	_, err = r.Resolve(t.Context(), missing)
	require.ErrorIs(t, err, ErrHTTPStatus)

	b := ds.serveDoc("/b.json", goodDoc, nil)
	_, err = r.Resolve(t.Context(), b)
	require.NoError(t, err)
	require.Contains(t, r.cache, a)
	require.Contains(t, r.cache, b)
	require.NotContains(t, r.cache, missing)
}

func TestResolvePerHostFetchLimit(t *testing.T) {
	ds := newDocServer(t)
	// 6 a minute: a budget of 1, refilled every 10 seconds.
	r, clk, _ := newTestResolver(t, ds, func(c *Config) { c.MaxFetchesPerHostPerMinute = 6 })

	_, err := r.Resolve(t.Context(), ds.URL+"/random-1.json")
	require.ErrorIs(t, err, ErrHTTPStatus)
	// A different path on the same host does not get around the limit.
	_, err = r.Resolve(t.Context(), ds.URL+"/random-2.json")
	require.ErrorIs(t, err, ErrFetchLimited)
	require.EqualValues(t, 1, ds.hits.Load())
	require.Equal(t, 1.0, outcomeCount(r, OutcomeFetchLimited))
	require.NotContains(t, r.cache, ds.URL+"/random-2.json", "a refused fetch is not remembered")

	clk.Advance(10 * time.Second)
	_, err = r.Resolve(t.Context(), ds.serveDoc("/random-2.json", goodDoc, nil))
	require.NoError(t, err)
}

func TestResolveGlobalFetchLimit(t *testing.T) {
	ds := newDocServer(t)
	// 1 a second: a budget of 2.
	r, _, _ := newTestResolver(t, ds, func(c *Config) {
		c.MaxFetchesPerSecond = 1
		c.MaxFetchesPerHostPerMinute = 6000
	})
	for i := range 2 {
		_, err := r.Resolve(t.Context(), fmt.Sprintf("%s/random-%d.json", ds.URL, i))
		require.ErrorIs(t, err, ErrHTTPStatus)
	}
	_, err := r.Resolve(t.Context(), ds.URL+"/random-3.json")
	require.ErrorIs(t, err, ErrFetchLimited)
	require.EqualValues(t, 2, ds.hits.Load())
}

func TestResolveServesCachedCopyWhenFetchLimited(t *testing.T) {
	ds := newDocServer(t)
	r, clk, _ := newTestResolver(t, ds, func(c *Config) { c.MaxFetchesPerHostPerMinute = 6 })
	id := ds.serveDoc("/client.json", goodDoc, map[string]string{"Cache-Control": "max-age=60"})
	_, err := r.Resolve(t.Context(), id)
	require.NoError(t, err)

	// Past max-age, with the host's budget used up by someone else.
	clk.Advance(2 * time.Minute)
	_, err = r.Resolve(t.Context(), ds.URL+"/random.json")
	require.ErrorIs(t, err, ErrHTTPStatus)
	c, err := r.Resolve(t.Context(), id)
	require.NoError(t, err, "a document fetched earlier is still served")
	require.Equal(t, id, c.ID)
	require.Equal(t, 1.0, outcomeCount(r, OutcomeStaleServed))
}

func TestResolveRefusesNonCanonicalHosts(t *testing.T) {
	ds := newDocServer(t)
	r, _, _ := newTestResolver(t, ds, func(c *Config) { c.IssuerURL = "https://dex.example.com/dex" })
	for _, id := range []string{
		"https://victim.com./client.json",           // trailing dot
		"https://\uff56ictim.com/client.json",       // fullwidth letter, mapped by IDNA
		"https://b\u00fccher.example/client.json",   // Unicode: must be punycode
		"https://[2001:4860:0:0::8888]/client.json", // non-canonical IPv6
		"https://[::ffff:8.8.8.8]/client.json",      // IPv4-mapped IPv6
		"https://dex.example.com:443/x/client.json", // dex's own origin, explicit port
		"https://DEX.example.com/x/client.json",     // dex's own origin, other case
		"https://dex.example.com./x/client.json",    // dex's own origin, trailing dot
	} {
		_, err := r.Resolve(t.Context(), id)
		require.ErrorIs(t, err, ErrHostNotAllowed, id)
	}
	require.Empty(t, r.cache)
	require.Zero(t, ds.hits.Load())
}

func TestCanonicalHost(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM":         "example.com",
		"example.com.":        "example.com",
		"\uff45xample.com":    "example.com",
		"b\u00fccher.example": "xn--bcher-kva.example",
		"2001:4860:0:0::8888": "2001:4860::8888",
		"::ffff:8.8.8.8":      "8.8.8.8",
	} {
		got, ok := canonicalHost(in)
		require.True(t, ok, in)
		require.Equal(t, want, got, in)
	}
}

func TestAllowFetchBudgets(t *testing.T) {
	t.Run("many hosts do not reset a host's budget", func(t *testing.T) {
		ds := newDocServer(t)
		r, _, _ := newTestResolver(t, ds, func(c *Config) {
			c.MaxCacheEntries = 4
			c.MaxFetchesPerSecond = 1000
			c.MaxFetchesPerHostPerMinute = 6 // a budget of 1
		})
		require.True(t, r.allowFetch("victim.example", false))
		require.False(t, r.allowFetch("victim.example", false))
		for i := range 50 {
			r.allowFetch(fmt.Sprintf("junk-%d.example", i), false)
		}
		require.False(t, r.allowFetch("victim.example", false), "the victim's spent budget is not forgotten")
		require.LessOrEqual(t, len(r.hostLimits), 4)
	})

	t.Run("a global refusal costs the host nothing", func(t *testing.T) {
		ds := newDocServer(t)
		r, clk, _ := newTestResolver(t, ds, func(c *Config) {
			c.MaxFetchesPerSecond = 1 // a budget of 2
			c.MaxFetchesPerHostPerMinute = 6
		})
		require.True(t, r.allowFetch("a.example", false))
		require.True(t, r.allowFetch("b.example", false))
		require.False(t, r.allowFetch("victim.example", false), "global budget spent")
		clk.Advance(time.Second)
		require.True(t, r.allowFetch("victim.example", false), "the victim's own budget was not taken by the refusal")
	})

	t.Run("refetching a known document skips the global budget", func(t *testing.T) {
		ds := newDocServer(t)
		r, _, _ := newTestResolver(t, ds, func(c *Config) { c.MaxFetchesPerSecond = 1 })
		require.True(t, r.allowFetch("a.example", false))
		require.True(t, r.allowFetch("b.example", false))
		require.False(t, r.allowFetch("c.example", false))
		require.True(t, r.allowFetch("known.example", true))
	})
}

func TestResolveEvictsLeastRecentlyUsedDocument(t *testing.T) {
	ds := newDocServer(t)
	r, clk, _ := newTestResolver(t, ds, func(c *Config) { c.MaxCacheEntries = 2 })
	a := ds.serveDoc("/a.json", goodDoc, nil)
	b := ds.serveDoc("/b.json", goodDoc, nil)
	for _, id := range []string{a, b} {
		_, err := r.Resolve(t.Context(), id)
		require.NoError(t, err)
		clk.Advance(time.Second)
	}
	_, err := r.Resolve(t.Context(), a) // a is now the most recently used
	require.NoError(t, err)
	clk.Advance(time.Second)

	c := ds.serveDoc("/c.json", goodDoc, nil)
	_, err = r.Resolve(t.Context(), c)
	require.NoError(t, err)
	require.Contains(t, r.cache, a, "a client in use stays cached")
	require.Contains(t, r.cache, c)
	require.NotContains(t, r.cache, b)
}
