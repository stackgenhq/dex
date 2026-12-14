package cimd

import (
	"context"
	"encoding/json"
	"errors"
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
		require.Equal(t, 2.0, outcomeCount(r, OutcomeNegativeCacheHit))

		clk.Advance(DefaultNegativeCacheTTL)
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
		"example-app":                                        false,
		"":                                                   false,
	} {
		require.Equal(t, want, IsClientIDURL(id), id)
	}
}

func TestDocumentClient(t *testing.T) {
	d := goodDoc
	d.ClientID = "https://app.example.com/client.json"
	d.LogoURI = "http://insecure.example.com/logo.png"
	c := d.Client()
	require.Empty(t, c.LogoURL, "a non-https logo is dropped")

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
