package grants

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/sync/singleflight"
)

// errIssuerUnavailable marks a failure to obtain a trusted issuer's keys: the
// IdP could not be reached, answered with an error, or published something
// unusable. The token endpoint answers it with temporarily_unavailable, not
// invalid_grant: the assertion itself may be fine.
var errIssuerUnavailable = errors.New("ID-JAG issuer keys unavailable")

// errNoMatchingKey means the issuer's current keys contain none that verifies
// the assertion.
var errNoMatchingKey = errors.New("no key of the issuer verifies the assertion")

const (
	// idJAGMaxResponseBytes caps a discovery or JWKS response.
	idJAGMaxResponseBytes = 1 << 20
	// idJAGKeyRefreshInterval is the least time between two key fetches for
	// one issuer. An assertion naming an unknown kid triggers a refresh, so
	// without it any client could make dex fetch the IdP's keys on every
	// request.
	idJAGKeyRefreshInterval = 30 * time.Second
	// idJAGMinBackoff and idJAGMaxBackoff bound the wait after a failed fetch,
	// doubling on each failure, so a down or misconfigured IdP is not retried
	// on every request.
	idJAGMinBackoff = 5 * time.Second
	idJAGMaxBackoff = 5 * time.Minute
	// idJAGMaxRedirects caps the redirects followed for one fetch.
	idJAGMaxRedirects = 3
)

// issuerKeys fetches and caches a trusted issuer's signing keys. Every fetch
// is bounded by the HTTP client's timeout, runs at most once at a time, and
// happens at most once per refresh interval (or backoff after a failure). No
// lock is held across the network, and a caller stops waiting when its own
// context ends.
type issuerKeys struct {
	issuer  string
	jwksURI string // configured; empty means discover it on each fetch
	// pinned keys come from the config and are never fetched or replaced.
	pinned bool
	client *http.Client
	now    func() time.Time

	group singleflight.Group

	mu          sync.Mutex
	keys        []jose.JSONWebKey
	nextAttempt time.Time
	backoff     time.Duration
	lastErr     error
}

func newIssuerKeys(issuer, jwksURI string, pinned []jose.JSONWebKey, timeout time.Duration) *issuerKeys {
	return &issuerKeys{
		issuer:  issuer,
		jwksURI: jwksURI,
		keys:    pinned,
		pinned:  pinned != nil,
		now:     time.Now,
		client: &http.Client{
			Timeout: timeout,
			// Keys must come over https (or http to loopback, for local
			// development): a redirect may not downgrade the scheme.
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= idJAGMaxRedirects {
					return fmt.Errorf("stopped after %d redirects", idJAGMaxRedirects)
				}
				if !secureFetchURL(req.URL) {
					return fmt.Errorf("refusing redirect to %s: not https", req.URL.Redacted())
				}
				return nil
			},
		},
	}
}

// verify checks the assertion's signature against the issuer's keys,
// refreshing them when none matches. It returns errIssuerUnavailable when the
// keys cannot be obtained and errNoMatchingKey (or the verification error)
// when they can but do not verify the assertion.
func (k *issuerKeys) verify(ctx context.Context, jws *jose.JSONWebSignature) ([]byte, error) {
	payload, kidMatched, err := verifyWithKeys(k.snapshot(), jws)
	if err == nil {
		return payload, nil
	}
	if kidMatched {
		// The key the assertion names is known and does not verify it: a
		// refetch would not change that.
		return nil, err
	}
	if err := k.refresh(ctx); err != nil {
		return nil, err
	}
	payload, _, err = verifyWithKeys(k.snapshot(), jws)
	return payload, err
}

func (k *issuerKeys) snapshot() []jose.JSONWebKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.keys
}

// verifyWithKeys tries the keys the assertion's kid names, or every key when it
// names none. kidMatched reports whether the named kid was among keys.
func verifyWithKeys(keys []jose.JSONWebKey, jws *jose.JSONWebSignature) (payload []byte, kidMatched bool, err error) {
	header := jws.Signatures[0].Header
	err = errNoMatchingKey
	for _, key := range keys {
		if header.KeyID != "" && key.KeyID != header.KeyID {
			continue
		}
		if key.Algorithm != "" && key.Algorithm != header.Algorithm {
			continue
		}
		kidMatched = kidMatched || header.KeyID != ""
		p, verr := jws.Verify(key.Key)
		if verr == nil {
			return p, kidMatched, nil
		}
		err = verr
	}
	return nil, kidMatched, err
}

// refresh fetches the keys unless the last fetch was too recent. Within the
// interval it reports the last fetch's error, if any.
func (k *issuerKeys) refresh(ctx context.Context) error {
	if k.pinned {
		// Nothing to fetch: an assertion no pinned key verifies is refused.
		return nil
	}
	k.mu.Lock()
	if k.now().Before(k.nextAttempt) {
		err := k.lastErr
		k.mu.Unlock()
		return err
	}
	k.mu.Unlock()

	ch := k.group.DoChan("", func() (any, error) {
		k.mu.Lock()
		if k.now().Before(k.nextAttempt) {
			// Another fetch finished while this one was being scheduled.
			err := k.lastErr
			k.mu.Unlock()
			return nil, err
		}
		k.mu.Unlock()

		keys, err := k.fetch()

		k.mu.Lock()
		defer k.mu.Unlock()
		if err != nil {
			k.backoff = min(max(2*k.backoff, idJAGMinBackoff), idJAGMaxBackoff)
			k.nextAttempt = k.now().Add(k.backoff)
			k.lastErr = fmt.Errorf("%w: %s: %w", errIssuerUnavailable, k.issuer, err)
			// Keys fetched earlier stay usable.
			return nil, k.lastErr
		}
		k.keys = keys
		k.backoff = 0
		k.lastErr = nil
		k.nextAttempt = k.now().Add(idJAGKeyRefreshInterval)
		return nil, nil
	})
	select {
	case res := <-ch:
		return res.Err
	case <-ctx.Done():
		return fmt.Errorf("%w: %s: %w", errIssuerUnavailable, k.issuer, ctx.Err())
	}
}

// fetch discovers jwks_uri when it is not configured, then reads the keys.
// Discovery runs on every fetch, so a jwks_uri the IdP moves is followed.
func (k *issuerKeys) fetch() ([]jose.JSONWebKey, error) {
	jwksURI := k.jwksURI
	if jwksURI == "" {
		var meta struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err := k.getJSON(strings.TrimSuffix(k.issuer, "/")+"/.well-known/openid-configuration", &meta); err != nil {
			return nil, fmt.Errorf("discovery: %w", err)
		}
		// OpenID Connect Discovery §4.3: the document must name the issuer
		// it was fetched for. A mismatch is a configuration error (often a
		// trailing slash), never fixed by retrying sooner.
		if meta.Issuer != k.issuer {
			return nil, fmt.Errorf("discovery: the document names issuer %q, not the configured %q", meta.Issuer, k.issuer)
		}
		u, err := url.Parse(meta.JWKSURI)
		if err != nil || meta.JWKSURI == "" || !secureFetchURL(u) {
			return nil, fmt.Errorf("discovery: jwks_uri %q is not an https URL", meta.JWKSURI)
		}
		jwksURI = meta.JWKSURI
	}

	var set jose.JSONWebKeySet
	if err := k.getJSON(jwksURI, &set); err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	var keys []jose.JSONWebKey
	for _, key := range set.Keys {
		if key.Use != "" && key.Use != "sig" {
			continue
		}
		pub := key.Public()
		if !pub.Valid() {
			continue
		}
		keys = append(keys, pub)
	}
	if len(keys) == 0 {
		return nil, errors.New("keys: the key set has no usable signing key")
	}
	return keys, nil
}

// getJSON fetches u and decodes the JSON body, capped at idJAGMaxResponseBytes.
func (k *issuerKeys) getJSON(u string, v any) error {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := k.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: status %d", u, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, idJAGMaxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("%s: %w", u, err)
	}
	if len(body) > idJAGMaxResponseBytes {
		return fmt.Errorf("%s: response larger than %d bytes", u, idJAGMaxResponseBytes)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("%s: %w", u, err)
	}
	return nil
}

// secureFetchURL reports whether keys may be fetched from u: https, or http
// to a loopback host for local development.
func secureFetchURL(u *url.URL) bool {
	if u == nil || u.Host == "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && isLoopbackHost(u.Hostname())
}
