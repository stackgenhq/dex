package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/v2/storage"
)

// TestTokenRefusesConfidentialClientWithNoSecret checks that a confidential
// client whose stored secret is empty never authenticates: an empty stored
// secret would otherwise match a request that sends none.
func TestTokenRefusesConfidentialClientWithNoSecret(t *testing.T) {
	httpServer, s := newTestServer(t, nil)
	defer httpServer.Close()
	require.NoError(t, s.storage.CreateClient(t.Context(), storage.Client{ID: "no-secret", RedirectURIs: []string{"https://client.example/cb"}}))

	for name, setAuth := range map[string]func(*http.Request){
		"basic auth with empty secret": func(r *http.Request) { r.SetBasicAuth("no-secret", "") },
		"client_id in the form only":   func(*http.Request) {},
	} {
		t.Run(name, func(t *testing.T) {
			form := url.Values{"grant_type": {"authorization_code"}, "code": {"bogus"}, "redirect_uri": {"https://client.example/cb"}, "client_id": {"no-secret"}}
			req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			setAuth(req)
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			require.Equal(t, http.StatusUnauthorized, rr.Code, rr.Body.String())
			var body map[string]any
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			require.Equal(t, "invalid_client", body["error"])
		})
	}
}
