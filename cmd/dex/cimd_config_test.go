package main

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestClientIDMetadataDocumentsToServerConfig(t *testing.T) {
	got, err := ClientIDMetadataDocuments{
		Enabled:          true,
		AllowedHosts:     []string{"claude.ai"},
		MaxDocumentBytes: 4096,
		FetchTimeout:     "2s",
		CacheTTL:         "10m",
		MaxCacheTTL:      "1h",

		MaxFetchesPerSecond:        5,
		MaxFetchesPerHostPerMinute: 30,
	}.ToServerConfig()
	require.NoError(t, err)
	require.True(t, got.Enabled)
	require.Equal(t, []string{"claude.ai"}, got.AllowedHosts)
	require.EqualValues(t, 4096, got.MaxDocumentBytes)
	require.Equal(t, 2*time.Second, got.FetchTimeout)
	require.Equal(t, 10*time.Minute, got.CacheTTL)
	require.Equal(t, time.Hour, got.MaxCacheTTL)
	require.InDelta(t, 5.0, got.MaxFetchesPerSecond, 0)
	require.Equal(t, 30, got.MaxFetchesPerHostPerMinute)

	empty, err := ClientIDMetadataDocuments{}.ToServerConfig()
	require.NoError(t, err)
	require.False(t, empty.Enabled, "off by default")

	_, err = ClientIDMetadataDocuments{FetchTimeout: "soon"}.ToServerConfig()
	require.ErrorContains(t, err, "fetchTimeout")

	_, err = ClientIDMetadataDocuments{MaxFetchesPerSecond: -1}.ToServerConfig()
	require.ErrorContains(t, err, "must not be negative")
}
