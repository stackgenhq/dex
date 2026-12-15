package main

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/v2/storage"
)

func TestResolveStaticClientsSecretEnv(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	t.Setenv("DEX_TEST_SET_SECRET", "s3cret")
	t.Setenv("DEX_TEST_EMPTY_SECRET", "")

	clients := []storage.Client{{ID: "set", Name: "set", SecretEnv: "DEX_TEST_SET_SECRET"}}
	require.NoError(t, resolveStaticClients(logger, clients))
	require.Equal(t, "s3cret", clients[0].Secret)

	for _, env := range []string{"DEX_TEST_EMPTY_SECRET", "DEX_TEST_UNSET_SECRET"} {
		err := resolveStaticClients(logger, []storage.Client{{ID: "confidential", Name: "c", SecretEnv: env}})
		require.ErrorContains(t, err, "is unset or empty", env)
	}

	// A public client may name a secretEnv that is empty: it has no secret to check.
	require.NoError(t, resolveStaticClients(logger, []storage.Client{{ID: "pub", Name: "p", Public: true, SecretEnv: "DEX_TEST_EMPTY_SECRET"}}))
}
