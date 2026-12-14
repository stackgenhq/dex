// Package cimd lets OAuth clients identify themselves with a Client ID
// Metadata Document (draft-ietf-oauth-client-id-metadata-document), the way the
// MCP authorization spec recommends for clients that have no prior relationship
// with the authorization server.
//
// The client_id is an https URL. Dex fetches the JSON document at that URL,
// checks that its client_id is that same URL, and treats the client as a
// public client whose redirect URIs are the ones the document lists. Nothing
// is registered or stored: the resolved client lives in an in-memory cache for
// a bounded time, and every lookup after it expires fetches the document again.
//
// WithClientIDMetadataDocuments wraps a storage.Storage so every handler that
// looks a client up (authorization, token, device, introspection, logout) sees
// metadata-document clients without knowing about them.
package cimd
