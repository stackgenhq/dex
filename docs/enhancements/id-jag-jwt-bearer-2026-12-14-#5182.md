# Dex Enhancement Proposal (DEP) 5182 - 2026-12-14 - Accepting ID-JAGs through the JWT Bearer Grant

## Table of Contents

- [Summary](#summary)
- [Context](#context)
- [Motivation](#motivation)
  - [Goals/Pain](#goalspain)
  - [Non-goals](#non-goals)
- [Proposal](#proposal)
  - [User Experience](#user-experience)
  - [Implementation Details/Notes/Constraints](#implementation-detailsnotesconstraints)
  - [Observability](#observability)
  - [Risks and Mitigations](#risks-and-mitigations)
  - [Alternatives](#alternatives)
- [Future Improvements](#future-improvements)

## Summary

DEP 4600 made Dex an identity provider that **issues** Identity Assertion JWT
Authorization Grants (ID-JAGs). This DEP lets Dex **accept** them: Dex acts as
the Resource Authorization Server of [draft-ietf-oauth-identity-assertion-authz-grant]
and redeems an ID-JAG from a trusted enterprise identity provider for an access
token through the JWT Bearer grant ([RFC 7523]). DEP 4600 lists this role under
Future Improvements.

[draft-ietf-oauth-identity-assertion-authz-grant]: https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/
[RFC 7523]: https://www.rfc-editor.org/rfc/rfc7523

## Context

- [DEP 4600](id-jag-2026-03-02%234600.md): ID-JAG issuance through token
  exchange. Its Future Improvements list "Resource Authorization Server role
  (JWT Bearer Grant / RFC 7523) accepting ID-JAGs from external IdPs".
- [#5182](https://github.com/dexidp/dex/issues/5182): the feature request.
  Its open question, whether a trusted issuer is a connector or its own config
  block, is answered below: its own block, which names a connector.
- [#4842](https://github.com/dexidp/dex/pull/4842) (closed): an earlier DEP for
  the same role that also carried a full RFC 8707 implementation. This DEP is
  narrower. It binds the ID-JAG's access token to the resource the ID-JAG
  names, and does not change the authorization code flow.
- [MCP Enterprise-Managed Authorization](https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization):
  an MCP client gets an ID-JAG from the enterprise IdP and redeems it at the MCP
  server's authorization server, so the IdP, not each user, decides which agents
  may reach which MCP servers.

## Motivation

### Goals/Pain

An application that uses Dex as its authorization server, an MCP server for
example, cannot take an ID-JAG that the company's IdP (Okta, Entra, Ping, or
another Dex) issued to an agent. The agent must send the user through an
interactive login at Dex instead, and the IdP has no say in which agents get in.

Goals:

- Serve `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` at `/token` for
  ID-JAGs (`typ: oauth-id-jag+jwt`) from configured trusted issuers.
- Validate them as draft-06 §4.4 requires: signature against the issuer's
  JWKS, issuer, audience equal to Dex's issuer identifier, expiry, the
  `client_id` claim against the authenticated client.
- Map the subject to the same Dex user an interactive login through that IdP's
  connector produces.
- Advertise `authorization_grant_profiles_supported` (§7.2).
- Change nothing for deployments that do not configure a trusted issuer.

### Non-goals

- Sender-constrained ID-JAGs (`cnf`, DPoP, the `jwt-dpop` grant type). Dex
  refuses an ID-JAG that carries `cnf`.
- Accepting an ID-JAG from a client that does not authenticate. The draft makes
  client authentication or a sender-constrained ID-JAG mandatory, and Dex
  supports neither alternative for public clients.
- Multi-tenant issuers (`tenant`, `aud_tenant`, `aud_sub`).
- SAML subjects (`sub_id`).
- Full RFC 8707 support in the other grants.
- Policy evaluation beyond per-issuer allow-lists (for example, CEL).

## Proposal

### User Experience

```mermaid
sequenceDiagram
    participant C as Client (agent / MCP client)
    participant IdP as Enterprise IdP (Okta, Entra, Dex…)
    participant Dex as Dex (Resource AS)
    participant RS as Resource Server (MCP server)

    C->>IdP: 1. Sign in (OIDC) and token exchange,<br/>requested_token_type=id-jag, audience=Dex issuer
    Note over IdP: IdP policy decides whether<br/>this client may reach Dex
    IdP-->>C: ID-JAG (typ oauth-id-jag+jwt, aud=Dex, client_id, sub, resource)
    C->>Dex: 2. POST /token grant_type=jwt-bearer<br/>assertion=ID-JAG, client credentials
    Note over Dex: Verify signature (IdP JWKS), iss trusted,<br/>aud == Dex issuer, exp/iat, jti unused,<br/>client_id == authenticated client,<br/>resource allowed for this issuer
    Dex-->>C: Access token (aud = resource, azp = client), scope, no refresh token
    C->>RS: 3. Request with access token
```

Configuration:

```yaml
oauth2:
  # Optional: when grantTypes is set, include the JWT bearer grant.
  grantTypes:
    - authorization_code
    - urn:ietf:params:oauth:grant-type:jwt-bearer
  idJAGTrustedIssuers:
    - issuer: https://acme.okta.com/oauth2/default
      # The connector the IdP's users sign in through. The ID-JAG's sub is
      # that connector's user ID, so the tokens name the same user as an
      # interactive login, and the connector's grantTypes and each client's
      # allowedConnectors still apply.
      connectorID: okta
      # Optional. Defaults to jwks_uri from the issuer's discovery document.
      jwksURI: https://acme.okta.com/oauth2/default/v1/keys
      # Optional, instead of jwksURI: pin the IdP's public keys, so dex never
      # fetches them. For an IdP that publishes none, such as a test issuer.
      # Rotating a key is then a config change. Public keys only: a private
      # key is refused. Quote an EC key's "x" and "y" in YAML.
      # jwks:
      #   keys:
      #     - {kty: EC, crv: P-256, kid: test, alg: ES256, use: sig, "x": "…", "y": "…"}
      # Optional. Limits which clients may present this IdP's ID-JAGs.
      allowedClientIDs: [wiki-agent]
      # Required, at least one. Resources (RFC 8707) an ID-JAG from this IdP
      # may name; an ID-JAG must name one of them.
      allowedResources: [https://mcp.acme.example/mcp]
      # Optional. Defaults to [RS256, ES256].
      signingAlgs: [RS256, ES256]

staticClients:
  - id: wiki-agent
    secret: wiki-agent-secret   # the client must authenticate
    name: Wiki agent
```

Request and response:

```http
POST /token
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=eyJ0eXAiOiJvYXV0aC1pZC1qYWcrand0Ii…
&scope=openid email          (optional)
&client_id=wiki-agent&client_secret=…

200 OK
{"access_token":"…","token_type":"bearer","expires_in":86399,"scope":"openid email"}
```

### Implementation Details/Notes/Constraints

- A new grant, `server/grants/jwtbearer.go`, registered only when trusted issuers
  are configured (`Config.IDJAGBearer`), using the same `Grant` hooks as the
  other grants:
  - `RequiresClientAuth` is true. Public clients, and clients without a secret,
    get `invalid_client`.
  - `ConnectorID` reads the unverified `iss` and returns the trusted issuer's
    connector, so the shared phase enforces the client's `allowedConnectors` and
    the connector's `grantTypes`. An unknown issuer yields no connector, and
    `Authorize` refuses it.
- Validation order in `Authorize`, each failure `invalid_grant` unless noted:
  1. compact JWS with exactly one signature;
  2. `typ` is `oauth-id-jag+jwt` (case-insensitive, `application/` prefix allowed);
  3. `iss` is a trusted issuer;
  4. the algorithm is in the issuer's `signingAlgs`;
  5. the signature verifies against the issuer's JWKS (go-oidc `RemoteKeySet`,
     discovered lazily; a discovery failure is `temporarily_unavailable` with
     `Retry-After`);
  6. `aud` is exactly Dex's issuer identifier (a one-element array is accepted);
  7. `sub`, `client_id`, `jti`, `exp` and `iat` are present;
  8. `exp` is in the future and `iat` is not, within a 30 s skew, and
     `exp - iat` is at most 10 minutes;
  9. no `cnf`;
  10. `client_id` equals the authenticated client;
  11. the client is in `allowedClientIDs`, when set (`access_denied`);
  12. it names a `resource`, and every `resource` value is in
      `allowedResources`;
  13. a requested `scope` is within the ID-JAG's `scope` (`invalid_scope`);
  14. the `jti` was not redeemed before (checked last, so a fixable refusal
      does not burn the assertion).
- Token: `tokens.Authorization` gains `Resources`. When set, the access token's
  `aud` is the resources and `azp` the client. `tokens.GetClientID` now prefers
  `azp` when it is set. Dex already set `azp` whenever `aud` held several
  entries, so existing tokens resolve as before. The response carries the
  granted `scope` (§4.4: MUST), no refresh token (§4.4.4: SHOULD NOT) and no ID
  token, since the user did not sign in at Dex.
- Scopes: only scopes Dex can grant (`openid`, `email`, `profile`, `groups`,
  `federated:id`) go into the token. An API's own scopes in the ID-JAG mean
  something only at that API.
- Claims: `email`, `email_verified`, `name`, `preferred_username`, `groups` and
  `auth_time` are copied when present.
- Discovery: `authorization_grant_profiles_supported:
  ["urn:ietf:params:oauth:grant-profile:id-jag"]`, and the grant type in
  `grant_types_supported`, when the grant is enabled. Trusted issuers are not
  disclosed (§9.7).

### Observability

- One log line per request, with `client_id`, `iss`, `connector_id`, `sub`,
  `jti`, `scope`, `resource` and, on refusal, `reason`.
- `dex_id_jag_bearer_requests_total{result="issued|rejected"}`.
- `dex_id_jag_bearer_rejections_total{reason}`, where `reason` is one of
  `missing_assertion`, `malformed`, `wrong_typ`, `untrusted_issuer`,
  `issuer_unavailable`, `bad_signature`, `wrong_audience`, `expired`,
  `not_yet_valid`, `lifetime_too_long`, `missing_claim`, `replayed`,
  `client_mismatch`, `client_not_allowed`, `client_not_authenticated`,
  `unsupported_cnf`, `no_resource`, `resource_is_client`, `resource_not_allowed`,
  `scope_not_granted`.

### Risks and Mitigations

- **A trusted IdP can mint any user.** That is the point of the role, as with
  any upstream connector. Trust is per issuer, opt-in, scoped by
  `allowedClientIDs` and `allowedResources`, and the issuer's connector rules
  still apply.
- **Replay.** `jti` is tracked in memory until the assertion expires.
  Replicas do not share this cache, so an ID-JAG could be redeemed once per
  replica within its lifetime, at most 10 minutes. A storage-backed `jti` store
  is future work, as it is for DEP 4600.
- **Token confusion.** `typ` must be `oauth-id-jag+jwt`, and `aud` must be
  exactly Dex's issuer, so an ID token or an ID-JAG for another server is
  refused.
- **Resource binding.** Every access token this grant issues is bound to a
  resource: `aud` is the resources the ID-JAG names and `azp` the client. An
  ID-JAG naming no resource, or one Dex does not govern, is refused. A token
  with the client alone as its audience would look like one the user got by
  signing in to that client, and a relying party of the client would take it
  for a sign-in.
- **A resource is never a client.** A resource equal to a client's ID would
  make the token's `aud` that client, the shape of a sign-in token for it.
  Dex refuses to start when an allowed resource is a client ID, the gRPC API
  refuses to create a client with such an ID, and the grant refuses an ID-JAG
  naming the requesting client as its resource (`resource_is_client`).
- **Userinfo.** `/userinfo` refuses a resource-bound access token
  (`401 invalid_token`): it is for its resources, not for this endpoint. A
  relying party that resolves bearer tokens through `/userinfo` would otherwise
  take a token for another resource as a sign-in to itself, whatever its `aud`.
- **Breaking changes.** None for deployments without `idJAGTrustedIssuers`. The
  `GetClientID` change only affects tokens that carry `azp`, which already
  resolved to it.

### Alternatives

- **A connector type for trusted issuers.** Connectors model interactive or
  password logins. An ID-JAG also binds a client and an audience, which a
  connector cannot check. Naming a connector from the issuer entry keeps the
  user mapping without a new connector kind.
- **Running a separate authorization server next to Dex.** That would split
  users and keys across two servers for one application.

## Future Improvements

- Sender-constrained ID-JAGs (`cnf`, DPoP, `jwt-dpop`), and with them public
  clients.
- `private_key_jwt` client authentication, so agents identified by a Client ID
  Metadata Document can redeem ID-JAGs.
- A storage-backed `jti` cache shared by replicas.
- Multi-tenant issuers (`tenant`, `aud_tenant`, `aud_sub`).
- CEL policies over ID-JAG claims, building on the CEL work in #4601.
