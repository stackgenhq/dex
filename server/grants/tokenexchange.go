package grants

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/dexidp/dex/v2/connector"
	"github.com/dexidp/dex/v2/server/connectors"
	"github.com/dexidp/dex/v2/server/internal"
	"github.com/dexidp/dex/v2/server/oauth2"
	"github.com/dexidp/dex/v2/server/tokens"
	"github.com/dexidp/dex/v2/storage"
)

// tokenExchange serves the RFC 8693 token-exchange grant: a subject token
// (ID or access token) verified by a connector is exchanged for a new token.
// Its response carries a single requested token plus issued_token_type, so it
// builds its own response from the issuer primitives instead of the standard
// Issue mint.
type tokenExchange struct {
	issuer *tokens.Issuer
	logger *slog.Logger
}

func (g *tokenExchange) GrantType() string {
	return oauth2.GrantTypeTokenExchange
}

func (g *tokenExchange) RequiresClientAuth() bool {
	return true
}

// Scopes are passed through: for token exchange the requested scope maps to the
// issued token's scope and is not validated against a fixed set.
func (g *tokenExchange) ScopePolicy() ScopePolicy {
	return ScopePolicy{}
}

// localConnectorID is the reserved connector_id for exchanging a token dex
// itself issued: the subject token is verified against dex's own keys and the
// identity is read from its claims. An empty connector_id means the same.
const localConnectorID = "local"

// isLocalExchange reports whether the request exchanges a dex-issued token
// rather than one a connector must verify.
func isLocalExchange(req *Request) bool {
	return req.ConnectorID == localConnectorID || req.ConnectorID == ""
}

// ConnectorID reads the connector_id parameter (an RFC 8693 extension). A local
// exchange needs no connector lookup -- the connector comes from the subject
// token -- so it skips connector resolution.
func (g *tokenExchange) ConnectorID(ctx context.Context, req *Request, client storage.Client) (string, *oauth2.Error) {
	if isLocalExchange(req) {
		return "", nil
	}
	return req.ConnectorID, nil
}

func (g *tokenExchange) Authorize(ctx context.Context, req *Request, client storage.Client, conn connectors.Connector) (Responder, error) {
	switch req.SubjectTokenType {
	case oauth2.TokenTypeID, oauth2.TokenTypeAccess: // ok, continue
	default:
		return nil, &oauth2.Error{Type: oauth2.RequestNotSupported, Description: "Invalid subject_token_type.", Status: http.StatusBadRequest}
	}
	if req.SubjectToken == "" {
		return nil, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Missing subject_token", Status: http.StatusBadRequest}
	}

	var (
		identity connector.Identity
		connID   = req.ConnectorID
	)
	if isLocalExchange(req) {
		var oerr *oauth2.Error
		identity, connID, oerr = g.localIdentity(ctx, req, connID)
		if oerr != nil {
			return nil, oerr
		}
	} else {
		teConn, ok := conn.Connector.(connector.TokenIdentityConnector)
		if !ok {
			g.logger.ErrorContext(ctx, "connector doesn't implement token exchange", "connector_id", req.ConnectorID)
			return nil, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Requested connector does not exist.", Status: http.StatusBadRequest}
		}
		var err error
		identity, err = teConn.TokenIdentity(ctx, req.SubjectTokenType, req.SubjectToken)
		if err != nil {
			g.logger.ErrorContext(ctx, "failed to verify subject token", "err", err)
			return nil, &oauth2.Error{Type: oauth2.AccessDenied, Status: http.StatusUnauthorized}
		}
	}

	email := identity.Email
	if !identity.EmailVerified {
		email += " (unverified)"
	}
	reqType := requestedTokenType(req)
	g.logger.InfoContext(ctx, "token exchange successful",
		"connector_id", connID, "client_id", client.ID,
		"user_id", identity.UserID,
		"username", identity.Username, "preferred_username", identity.PreferredUsername,
		"email", email, "groups", identity.Groups,
		"subject_token_type", req.SubjectTokenType, "requested_token_type", reqType)

	auth := tokens.Authorization{
		Client:      client,
		Claims:      tokens.ClaimsFromIdentity(identity),
		Scopes:      req.Scopes,
		ConnectorID: connID,
	}

	// RFC 8693 returns a single requested token plus issued_token_type, not the
	// standard access+id+refresh set, so it signs from the issuer primitives.
	var (
		token  string
		expiry time.Time
		err    error
	)
	switch reqType {
	case oauth2.TokenTypeID:
		token, expiry, err = g.issuer.SignIDToken(ctx, auth, "", "")
	case oauth2.TokenTypeAccess:
		token, expiry, err = g.issuer.SignAccessToken(ctx, auth)
	default:
		return nil, &oauth2.Error{Type: oauth2.RequestNotSupported, Description: "Invalid requested_token_type.", Status: http.StatusBadRequest}
	}
	if err != nil {
		g.logger.ErrorContext(ctx, "token exchange failed to create new token", "requested_token_type", reqType, "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}

	return tokens.Response{
		AccessToken:     token,
		IssuedTokenType: reqType,
		TokenType:       "bearer",
		ExpiresIn:       int(time.Until(expiry).Seconds()),
	}, nil
}

// localTokenClaims is what the local exchange reads from a dex-issued subject
// token. aud is deliberately absent: dex writes it as a string or an array
// depending on the audience count, and the exchange does not use it.
type localTokenClaims struct {
	Subject           string   `json:"sub"`
	Email             string   `json:"email,omitempty"`
	EmailVerified     *bool    `json:"email_verified,omitempty"`
	Groups            []string `json:"groups,omitempty"`
	Name              string   `json:"name,omitempty"`
	PreferredUsername string   `json:"preferred_username,omitempty"`
}

// localIdentity verifies a dex-issued subject token against dex's own keys and
// returns the identity its claims carry. When the request named no connector,
// the connector is taken from the token's subject; an explicit "local"
// connector_id is kept for the issued token.
func (g *tokenExchange) localIdentity(ctx context.Context, req *Request, connID string) (connector.Identity, string, *oauth2.Error) {
	idToken, err := g.issuer.VerifyToken(ctx, req.SubjectToken)
	if err != nil {
		g.logger.ErrorContext(ctx, "failed to verify local subject token", "err", err)
		return connector.Identity{}, "", &oauth2.Error{Type: oauth2.AccessDenied, Description: "Invalid subject token.", Status: http.StatusUnauthorized}
	}

	var claims localTokenClaims
	if err := idToken.Claims(&claims); err != nil {
		g.logger.ErrorContext(ctx, "failed to decode subject token claims", "err", err)
		return connector.Identity{}, "", &oauth2.Error{Type: oauth2.ServerError, Description: "Invalid subject token claims.", Status: http.StatusInternalServerError}
	}

	var sub internal.IDTokenSubject
	if err := internal.Unmarshal(claims.Subject, &sub); err != nil {
		g.logger.ErrorContext(ctx, "failed to unmarshal subject", "err", err)
		return connector.Identity{}, "", &oauth2.Error{Type: oauth2.ServerError, Description: "Invalid subject format.", Status: http.StatusInternalServerError}
	}

	if connID == "" {
		connID = sub.ConnId
	}

	emailVerified := false
	if claims.EmailVerified != nil {
		emailVerified = *claims.EmailVerified
	}

	return connector.Identity{
		UserID:            sub.UserId,
		Username:          claims.Name,
		PreferredUsername: claims.PreferredUsername,
		Email:             claims.Email,
		EmailVerified:     emailVerified,
		Groups:            claims.Groups,
	}, connID, nil
}

// requestedTokenType is the requested_token_type param, defaulting to an access
// token (RFC 8693 §2.1).
func requestedTokenType(req *Request) string {
	if req.RequestedTokenType != "" {
		return req.RequestedTokenType
	}
	return oauth2.TokenTypeAccess
}
