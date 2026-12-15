package apiserver

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/v2/server/backchannel"
	"github.com/dexidp/dex/v2/server/connectors"
	"github.com/dexidp/dex/v2/server/discovery"
	"github.com/dexidp/dex/v2/server/tokens"
	"github.com/dexidp/dex/v2/storage"
)

// apiVersion increases every time a new call is added to the API. Clients should use this info
// to determine if the server supports specific features.
const apiVersion = 4

// NewAPI returns a server which implements the gRPC API interface. It takes only
// the narrow dependencies it needs — the connector cache to invalidate on
// connector CRUD, the discovery handler to serve the same document as HTTP, and
// the back-channel notifier to tell relying parties about the sessions it ends —
// rather than the whole Server.
func NewAPI(s storage.Storage, logger *slog.Logger, version string, conns *connectors.Cache, disc *discovery.Handler, bc *backchannel.Notifier, opts ...Option) api.DexServer {
	apiLogger := logger.With("component", "api")
	d := dexAPI{
		s:           s,
		logger:      apiLogger,
		version:     version,
		connectors:  conns,
		discovery:   disc,
		backchannel: bc,
		refresh:     tokens.NewRefreshStore(s, time.Now, apiLogger),
	}
	for _, opt := range opts {
		opt(&d)
	}
	return d
}

// Option configures the API server.
type Option func(*dexAPI)

// WithReservedClientIDs refuses creating a client whose ID is in ids through
// the API: they are ID-JAG resources, and a client with such an ID would take
// tokens issued for that resource as sign-ins.
func WithReservedClientIDs(ids []string) Option {
	return func(d *dexAPI) {
		d.reservedClientIDs = append(d.reservedClientIDs, ids...)
	}
}

// WithPinnedConnectors refuses deleting a connector in ids, or changing its
// type or config, through the API. An ID-JAG trusted issuer maps its subjects
// onto its connector's user IDs: swapping the connector underneath would hand
// those user IDs to another upstream. Change the config file instead.
func WithPinnedConnectors(ids []string) Option {
	return func(d *dexAPI) {
		d.pinnedConnectors = append(d.pinnedConnectors, ids...)
	}
}

type dexAPI struct {
	api.UnimplementedDexServer

	s           storage.Storage
	logger      *slog.Logger
	version     string
	connectors  *connectors.Cache
	discovery   *discovery.Handler
	backchannel *backchannel.Notifier
	refresh     *tokens.RefreshStore

	pinnedConnectors  []string
	reservedClientIDs []string
}

func (d dexAPI) GetVersion(ctx context.Context, req *api.VersionReq) (*api.VersionResp, error) {
	return &api.VersionResp{
		Server: d.version,
		Api:    apiVersion,
	}, nil
}

func (d dexAPI) GetDiscovery(ctx context.Context, req *api.DiscoveryReq) (*api.DiscoveryResp, error) {
	if d.discovery == nil {
		return nil, fmt.Errorf("discovery is not configured")
	}
	discoveryDoc := d.discovery.Construct(ctx)
	data, err := json.Marshal(discoveryDoc)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal discovery data: %v", err)
	}
	resp := api.DiscoveryResp{}
	err = json.Unmarshal(data, &resp)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal discovery data: %v", err)
	}
	return &resp, nil
}

// unixOrZero returns the Unix timestamp for t, or 0 when t is the zero value.
// A naive t.Unix() on a zero time.Time yields -62135596800 (a year-1 epoch),
// which is a misleading value to expose through the API; callers want 0/unset.
func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}
