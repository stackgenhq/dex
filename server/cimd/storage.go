package cimd

import (
	"context"
	"errors"

	"github.com/dexidp/dex/v2/storage"
)

// WithClientIDMetadataDocuments wraps s so GetClient resolves a
// metadata-document client_id that storage does not hold. A client stored or
// configured under the same URL wins, so an operator can still pin or override
// one.
//
// A document that cannot be used reads as storage.ErrNotFound: every handler
// already answers that with "invalid client", which is what the caller should
// see. The reason is logged and counted by the resolver.
func WithClientIDMetadataDocuments(s storage.Storage, r *Resolver) storage.Storage {
	return &metadataDocumentStorage{Storage: s, resolver: r}
}

type metadataDocumentStorage struct {
	storage.Storage
	resolver *Resolver
}

func (s *metadataDocumentStorage) GetClient(ctx context.Context, id string) (storage.Client, error) {
	client, err := s.Storage.GetClient(ctx, id)
	if err == nil || !errors.Is(err, storage.ErrNotFound) || !IsClientIDURL(id) {
		return client, err
	}
	client, err = s.resolver.Resolve(ctx, id)
	if err != nil {
		return storage.Client{}, storage.ErrNotFound
	}
	return client, nil
}
