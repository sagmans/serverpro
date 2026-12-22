package hetzner

import (
	"net/http"
	"testing"

	"github.com/sagmans/serverpro/internal/testutil"
)

func TestComputeProviderCatalogReturnsOnlyProviderSizes(t *testing.T) {
	srv := fakeCatalogServer(t, http.StatusOK)
	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	testutil.AssertCatalogHasSizes(t, srv, provider.Catalog, "fsn1")
}
