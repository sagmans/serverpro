package testutil

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/provider/httpjson"
	"github.com/sagmans/serverpro/internal/provider/providerutil"
)

type stubTestProvider struct{}

func (stubTestProvider) Name() compute.ProviderName   { return "hetzner" }
func (stubTestProvider) MetadataUserDataPath() string { return "/metadata" }
func (stubTestProvider) ImageDefaultUsers() []string  { return []string{"ubuntu"} }
func (stubTestProvider) SSHConsoleAgents() []string   { return []string{"ssh-agent"} }
func (stubTestProvider) Capabilities(context.Context) compute.Capabilities {
	return compute.Capabilities{CreateServer: true, DeleteServer: true, PowerServer: true, Catalog: true, ListServers: true}
}
func (stubTestProvider) Doctor(context.Context, compute.Account) compute.Diagnostics { return nil }
func (stubTestProvider) Catalog(context.Context, compute.CatalogQuery) (compute.Catalog, compute.Diagnostics) {
	return compute.Catalog{Sizes: []compute.Size{{Name: "cx23"}}}, compute.Diagnostics{{Status: compute.Pass, Message: "ok"}}
}
func (stubTestProvider) List(context.Context, compute.ListServersQuery) ([]compute.ServerRecord, compute.Diagnostics) {
	return nil, nil
}
func (stubTestProvider) Create(context.Context, compute.CreateServerRequest) (compute.ServerRecord, compute.Diagnostics) {
	return compute.ServerRecord{}, nil
}
func (stubTestProvider) Status(context.Context, compute.ServerRef) (compute.ServerStatus, compute.Diagnostics) {
	return compute.ServerStatus{}, nil
}
func (stubTestProvider) Power(context.Context, compute.PowerRequest) (compute.ServerStatus, compute.Diagnostics) {
	return compute.ServerStatus{Power: "running"}, compute.Diagnostics{{Status: compute.Pass, Message: "ok"}}
}
func (stubTestProvider) Delete(context.Context, compute.DeleteServerRequest) compute.Diagnostics {
	return nil
}

func TestProviderAssertionHelpers(t *testing.T) {
	var p stubTestProvider
	AssertComputeCapabilities(t, p, "hetzner", "/metadata", []string{"ubuntu"}, []string{"ssh-agent"})

	errDiag := providerutil.Failure("s3cr3t", "provider call failed", &httpjson.StatusError{
		Method: "GET", Path: "/x", Status: "401 Unauthorized", StatusCode: 401, Body: "s3cr3t rejected",
	})
	AssertDiagnosticStatusError(t, errDiag, "s3cr3t", "provider call failed")
	AssertBootstrapRedaction(t, errDiag, "s3cr3t")
	AssertRedactedErrorMessage(t, errDiag, "s3cr3t", "provider call failed")
	AssertActionRejected(t, errDiag, "provider call failed", false)

	AssertPayloadHasTags(t, map[string]any{"tags": []any{"a", "b"}}, "a", "b")
	AssertCatalogEntry(t, compute.Catalog{
		Locations: []compute.Location{{Name: "fsn1", City: "Falkenstein"}},
		Sizes:     []compute.Size{{Name: "cx23", MemoryGB: 4}},
		Images:    []compute.Image{{Name: "ubuntu-24.04", Architecture: "x86", OSFlavor: "ubuntu"}},
	}, compute.Diagnostics{{Status: compute.Pass, Message: "ok"}}, CatalogExpectation{
		Location: "fsn1", City: "Falkenstein", Size: "cx23", MemoryGB: 4, Image: "ubuntu-24.04", Architecture: "x86", OSFlavor: "ubuntu",
	})
	AssertPowerSuccess(t, p, "demo/web", compute.ServerRecord{}, compute.PowerStart, "running")
	AssertCheckpointFailedCreate(t, compute.ServerRecord{
		ID:               "srv-1",
		ManagedResources: []compute.ManagedResourceRef{{Kind: compute.ManagedResourceAccessPolicy, ID: "fw-1"}},
	}, errDiag, "srv-1", "fw-1")

	unauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	AssertDoctorUnauthorized(t, unauthSrv, func(_ context.Context, acct compute.Account) compute.Diagnostics {
		return providerutil.Failure(acct.Token, "provider credential validation failed", &httpjson.StatusError{
			Method: "GET", Path: "/acct", Status: "401 Unauthorized", StatusCode: 401, Body: acct.Token,
		})
	}, compute.ProviderName("hetzner"))

	catSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	AssertCatalogHasSizes(t, catSrv, p.Catalog, "fsn1")

	if cases := StandardPowerActionCases("/start", "/stop", "/restart"); len(cases) != 3 {
		t.Fatalf("cases=%+v", cases)
	}
}
