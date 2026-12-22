package testutil

import (
	"context"
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/provider/httpjson"
)

// AssertComputeCapabilities verifies common compute adapter metadata and capability flags.
func AssertComputeCapabilities(t *testing.T, provider compute.Provider, wantName compute.ProviderName, wantMetadataPath string, wantDefaultUsers, wantConsoleAgents []string) {
	t.Helper()
	if provider.Name() != wantName {
		t.Fatalf("name = %q, want %q", provider.Name(), wantName)
	}
	caps := provider.Capabilities(context.Background())
	if !caps.CreateServer || !caps.DeleteServer || !caps.PowerServer || !caps.Catalog {
		t.Fatalf("capabilities = %+v", caps)
	}
	if got := compute.MetadataUserDataPath(provider); got != wantMetadataPath || got == "" {
		t.Fatalf("metadata user-data path = %q, want %q", got, wantMetadataPath)
	}
	if got := compute.ImageDefaultUsers(provider); !slices.Equal(got, wantDefaultUsers) {
		t.Fatalf("image accounts = %v, want %v", got, wantDefaultUsers)
	}
	if got := compute.SSHConsoleAgents(provider); !slices.Equal(got, wantConsoleAgents) {
		t.Fatalf("ssh console agents = %v, want %v", got, wantConsoleAgents)
	}
}

// AssertDiagnosticStatusError checks that a failed diagnostic wraps an HTTP status error
// with the expected message without exposing the given credential secret.
func AssertDiagnosticStatusError(t *testing.T, diagnostics compute.Diagnostics, secret, wantMessage string) {
	t.Helper()
	if diagnostics.Passed() || diagnostics.Err() == nil {
		t.Fatalf("expected failure diagnostics, got %+v", diagnostics)
	}
	var statusErr *httpjson.StatusError
	message := diagnostics.Err().Error()
	if (secret != "" && strings.Contains(message, secret)) || !strings.Contains(message, wantMessage) || !errors.As(diagnostics.Err(), &statusErr) {
		t.Fatalf("unexpected diagnostic error: %v", diagnostics.Err())
	}
}

// AssertBootstrapRedaction ensures failed provider diagnostics never echo bootstrap secrets.
func AssertBootstrapRedaction(t *testing.T, diagnostics compute.Diagnostics, secrets ...string) {
	t.Helper()
	if diagnostics.Passed() || diagnostics.Err() == nil {
		t.Fatalf("expected diagnostic failure, got %+v", diagnostics)
	}
	message := diagnostics.Err().Error()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(message, secret) {
			t.Fatalf("sensitive bootstrap content leaked in diagnostics: %v", diagnostics.Err())
		}
	}
}

// AssertRedactedErrorMessage verifies that a failed diagnostic contains wantMessage without leaking secret.
func AssertRedactedErrorMessage(t *testing.T, diagnostics compute.Diagnostics, secret, wantMessage string) {
	t.Helper()
	err := diagnostics.Err()
	if err == nil || !strings.Contains(err.Error(), wantMessage) || (secret != "" && strings.Contains(err.Error(), secret)) {
		t.Fatalf("diagnostics=%v, want %q without secret", err, wantMessage)
	}
}

// AssertPayloadHasTags verifies that a serialized JSON payload tags array includes every wanted tag.
func AssertPayloadHasTags(t *testing.T, payload map[string]any, wants ...string) {
	t.Helper()
	tags, ok := payload["tags"].([]any)
	if !ok {
		t.Fatalf("payload tags missing: %+v", payload)
	}
	present := make(map[string]bool, len(tags))
	for _, raw := range tags {
		if tag, ok := raw.(string); ok {
			present[tag] = true
		}
	}
	for _, want := range wants {
		if !present[want] {
			t.Fatalf("payload missing tag %q: %+v", want, payload)
		}
	}
}

// CatalogExpectation describes expected single-entry fields in a mapped provider catalog.
type CatalogExpectation struct {
	Location     string
	City         string
	Size         string
	MemoryGB     float64
	Image        string
	Architecture string
	OSFlavor     string
}

// AssertCatalogEntry verifies a passing catalog diagnostic and checks non-empty expected fields.
func AssertCatalogEntry(t *testing.T, catalog compute.Catalog, diagnostics compute.Diagnostics, want CatalogExpectation) {
	t.Helper()
	if !diagnostics.Passed() {
		t.Fatalf("diagnostics=%v", diagnostics.Err())
	}
	assertCatalogLocations(t, catalog.Locations, want)
	assertCatalogSizes(t, catalog.Sizes, want)
	assertCatalogImages(t, catalog.Images, want)
}

func assertCatalogLocations(t *testing.T, locations []compute.Location, want CatalogExpectation) {
	t.Helper()
	if len(locations) != 1 || (want.Location != "" && locations[0].Name != want.Location) || (want.City != "" && locations[0].City != want.City) {
		t.Fatalf("bad locations: %+v", locations)
	}
}

func assertCatalogSizes(t *testing.T, sizes []compute.Size, want CatalogExpectation) {
	t.Helper()
	if len(sizes) != 1 || (want.Size != "" && sizes[0].Name != want.Size) || (want.MemoryGB != 0 && sizes[0].MemoryGB != want.MemoryGB) {
		t.Fatalf("bad sizes: %+v", sizes)
	}
}

func assertCatalogImages(t *testing.T, images []compute.Image, want CatalogExpectation) {
	t.Helper()
	if len(images) != 1 || (want.Image != "" && images[0].Name != want.Image) || (want.Architecture != "" && images[0].Architecture != want.Architecture) || (want.OSFlavor != "" && images[0].OSFlavor != want.OSFlavor) {
		t.Fatalf("bad images: %+v", images)
	}
}

// AssertActionRejected verifies that a failed diagnostic matches wantErr and did not execute mutating requests.
func AssertActionRejected(t *testing.T, diagnostics compute.Diagnostics, wantErr string, mutated ...bool) {
	t.Helper()
	if diagnostics.Passed() || diagnostics.Err() == nil || !strings.Contains(diagnostics.Err().Error(), wantErr) {
		t.Fatalf("diagnostics=%v, want %q", diagnostics.Err(), wantErr)
	}
	for i, flag := range mutated {
		if flag {
			t.Fatalf("rejected operation still triggered mutation #%d", i)
		}
	}
}

// AssertPowerSuccess verifies a passing provider Power call against expected runtime power state.
func AssertPowerSuccess(t *testing.T, provider compute.Provider, accountName string, record compute.ServerRecord, action compute.PowerAction, wantPower string) {
	t.Helper()
	status, diagnostics := provider.Power(context.Background(), compute.PowerRequest{
		Account: compute.Account{Name: accountName, Provider: provider.Name(), Token: "token"},
		Record:  record,
		Action:  action,
	})
	if !diagnostics.Passed() || status.Power != wantPower {
		t.Fatalf("diagnostics=%v status=%+v wantPower=%q", diagnostics.Err(), status, wantPower)
	}
}

// AssertCheckpointFailedCreate checks failed create diagnostics alongside reconciled/checkpointed policy metadata.
func AssertCheckpointFailedCreate(t *testing.T, record compute.ServerRecord, diagnostics compute.Diagnostics, wantID, wantPolicyID string) {
	t.Helper()
	policyID, ok := compute.ManagedResourceID(record.ManagedResources, compute.ManagedResourceAccessPolicy)
	if diagnostics.Passed() || diagnostics.Err() == nil || record.ID != wantID || !ok || policyID != wantPolicyID || len(record.ProviderState) != 0 {
		t.Fatalf("record=%+v diagnostics=%v", record, diagnostics.Err())
	}
}

// AssertDoctorUnauthorized exercises Doctor with a 401 server and verifies sanitized status errors.
func AssertDoctorUnauthorized(t *testing.T, srv *httptest.Server, doctor func(context.Context, compute.Account) compute.Diagnostics, provider compute.ProviderName) {
	t.Helper()
	defer srv.Close()
	secret := strings.Repeat("x", 12)
	diagnostics := doctor(context.Background(), compute.Account{Name: "prod", Provider: provider, Token: secret})
	AssertDiagnosticStatusError(t, diagnostics, secret, "provider credential validation failed")
}

// PowerActionCase defines one provider native power action test case.
type PowerActionCase struct {
	Name   string
	Action compute.PowerAction
	Path   string
}

// StandardPowerActionCases returns start/stop/restart cases parameterized by endpoint paths.
func StandardPowerActionCases(startPath, stopPath, restartPath string) []PowerActionCase {
	return []PowerActionCase{
		{Name: "start", Action: compute.PowerStart, Path: startPath},
		{Name: "stop", Action: compute.PowerStop, Path: stopPath},
		{Name: "restart", Action: compute.PowerRestart, Path: restartPath},
	}
}

// AssertCatalogHasSizes executes a provider catalog query against srv and ensures sizes are populated.
func AssertCatalogHasSizes(t *testing.T, srv *httptest.Server, fetch func(context.Context, compute.CatalogQuery) (compute.Catalog, compute.Diagnostics), location string) {
	t.Helper()
	defer srv.Close()
	catalog, diagnostics := fetch(context.Background(), compute.CatalogQuery{Account: compute.Account{Token: "token"}, Location: location})
	if !diagnostics.Passed() {
		t.Fatalf("diagnostics=%v", diagnostics.Err())
	}
	if len(catalog.Sizes) == 0 {
		t.Fatal("catalog sizes missing")
	}
}
