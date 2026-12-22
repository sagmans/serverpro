package lifecycle

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/config"
	"github.com/sagmans/serverpro/internal/credentials"
	"github.com/sagmans/serverpro/internal/state"
)

func TestRunRequiresComputeProvider(t *testing.T) {
	cfg := config.ExampleServer("prod", "web")
	_, err := Run(context.Background(), Options{Config: cfg, AdminPassword: testAdminPassword, Creds: credentials.Set{Tailscale: "ts-api"}, StatePath: provisionStatePath(t), Clients: Clients{Tailscale: &fakeTailscale{}, Cloudflare: &fakeCloudflare{}, Remote: &fakeRemote{}}})
	if err == nil || !strings.Contains(err.Error(), "compute provider required") {
		t.Fatalf("expected compute provider required error, got %v", err)
	}
}

func TestRunCreatesServerThroughComputeProviderAndWritesGenericState(t *testing.T) {
	cfg := config.ExampleServer("prod", "web")
	cfg.Cloudflare.AccountID = "acc"
	path := provisionStatePath(t)
	provider := &recordingCompute{}
	st, err := Run(context.Background(), Options{Config: cfg, AdminPassword: testAdminPassword, ComputeAccount: compute.Account{Name: "prod", Provider: "hetzner", Token: "h"}, Creds: credentials.Set{Tailscale: testTailscaleAPIToken, Cloudflare: testCloudflareAPIToken}, StatePath: path, Clients: Clients{Compute: provider, Tailscale: &fakeTailscale{}, Cloudflare: &fakeCloudflare{}, Remote: &fakeRemote{}}})
	if err != nil {
		t.Fatal(err)
	}
	assertGenericComputeRequestAndState(t, provider, st, path)
}

func assertGenericComputeRequestAndState(t *testing.T, provider *recordingCompute, st state.State, path string) {
	t.Helper()
	assertGenericComputeIntent(t, provider)
	assertGenericComputeBootstrap(t, provider)
	assertGenericComputeState(t, st, path)
}

func assertGenericComputeIntent(t *testing.T, provider *recordingCompute) {
	t.Helper()
	intent := provider.request.Intent
	if intent.Namespace != "prod" || intent.Server != "web" || intent.Name != "prod-web" {
		t.Fatalf("bad intent identity: %+v", intent)
	}
	if intent.Location != "fsn1" || intent.Size != "cx23" || intent.Image != "ubuntu-24.04" {
		t.Fatalf("bad generic catalog values: %+v", intent)
	}
	if intent.Labels["serverpro-namespace"] != "prod" || intent.Labels["serverpro-server"] != "web" || intent.Labels["project"] != "" {
		t.Fatalf("unexpected provider ownership labels: %+v", intent.Labels)
	}
}

func assertGenericComputeBootstrap(t *testing.T, provider *recordingCompute) {
	t.Helper()
	data := provider.request.BootstrapData
	if !strings.Contains(data, "tskey-auth-created") || strings.Contains(data, testAdminPassword) {
		t.Fatalf("bootstrap data missing secure access setup")
	}
	if strings.Contains(data, testTailscaleAPIToken) || strings.Contains(data, testCloudflareAPIToken) {
		t.Fatalf("bootstrap data leaked provider token")
	}
	if provider.request.Account.Name != "prod" || provider.request.Account.Token != "h" {
		t.Fatalf("compute account was not passed to provider: %+v", provider.request.Account)
	}
}

func assertGenericComputeState(t *testing.T, st state.State, path string) {
	t.Helper()
	policyID, found := compute.ManagedResourceID(st.Compute.ManagedResources, compute.ManagedResourceAccessPolicy)
	if st.Compute.Provider != "hetzner" || st.Compute.Account != "" || st.Compute.ID != "2" || !found || policyID != "1" || len(st.Compute.ProviderState) != 0 {
		t.Fatalf("generic compute state missing: %+v", st.Compute)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, ok := decoded["compute"]; !ok {
		t.Fatalf("state missing compute key: %s", raw)
	}
	if _, ok := decoded["hetzner"]; ok {
		t.Fatalf("state contains provider-specific top-level key: %s", raw)
	}
}

func TestEnsureComputeServerCheckpointsTypedResourceWithoutAdapterState(t *testing.T) {
	cfg := config.ExampleServer("prod", "web")
	st := state.State{}
	var saved state.State

	err := ensureComputeServer(context.Background(), &st, "state.json", cfg, compute.Account{}, &typedResourceFailureCompute{}, "bootstrap", func(_ string, got state.State) error {
		saved = got
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "server create failed") {
		t.Fatalf("expected compute create failure, got %v", err)
	}
	for name, resources := range map[string][]compute.ManagedResourceRef{"state": st.Compute.ManagedResources, "checkpoint": saved.Compute.ManagedResources} {
		if id, ok := compute.ManagedResourceID(resources, compute.ManagedResourceAccessPolicy); !ok || id != "policy-9" {
			t.Fatalf("%s resources=%+v", name, resources)
		}
	}
}

func TestRunMigratesLegacyManagedResourceWhenComputeCreateFails(t *testing.T) {
	cfg := config.ExampleServer("prod", "web")
	cfg.Cloudflare.AccountID = "acc"
	path := provisionStatePath(t)
	provider := &failingCheckpointCompute{}

	_, err := Run(context.Background(), Options{Config: cfg, AdminPassword: testAdminPassword, ComputeAccount: compute.Account{Name: "prod", Provider: "hetzner", Token: "h"}, Creds: credentials.Set{Tailscale: "ts-api", Cloudflare: "cf"}, StatePath: path, Clients: Clients{Compute: provider, Tailscale: &fakeTailscale{}, Cloudflare: &fakeCloudflare{}, Remote: &fakeRemote{}}})
	if err == nil || !strings.Contains(err.Error(), "server create failed") {
		t.Fatalf("expected compute create failure, got %v", err)
	}
	st, err := state.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	policyID, found := compute.ManagedResourceID(st.Compute.ManagedResources, compute.ManagedResourceAccessPolicy)
	if !found || policyID != "9" || len(st.Compute.ProviderState) != 0 || st.Compute.ID != "" {
		t.Fatalf("partial managed resource not checkpointed: %+v", st.Compute)
	}
}

type typedResourceFailureCompute struct{ recordingCompute }

func (f *typedResourceFailureCompute) Create(_ context.Context, request compute.CreateServerRequest) (compute.ServerRecord, compute.Diagnostics) {
	return compute.ServerRecord{Provider: "hetzner", Namespace: request.Intent.Namespace, Server: request.Intent.Server, Name: request.Intent.Name, ManagedResources: []compute.ManagedResourceRef{{Kind: compute.ManagedResourceAccessPolicy, ID: "policy-9"}}}, compute.Diagnostics{{Status: compute.Fail, Message: "server create failed"}}
}

type failingCheckpointCompute struct{ recordingCompute }

func (f *failingCheckpointCompute) Create(_ context.Context, request compute.CreateServerRequest) (compute.ServerRecord, compute.Diagnostics) {
	return compute.ServerRecord{Provider: "hetzner", Account: request.Account.Name, Namespace: request.Intent.Namespace, Server: request.Intent.Server, Name: request.Intent.Name, ProviderState: map[string]string{"access_policy_id": "9"}}, compute.Diagnostics{{Status: compute.Fail, Message: "server create failed"}}
}
