package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/config"
	"github.com/sagmans/serverpro/internal/credentials"
	"github.com/sagmans/serverpro/internal/state"
)

func TestServerDeleteDryRunAndConfirmation(t *testing.T) {
	createServerReadFixture(t)
	provider := &powerDeleteFakeProvider{}
	a := &app{stdout: io.Discard, stderr: io.Discard, project: "demoapp", provider: "hetzner", nonInteractive: true, providers: providerRegistryForPower(t, provider)}
	executeCobraExpectError(t, a.serverDeleteCmd(), "--yes required", "webapp")
	if provider.deleted {
		t.Fatal("confirmation error deleted provider resource")
	}
	a.dryRun = true
	executeCobraOK(t, a.serverDeleteCmd(), nil, "webapp")
	if provider.deleted {
		t.Fatal("dry-run deleted provider resource")
	}
}

func TestServerDeleteDryRunListsTrackedExternalCleanup(t *testing.T) {
	createServerReadFixture(t)
	stPath := config.ServerStatePath("demoapp", "webapp")
	st, err := state.Load(stPath)
	if err != nil {
		t.Fatal(err)
	}
	st.Tailscale = state.TailscaleState{NodeID: "node-1", AuthKeyID: "key-1", Tags: []string{"tag:serverpro-demoapp"}, PolicyTagOwners: []string{"tag:serverpro-demoapp"}, PolicySSHRule: true, PolicySSHTags: []string{"tag:serverpro-demoapp"}}
	st.Cloudflare = state.CloudflareState{TunnelID: "tun-1", Name: "demoapp-webapp", Provenance: state.CloudflareTunnelCreated}
	if err := state.Save(stPath, st); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	a := &app{stdout: &out, stderr: io.Discard, project: "demoapp", provider: "hetzner", dryRun: true}
	var payload struct {
		ExternalCleanup []struct {
			Type string   `json:"type"`
			ID   string   `json:"id"`
			Name string   `json:"name"`
			Tags []string `json:"tags"`
		} `json:"external_cleanup"`
	}
	executeCobraJSON(t, a.serverDeleteCmd(), &out, &payload, "webapp")
	got := map[string]bool{}
	for _, resource := range payload.ExternalCleanup {
		got[resource.Type+":"+resource.ID+":"+resource.Name+":"+strings.Join(resource.Tags, ",")] = true
	}
	for _, want := range []string{"tailscale_device:node-1::", "tailscale_auth_key:key-1::", "cloudflare_tunnel:tun-1:demoapp-webapp:"} {
		if !got[want] {
			t.Fatalf("dry-run missing %q in %+v", want, payload.ExternalCleanup)
		}
	}
}

func TestServerDeleteDryRunExcludesRetainedAndSharedResources(t *testing.T) {
	t.Run("retained cloudflare tunnel", func(t *testing.T) {
		createServerReadFixture(t)
		stPath := config.ServerStatePath("demoapp", "webapp")
		st, err := state.Load(stPath)
		if err != nil {
			t.Fatal(err)
		}
		st.Cloudflare = state.CloudflareState{TunnelID: "tun-1", Name: "demoapp-webapp", Provenance: state.CloudflareTunnelAdopted}
		if err := state.Save(stPath, st); err != nil {
			t.Fatal(err)
		}
		resources, err := serverDeleteExternalCleanupPreview(st)
		if err != nil {
			t.Fatal(err)
		}
		for _, resource := range resources {
			if resource.Type == deleteResourceCloudflareTunnel {
				t.Fatalf("retained tunnel listed for deletion: %+v", resources)
			}
		}
	})
	t.Run("shared tailscale policy", func(t *testing.T) {
		createServerReadFixture(t)
		stPath := config.ServerStatePath("demoapp", "webapp")
		st, err := state.Load(stPath)
		if err != nil {
			t.Fatal(err)
		}
		st.Tailscale = state.TailscaleState{PolicyTagOwners: []string{"tag:serverpro-demoapp"}, PolicySSHRule: true, PolicySSHTags: []string{"tag:serverpro-demoapp"}}
		if err := state.Save(stPath, st); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		a := &app{stdout: &out, stderr: io.Discard, project: "demoapp", provider: "hetzner", dryRun: true}
		var payload struct {
			ExternalCleanup []struct {
				Type string `json:"type"`
			} `json:"external_cleanup"`
		}
		executeCobraJSON(t, a.serverDeleteCmd(), &out, &payload, "webapp")
		for _, resource := range payload.ExternalCleanup {
			if strings.HasPrefix(resource.Type, "tailscale_policy") || resource.Type == "tailscale_ssh_rule" {
				t.Fatalf("shared policy was falsely listed for deletion: %+v", payload.ExternalCleanup)
			}
		}
	})
}

func TestServerDeleteDryRunListsManagedPolicyForEveryProvider(t *testing.T) {
	for _, provider := range []string{"hetzner", "vultr", "digitalocean"} {
		t.Run(provider, func(t *testing.T) {
			createServerReadFixture(t)
			stPath := config.ServerStatePath("demoapp", "webapp")
			st, err := state.Load(stPath)
			if err != nil {
				t.Fatal(err)
			}
			st.Compute.Provider = provider
			st.Compute.ManagedResources = []compute.ManagedResourceRef{{Kind: compute.ManagedResourceAccessPolicy, ID: "policy-1"}}
			if err := state.Save(stPath, st); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			a := &app{stdout: &out, stderr: io.Discard, project: "demoapp", dryRun: true}
			var row serverOperationRow
			executeCobraJSON(t, a.serverDeleteCmd(), &out, &row, "webapp")
			if id, ok := compute.ManagedResourceID(row.ManagedResources, compute.ManagedResourceAccessPolicy); !ok || id != "policy-1" {
				t.Fatalf("managed resources=%+v", row.ManagedResources)
			}
		})
	}
}

func TestServerDeleteConfirmationAndLifecycle(t *testing.T) {
	t.Run("mentions external resources on cancel", func(t *testing.T) {
		createServerReadFixture(t)
		stPath := config.ServerStatePath("demoapp", "webapp")
		st, err := state.Load(stPath)
		if err != nil {
			t.Fatal(err)
		}
		st.Tailscale.NodeID = "node-1"
		if err := state.Save(stPath, st); err != nil {
			t.Fatal(err)
		}
		provider := &powerDeleteFakeProvider{}
		var out, prompts bytes.Buffer
		a := &app{stdin: strings.NewReader("no\n"), stdout: &out, stderr: &prompts, project: "demoapp", provider: "hetzner", providers: providerRegistryForPower(t, provider)}
		cmd := a.serverDeleteCmd()
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"webapp"})
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "cancelled") || provider.deleted {
			t.Fatalf("err=%v deleted=%t", err, provider.deleted)
		}
		if !strings.Contains(prompts.String(), "tracked external provider resources") || !strings.Contains(out.String(), `"status": "planned"`) {
			t.Fatalf("prompts=%q out=%q", prompts.String(), out.String())
		}
	})
	t.Run("reports provider error", func(t *testing.T) {
		createServerReadFixture(t)
		provider := &powerDeleteFakeProvider{deleteDiagnostics: compute.Diagnostics{{Status: compute.Fail, Message: "delete failed"}}}
		a := &app{stdout: io.Discard, stderr: io.Discard, project: "demoapp", provider: "hetzner", yes: true, providers: providerRegistryForPower(t, provider)}
		executeCobraExpectError(t, a.serverDeleteCmd(), "delete failed", "webapp")
	})
	t.Run("removes local state and registry", func(t *testing.T) {
		createServerReadFixture(t)
		provider := &powerDeleteFakeProvider{}
		a := &app{stdout: io.Discard, stderr: io.Discard, project: "demoapp", provider: "hetzner", yes: true, providers: providerRegistryForPower(t, provider)}
		executeCobraOK(t, a.serverDeleteCmd(), nil, "webapp")
		if !provider.deleted {
			t.Fatal("provider delete not called")
		}
		if exists, err := state.Exists(config.Expand(config.ServerStatePath("demoapp", "webapp"))); err != nil || exists {
			t.Fatalf("state still exists=%t err=%v", exists, err)
		}
		reg, err := state.LoadRegistry(config.RegistryPath())
		if err != nil {
			t.Fatal(err)
		}
		if _, exists := reg.Find("demoapp", "webapp"); exists {
			t.Fatal("registry entry not removed")
		}
	})
}

func TestServerDeletePreservesRegistryOnStateAndCleanupErrors(t *testing.T) {
	t.Run("state delete failure", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses directory write permissions")
		}
		createServerReadFixture(t)
		stPath := config.Expand(config.ServerStatePath("demoapp", "webapp"))
		unlock, err := state.LockServerOperation(context.Background(), stPath)
		if err != nil {
			t.Fatal(err)
		}
		unlock()
		stateDir := filepath.Dir(stPath)
		if err := os.Chmod(stateDir, 0o500); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(stateDir, 0o700) }()
		provider := &powerDeleteFakeProvider{}
		a := &app{stdout: io.Discard, stderr: io.Discard, project: "demoapp", provider: "hetzner", yes: true, providers: providerRegistryForPower(t, provider)}
		if err := a.runServerDelete(context.Background(), "webapp"); err == nil || !provider.deleted {
			t.Fatalf("err=%v deleted=%t", err, provider.deleted)
		}
		assertServerRetainedAfterDeleteFailure(t, stPath)
	})
	t.Run("external cleanup failure", func(t *testing.T) {
		createServerReadFixture(t)
		cfg := config.ExampleServer("demoapp", "webapp")
		cfg.Cloudflare.AccountID = "acc"
		if err := config.Save(config.ServerConfigPath("demoapp", "webapp"), cfg); err != nil {
			t.Fatal(err)
		}
		if err := credentials.Save(cfg, credentials.Set{Namespace: "demoapp", Server: "webapp", ServerProvider: "acct", Tailscale: "ts", Cloudflare: "cf"}); err != nil {
			t.Fatal(err)
		}
		stPath := config.ServerStatePath("demoapp", "webapp")
		st, err := state.Load(stPath)
		if err != nil {
			t.Fatal(err)
		}
		st.Cloudflare = state.CloudflareState{TunnelID: "tun-1", Name: "demoapp-webapp", Provenance: state.CloudflareTunnelCreated}
		st.Tailscale.NodeID = "node-1"
		st.Tailscale.PolicyTagOwners = []string{"tag:serverpro-demoapp"}
		if err := state.Save(stPath, st); err != nil {
			t.Fatal(err)
		}
		provider := &powerDeleteFakeProvider{}
		a := &app{stdout: io.Discard, stderr: io.Discard, project: "demoapp", provider: "hetzner", yes: true, providers: providerRegistryForPower(t, provider), services: serviceHooks{
			cleanupClients: successfulDeletePreflightClients,
			deleteTrackedExternalResources: func(_ context.Context, cleanup serverDeleteCleanup) (state.State, error) {
				return cleanup.State, errors.New("cleanup failed")
			},
		}}
		executeCobraExpectError(t, a.serverDeleteCmd(), "cleanup failed", "webapp")
		if !provider.deleted {
			t.Fatal("compute provider delete not attempted")
		}
		assertServerRetainedAfterDeleteFailure(t, stPath)
	})
}

func providerRegistryForPower(t *testing.T, provider compute.Provider) *compute.Registry {
	t.Helper()
	registry := compute.NewRegistry()
	if err := registry.Register(provider); err != nil {
		t.Fatal(err)
	}
	return registry
}
