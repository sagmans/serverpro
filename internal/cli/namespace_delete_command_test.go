package cli

import (
	"bytes"
	"context"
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

func createNamespaceDeleteFixture(t *testing.T, servers []string) *powerDeleteFakeProvider {
	t.Helper()
	createTestHome(t)
	provider := &powerDeleteFakeProvider{}
	reg := state.NewRegistry()
	for _, srv := range servers {
		cfg := config.ExampleServer("demoapp", srv)
		cfg.Admin.Username = "operator"
		cfg.Cloudflare.AccountID = "acc"
		if err := config.Save(config.ServerConfigPath("demoapp", srv), cfg); err != nil {
			t.Fatal(err)
		}
		if err := credentials.Save(cfg, credentials.Set{Namespace: "demoapp", Server: srv, ServerProvider: "acct", Tailscale: "ts", Cloudflare: "cf"}); err != nil {
			t.Fatal(err)
		}
		st := state.State{
			Namespace: "demoapp",
			Server:    srv,
			Compute:   state.ComputeState{Provider: "hetzner", Account: "prod", Namespace: "demoapp", Server: srv, ID: srv + "-id", Name: "demoapp-" + srv, Location: "fsn1", Size: "cpx22", Image: "ubuntu-24.04"},
		}
		if err := state.Save(config.ServerStatePath("demoapp", srv), st); err != nil {
			t.Fatal(err)
		}
		reg.Upsert(state.RegistryEntry{
			Namespace:       "demoapp",
			Server:          srv,
			StatePath:       config.ServerStatePath("demoapp", srv),
			ConfigPath:      config.ServerConfigPath("demoapp", srv),
			CredentialsPath: config.ServerCredentialsPath("demoapp", srv),
		})
	}
	reg.UpsertNamespace("demoapp")
	if err := state.SaveRegistry(config.RegistryPath(), reg); err != nil {
		t.Fatal(err)
	}
	return provider
}

func newTestNamespaceDeleteApp(t *testing.T, provider *powerDeleteFakeProvider, dryRun bool) *app {
	t.Helper()
	return &app{
		stdin:     strings.NewReader(""),
		stdout:    io.Discard,
		stderr:    io.Discard,
		dryRun:    dryRun,
		yes:       !dryRun,
		providers: providerRegistryForPower(t, provider),
	}
}

func seedNamespaceDeleteWebExternals(t *testing.T, servers []string) *powerDeleteFakeProvider {
	t.Helper()
	provider := createNamespaceDeleteFixture(t, servers)
	stPath := config.ServerStatePath("demoapp", "web")
	st, err := state.Load(stPath)
	if err != nil {
		t.Fatal(err)
	}
	st.Cloudflare = state.CloudflareState{TunnelID: "tun-web", Name: "demoapp-web", Provenance: state.CloudflareTunnelCreated}
	st.Tailscale.NodeID = "node-web"
	if err := state.Save(stPath, st); err != nil {
		t.Fatal(err)
	}
	return provider
}

func TestNamespaceDeleteDryRunShowsPlanWithoutMutations(t *testing.T) {
	provider := seedNamespaceDeleteWebExternals(t, []string{"web", "api"})
	var out bytes.Buffer
	a := newTestNamespaceDeleteApp(t, provider, true)
	a.stdout = &out
	var row namespaceDeleteRow
	executeCobraJSON(t, a.namespaceDeleteCmd(), &out, &row, "demoapp")
	if provider.deleted {
		t.Fatal("dry-run deleted provider resource")
	}
	assertNamespaceDeletePlan(t, row)
	reg, err := state.LoadRegistry(config.RegistryPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reg.Find("demoapp", "web"); !ok {
		t.Fatal("registry entry removed during dry-run")
	}
	if _, err := os.Stat(config.ServerStatePath("demoapp", "web")); err != nil {
		t.Fatalf("state removed during dry-run: %v", err)
	}
}

func assertNamespaceDeletePlan(t *testing.T, row namespaceDeleteRow) {
	t.Helper()
	if row.Status != "planned" || !row.DryRun || row.Namespace != "demoapp" || row.ServerCount != 2 || len(row.Servers) != 2 || len(row.LocalCleanup) != 2 {
		t.Fatalf("bad plan row: %+v", row)
	}
	var webPlan namespaceDeleteServerPlan
	for _, s := range row.Servers {
		if s.Server == "web" {
			webPlan = s
		}
	}
	if webPlan.Server != "web" || webPlan.Provider != "hetzner" || webPlan.ComputeServer != "demoapp-web" {
		t.Fatalf("bad web plan: %+v", webPlan)
	}
	for _, r := range webPlan.ExternalCleanup {
		if r.Type == deleteResourceCloudflareTunnel && r.ID == "tun-web" {
			return
		}
	}
	t.Fatalf("missing cloudflare tunnel in external cleanup: %+v", webPlan.ExternalCleanup)
}

func TestNamespaceDeleteDryRunPlansMissingServerStateAsLocalOnly(t *testing.T) {
	provider := createNamespaceDeleteFixture(t, []string{"web", "stale"})
	if err := os.Remove(config.ServerStatePath("demoapp", "stale")); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	a := newTestNamespaceDeleteApp(t, provider, true)
	a.stdout = &out
	var row namespaceDeleteRow
	executeCobraJSON(t, a.namespaceDeleteCmd(), &out, &row, "demoapp")
	if provider.deleted || row.ServerCount != 2 || len(row.Servers) != 2 {
		t.Fatalf("deleted=%t row=%+v", provider.deleted, row)
	}
	for _, plan := range row.Servers {
		if plan.Server == "stale" {
			if plan.Provider != "" || len(plan.ExternalCleanup) != 0 || plan.StatePath != config.Expand(config.ServerStatePath("demoapp", "stale")) || plan.ConfigPath == "" || plan.CredentialsPath == "" {
				t.Fatalf("bad stale plan: %+v", plan)
			}
			return
		}
	}
	t.Fatalf("missing stale server plan: %+v", row.Servers)
}

func TestNamespaceDeleteValidationAndCancellation(t *testing.T) {
	t.Run("unknown namespace", func(t *testing.T) {
		createTestHome(t)
		executeCobraExpectError(t, New(), `namespace "missing" not found`, "namespace", "delete", "missing")
	})
	t.Run("non-interactive requires yes", func(t *testing.T) {
		createNamespaceDeleteFixture(t, []string{"web"})
		executeCobraExpectError(t, New(), "--yes required", "--non-interactive", "namespace", "delete", "demoapp")
	})
	t.Run("confirmation cancelled", func(t *testing.T) {
		provider := createNamespaceDeleteFixture(t, []string{"web"})
		var out bytes.Buffer
		cmd := New()
		cmd.SetIn(strings.NewReader("no\n"))
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"namespace", "delete", "demoapp"})
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "cancelled") || provider.deleted || !strings.Contains(out.String(), `"status": "planned"`) {
			t.Fatalf("err=%v deleted=%t out=%s", err, provider.deleted, out.String())
		}
	})
}

func TestNamespaceDeleteRecursiveDeletesServersAndNamespace(t *testing.T) {
	provider := createNamespaceDeleteFixture(t, []string{"web", "api"})
	var out bytes.Buffer
	a := newTestNamespaceDeleteApp(t, provider, false)
	a.stdout = &out
	var row namespaceDeleteRow
	executeCobraJSON(t, a.namespaceDeleteCmd(), &out, &row, "demoapp")
	if provider.deletedCount != 2 || row.Status != "complete" || row.Namespace != "demoapp" || row.ServerCount != 2 {
		t.Fatalf("deleted=%d row=%+v", provider.deletedCount, row)
	}
	reg, err := state.LoadRegistry(config.RegistryPath())
	if err != nil || namespaceExists(reg, "demoapp") {
		t.Fatalf("namespace remained or load err=%v", err)
	}
	for _, srv := range []string{"web", "api"} {
		if _, ok := reg.Find("demoapp", srv); ok {
			t.Fatalf("server %s still in registry", srv)
		}
		if exists, err := state.Exists(config.Expand(config.ServerStatePath("demoapp", srv))); err != nil || exists {
			t.Fatalf("state for %s still exists=%t err=%v", srv, exists, err)
		}
	}
	for _, dir := range []string{config.NamespaceConfigDir("demoapp"), config.NamespaceStateDir("demoapp")} {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("namespace dir %s still exists: %v", dir, err)
		}
	}
}

func TestNamespaceDeleteStopsOnServerProviderError(t *testing.T) {
	provider := createNamespaceDeleteFixture(t, []string{"web", "api"})
	provider.deleteDiagnostics = compute.Diagnostics{{Status: compute.Fail, Message: "provider delete failed"}}
	a := newTestNamespaceDeleteApp(t, provider, false)
	executeCobraExpectError(t, a.namespaceDeleteCmd(), "provider delete failed", "demoapp")
	if provider.deletedCount != 1 {
		t.Fatalf("expected 1 provider delete attempt, got %d", provider.deletedCount)
	}
	reg, err := state.LoadRegistry(config.RegistryPath())
	if err != nil || !namespaceExists(reg, "demoapp") {
		t.Fatalf("namespace removed despite failure err=%v", err)
	}
	for _, dir := range []string{config.NamespaceConfigDir("demoapp"), config.NamespaceStateDir("demoapp")} {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			t.Fatalf("namespace dir %s removed despite failure", dir)
		}
	}
}

func TestNamespaceDeleteRemovesLeftoverConfigAndRunsExternalCleanup(t *testing.T) {
	t.Run("leftover config credentials", func(t *testing.T) {
		provider := createNamespaceDeleteFixture(t, []string{"web"})
		leftover := filepath.Join(config.NamespaceConfigDir("demoapp"), "leftover.yaml")
		if err := os.WriteFile(leftover, []byte("old config"), 0o600); err != nil {
			t.Fatal(err)
		}
		a := newTestNamespaceDeleteApp(t, provider, false)
		executeCobraOK(t, a.namespaceDeleteCmd(), nil, "demoapp")
		if !provider.deleted {
			t.Fatal("provider delete not called")
		}
		if _, err := os.Stat(config.NamespaceConfigDir("demoapp")); !os.IsNotExist(err) {
			t.Fatalf("namespace config dir still exists: %v", err)
		}
	})
	t.Run("external cleanup per server", func(t *testing.T) {
		provider := seedNamespaceDeleteWebExternals(t, []string{"web"})
		cleanupCalls := 0
		a := newTestNamespaceDeleteApp(t, provider, false)
		a.services = serviceHooks{
			cleanupClients: successfulDeletePreflightClients,
			deleteTrackedExternalResources: func(_ context.Context, cleanup serverDeleteCleanup) (state.State, error) {
				cleanupCalls++
				return cleanup.State, nil
			},
		}
		executeCobraOK(t, a.namespaceDeleteCmd(), nil, "demoapp")
		if cleanupCalls != 1 {
			t.Fatalf("expected 1 external cleanup call, got %d", cleanupCalls)
		}
	})
}
