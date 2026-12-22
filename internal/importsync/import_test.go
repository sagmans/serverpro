package importsync

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/config"
	"github.com/sagmans/serverpro/internal/credentials"
	"github.com/sagmans/serverpro/internal/ownership"
	"github.com/sagmans/serverpro/internal/privatefile"
	"github.com/sagmans/serverpro/internal/state"
)

const importOperationLockProbe = 50 * time.Millisecond

func TestBuildImportConfigStoresOperatorAuthForFreshImports(t *testing.T) {
	// Fresh imports must inherit the store-by-default admin flag so imported
	// servers prompt for the sudo password at most once.
	cfg := buildImportConfig(Candidate{Namespace: "demo", Server: "web"}, ImportOptions{})
	if !cfg.Admin.StoreConsolePassword {
		t.Fatal("fresh import config must store the console password")
	}
}

func TestImportAllWritesLocalArtifacts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	stateRegistryPath = defaultRegistryPath
	candidate := Candidate{
		Provider:  "hetzner",
		ID:        "42",
		Name:      "demo-web",
		Namespace: "demo",
		Server:    "web",
		Location:  "fsn1",
		Size:      "cx23",
		Image:     "ubuntu-24.04",
		LabelsOK:  true,
		Record: compute.ServerRecord{
			Provider: "hetzner",
			ID:       "42",
			Name:     "demo-web",
			Labels:   ownership.ProviderLabels("demo", "web", nil),
			ProviderState: map[string]string{
				"access_policy_id": "9",
			},
		},
	}
	results, err := ImportAll(context.Background(), ImportOptions{
		Candidates:     []Candidate{candidate},
		ProviderToken:  "provider-token",
		TailscaleToken: "ts-token",
		AdminUser:      "ops",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Status != "imported" {
		t.Fatalf("results=%+v", results)
	}
	assertImportedArtifacts(t, home)
}

func assertImportedArtifacts(t *testing.T, home string) {
	t.Helper()
	assertImportedStateAndRegistry(t, home)
	assertImportedConfigAndCreds(t)
}

func assertImportedStateAndRegistry(t *testing.T, home string) {
	t.Helper()
	st, err := state.Load(config.ServerStatePath("demo", "web"))
	if err != nil {
		t.Fatal(err)
	}
	policyID, ok := compute.ManagedResourceID(st.Compute.ManagedResources, compute.ManagedResourceAccessPolicy)
	if st.Compute.ID != "42" || st.Compute.Provider != "hetzner" || st.Tailscale.Tailnet != config.Default().Access.Tailscale.Tailnet || !ok || policyID != "9" || len(st.Compute.ProviderState) != 0 {
		t.Fatalf("state=%+v", st)
	}
	reg, err := state.LoadRegistry(config.RegistryPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reg.Find("demo", "web"); !ok {
		t.Fatal("registry missing entry")
	}
	if _, err := os.Stat(filepath.Join(home, ".config/serverpro/namespaces/demo/servers/web/credentials.json")); err != nil {
		t.Fatal(err)
	}
}

func assertImportedConfigAndCreds(t *testing.T) {
	t.Helper()
	cfg, err := config.Load(config.ServerConfigPath("demo", "web"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Compute.Name != "demo-web" || cfg.Namespace != "demo" || cfg.Admin.Username != "ops" {
		t.Fatalf("config=%+v", cfg)
	}
	creds, err := credentials.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if creds.ServerProvider != "provider-token" || creds.Tailscale != "ts-token" {
		t.Fatalf("creds=%+v", creds)
	}
}

func TestEnrichImportArtifactsAppliesOptionalProviderEvidence(t *testing.T) {
	candidate := importTestCandidate()
	opts := ImportOptions{
		Tailnet:        "example.ts.net",
		WithTailscale:  true,
		WithCloudflare: true,
		EnrichTailscale: func(context.Context, Candidate, config.Config) (state.TailscaleState, error) {
			return state.TailscaleState{NodeID: "node-1"}, nil
		},
		EnrichCloudflare: func(context.Context, Candidate, config.Config) (state.CloudflareState, error) {
			return state.CloudflareState{TunnelID: "tunnel-1", Name: "demo-web"}, nil
		},
	}
	cfg, st, err := enrichImportArtifacts(context.Background(), candidate, opts)
	if err != nil {
		t.Fatal(err)
	}
	if st.Tailscale.NodeID != "node-1" || st.Tailscale.Tailnet != opts.Tailnet || st.Cloudflare.TunnelID != "tunnel-1" {
		t.Fatalf("state=%+v", st)
	}
	if cfg.Network.Ingress != "cloudflare-tunnel" || !cfg.Cloudflare.Tunnel.Enabled || !cfg.Cloudflare.Tunnel.CreateConnectorOnly || cfg.Cloudflare.Tunnel.Name != "demo-web" {
		t.Fatalf("config=%+v", cfg)
	}
}

func TestEnrichImportArtifactsStopsOnProviderFailure(t *testing.T) {
	providerErr := errors.New("provider enrichment failed")
	for _, test := range []struct {
		name string
		opts ImportOptions
	}{
		{name: "tailscale", opts: ImportOptions{WithTailscale: true, EnrichTailscale: func(context.Context, Candidate, config.Config) (state.TailscaleState, error) {
			return state.TailscaleState{}, providerErr
		}}},
		{name: "cloudflare", opts: ImportOptions{WithCloudflare: true, EnrichCloudflare: func(context.Context, Candidate, config.Config) (state.CloudflareState, error) {
			return state.CloudflareState{}, providerErr
		}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := enrichImportArtifacts(context.Background(), importTestCandidate(), test.opts); !errors.Is(err, providerErr) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestImportAllSkipsExistingWithoutForce(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	stateRegistryPath = defaultRegistryPath
	stPath := config.ServerStatePath("demo", "web")
	if err := state.Save(stPath, state.State{Namespace: "demo", Server: "web", Compute: state.ComputeState{ID: "1"}}); err != nil {
		t.Fatal(err)
	}
	results, err := ImportAll(context.Background(), ImportOptions{
		Candidates: []Candidate{{
			Provider: "hetzner", ID: "42", Name: "demo-web", Namespace: "demo", Server: "web", LabelsOK: true,
			Record: compute.ServerRecord{ID: "42", Name: "demo-web", Labels: ownership.ProviderLabels("demo", "web", nil)},
		}},
		ProviderToken: "token",
	})
	if err != nil {
		t.Fatal(err)
	}
	if results[0].Status != "skipped" {
		t.Fatalf("results=%+v", results)
	}
}

func seedForceImportServer(t *testing.T) (string, string, time.Time) {
	t.Helper()
	cfgPath := config.ServerConfigPath("demo", "web")
	cfg := config.ExampleServer("demo", "web")
	cfg.Admin.Username = "old-admin"
	cfg.Network.Egress.Mode = "open"
	cfg.Access.Tailscale.Tags = []string{"tag:serverpro-demo", "tag:serverpro-demo-web"}
	cfg.Cloudflare.AccountID = "old-account"
	cfg.Cloudflare.Tunnel.Enabled = true
	cfg.Cloudflare.Tunnel.CreateConnectorOnly = true
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	stPath := config.ServerStatePath("demo", "web")
	createdAt := time.Date(2026, time.July, 1, 0, 0, 0, 0, time.UTC)
	if err := state.Save(stPath, state.State{
		Namespace: "demo",
		Server:    "web",
		Compute:   state.ComputeState{Provider: "vultr", ID: "old-id"},
		Tailscale: state.TailscaleState{
			Tailnet:         config.TokenDefaultTailnet,
			NodeID:          "old-node",
			AuthKeyID:       "auth-key",
			Tags:            []string{"tag:serverpro-demo", "tag:serverpro-demo-web"},
			PolicyTagOwners: []string{"tag:serverpro-demo-web"},
			PolicySSHRule:   true,
			PolicySSHTags:   []string{"tag:serverpro-demo", "tag:serverpro-demo-web"},
		},
		Cloudflare: state.CloudflareState{TunnelID: "tunnel-1", Name: "demo-web", Provenance: state.CloudflareTunnelCreated},
		Ingress:    []state.IngressState{{Type: "cloudflare-tunnel", Hostname: "app.example.com", Status: "pending"}},
		CreatedAt:  createdAt,
	}); err != nil {
		t.Fatal(err)
	}
	return cfgPath, stPath, createdAt
}

func assertForceImportPreservedIntent(t *testing.T, cfgPath, stPath, wantSize string, createdAt time.Time) {
	t.Helper()
	assertForceImportConfig(t, cfgPath, wantSize)
	assertForceImportState(t, stPath, createdAt)
}

func assertForceImportConfig(t *testing.T, cfgPath, wantSize string) {
	t.Helper()
	gotCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if gotCfg.Admin.Username != "new-admin" || gotCfg.Compute.Size != wantSize || gotCfg.Access.Tailscale.Tailnet != "example.ts.net" || gotCfg.Cloudflare.AccountID != "new-account" {
		t.Fatalf("explicit refresh not applied: %+v", gotCfg)
	}
	if gotCfg.Network.Egress.Mode != "open" || !gotCfg.Cloudflare.Tunnel.CreateConnectorOnly || strings.Join(gotCfg.Access.Tailscale.Tags, ",") != "tag:serverpro-demo,tag:serverpro-demo-web" {
		t.Fatalf("operator intent not preserved: %+v", gotCfg)
	}
}

func assertForceImportState(t *testing.T, stPath string, createdAt time.Time) {
	t.Helper()
	gotState, err := state.Load(stPath)
	if err != nil {
		t.Fatal(err)
	}
	if gotState.Compute.ID != "new-id" || gotState.Tailscale.NodeID != "new-node" || gotState.Tailscale.Tailnet != "example.ts.net" {
		t.Fatalf("live identity not refreshed: %+v", gotState)
	}
	if gotState.Tailscale.AuthKeyID != "auth-key" || strings.Join(gotState.Tailscale.PolicyTagOwners, ",") != "tag:serverpro-demo-web" || !gotState.Tailscale.PolicySSHRule || strings.Join(gotState.Tailscale.PolicySSHTags, ",") != "tag:serverpro-demo,tag:serverpro-demo-web" {
		t.Fatalf("ownership evidence not preserved: %+v", gotState.Tailscale)
	}
	if gotState.Cloudflare.Provenance != state.CloudflareTunnelCreated || len(gotState.Ingress) != 1 || !gotState.CreatedAt.Equal(createdAt) {
		t.Fatalf("local state intent not preserved: %+v", gotState)
	}
}

func TestImportAllForcePreservesExistingIntentAndOwnershipEvidence(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	stateRegistryPath = defaultRegistryPath
	cfgPath, stPath, createdAt := seedForceImportServer(t)
	candidate := importTestCandidate()
	candidate.Provider = "vultr"
	candidate.ID = "new-id"
	candidate.Size = "vc2-2c-4gb"
	candidate.Record.ID = candidate.ID
	results, err := ImportAll(context.Background(), ImportOptions{
		Candidates:       []Candidate{candidate},
		ProviderToken:    "provider-token",
		TailscaleToken:   "tailscale-token",
		CloudflareToken:  "cloudflare-token",
		CloudflareAcctID: "new-account",
		AdminUser:        "new-admin",
		Tailnet:          "example.ts.net",
		WithTailscale:    true,
		WithCloudflare:   true,
		Force:            true,
		EnrichTailscale: func(context.Context, Candidate, config.Config) (state.TailscaleState, error) {
			return state.TailscaleState{NodeID: "new-node", Name: "demo-web.example.ts.net", Tags: []string{"tag:serverpro-demo", "tag:serverpro-demo-web"}}, nil
		},
		EnrichCloudflare: func(context.Context, Candidate, config.Config) (state.CloudflareState, error) {
			return state.CloudflareState{TunnelID: "tunnel-1", Name: "demo-web", Provenance: state.CloudflareTunnelImported}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Status != "imported" {
		t.Fatalf("results=%+v", results)
	}
	assertForceImportPreservedIntent(t, cfgPath, stPath, candidate.Size, createdAt)
}

func TestImportAllForcePreservesExistingCredentialsWhenTokensOmitted(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	stateRegistryPath = defaultRegistryPath
	cfg := config.ExampleServer("demo", "web")
	if err := config.Save(config.ServerConfigPath("demo", "web"), cfg); err != nil {
		t.Fatal(err)
	}
	if err := credentials.Save(cfg, credentials.Set{ServerProvider: "old-provider-token", Tailscale: "existing-tailscale-token"}); err != nil {
		t.Fatal(err)
	}
	if err := state.Save(config.ServerStatePath("demo", "web"), state.State{
		Namespace: "demo",
		Server:    "web",
		Compute:   state.ComputeState{Provider: "hetzner", ID: "42"},
	}); err != nil {
		t.Fatal(err)
	}
	results, err := ImportAll(context.Background(), ImportOptions{
		Candidates:    []Candidate{importTestCandidate()},
		ProviderToken: "new-provider-token",
		Force:         true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Status != "imported" {
		t.Fatalf("results=%+v", results)
	}
	got, err := credentials.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got.ServerProvider != "new-provider-token" || got.Tailscale != "existing-tailscale-token" {
		t.Fatalf("credentials not merged safely: %+v", got)
	}
}

func seedDisabledTailscaleServer(t *testing.T, saveCreds bool) (Candidate, string, string) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	stateRegistryPath = defaultRegistryPath
	candidate := importTestCandidate()
	cfgPath := config.ServerConfigPath("demo", "web")
	cfg := config.ExampleServer("demo", "web")
	cfg.Access.Tailscale.Enabled = false
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if saveCreds {
		if err := credentials.SavePartial(cfg, credentials.Set{ServerProvider: "provider-token"}); err != nil {
			t.Fatal(err)
		}
	}
	stPath := config.ServerStatePath("demo", "web")
	if err := state.Save(stPath, state.State{
		Namespace: "demo",
		Server:    "web",
		Compute:   state.ComputeState{Provider: "hetzner", ID: "42"},
	}); err != nil {
		t.Fatal(err)
	}
	return candidate, cfgPath, stPath
}

func TestImportAllForceRepairsDisabledMandatoryTailscaleAccess(t *testing.T) {
	candidate, cfgPath, stPath := seedDisabledTailscaleServer(t, false)
	results, err := ImportAll(context.Background(), ImportOptions{
		Candidates:     []Candidate{candidate},
		ProviderToken:  "provider-token",
		TailscaleToken: "tailscale-token",
		WithTailscale:  true,
		Force:          true,
		EnrichTailscale: func(context.Context, Candidate, config.Config) (state.TailscaleState, error) {
			return state.TailscaleState{Name: "demo-web.example.ts.net", NodeID: "node-1"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Status != "imported" {
		t.Fatalf("results=%+v", results)
	}
	gotCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("repaired config remains invalid: %v", err)
	}
	if !gotCfg.Access.Tailscale.Enabled || !gotCfg.Access.Tailscale.SSH {
		t.Fatalf("mandatory Tailscale access not repaired: %+v", gotCfg.Access.Tailscale)
	}
	gotState, err := state.Load(stPath)
	if err != nil {
		t.Fatal(err)
	}
	if gotState.Tailscale.Name != "demo-web.example.ts.net" || gotState.Tailscale.NodeID != "node-1" {
		t.Fatalf("Tailscale identity not enriched: %+v", gotState.Tailscale)
	}
}

func TestImportAllResumeRepairsDisabledMandatoryTailscaleAccess(t *testing.T) {
	candidate, cfgPath, stPath := seedDisabledTailscaleServer(t, true)
	if err := privatefile.AtomicWriteJSON(importMarkerPath(stPath), markerForCandidate(candidate), privatefile.WriteOptions{Sync: true}); err != nil {
		t.Fatal(err)
	}
	results, err := ImportAll(context.Background(), ImportOptions{
		Candidates:    []Candidate{candidate},
		ProviderToken: "provider-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Status != "imported" {
		t.Fatalf("results=%+v", results)
	}
	gotCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("resumed config remains invalid: %v", err)
	}
	if !gotCfg.Access.Tailscale.Enabled || !gotCfg.Access.Tailscale.SSH {
		t.Fatalf("mandatory Tailscale access not repaired: %+v", gotCfg.Access.Tailscale)
	}
}

func importTestCandidate() Candidate {
	return Candidate{
		Provider: "hetzner", ID: "42", Name: "demo-web", Namespace: "demo", Server: "web", LabelsOK: true,
		Record: compute.ServerRecord{ID: "42", Name: "demo-web", Labels: ownership.ProviderLabels("demo", "web", nil)},
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
