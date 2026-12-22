package importsync

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/config"
	"github.com/sagmans/serverpro/internal/ownership"
	"github.com/sagmans/serverpro/internal/state"
)

func TestImportAllForceDoesNotTransferCloudflareOwnership(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	stateRegistryPath = defaultRegistryPath
	cfg := config.ExampleServer("demo", "web")
	cfg.Admin.Username = "ops"
	if err := config.Save(config.ServerConfigPath("demo", "web"), cfg); err != nil {
		t.Fatal(err)
	}
	if err := state.Save(config.ServerStatePath("demo", "web"), state.State{
		Namespace:  "demo",
		Server:     "web",
		Compute:    state.ComputeState{Provider: "vultr", ID: "old-id"},
		Cloudflare: state.CloudflareState{TunnelID: "old-tunnel", Name: "demo-web", Provenance: state.CloudflareTunnelCreated},
	}); err != nil {
		t.Fatal(err)
	}
	results, err := ImportAll(context.Background(), ImportOptions{
		Candidates:      []Candidate{importTestCandidate()},
		ProviderToken:   "provider-token",
		TailscaleToken:  "tailscale-token",
		CloudflareToken: "cloudflare-token",
		AdminUser:       "ops",
		WithCloudflare:  true,
		Force:           true,
		EnrichCloudflare: func(context.Context, Candidate, config.Config) (state.CloudflareState, error) {
			return state.CloudflareState{TunnelID: "new-tunnel", Name: "demo-web", Provenance: state.CloudflareTunnelImported}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Status != "imported" {
		t.Fatalf("results=%+v", results)
	}
	got, err := state.Load(config.ServerStatePath("demo", "web"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Cloudflare.TunnelID != "new-tunnel" || got.Cloudflare.Provenance != state.CloudflareTunnelImported {
		t.Fatalf("cloudflare state=%+v", got.Cloudflare)
	}
}

func TestImportAllForceRejectsMalformedExistingConfig(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	stateRegistryPath = defaultRegistryPath
	cfgPath := config.ServerConfigPath("demo", "web")
	cfg := config.ExampleServer("demo", "web")
	cfg.Admin.Username = "ops"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	malformed := []byte("namespace: [\n")
	if err := os.WriteFile(cfgPath, malformed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := state.Save(config.ServerStatePath("demo", "web"), state.State{Namespace: "demo", Server: "web", Compute: state.ComputeState{ID: "old-id"}}); err != nil {
		t.Fatal(err)
	}
	results, err := ImportAll(context.Background(), ImportOptions{
		Candidates:    []Candidate{importTestCandidate()},
		ProviderToken: "provider-token",
		AdminUser:     "ops",
		Force:         true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Status != "failed" || !strings.Contains(results[0].Reason, "load existing config") {
		t.Fatalf("results=%+v", results)
	}
	body, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != string(malformed) {
		t.Fatalf("malformed config was replaced: %q", body)
	}
}

func TestImportAllForceRejectsConcurrentConfigEdit(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	stateRegistryPath = defaultRegistryPath
	cfgPath := config.ServerConfigPath("demo", "web")
	cfg := config.ExampleServer("demo", "web")
	cfg.Admin.Username = "ops"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := state.Save(config.ServerStatePath("demo", "web"), state.State{Namespace: "demo", Server: "web", Compute: state.ComputeState{ID: "old-id"}}); err != nil {
		t.Fatal(err)
	}
	replacement := cfg
	replacement.Network.Egress.Mode = "open"
	results, err := ImportAll(context.Background(), ImportOptions{
		Candidates:     []Candidate{importTestCandidate()},
		ProviderToken:  "provider-token",
		TailscaleToken: "tailscale-token",
		AdminUser:      "ops",
		Force:          true,
		beforeWrite: func(stage importWriteStage) error {
			if stage == importWriteConfig {
				return config.Save(cfgPath, replacement)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Status != "failed" || !strings.Contains(results[0].Reason, config.ErrSourceChanged.Error()) {
		t.Fatalf("results=%+v", results)
	}
	got, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if got.Network.Egress.Mode != "open" {
		t.Fatalf("concurrent config was replaced: %+v", got.Network.Egress)
	}
}

func TestImportAllForceRetryPreservesExistingIntent(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	stateRegistryPath = defaultRegistryPath
	cfgPath := config.ServerConfigPath("demo", "web")
	cfg := config.ExampleServer("demo", "web")
	cfg.Admin.Username = "ops"
	cfg.Network.Egress.Mode = "open"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	stPath := config.ServerStatePath("demo", "web")
	if err := state.Save(stPath, state.State{
		Namespace: "demo",
		Server:    "web",
		Compute:   state.ComputeState{ID: "old-id"},
		Tailscale: state.TailscaleState{PolicyTagOwners: []string{"tag:serverpro-demo"}},
	}); err != nil {
		t.Fatal(err)
	}
	candidate := importTestCandidate()
	failed, err := ImportAll(context.Background(), ImportOptions{
		Candidates:     []Candidate{candidate},
		ProviderToken:  "provider-token",
		TailscaleToken: "tailscale-token",
		AdminUser:      "ops",
		Force:          true,
		beforeWrite: func(stage importWriteStage) error {
			if stage == importWriteCredentials {
				return errors.New("credential storage unavailable")
			}
			return nil
		},
	})
	if err != nil || len(failed) != 1 || failed[0].Status != "failed" {
		t.Fatalf("failed attempt=%+v err=%v", failed, err)
	}
	retried, err := ImportAll(context.Background(), ImportOptions{
		Candidates:     []Candidate{candidate},
		ProviderToken:  "provider-token",
		TailscaleToken: "tailscale-token",
		AdminUser:      "ops",
	})
	if err != nil || len(retried) != 1 || retried[0].Status != "imported" {
		t.Fatalf("retry=%+v err=%v", retried, err)
	}
	gotCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	gotState, err := state.Load(stPath)
	if err != nil {
		t.Fatal(err)
	}
	if gotCfg.Network.Egress.Mode != "open" || strings.Join(gotState.Tailscale.PolicyTagOwners, ",") != "tag:serverpro-demo" {
		t.Fatalf("retry lost preserved intent: config=%+v state=%+v", gotCfg.Network.Egress, gotState.Tailscale)
	}
}

func TestImportAllReturnsStateStatErrors(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	stateRegistryPath = defaultRegistryPath
	results, err := ImportAll(context.Background(), ImportOptions{
		Candidates:    []Candidate{{Provider: "hetzner", ID: "1", Namespace: "invalid\x00namespace", Server: "web", LabelsOK: true}},
		ProviderToken: "provider-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Status != "failed" || !strings.Contains(results[0].Reason, "check local state") {
		t.Fatalf("stat error result = %+v", results)
	}
}

func assertImportWaitsForLock(t *testing.T, lockLabel, tailnet string, unlock func()) {
	t.Helper()
	reachedWrite := make(chan struct{})
	done := make(chan []Result, 1)
	go func() {
		results, _ := ImportAll(context.Background(), ImportOptions{
			Candidates: []Candidate{importTestCandidate()}, ProviderToken: "token", Tailnet: tailnet,
			beforeWrite: func(stage importWriteStage) error {
				if stage == importWriteMarker {
					close(reachedWrite)
				}
				return nil
			},
		})
		done <- results
	}()
	select {
	case <-reachedWrite:
		unlock()
		<-done
		t.Fatalf("import reached local mutation while %s lock was held", lockLabel)
	case <-time.After(importOperationLockProbe):
	}
	unlock()
	select {
	case results := <-done:
		if len(results) != 1 || results[0].Status != "imported" {
			t.Fatalf("import did not resume after %s lock release: %+v", lockLabel, results)
		}
	case <-time.After(time.Second):
		t.Fatalf("import did not resume after %s lock release", lockLabel)
	}
}

func TestImportAllWaitsForExistingServerOperation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	stateRegistryPath = defaultRegistryPath
	stPath := config.ServerStatePath("demo", "web")
	unlock, err := state.LockServerOperation(context.Background(), stPath)
	if err != nil {
		t.Fatal(err)
	}
	assertImportWaitsForLock(t, "server operation", "", unlock)
}

func TestImportAllWaitsForNamespaceOperation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	stateRegistryPath = defaultRegistryPath
	unlock, err := state.LockNamespaceOperationExclusive(context.Background(), defaultRegistryPath(), "demo")
	if err != nil {
		t.Fatal(err)
	}
	assertImportWaitsForLock(t, "namespace operation", "", unlock)
}

func TestImportAllWaitsForMatchingTailnetPolicyOperation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	stateRegistryPath = defaultRegistryPath
	tailnet := "example.ts.net"
	unlock, err := state.LockTailnetPolicy(context.Background(), config.RegistryPath(), tailnet)
	if err != nil {
		t.Fatal(err)
	}
	assertImportWaitsForLock(t, "tailnet policy", tailnet, unlock)
}

func TestImportAllDryRunDoesNotWrite(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	stateRegistryPath = defaultRegistryPath
	results, err := ImportAll(context.Background(), ImportOptions{
		Candidates: []Candidate{{
			Provider: "hetzner", ID: "42", Name: "demo-web", Namespace: "demo", Server: "web", LabelsOK: true,
			Record: compute.ServerRecord{ID: "42", Labels: ownership.ProviderLabels("demo", "web", nil)},
		}},
		ProviderToken: "token",
		DryRun:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if results[0].Status != "planned" {
		t.Fatalf("results=%+v", results)
	}
	exists, err := state.Exists(config.ServerStatePath("demo", "web"))
	if err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("dry-run wrote state")
	}
}

func TestImportAllRejectsDuplicateOwnership(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	_, err := ImportAll(context.Background(), ImportOptions{
		Candidates: []Candidate{
			{Provider: "hetzner", ID: "1", Namespace: "demo", Server: "web", LabelsOK: true},
			{Provider: "hetzner", ID: "2", Namespace: "demo", Server: "web", LabelsOK: true},
		},
		ProviderToken: "token",
	})
	if err == nil {
		t.Fatal("expected duplicate ownership error")
	}
}

func TestImportAllWriteStageFailuresAreAbsentOrMarkedResumable(t *testing.T) {
	stages := []importWriteStage{importWriteMarker, importWriteConfig, importWriteCredentials, importWriteState, importWriteRegistry}
	for _, stage := range stages {
		t.Run(string(stage), func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			stateRegistryPath = defaultRegistryPath
			stageErr := errors.New("injected stage failure")
			results, err := ImportAll(context.Background(), ImportOptions{
				Candidates:    []Candidate{importTestCandidate()},
				ProviderToken: "token",
				beforeWrite: func(got importWriteStage) error {
					if got == stage {
						return stageErr
					}
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(results) != 1 || results[0].Status != "failed" || !strings.Contains(results[0].Reason, stageErr.Error()) {
				t.Fatalf("results=%+v", results)
			}
			stPath := config.ServerStatePath("demo", "web")
			markerExists := fileExists(importMarkerPath(stPath))
			artifactsExist := fileExists(config.ServerConfigPath("demo", "web")) ||
				fileExists(config.ServerCredentialsPath("demo", "web")) || fileExists(stPath) || fileExists(config.RegistryPath())
			if stage == importWriteMarker {
				if markerExists || artifactsExist {
					t.Fatalf("marker-stage failure published files: marker=%t artifacts=%t", markerExists, artifactsExist)
				}
			} else if !markerExists {
				t.Fatalf("stage %q left artifacts without recovery marker", stage)
			} else if markerBody, err := os.ReadFile(importMarkerPath(stPath)); err != nil {
				t.Fatal(err)
			} else if strings.Contains(string(markerBody), "token") {
				t.Fatalf("recovery marker exposed credential: %s", markerBody)
			}
		})
	}
}

func TestImportAllRetryAfterRegistryFailureCompletesWithoutForce(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	stateRegistryPath = defaultRegistryPath
	candidate := importTestCandidate()
	failed, err := ImportAll(context.Background(), ImportOptions{
		Candidates: []Candidate{candidate}, ProviderToken: "token",
		beforeWrite: func(stage importWriteStage) error {
			if stage == importWriteRegistry {
				return errors.New("registry unavailable")
			}
			return nil
		},
	})
	if err != nil || failed[0].Status != "failed" {
		t.Fatalf("failed attempt=%+v err=%v", failed, err)
	}
	stPath := config.ServerStatePath("demo", "web")
	if !fileExists(stPath) || !fileExists(importMarkerPath(stPath)) {
		t.Fatal("registry failure did not leave resumable state")
	}

	retried, err := ImportAll(context.Background(), ImportOptions{Candidates: []Candidate{candidate}, ProviderToken: "token"})
	if err != nil || retried[0].Status != "imported" {
		t.Fatalf("retry=%+v err=%v", retried, err)
	}
	reg, err := state.LoadRegistry(config.RegistryPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, found := reg.Find("demo", "web"); !found || fileExists(importMarkerPath(stPath)) {
		t.Fatalf("retry did not commit registry and clear marker: found=%t marker=%t", found, fileExists(importMarkerPath(stPath)))
	}
}
