package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/config"
	"github.com/sagmans/serverpro/internal/state"
)

func TestLoadNamespaceDeleteServerAuthoritiesCapturesStatePresence(t *testing.T) {
	createNamespaceDeleteFixture(t, []string{"web", "stale"})
	if err := os.Remove(config.ServerStatePath("demoapp", "stale")); err != nil {
		t.Fatal(err)
	}
	reg, err := state.LoadRegistry(config.RegistryPath())
	if err != nil {
		t.Fatal(err)
	}
	authorities, err := loadNamespaceDeleteServerAuthorities(reg.List("demoapp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(authorities) != 2 {
		t.Fatalf("authority count = %d", len(authorities))
	}
	presence := make(map[string]bool, len(authorities))
	for _, authority := range authorities {
		presence[authority.Entry.Server] = authority.StateExists
		if authority.StateExists && authority.State.Server != authority.Entry.Server {
			t.Fatalf("state identity = %q, want %q", authority.State.Server, authority.Entry.Server)
		}
	}
	if !presence["web"] || presence["stale"] {
		t.Fatalf("state presence = %#v", presence)
	}
}

func TestNamespaceDeleteRemovesStaleRegistryEntryBeforeLaterFailure(t *testing.T) {
	provider := createNamespaceDeleteFixture(t, []string{"aa", "web"})
	if err := os.Remove(config.ServerStatePath("demoapp", "aa")); err != nil {
		t.Fatal(err)
	}
	provider.deleteDiagnostics = compute.Diagnostics{{Status: compute.Fail, Message: "provider delete failed"}}
	a := newTestNamespaceDeleteApp(t, provider, false)
	executeCobraExpectError(t, a.namespaceDeleteCmd(), "provider delete failed", "demoapp")
	if provider.deletedCount != 1 {
		t.Fatalf("expected one provider delete attempt, got %d", provider.deletedCount)
	}
	reg, err := state.LoadRegistry(config.RegistryPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reg.Find("demoapp", "aa"); ok {
		t.Fatal("stale server still in registry")
	}
	if _, ok := reg.Find("demoapp", "web"); !ok {
		t.Fatal("remaining server removed after provider failure")
	}
	if !namespaceExists(reg, "demoapp") {
		t.Fatal("namespace removed after provider failure")
	}
}

func TestRemoveNamespaceServerRegistryEntryRetainsReplacement(t *testing.T) {
	createNamespaceDeleteFixture(t, []string{"stale"})
	reg, err := state.LoadRegistry(config.RegistryPath())
	if err != nil {
		t.Fatal(err)
	}
	approved, exists := reg.Find("demoapp", "stale")
	if !exists {
		t.Fatal("approved stale entry missing")
	}
	replacementStatePath := filepath.Join(t.TempDir(), "replacement.json")
	if err := state.UpdateRegistry(config.RegistryPath(), func(reg *state.Registry) error {
		reg.Upsert(state.RegistryEntry{Namespace: "demoapp", Server: "stale", StatePath: replacementStatePath})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := removeNamespaceServerRegistryEntry(approved); err == nil {
		t.Fatal("expected authority changed error")
	}
	reg, err = state.LoadRegistry(config.RegistryPath())
	if err != nil {
		t.Fatal(err)
	}
	current, exists := reg.Find("demoapp", "stale")
	if !exists || config.Expand(current.StatePath) != replacementStatePath {
		t.Fatalf("replacement stale entry lost: exists=%t entry=%+v", exists, current)
	}
}

type namespaceDeleteDriftCase struct {
	name      string
	servers   []string
	prepare   func(t *testing.T, statePath string)
	mutate    func(t *testing.T, statePath string, unlock func()) string
	verifyNew func(t *testing.T, statePath, extra string)
}

func namespaceDeleteDriftCases() []namespaceDeleteDriftCase {
	removeState := func(t *testing.T, statePath string) {
		if err := os.Remove(statePath); err != nil {
			t.Fatal(err)
		}
	}
	return []namespaceDeleteDriftCase{
		{
			name:    "registry entry replaced",
			servers: []string{"stale"},
			prepare: removeState,
			mutate: func(t *testing.T, _ string, unlock func()) string {
				replacementPath := filepath.Join(t.TempDir(), "replacement.json")
				replacement := state.State{Namespace: "demoapp", Server: "stale", Compute: state.ComputeState{Provider: "hetzner", ID: "replacement-id", Name: "replacement"}}
				if err := state.Save(replacementPath, replacement); err != nil {
					unlock()
					t.Fatal(err)
				}
				if err := state.UpdateRegistry(config.RegistryPath(), func(reg *state.Registry) error {
					reg.Upsert(state.RegistryEntry{Namespace: "demoapp", Server: "stale", StatePath: replacementPath})
					return nil
				}); err != nil {
					unlock()
					t.Fatal(err)
				}
				return replacementPath
			},
			verifyNew: func(t *testing.T, _, replacementPath string) {
				reg, err := state.LoadRegistry(config.RegistryPath())
				if err != nil {
					t.Fatal(err)
				}
				if entry, exists := reg.Find("demoapp", "stale"); !exists || config.Expand(entry.StatePath) != replacementPath {
					t.Fatalf("replacement registry authority lost: exists=%t entry=%+v", exists, entry)
				}
				if exists, err := state.Exists(replacementPath); err != nil || !exists {
					t.Fatalf("replacement state lost: exists=%t err=%v", exists, err)
				}
			},
		},
		{
			name:    "state replaced at approved path",
			servers: []string{"web"},
			mutate: func(t *testing.T, statePath string, unlock func()) string {
				approved, err := state.Load(statePath)
				if err != nil {
					unlock()
					t.Fatal(err)
				}
				approved.Compute.ID = "replacement-id"
				approved.Compute.Name = "replacement"
				if err := state.Save(statePath, approved); err != nil {
					unlock()
					t.Fatal(err)
				}
				return ""
			},
			verifyNew: func(t *testing.T, statePath, _ string) {
				if current, err := state.Load(statePath); err != nil || current.Compute.ID != "replacement-id" {
					t.Fatalf("replacement state lost: current=%+v err=%v", current, err)
				}
			},
		},
		{
			name:    "new state appeared at missing path",
			servers: []string{"stale"},
			prepare: removeState,
			mutate: func(t *testing.T, statePath string, unlock func()) string {
				appeared := state.State{Namespace: "demoapp", Server: "stale", Compute: state.ComputeState{Provider: "hetzner", ID: "new-id", Name: "new-server"}}
				if err := state.Save(statePath, appeared); err != nil {
					unlock()
					t.Fatal(err)
				}
				return ""
			},
			verifyNew: func(t *testing.T, statePath, _ string) {
				if exists, err := state.Exists(statePath); err != nil || !exists {
					t.Fatalf("new state lost: exists=%t err=%v", exists, err)
				}
			},
		},
	}
}

func TestNamespaceDeleteRejectsAuthorityDriftWhileAwaitingNamespaceLock(t *testing.T) {
	for _, tc := range namespaceDeleteDriftCases() {
		t.Run(tc.name, func(t *testing.T) {
			provider := createNamespaceDeleteFixture(t, tc.servers)
			statePath := config.ServerStatePath("demoapp", tc.servers[0])
			if tc.prepare != nil {
				tc.prepare(t, statePath)
			}
			unlock, err := state.LockNamespaceOperation(context.Background(), config.RegistryPath(), "demoapp")
			if err != nil {
				t.Fatal(err)
			}
			a := newTestNamespaceDeleteApp(t, provider, false)
			var extra string
			err = waitAfterLockProbe(t, unlock, func() error {
				return a.runNamespaceDelete(context.Background(), "demoapp")
			}, func() {
				extra = tc.mutate(t, statePath, unlock)
			})
			if err == nil || provider.deleted {
				t.Fatalf("expected rejection without delete: err=%v deleted=%t", err, provider.deleted)
			}
			tc.verifyNew(t, statePath, extra)
		})
	}
}

func TestNamespaceDeleteRejectsUnregisteredPartialImport(t *testing.T) {
	provider := createNamespaceDeleteFixture(t, []string{"web"})
	partialConfig := config.ExampleServer("demoapp", "partial")
	if err := config.Save(config.ServerConfigPath("demoapp", "partial"), partialConfig); err != nil {
		t.Fatal(err)
	}
	partialStatePath := config.ServerStatePath("demoapp", "partial")
	if err := state.Save(partialStatePath, state.State{
		Namespace: "demoapp",
		Server:    "partial",
		Compute:   state.ComputeState{Provider: "hetzner", ID: "partial-id", Name: "demoapp-partial"},
	}); err != nil {
		t.Fatal(err)
	}
	markerPath := partialStatePath + ".import.json"
	if err := os.WriteFile(markerPath, []byte(`{"schema_version":1,"namespace":"demoapp","server":"partial","provider":"hetzner","provider_id":"partial-id"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newTestNamespaceDeleteApp(t, provider, false)
	if err := a.runNamespaceDelete(context.Background(), "demoapp"); err == nil || provider.deleted {
		t.Fatalf("unregistered import err=%v deleted=%t", err, provider.deleted)
	}
	for _, path := range []string{config.ServerConfigPath("demoapp", "partial"), partialStatePath, markerPath} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("partial import artifact %s lost: %v", path, err)
		}
	}
}
