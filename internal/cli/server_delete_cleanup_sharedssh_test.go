package cli

import (
	"context"
	"os"
	"testing"

	"github.com/sagmans/serverpro/internal/config"
	"github.com/sagmans/serverpro/internal/state"
)

// Server deletion never owns tailnet-global policy, regardless of what sibling
// state records; explicit tailnet reconciliation owns that decision.
func TestDeleteKeepsSharedSSHRuleWhenSiblingReusedItWithoutFlag(t *testing.T) {
	assertCleanupRetainsGlobalPolicyWithSibling(t, false)
}

// Unreadable siblings cannot affect server-scoped cleanup because global policy
// is reconciled only by the explicit tailnet operation.
func TestDeleteKeepsSharedPolicyWhenSiblingStateUnreadable(t *testing.T) {
	cfg, stPath, st := saveCleanupPairWithSibling(t, []string{"tag:serverpro-demoapp"}, nil, false)
	siblingPath := config.ServerStatePath("demoapp", "api")
	if err := os.WriteFile(config.Expand(siblingPath), []byte("{ not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := deleteTrackedExternalResources(context.Background(), serverDeleteCleanup{Config: cfg, StatePath: stPath, State: st}, serverCleanupClients{Tailscale: &recordingCleanupTailscale{}}); err != nil {
		t.Fatal(err)
	}
}

func registerCleanupSiblings(t *testing.T, statePaths ...string) {
	t.Helper()
	if err := state.UpdateRegistry(config.RegistryPath(), func(reg *state.Registry) error {
		for _, p := range statePaths {
			st, err := state.Load(p)
			if err != nil {
				// Corrupt sibling: still register it so the cleanup scan encounters it.
				reg.Upsert(state.RegistryEntry{Namespace: "demoapp", Server: "api", StatePath: p})
				continue
			}
			reg.Upsert(state.RegistryEntry{Namespace: st.Namespace, Server: st.Server, StatePath: p})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
