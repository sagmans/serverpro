package cli

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/config"
	"github.com/sagmans/serverpro/internal/credentials"
	"github.com/sagmans/serverpro/internal/state"
	"github.com/spf13/cobra"
)

const serverOperationLockProbe = 50 * time.Millisecond

type powerDeleteFakeProvider struct {
	readFakeProvider
	powerActions      []compute.PowerAction
	powerDeadline     time.Time
	powerResult       *compute.ServerStatus
	powerDiagnostics  compute.Diagnostics
	deleted           bool
	deletedCount      int
	deletedServerID   string
	deleteDeadline    time.Time
	deleteDiagnostics compute.Diagnostics
	deleteReached     chan struct{}
}

func (p *powerDeleteFakeProvider) Power(ctx context.Context, request compute.PowerRequest) (compute.ServerStatus, compute.Diagnostics) {
	p.powerActions = append(p.powerActions, request.Action)
	p.powerDeadline, _ = ctx.Deadline()
	if p.powerResult != nil {
		return *p.powerResult, p.powerDiagnostics
	}
	return compute.ServerStatus{Power: "running"}, p.powerDiagnostics
}

func (p *powerDeleteFakeProvider) Delete(ctx context.Context, request compute.DeleteServerRequest) compute.Diagnostics {
	if p.deleteReached != nil {
		close(p.deleteReached)
		p.deleteReached = nil
	}
	p.deleted = true
	p.deletedCount++
	p.deletedServerID = request.Record.ID
	p.deleteDeadline, _ = ctx.Deadline()
	return p.deleteDiagnostics
}

func TestServerPowerCommandsUseProviderFacade(t *testing.T) {
	for _, tc := range []struct {
		name string
		cmd  func(*app) *cobra.Command
		want compute.PowerAction
	}{
		{name: "start", cmd: func(a *app) *cobra.Command { return a.serverStartCmd() }, want: compute.PowerStart},
		{name: "stop", cmd: func(a *app) *cobra.Command { return a.serverStopCmd() }, want: compute.PowerStop},
		{name: "restart", cmd: func(a *app) *cobra.Command { return a.serverRestartCmd() }, want: compute.PowerRestart},
	} {
		t.Run(tc.name, func(t *testing.T) {
			createServerReadFixture(t)
			provider := &powerDeleteFakeProvider{}
			a := &app{stdout: io.Discard, stderr: io.Discard, project: "demoapp", provider: "hetzner", yes: true, providers: providerRegistryForPower(t, provider)}
			executeCobraOK(t, tc.cmd(a), nil, "webapp")
			if len(provider.powerActions) != 1 || provider.powerActions[0] != tc.want {
				t.Fatalf("power actions=%v", provider.powerActions)
			}
		})
	}
}

func TestServerPowerAndDeleteUseDefaultOperationDeadlines(t *testing.T) {
	t.Run("power deadline", func(t *testing.T) {
		createServerReadFixture(t)
		provider := &powerDeleteFakeProvider{}
		a := &app{stdout: io.Discard, stderr: io.Discard, project: "demoapp", provider: "hetzner", yes: true, providers: providerRegistryForPower(t, provider)}
		executeCobraOK(t, a.serverStartCmd(), nil, "webapp")
		if provider.powerDeadline.IsZero() {
			t.Fatal("power operation reached provider without deadline")
		}
	})
	t.Run("delete deadline", func(t *testing.T) {
		createServerReadFixture(t)
		provider := &powerDeleteFakeProvider{}
		a := &app{stdout: io.Discard, stderr: io.Discard, project: "demoapp", provider: "hetzner", yes: true, providers: providerRegistryForPower(t, provider)}
		executeCobraOK(t, a.serverDeleteCmd(), nil, "webapp")
		if provider.deleteDeadline.IsZero() {
			t.Fatal("delete operation reached provider without deadline")
		}
	})
}

func TestServerPowerStopsBeforeMutationWithoutApproval(t *testing.T) {
	for _, test := range []struct {
		name string
		app  app
		want string
	}{
		{name: "dry run", app: app{dryRun: true}},
		{name: "non-interactive", app: app{nonInteractive: true}, want: "--yes required"},
	} {
		t.Run(test.name, func(t *testing.T) {
			createServerReadFixture(t)
			provider := &powerDeleteFakeProvider{}
			test.app.stdout = io.Discard
			test.app.stderr = io.Discard
			test.app.project = "demoapp"
			test.app.provider = "hetzner"
			test.app.providers = providerRegistryForPower(t, provider)
			err := test.app.runServerPower(context.Background(), "webapp", compute.PowerStart)
			if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
				t.Fatalf("error=%v", err)
			}
			if len(provider.powerActions) != 0 {
				t.Fatalf("provider actions=%v", provider.powerActions)
			}
		})
	}
}

func TestServerPowerReportsProviderFailureAndEmptyStatus(t *testing.T) {
	t.Run("provider failure", func(t *testing.T) {
		createServerReadFixture(t)
		provider := &powerDeleteFakeProvider{powerDiagnostics: compute.Diagnostics{{Status: compute.Fail, Message: "power failed"}}}
		a := &app{stdout: io.Discard, stderr: io.Discard, project: "demoapp", provider: "hetzner", yes: true, providers: providerRegistryForPower(t, provider)}
		if err := a.runServerPower(context.Background(), "webapp", compute.PowerStart); err == nil || !strings.Contains(err.Error(), "power failed") {
			t.Fatalf("error=%v", err)
		}
	})
	t.Run("empty provider status", func(t *testing.T) {
		createServerReadFixture(t)
		var out bytes.Buffer
		empty := compute.ServerStatus{}
		provider := &powerDeleteFakeProvider{powerResult: &empty}
		a := &app{stdout: &out, stderr: io.Discard, project: "demoapp", provider: "hetzner", yes: true, providers: providerRegistryForPower(t, provider)}
		if err := a.runServerPower(context.Background(), "webapp", compute.PowerStart); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), `"status": "complete"`) {
			t.Fatalf("output=%s", out.String())
		}
	})
}

func TestServerDeleteWaitsForOperationLocks(t *testing.T) {
	t.Run("server operation lock", func(t *testing.T) {
		createServerReadFixture(t)
		unlock, err := state.LockServerOperation(context.Background(), config.Expand(config.ServerStatePath("demoapp", "webapp")))
		if err != nil {
			t.Fatal(err)
		}
		provider := &powerDeleteFakeProvider{}
		a := &app{stdout: io.Discard, stderr: io.Discard, project: "demoapp", provider: "hetzner", yes: true, providers: providerRegistryForPower(t, provider)}
		cmd := a.serverDeleteCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"webapp"})
		if err := waitAfterLockProbe(t, unlock, cmd.Execute, nil); err != nil {
			t.Fatal(err)
		}
		if !provider.deleted {
			t.Fatal("delete did not reach provider after server operation lock was released")
		}
	})
	t.Run("namespace operation lock", func(t *testing.T) {
		createServerReadFixture(t)
		unlock, err := state.LockNamespaceOperationExclusive(context.Background(), config.RegistryPath(), "demoapp")
		if err != nil {
			t.Fatal(err)
		}
		deleteReached := make(chan struct{})
		provider := &powerDeleteFakeProvider{deleteReached: deleteReached}
		a := &app{stdout: io.Discard, stderr: io.Discard, project: "demoapp", provider: "hetzner", yes: true, providers: providerRegistryForPower(t, provider)}
		cmd := a.serverDeleteCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"webapp"})
		err = waitAfterLockProbe(t, unlock, cmd.Execute, func() {
			select {
			case <-deleteReached:
				unlock()
				t.Fatal("delete reached provider while namespace authority was held")
			default:
			}
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}

func TestServerDeleteRejectsRegistryAndAuthorityChangesBeforeDestructiveCall(t *testing.T) {
	t.Run("registry replaced", func(t *testing.T) {
		createServerReadFixture(t)
		approvedStatePath := config.ServerStatePath("demoapp", "webapp")
		approved, err := state.Load(approvedStatePath)
		if err != nil {
			t.Fatal(err)
		}
		replacementStatePath := config.Expand("~/.local/state/serverpro/replacement/state.json")
		replacement := approved
		replacement.Compute.ID = "replacement-id"
		if err := state.Save(replacementStatePath, replacement); err != nil {
			t.Fatal(err)
		}
		if err := state.UpdateRegistry(config.RegistryPath(), func(reg *state.Registry) error {
			reg.Upsert(state.RegistryEntry{Namespace: approved.Namespace, Server: approved.Server, StatePath: replacementStatePath})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		provider := &powerDeleteFakeProvider{}
		err = (&app{provider: "hetzner", providers: providerRegistryForPower(t, provider)}).deleteServerDestructive(context.Background(), approved.Server, approvedStatePath, approved)
		if err == nil || !strings.Contains(err.Error(), "destructive authority changed") || provider.deleted {
			t.Fatalf("registry replacement err=%v deleted=%t", err, provider.deleted)
		}
		registry, err := state.LoadRegistry(config.RegistryPath())
		if err != nil {
			t.Fatal(err)
		}
		if entry, exists := registry.Find(approved.Namespace, approved.Server); !exists || config.Expand(entry.StatePath) != replacementStatePath {
			t.Fatalf("replacement registry entry lost: exists=%t entry=%+v", exists, entry)
		}
	})
	t.Run("missing registry", func(t *testing.T) {
		createServerReadFixture(t)
		approvedStatePath := config.ServerStatePath("demoapp", "webapp")
		approved, err := state.Load(approvedStatePath)
		if err != nil {
			t.Fatal(err)
		}
		if err := state.UpdateRegistry(config.RegistryPath(), func(reg *state.Registry) error {
			reg.Remove(approved.Namespace, approved.Server)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		provider := &powerDeleteFakeProvider{}
		err = (&app{provider: "hetzner", providers: providerRegistryForPower(t, provider)}).deleteServerDestructive(context.Background(), approved.Server, approvedStatePath, approved)
		if err == nil || !strings.Contains(err.Error(), "destructive authority changed") || provider.deleted {
			t.Fatalf("missing registry err=%v deleted=%t", err, provider.deleted)
		}
		if exists, err := state.Exists(config.Expand(approvedStatePath)); err != nil || !exists {
			t.Fatal("state removed despite missing registry authority")
		}
	})
	t.Run("state compute id changed", func(t *testing.T) {
		createServerReadFixture(t)
		stPath := config.ServerStatePath("demoapp", "webapp")
		approved, err := state.Load(stPath)
		if err != nil {
			t.Fatal(err)
		}
		current := approved
		current.Compute.ID = "replacement-id"
		if err := state.Save(stPath, current); err != nil {
			t.Fatal(err)
		}
		provider := &powerDeleteFakeProvider{}
		err = (&app{provider: "hetzner", providers: providerRegistryForPower(t, provider)}).deleteServerDestructive(context.Background(), "webapp", stPath, approved)
		if err == nil || !strings.Contains(err.Error(), "destructive authority changed") || provider.deleted {
			t.Fatalf("changed authority err=%v deleted=%t", err, provider.deleted)
		}
	})
}

func TestServerDeleteRejectsFinalAuthorityDriftWhileWaitingForLock(t *testing.T) {
	cases := map[string]func(*testing.T, state.State, string, string){
		"registry state path": func(t *testing.T, oldState state.State, _, oldConfigPath string) {
			replacementStatePath := config.Expand("~/.local/state/serverpro/replacement/state.json")
			replacement := oldState
			replacement.Compute.ID = "replacement-id"
			if err := state.Save(replacementStatePath, replacement); err != nil {
				t.Fatal(err)
			}
			if err := state.UpdateRegistry(config.RegistryPath(), func(reg *state.Registry) error {
				reg.Upsert(state.RegistryEntry{Namespace: "demoapp", Server: "webapp", StatePath: replacementStatePath, ConfigPath: oldConfigPath})
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		},
		"config selector": func(t *testing.T, _ state.State, _, oldConfigPath string) {
			cfg, err := config.LoadPartial(oldConfigPath)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Access.Tailscale.Tailnet = "replacement.ts.net"
			if err := config.Save(oldConfigPath, cfg); err != nil {
				t.Fatal(err)
			}
		},
		"cleanup credential": func(t *testing.T, _ state.State, _, oldConfigPath string) {
			cfg, err := config.LoadPartial(oldConfigPath)
			if err != nil {
				t.Fatal(err)
			}
			creds, err := credentials.LoadPartial(cfg)
			if err != nil {
				t.Fatal(err)
			}
			creds.Tailscale = "replacement-token"
			if err := credentials.Save(cfg, creds); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			createServerReadFixture(t)
			oldStatePath := config.ServerStatePath("demoapp", "webapp")
			oldState, err := state.Load(oldStatePath)
			if err != nil {
				t.Fatal(err)
			}
			oldState.Tailscale.NodeID = "node-old"
			if err := state.Save(oldStatePath, oldState); err != nil {
				t.Fatal(err)
			}
			oldConfigPath := config.ServerConfigPath("demoapp", "webapp")
			if err := state.UpdateRegistry(config.RegistryPath(), func(reg *state.Registry) error {
				reg.Upsert(state.RegistryEntry{Namespace: "demoapp", Server: "webapp", StatePath: oldStatePath, ConfigPath: oldConfigPath})
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			unlock, err := state.LockServerOperation(context.Background(), oldStatePath)
			if err != nil {
				t.Fatal(err)
			}
			provider := &powerDeleteFakeProvider{}
			a := &app{project: "demoapp", provider: "hetzner", providers: providerRegistryForPower(t, provider), services: serviceHooks{
				deleteTrackedExternalResources: func(context.Context, serverDeleteCleanup) (state.State, error) {
					return state.State{}, nil
				},
			}}
			err = waitAfterLockProbe(t, unlock, func() error {
				return a.deleteServerDestructive(context.Background(), "webapp", oldStatePath, oldState)
			}, func() {
				mutate(t, oldState, oldStatePath, oldConfigPath)
			})
			if err == nil || !strings.Contains(err.Error(), "destructive authority changed") || provider.deleted {
				t.Fatalf("authority drift err=%v deleted=%t server=%q", err, provider.deleted, provider.deletedServerID)
			}
		})
	}
}

func TestSameServerDeleteAuthorityRejectsEveryDestructiveIdentityChange(t *testing.T) {
	base := state.State{
		Namespace: "demoapp",
		Server:    "webapp",
		Compute: state.ComputeState{
			Provider:         "hetzner",
			ID:               "server-1",
			Name:             "demoapp-webapp",
			ManagedResources: []compute.ManagedResourceRef{{Kind: compute.ManagedResourceAccessPolicy, ID: "policy-1"}},
			ProviderState:    map[string]string{"opaque": "authority-1"},
		},
		Tailscale:  state.TailscaleState{NodeID: "node-1", AuthKeyID: "key-1", Name: "demoapp-webapp", Tags: []string{"tag:serverpro-demoapp"}},
		Cloudflare: state.CloudflareState{TunnelID: "tunnel-1", Name: "demoapp-webapp", Provenance: state.CloudflareTunnelCreated},
	}
	cases := map[string]func(*state.State){
		"provider":           func(st *state.State) { st.Compute.Provider = "vultr" },
		"compute id":         func(st *state.State) { st.Compute.ID = "server-2" },
		"compute name":       func(st *state.State) { st.Compute.Name = "replacement" },
		"managed resource":   func(st *state.State) { st.Compute.ManagedResources[0].ID = "policy-2" },
		"provider state":     func(st *state.State) { st.Compute.ProviderState["opaque"] = "authority-2" },
		"tailscale tailnet":  func(st *state.State) { st.Tailscale.Tailnet = "replacement.ts.net" },
		"tailscale node":     func(st *state.State) { st.Tailscale.NodeID = "node-2" },
		"tailscale auth key": func(st *state.State) { st.Tailscale.AuthKeyID = "key-2" },
		"tailscale name":     func(st *state.State) { st.Tailscale.Name = "replacement" },
		"tailscale tags":     func(st *state.State) { st.Tailscale.Tags[0] = "tag:replacement" },
		"cloudflare tunnel":  func(st *state.State) { st.Cloudflare.TunnelID = "tunnel-2" },
		"cloudflare name":    func(st *state.State) { st.Cloudflare.Name = "replacement" },
		"cloudflare owner":   func(st *state.State) { st.Cloudflare.Provenance = state.CloudflareTunnelAdopted },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			current := base
			current.Compute.ManagedResources = append([]compute.ManagedResourceRef(nil), base.Compute.ManagedResources...)
			current.Compute.ProviderState = map[string]string{"opaque": base.Compute.ProviderState["opaque"]}
			current.Tailscale.Tags = append([]string(nil), base.Tailscale.Tags...)
			mutate(&current)
			if sameServerDeleteAuthority(base, current) {
				t.Fatalf("%s change retained delete authority", name)
			}
		})
	}
}
