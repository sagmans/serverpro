package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagmans/serverpro/internal/config"
	"github.com/sagmans/serverpro/internal/credentials"
	"github.com/sagmans/serverpro/internal/doctor"
	"github.com/sagmans/serverpro/internal/state"
	"github.com/spf13/cobra"
)

func createTestHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	return dir
}

func createTestConfig(t *testing.T) string {
	t.Helper()
	dir := createTestHome(t)
	cfgPath := filepath.Join(dir, "serverpro.yaml")
	cfg := config.ExampleServer("demo", "web")
	cfg.Cloudflare.AccountID = "acc"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := credentials.Save(cfg, credentials.Set{Namespace: "demo", Server: "web", ServerProvider: "acct", ServerProviderName: "hetzner", Tailscale: "ts", Cloudflare: "cf"}); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func passingCreateDoctorReport(context.Context, config.Config, state.State, credentials.Set, string) doctor.Report {
	return doctor.Report{Results: []doctor.Result{{Name: "smoke", Scope: "test", Status: doctor.Pass, Evidence: "ok"}}}
}

func writeDoctorFixture(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	cfgPath := filepath.Join(dir, "serverpro.yaml")
	stPath := filepath.Join(dir, "state.json")
	cfg := config.ExampleServer("demo", "web")
	cfg.Cloudflare.AccountID = "acc"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := credentials.Save(cfg, credentials.Set{Namespace: "demo", Server: "web", ServerProvider: "acct", ServerProviderName: "hetzner", Tailscale: "ts", Cloudflare: "cf"}); err != nil {
		t.Fatal(err)
	}
	st := state.State{Namespace: "demo", Server: "web", Tailscale: state.TailscaleState{Name: "demo-web"}}
	if err := state.Save(stPath, st); err != nil {
		t.Fatal(err)
	}
	return cfgPath, stPath
}

func runPreparedCreateSetup(t *testing.T, a *app, namespace, server string) {
	t.Helper()
	cfg, stPath, unlock, err := a.prepareConfigForCreate(context.Background(), namespace, server)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, _, err := a.ensureCredentials(cfg); err != nil {
		t.Fatal(err)
	}
	if err := a.upsertRegistryEntry(cfg, stPath); err != nil {
		t.Fatal(err)
	}
}

func executeCobraOK(t *testing.T, cmd *cobra.Command, out io.Writer, args ...string) {
	t.Helper()
	if out == nil {
		out = io.Discard
	}
	cmd.SetOut(out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
}

func executeCobraJSON(t *testing.T, cmd *cobra.Command, out *bytes.Buffer, dst any, args ...string) {
	t.Helper()
	out.Reset()
	executeCobraOK(t, cmd, out, args...)
	if err := json.Unmarshal(out.Bytes(), dst); err != nil {
		t.Fatalf("command output is not JSON: %v\n%s", err, out.String())
	}
}

func executeCobraExpectError(t *testing.T, cmd *cobra.Command, wantSubstr string, args ...string) {
	t.Helper()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	err := cmd.Execute()
	if err == nil || (wantSubstr != "" && !strings.Contains(err.Error(), wantSubstr)) {
		t.Fatalf("expected error containing %q, got %v", wantSubstr, err)
	}
}

func assertOutputContainsAndProgressSafe(t *testing.T, stdout, progress *bytes.Buffer, secrets []string, wants ...string) {
	t.Helper()
	combined := stdout.String() + progress.String()
	for _, want := range wants {
		if !strings.Contains(combined, want) {
			t.Fatalf("output missing %q:\n%s", want, combined)
		}
	}
	for _, line := range strings.Split(progress.String(), "\n") {
		if !strings.HasPrefix(line, "progress ") {
			continue
		}
		for _, secret := range secrets {
			if strings.Contains(line, secret) {
				t.Fatalf("progress leaked sensitive input %q: %q", secret, line)
			}
		}
	}
}

func waitAfterLockProbe(t *testing.T, unlock func(), run func() error, whileLocked func()) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- run() }()
	select {
	case err := <-done:
		unlock()
		t.Fatalf("operation bypassed lock: %v", err)
	case <-time.After(serverOperationLockProbe):
	}
	if whileLocked != nil {
		whileLocked()
	}
	unlock()
	select {
	case err := <-done:
		return err
	case <-time.After(time.Second):
		t.Fatal("operation did not finish after lock release")
		return nil
	}
}
