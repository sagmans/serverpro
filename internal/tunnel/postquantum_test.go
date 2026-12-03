package tunnel

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/hostplatform"
)

func assertOrderedSubstrings(t *testing.T, label, body string, want ...string) {
	t.Helper()
	prev := -1
	for _, needle := range want {
		idx := strings.Index(body, needle)
		if idx < 0 || idx < prev {
			t.Fatalf("%s missing or misordered %q:\n%s", label, needle, body)
		}
		prev = idx
	}
}

// TestScriptsWritePQDropinBeforeReloadAndVerifyPQ pins the systemd drop-in
// ordering across InstallScript, UpgradeScript, and UnmanagedRepairScript, and
// confirms neither repair script writes to the base cloudflared.service unit.
func TestScriptsWritePQDropinBeforeReloadAndVerifyPQ(t *testing.T) {
	for name, script := range map[string]string{
		"install":   InstallScript("cf-tunnel-token"),
		"upgrade":   UpgradeScript(),
		"unmanaged": UnmanagedRepairScript(),
	} {
		t.Run(name, func(t *testing.T) {
			for _, want := range []string{
				"CLOUDFLARED_PQ_DROPIN_PATH=" + cloudflaredPQDropinPath,
				"TUNNEL_POST_QUANTUM=true",
				"write_cloudflared_pq_dropin",
				"systemctl daemon-reload",
				"check_cloudflared_post_quantum",
			} {
				if !strings.Contains(script, want) {
					t.Fatalf("%s script missing %q", name, want)
				}
			}
			if out, err := exec.Command(posixShell(), "-n", "-c", script).CombinedOutput(); err != nil {
				t.Fatalf("%s script syntax: %v\n%s", name, err, out)
			}
		})
	}

	installMain := InstallScript("cf-tunnel-token")
	if !strings.Contains(installMain, "Type=exec\n") {
		t.Fatalf("install script unit should use Type=exec:\n%s", installMain)
	}
	activateStart := strings.Index(installMain, "activate_cloudflared_service() {")
	if activateStart < 0 {
		t.Fatalf("install script missing activate_cloudflared_service helper:\n%s", installMain)
	}
	activateBody, _, found := strings.Cut(installMain[activateStart:], "\n}\n")
	if !found {
		t.Fatalf("install script missing closing brace for activate_cloudflared_service:\n%s", installMain[activateStart:])
	}
	assertOrderedSubstrings(t, "activate_cloudflared_service", activateBody,
		"write_cloudflared_pq_dropin",
		"systemctl daemon-reload",
		`systemctl enable "${CLOUDFLARED_SERVICE}"`,
		`systemctl restart "${CLOUDFLARED_SERVICE}"`,
		`systemctl is-active "${CLOUDFLARED_SERVICE}"`,
		"check_cloudflared_post_quantum",
	)
	installBody := installMain[strings.Index(installMain, "main() {"):]
	assertOrderedSubstrings(t, "install main", installBody, "\nUNIT\n", "\n  activate_cloudflared_service\n")

	for name, script := range map[string]string{"upgrade": UpgradeScript(), "unmanaged": UnmanagedRepairScript()} {
		idx := strings.Index(script, "\n  require_cloudflared_service_setup\n")
		if idx < 0 {
			t.Fatalf("%s script missing require_cloudflared_service_setup call", name)
		}
		body := script[idx:]
		if strings.Contains(body, "> "+cloudflaredUnitPath) {
			t.Fatalf("%s repair must not overwrite base unit:\n%s", name, body)
		}
		if !strings.Contains(body, "\n  activate_cloudflared_service\n") {
			t.Fatalf("%s repair must call activate_cloudflared_service:\n%s", name, body)
		}
	}
}

// TestWriteCloudflaredPQDropinStagesAtomically verifies the rendered drop-in
// helper creates the drop-in directory, writes the exact [Service] payload with
// 0644 permissions, leaves no staging artifact, and is idempotent on rerun.
func TestWriteCloudflaredPQDropinStagesAtomically(t *testing.T) {
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "upgrade.sh")
	writeTestFile(t, scriptPath, UpgradeScript())
	dropinPath := filepath.Join(dir, CloudflaredUnit+".d", cloudflaredPQDropinName)

	cmd := exec.Command(posixShell(), "-c", `. "$1"
CLOUDFLARED_PQ_DROPIN_PATH=$2
write_cloudflared_pq_dropin
write_cloudflared_pq_dropin`, "test", scriptPath, dropinPath)
	cmd.Env = append(os.Environ(), "SERVERPRO_TUNNEL_SOURCE_ONLY=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("write_cloudflared_pq_dropin: %v\n%s", err, out)
	}

	got, err := os.ReadFile(dropinPath)
	if err != nil {
		t.Fatal(err)
	}
	want := "[Service]\nEnvironment=TUNNEL_POST_QUANTUM=true\n"
	if string(got) != want {
		t.Fatalf("drop-in content = %q, want %q", got, want)
	}
	info, err := os.Stat(dropinPath)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("drop-in mode = %v, %v; want 0644", info.Mode(), err)
	}
	if _, err := os.Stat(dropinPath + stagingSuffix); !os.IsNotExist(err) {
		t.Fatalf("staging file left behind: %v", err)
	}
}

// TestCheckCommandPostQuantumEnvironmentMatrix executes both the managed and
// active unmanaged checks against systemd Environment, NeedDaemonReload, and
// /proc/<MainPID>/environ shapes to prove fail-closed behavior on missing,
// spoofed, un-reloaded, overridden, or stale-process states.
func TestCheckCommandPostQuantumEnvironmentMatrix(t *testing.T) {
	baseline := hostplatform.CloudflaredPackageBaseline()
	for _, tc := range []struct {
		name          string
		env           string
		needReload    string
		mainPID       string
		procEnviron   *string
		envShowStatus string
		wantOK        bool
		wantOut       string
	}{
		{name: "exact-assignment", env: "TUNNEL_POST_QUANTUM=true", wantOK: true, wantOut: "cloudflared " + baseline.MinimumVersion + " active"},
		{name: "with-other-vars", env: "FOO=bar TUNNEL_POST_QUANTUM=true BAZ=1", wantOK: true, wantOut: "active"},
		{name: "after-quoted-space-var", env: `FOO="hello world" TUNNEL_POST_QUANTUM=true`, wantOK: true, wantOut: "active"},
		{name: "after-quoted-escaped-backslash", env: `FOO="a\\" TUNNEL_POST_QUANTUM=true`, wantOK: true, wantOut: "active"},
		{name: "quoted-assignment", env: `"TUNNEL_POST_QUANTUM=true"`, wantOK: true, wantOut: "active"},
		{name: "later-override-to-true", env: "TUNNEL_POST_QUANTUM=false TUNNEL_POST_QUANTUM=true", wantOK: true, wantOut: "active"},
		{name: "empty-environment", env: "", wantOut: "TUNNEL_POST_QUANTUM=true"},
		{name: "explicit-false", env: "TUNNEL_POST_QUANTUM=false", wantOut: "TUNNEL_POST_QUANTUM=true"},
		{name: "later-override-to-false", env: "TUNNEL_POST_QUANTUM=true TUNNEL_POST_QUANTUM=false", wantOut: "TUNNEL_POST_QUANTUM=true"},
		{name: "later-override-to-empty", env: "TUNNEL_POST_QUANTUM=true TUNNEL_POST_QUANTUM=", wantOut: "TUNNEL_POST_QUANTUM=true"},
		{name: "hidden-in-quoted-value", env: `FOO="bar TUNNEL_POST_QUANTUM=true"`, wantOut: "TUNNEL_POST_QUANTUM=true"},
		{name: "hidden-after-escaped-quote", env: `FOO="a\" TUNNEL_POST_QUANTUM=true"`, wantOut: "TUNNEL_POST_QUANTUM=true"},
		{name: "unterminated-quote", env: `FOO="unterminated TUNNEL_POST_QUANTUM=true`, wantOut: "TUNNEL_POST_QUANTUM=true"},
		{name: "prefixed-key", env: "X_TUNNEL_POST_QUANTUM=true", wantOut: "TUNNEL_POST_QUANTUM=true"},
		{name: "suffixed-value", env: "TUNNEL_POST_QUANTUM=true1", wantOut: "TUNNEL_POST_QUANTUM=true"},
		{name: "systemctl-show-failure", env: "TUNNEL_POST_QUANTUM=true", envShowStatus: "1", wantOut: "systemctl show Environment"},
		{name: "need-daemon-reload-yes", env: "TUNNEL_POST_QUANTUM=true", needReload: "yes", wantOut: "NeedDaemonReload=yes"},
		{name: "zero-main-pid", env: "TUNNEL_POST_QUANTUM=true", mainPID: "0", wantOut: "no running MainPID"},
		{name: "stale-process-lacks-pq", env: "TUNNEL_POST_QUANTUM=true", procEnviron: strPtr("FOO=bar\x00"), wantOut: "runtime environment"},
		{name: "envfile-override-false-in-proc", env: "TUNNEL_POST_QUANTUM=true", procEnviron: strPtr("TUNNEL_POST_QUANTUM=false\x00"), wantOut: "runtime environment"},
		{name: "embedded-newline-spoof-in-proc", env: "TUNNEL_POST_QUANTUM=true", procEnviron: strPtr("FOO=bar\nTUNNEL_POST_QUANTUM=true\x00"), wantOut: "runtime environment"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := activeHost(baseline.MinimumVersion, receiptMatching)
			host.env = tc.env
			if tc.needReload != "" {
				host.needReload = tc.needReload
			}
			if tc.mainPID != "" {
				host.mainPID = tc.mainPID
			}
			if tc.procEnviron != nil {
				host.procEnviron = *tc.procEnviron
			}
			host.envShowStatus = tc.envShowStatus
			h := newUnmanagedHarness(t, host)

			managedOut, managedErr := h.managedCheck(t)
			if tc.wantOK != (managedErr == nil) {
				t.Fatalf("managed check err = %v, wantOK %v\n%s", managedErr, tc.wantOK, managedOut)
			}
			if !strings.Contains(managedOut, tc.wantOut) {
				t.Fatalf("managed check output = %q, want %q", managedOut, tc.wantOut)
			}

			unmanagedOut, unmanagedErr := h.check(t)
			if tc.wantOK != (unmanagedErr == nil) {
				t.Fatalf("unmanaged check err = %v, wantOK %v\n%s", unmanagedErr, tc.wantOK, unmanagedOut)
			}
			if !strings.Contains(unmanagedOut, tc.wantOut) {
				t.Fatalf("unmanaged check output = %q, want %q", unmanagedOut, tc.wantOut)
			}
		})
	}
}

func strPtr(s string) *string { return &s }

// TestServiceRepairEnforcesPQWithoutRewritingBaseUnit exercises both
// UpgradeScript and UnmanagedRepairScript on an already-current host whose
// cloudflared.service lacks the PQ drop-in: repair skips apt, writes only
// 10-post-quantum.conf, leaves the base unit bytes untouched, reloads and
// restarts systemd, and passes recheck. It also verifies that a later drop-in
// overriding TUNNEL_POST_QUANTUM=false makes repair fail closed.
func TestServiceRepairEnforcesPQWithoutRewritingBaseUnit(t *testing.T) {
	baseline := hostplatform.CloudflaredPackageBaseline()
	for name, script := range map[string]string{"upgrade": UpgradeScript(), "unmanaged": UnmanagedRepairScript()} {
		t.Run(name, func(t *testing.T) {
			host := activeHost(baseline.MinimumVersion, receiptMatching)
			host.env = ""
			host.procEnviron = "FOO=bar\x00"
			h := newUnmanagedHarness(t, host)
			customUnit := "[Unit]\nDescription=custom origin unit\n[Service]\nExecStart=/usr/bin/cloudflared tunnel run custom\n"
			unitPath := filepath.Join(h.dir, CloudflaredUnit)
			writeTestFile(t, unitPath, customUnit)

			if out, err := h.check(t); err == nil || !strings.Contains(out, "TUNNEL_POST_QUANTUM=true") {
				t.Fatalf("pre-repair check should fail missing PQ: err=%v out=%q", err, out)
			}

			if out, err := h.runRepairScript(t, script); err != nil {
				t.Fatalf("repair failed: %v\n%s", err, out)
			}
			if aptLog := h.stateLog(t, "apt.log"); aptLog != "" {
				t.Fatalf("repair ran apt on an already-current connector:\n%s", aptLog)
			}
			gotUnit, err := os.ReadFile(unitPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(gotUnit) != customUnit {
				t.Fatalf("repair modified base unit:\ngot:  %q\nwant: %q", gotUnit, customUnit)
			}
			dropinPath := filepath.Join(h.dir, CloudflaredUnit+".d", cloudflaredPQDropinName)
			gotDropin, err := os.ReadFile(dropinPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(gotDropin) != cloudflaredPQDropinContent {
				t.Fatalf("drop-in = %q, want %q", gotDropin, cloudflaredPQDropinContent)
			}
			systemctlLog := h.stateLog(t, "systemctl.log")
			reloadIdx := strings.Index(systemctlLog, "daemon-reload")
			restartIdx := strings.Index(systemctlLog, "restart cloudflared")
			if reloadIdx < 0 || restartIdx < 0 || reloadIdx > restartIdx {
				t.Fatalf("systemctl log must run daemon-reload before restart:\n%s", systemctlLog)
			}
			recheck, err := h.check(t)
			if err != nil || !strings.Contains(recheck, baseline.MinimumVersion+" active") {
				t.Fatalf("recheck after PQ repair failed: %v\n%s", err, recheck)
			}
		})
	}

	t.Run("shadowing-override-fails-repair-closed", func(t *testing.T) {
		host := activeHost(baseline.MinimumVersion, receiptMatching)
		host.env = ""
		host.procEnviron = ""
		h := newUnmanagedHarness(t, host)
		overridePath := filepath.Join(h.dir, CloudflaredUnit+".d", "99-override.conf")
		if err := os.MkdirAll(filepath.Dir(overridePath), 0o700); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, overridePath, "[Service]\nEnvironment=TUNNEL_POST_QUANTUM=false\n")
		if out, err := h.runRepairScript(t, UpgradeScript()); err == nil || !strings.Contains(out, "TUNNEL_POST_QUANTUM=true") {
			t.Fatalf("shadowed drop-in should fail repair closed: err=%v out=%q", err, out)
		}
	})

	t.Run("startup-race-retries-until-runtime-environ-ready", func(t *testing.T) {
		host := activeHost(baseline.MinimumVersion, receiptMatching)
		host.env = cloudflaredPQEnvAssignment
		host.procEnviron = "FOO=bar\x00"
		h := newUnmanagedHarness(t, host)
		sleepCalls := filepath.Join(h.stateDir, "sleep.calls")
		writeFakeCommand(t, h.binDir, "sleep", `count=$(cat "$SLEEP_CALLS" 2>/dev/null || printf 0)
count=$((count + 1))
printf '%s' "$count" > "$SLEEP_CALLS"
printf '%s\0' 'TUNNEL_POST_QUANTUM=true' > "$PROC_ROOT/4242/environ"
`)
		scriptPath := filepath.Join(h.dir, "upgrade.sh")
		writeTestFile(t, scriptPath, UpgradeScript())
		cmd := exec.Command(posixShell(), "-c", `. "$1"
check_cloudflared_post_quantum "$2" 3`, "test", scriptPath, h.procRoot)
		cmd.Env = append(h.env, "SERVERPRO_TUNNEL_SOURCE_ONLY=1", "SLEEP_CALLS="+sleepCalls)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("bounded startup retry should succeed once environ populates: %v\n%s", err, out)
		}
		if got, err := os.ReadFile(sleepCalls); err != nil || string(got) != "1" {
			t.Fatalf("sleep retries = %q, %v; want 1", got, err)
		}
	})
}
