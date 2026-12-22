package bootstraptools

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// legacyPiDirectoryForTest mirrors LEGACY_PI_INSTALL_DIRECTORY, the directory
// older releases used, so the cleanup tests pin the exact retired path.
const legacyPiDirectoryForTest = "serverpro-pi"

// nativeProbeHome builds a fake target home whose mise exec runs the command
// with the test PATH, so the Go-owned probes resolve CLIs as a host would.
func nativeProbeHome(t *testing.T) (home, extraBin string) {
	t.Helper()
	dir := t.TempDir()
	home = filepath.Join(dir, "home")
	extraBin = filepath.Join(dir, "shadow")
	for _, d := range []string{filepath.Join(home, ".local", "bin"), extraBin} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	miseScript := "#!/bin/sh\nif [ \"${1:-}\" = exec ]; then shift; [ \"${1:-}\" != -- ] || shift; fi\nexec \"$@\"\n"
	if err := os.WriteFile(filepath.Join(home, ".local", "bin", "mise"), []byte(miseScript), 0o755); err != nil {
		t.Fatal(err)
	}
	return home, extraBin
}

func writeExecutable(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// TestShellNativeAgentProbes drives the Go-owned Pi and Herdr probes through
// the real readiness functions: only the vendor-managed copy at the vendor
// path passes, any self-updated release version passes, and a shadowing copy
// fails without being executed.
func TestShellNativeAgentProbes(t *testing.T) {
	const marker = "{\n  \"kind\": \"pi-managed-install\",\n  \"schemaVersion\": 1\n}\n"
	cases := []struct {
		name     string
		function string
		setup    func(t *testing.T, home, shadow string)
		wantOK   bool
	}{
		{"pi-vendor-managed", "target_pi_ready", func(t *testing.T, home, _ string) {
			writeExecutable(t, filepath.Join(home, ".local/bin/pi"), "#!/bin/sh\nprintf '1.7.3\\n'\n")
			writeExecutable(t, filepath.Join(home, ".pi/agent/install/managed-install.json"), marker)
		}, true},
		{"pi-without-managed-marker", "target_pi_ready", func(t *testing.T, home, _ string) {
			writeExecutable(t, filepath.Join(home, ".local/bin/pi"), "#!/bin/sh\nprintf '1.7.3\\n'\n")
		}, false},
		{"pi-shadowed-by-legacy-copy", "target_pi_ready", func(t *testing.T, home, shadow string) {
			writeExecutable(t, filepath.Join(home, ".local/bin/pi"), "#!/bin/sh\nprintf '1.7.3\\n'\n")
			writeExecutable(t, filepath.Join(home, ".pi/agent/install/managed-install.json"), marker)
			writeExecutable(t, filepath.Join(shadow, "pi"), "#!/bin/sh\nprintf 'executed\\n' >\"$EXEC_LOG\"\n")
		}, false},
		{"pi-garbage-version", "target_pi_ready", func(t *testing.T, home, _ string) {
			writeExecutable(t, filepath.Join(home, ".local/bin/pi"), "#!/bin/sh\nprintf 'not a version\\n'\n")
			writeExecutable(t, filepath.Join(home, ".pi/agent/install/managed-install.json"), marker)
		}, false},
		{"herdr-vendor-installed", "target_herdr_ready", func(t *testing.T, home, _ string) {
			writeExecutable(t, filepath.Join(home, ".local/bin/herdr"), "#!/bin/sh\nprintf 'herdr 0.9.9\\n'\n")
		}, true},
		{"herdr-shadowed-by-mise-copy", "target_herdr_ready", func(t *testing.T, home, shadow string) {
			writeExecutable(t, filepath.Join(home, ".local/bin/herdr"), "#!/bin/sh\nprintf 'herdr 0.9.9\\n'\n")
			writeExecutable(t, filepath.Join(shadow, "herdr"), "#!/bin/sh\nprintf 'executed\\n' >\"$EXEC_LOG\"\n")
		}, false},
		{"herdr-missing", "target_herdr_ready", func(*testing.T, string, string) {}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home, shadow := nativeProbeHome(t)
			execLog := filepath.Join(t.TempDir(), "exec.log")
			tc.setup(t, home, shadow)
			// The shadow directory precedes ~/.local/bin, as an activated
			// mise shell puts the Node or tool bin directory first.
			code, _, stderr := runHelper(t, `
TARGET_USER=deploy
run_as_target() { HOME="$FAKE_HOME" PATH="$SHADOW:$FAKE_HOME/.local/bin:$PATH" EXEC_LOG="$EXEC_LOG" bash -c "$1"; }
`+tc.function, append(manifestEnv(), "FAKE_HOME="+home, "SHADOW="+shadow, "EXEC_LOG="+execLog)...)
			if (code == 0) != tc.wantOK {
				t.Fatalf("exit = %d, want ok=%v (stderr: %s)", code, tc.wantOK, stderr)
			}
			if _, err := os.Stat(execLog); err == nil {
				t.Fatal("probe executed a shadowing copy")
			}
		})
	}
}

// TestShellNativeInstallerFailsClosed runs the generated installer commands
// against a fake curl: a complete shell script runs detached from the
// terminal, while a failed download or a non-script body stops before
// anything executes.
func TestShellNativeInstallerFailsClosed(t *testing.T) {
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not available on this host")
	}
	cases := []struct {
		name    string
		curl    string
		wantOK  bool
		wantRan bool
	}{
		{"runs-downloaded-script", "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = -o ] && out=$2; shift; done\nprintf '#!/bin/sh\\nprintf ran >\"$RAN_LOG\"\\n' >\"$out\"\n", true, true},
		{"download-fails", "#!/bin/sh\nexit 22\n", false, false},
		{"not-a-shell-script", "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = -o ] && out=$2; shift; done\nprintf '<html>printf ran >\"$RAN_LOG\"</html>\\n' >\"$out\"\n", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			fakeBin := filepath.Join(dir, "bin")
			writeExecutable(t, filepath.Join(fakeBin, "curl"), tc.curl)
			ranLog := filepath.Join(dir, "ran.log")
			code, _, stderr := runHelper(t, `
commands=$(native_installer_commands Test https://example.invalid/install.sh '')
PATH="$FAKE_BIN:$PATH" RAN_LOG="$RAN_LOG" bash -c "$commands"
`, "FAKE_BIN="+fakeBin, "RAN_LOG="+ranLog)
			if (code == 0) != tc.wantOK {
				t.Fatalf("exit = %d, want ok=%v (stderr: %s)", code, tc.wantOK, stderr)
			}
			_, err := os.Stat(ranLog)
			if ran := err == nil; ran != tc.wantRan {
				t.Fatalf("installer ran = %v, want %v (stderr: %s)", ran, tc.wantRan, stderr)
			}
		})
	}
}

// TestShellLegacyPiCleanupRemovesOnlyRetiredCopies proves the migration
// removes the Pi that older releases placed in the mise Node tree and keeps
// an operator's own pi link.
func TestShellLegacyPiCleanupRemovesOnlyRetiredCopies(t *testing.T) {
	home := t.TempDir()
	nodeRoot := filepath.Join(home, ".local/share/mise/installs/node", NodeVersion)
	otherRoot := filepath.Join(home, ".local/share/mise/installs/node", "22.0.0")
	legacyBin := "../lib/" + legacyPiDirectoryForTest + "/node_modules/" + PiToolName + "/dist/cli.js"
	for _, d := range []string{
		filepath.Join(nodeRoot, "bin"),
		filepath.Join(nodeRoot, "lib", legacyPiDirectoryForTest, "node_modules"),
		filepath.Join(nodeRoot, "lib", "node_modules", PiToolName),
		filepath.Join(otherRoot, "bin"),
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(legacyBin, filepath.Join(nodeRoot, "bin", "pi")); err != nil {
		t.Fatal(err)
	}
	operatorLink := filepath.Join(otherRoot, "bin", "pi")
	if err := os.Symlink("/opt/operator/pi", operatorLink); err != nil {
		t.Fatal(err)
	}
	miseLog := filepath.Join(home, "mise.log")
	writeExecutable(t, filepath.Join(home, ".local", "bin", "mise"), "#!/bin/sh\nprintf '%s\\n' \"$*\" >>\""+miseLog+"\"\n")
	code, _, stderr := runHelper(t, `
commands=$(legacy_pi_cleanup_commands)
HOME="$FAKE_HOME" bash -c "set -euo pipefail; $commands"
`, append(manifestEnv(), "FAKE_HOME="+home)...)
	if code != 0 {
		t.Fatalf("cleanup failed: %s", stderr)
	}
	for _, gone := range []string{
		filepath.Join(nodeRoot, "bin", "pi"),
		filepath.Join(nodeRoot, "lib", legacyPiDirectoryForTest),
		filepath.Join(nodeRoot, "lib", "node_modules", PiToolName),
	} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("legacy path still present: %s", gone)
		}
	}
	if _, err := os.Lstat(operatorLink); err != nil {
		t.Fatalf("operator pi link removed: %v", err)
	}
	// A stale shim would still make Pi's installer refuse, so shims rebuild.
	if log, err := os.ReadFile(miseLog); err != nil || strings.TrimSpace(string(log)) != "reshim" {
		t.Fatalf("mise calls = %q (%v), want reshim", log, err)
	}
}

func TestShellTargetNewManagedVersionProbeMatrix(t *testing.T) {
	cases := []struct {
		name   string
		key    string
		output string
		status string
		wantOK bool
	}{
		{name: "ast-grep-exact", key: "ast-grep", output: "ast-grep " + AstGrepVersion, wantOK: true},
		{name: "ast-grep-metadata", key: "ast-grep", output: "ast-grep " + AstGrepVersion + " (fixture)", wantOK: true},
		{name: "ast-grep-wrong", key: "ast-grep", output: "ast-grep 0.0.0"},
		{name: "ast-grep-malformed", key: "ast-grep", output: "unknown"},
		{name: "ast-grep-missing", key: "ast-grep", status: "127"},
		{name: "sem-exact", key: "sem", output: "sem " + SemVersion, wantOK: true},
		{name: "sem-wrong", key: "sem", output: "sem 0.0.0"},
		{name: "sem-malformed", key: "sem", output: "unknown"},
		{name: "sem-missing", key: "sem", status: "127"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home, toolBin := writeFakeMiseToolsHome(t, map[string]string{
				tc.key: "#!/bin/sh\n[ \"${FAKE_TOOL_STATUS:-0}\" = 0 ] || exit \"$FAKE_TOOL_STATUS\"\nprintf '%s\\n' \"$FAKE_TOOL_OUTPUT\"\n",
			})
			code, stdout, stderr := runHelper(t, `
TARGET_USER=deploy
run_as_target() { HOME="$FAKE_HOME" PATH="$FAKE_TOOL_BIN:$PATH" bash -c "$1"; }
uname() { printf 'x86_64'; }
status=0
target_managed_mise_tool_ready "$TESTROW" >/dev/null || status=$?
printf '%s' "$status"
`, append(manifestEnv(),
				"FAKE_HOME="+home,
				"FAKE_TOOL_BIN="+toolBin,
				"FAKE_TOOL_OUTPUT="+tc.output,
				"FAKE_TOOL_STATUS="+tc.status,
				"TESTROW="+managedMiseToolRowForTest(t, tc.key),
			)...)
			if code != 0 {
				t.Fatalf("probe harness failed: %d (stderr: %s)", code, stderr)
			}
			if tc.wantOK && stdout != "0" {
				t.Fatalf("probe status = %q, want success", stdout)
			}
			if !tc.wantOK && stdout == "0" {
				t.Fatal("invalid probe output passed")
			}
		})
	}
}

func TestShellTargetInspectReadyHashesBeforeExecution(t *testing.T) {
	requireBash(t)
	shaPath, err := exec.LookPath("sha256sum")
	if err != nil {
		shaPath, err = exec.LookPath("gsha256sum")
	}
	if err != nil {
		t.Skip("sha256sum-compatible command not available on this host")
	}
	for _, tc := range []struct {
		name         string
		realDigest   bool
		help         string
		omitBinary   bool
		wantOK       bool
		wantExecuted bool
	}{
		{name: "valid-binary", realDigest: true, help: "Entity-level code review", wantOK: true, wantExecuted: true},
		{name: "wrong-digest", help: "Entity-level code review"},
		{name: "missing-binary", realDigest: true, help: "Entity-level code review", omitBinary: true},
		{name: "wrong-help", realDigest: true, help: "unknown command", wantExecuted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			fakeHome := filepath.Join(dir, "home")
			fakeBin := filepath.Join(dir, "bin")
			miseBin := filepath.Join(fakeHome, ".local", "bin")
			for _, d := range []string{fakeBin, miseBin} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			inspectScript := "#!/bin/sh\n" +
				"printf 'executed %s\\n' \"${1:-}\" >>\"$INSPECT_LOG\"\n" +
				"printf '%s\\n' \"$INSPECT_HELP\"\n"
			digest := sha256.Sum256([]byte(inspectScript))
			if !tc.omitBinary {
				if err := os.WriteFile(filepath.Join(fakeBin, "inspect"), []byte(inspectScript), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			miseScript := "#!/bin/sh\n" +
				"if [ \"${1:-}\" = exec ]; then shift; if [ \"${1:-}\" = -- ]; then shift; fi; fi\n" +
				"exec \"$@\"\n"
			if err := os.WriteFile(filepath.Join(miseBin, "mise"), []byte(miseScript), 0o755); err != nil {
				t.Fatal(err)
			}
			shaScript := "#!/bin/sh\nexec " + strconv.Quote(shaPath) + " \"$@\"\n"
			if err := os.WriteFile(filepath.Join(fakeBin, "sha256sum"), []byte(shaScript), 0o755); err != nil {
				t.Fatal(err)
			}
			sha := strings.Repeat("0", 64)
			if tc.realDigest {
				sha = hex.EncodeToString(digest[:])
			}
			env := append(manifestEnv(),
				"SERVERPRO_BOOTSTRAP_INSPECT_SHA256_LINUX_X64="+sha,
				"SERVERPRO_BOOTSTRAP_INSPECT_SHA256_LINUX_ARM64="+sha,
				"FAKE_HOME="+fakeHome,
				"FAKE_BIN="+fakeBin,
				"INSPECT_HELP="+tc.help,
				"INSPECT_LOG="+filepath.Join(dir, "inspect.log"),
				"TESTROW="+managedMiseToolRowForTest(t, "inspect"))
			snippet := `
TARGET_USER=deploy
export INSPECT_HELP INSPECT_LOG
uname() { printf 'x86_64'; }
run_as_target() { HOME="$FAKE_HOME" PATH="$FAKE_BIN:/usr/bin:/bin" bash -c "$1"; }
ready=0
target_managed_mise_tool_ready "$TESTROW" >/dev/null || ready=$?
verified=0
verify_managed_mise_tool inspect >/dev/null || verified=$?
printf '%s %s LOG=[' "$ready" "$verified"
if [[ -f $INSPECT_LOG ]]; then cat "$INSPECT_LOG"; fi
printf ']'
`
			code, stdout, stderr := runHelper(t, snippet, env...)
			if code != 0 {
				t.Fatalf("inspect harness failed: %d (stderr: %s)", code, stderr)
			}
			passed := strings.HasPrefix(stdout, "0 0 LOG=[")
			if passed != tc.wantOK {
				t.Fatalf("inspect passed = %v, want %v (stdout: %s)", passed, tc.wantOK, stdout)
			}
			executed := strings.Contains(stdout, "executed --help")
			if executed != tc.wantExecuted {
				t.Fatalf("inspect executed = %v, want %v (stdout: %s)", executed, tc.wantExecuted, stdout)
			}
		})
	}
}
