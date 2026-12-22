package bootstraptools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// installRepairCase is one readiness failure and the repair commands it
// must, and must not, stage.
type installRepairCase struct {
	name           string
	target         string
	stubs          string
	wantCode       int
	wantLog        string
	mustContain    []string
	mustNotContain []string
}

// TestInstallUserToolsRepairsOnlyFailedComponents executes the install
// orchestration with stubbed readiness probes and asserts only failed
// components are reinstalled (audit: doctor repair of one stale tool must not
// reinstall the healthy toolchain, and a Herdr that stays broken must block
// the Pi integration step).
func TestInstallUserToolsRepairsOnlyFailedComponents(t *testing.T) {
	for _, tc := range installRepairCases() {
		t.Run(tc.name, func(t *testing.T) { runInstallRepairCase(t, tc) })
	}
}

// installRepairCases lives apart from its runner so each stays readable as
// the managed tool matrix grows.
func installRepairCases() []installRepairCase {
	return append(agentRepairCases(), miseToolRepairCases()...)
}

// agentRepairCases cover Node and the vendor-installed agent CLIs.
func agentRepairCases() []installRepairCase {
	return []installRepairCase{
		{
			name:           "all-healthy",
			target:         "all",
			wantLog:        "already installed",
			mustNotContain: []string{"mise --yes install", "install.sh", "integration install"},
		},
		{
			// Pi no longer lives in the Node tree, so a Node repair leaves the
			// vendor-managed Pi alone.
			name:           "all-npm-drift",
			target:         "all",
			stubs:          `target_managed_mise_tool_ready() { [[ $1 != node\|* ]]; }`,
			mustContain:    []string{"mise --yes install --force node@" + NodeVersion},
			mustNotContain: []string{"mise --yes install node@", "--force rust@", PiInstallerURL, HerdrInstallerURL},
		},
		{
			name:           "node-npm-drift",
			target:         "node",
			stubs:          "target_node_ready() { return 1; }",
			mustContain:    []string{"mise --yes install --force node@" + NodeVersion},
			mustNotContain: []string{"mise --yes install node@", PiInstallerURL, HerdrInstallerURL},
		},
		{
			name:           "pi-npm-drift",
			target:         "pi",
			stubs:          "target_node_ready() { return 1; }",
			mustContain:    []string{"mise --yes install --force node@" + NodeVersion},
			mustNotContain: []string{"mise --yes install node@", PiInstallerURL, HerdrInstallerURL},
		},
		{
			name:           "integration-stale-only",
			target:         "all",
			stubs:          "target_herdr_pi_integration_ready() { return 1; }",
			mustContain:    []string{`"$HOME/.local/bin/herdr" integration install pi`},
			mustNotContain: []string{"mise --yes install", "install.sh"},
		},
		{
			name:   "pi-stale-only",
			target: "pi",
			stubs:  "target_pi_ready() { return 1; }",
			// The legacy copy goes first: Pi's installer refuses an unmanaged pi.
			mustContain:    []string{"/" + legacyPiDirectoryForTest + "/", PiInstallerURL, `"$HOME/.local/bin/mise" exec -- setsid -w timeout`},
			mustNotContain: []string{"mise --yes install node@", HerdrInstallerURL},
		},
		{
			name:           "herdr-broken-unfixable",
			target:         "all",
			stubs:          "target_herdr_ready() { return 1; }",
			wantCode:       1,
			mustContain:    []string{HerdrInstallerURL, `env HERDR_INSTALL_DIR="$HOME/.local/bin" setsid -w timeout`},
			mustNotContain: []string{"integration install pi", PiInstallerURL},
		},
	}
}

// miseToolRepairCases cover the ordinary mise-managed tools, each repaired
// alone without reinstalling the agent CLIs.
func miseToolRepairCases() []installRepairCase {
	return []installRepairCase{
		{
			name:           "tmux-stale-only",
			target:         "all",
			stubs:          `target_managed_mise_tool_ready() { [[ $1 != tmux\|* ]]; }`,
			mustContain:    []string{"mise --yes install tmux@" + TmuxVersion},
			mustNotContain: []string{"node@", HerdrInstallerURL, PiInstallerURL, "integration install"},
		},
		{
			name:           "uv-stale-only",
			target:         "all",
			stubs:          `target_managed_mise_tool_ready() { [[ $1 != uv\|* ]]; }`,
			mustContain:    []string{"mise --yes install uv@" + UVVersion},
			mustNotContain: []string{"node@", "rust@", HerdrInstallerURL, PiInstallerURL, "integration install"},
		},
		{
			name:           "rust-stale-only",
			target:         "all",
			stubs:          `target_managed_mise_tool_ready() { [[ $1 != rust\|* ]]; }`,
			mustContain:    []string{"mise --yes install --force rust@" + RustVersion},
			mustNotContain: []string{"node@", "uv@", HerdrInstallerURL, PiInstallerURL, "integration install"},
		},
		{
			name:           "ast-grep-stale-only",
			target:         "all",
			stubs:          `target_managed_mise_tool_ready() { [[ $1 != ast-grep\|* ]]; }`,
			mustContain:    []string{"mise --yes install --force ast-grep@" + AstGrepVersion},
			mustNotContain: []string{"sem@", "inspect@", HerdrInstallerURL, PiInstallerURL, "integration install"},
		},
		{
			name:           "sem-stale-only",
			target:         "all",
			stubs:          `target_managed_mise_tool_ready() { [[ $1 != sem\|* ]]; }`,
			mustContain:    []string{"mise --yes install --force sem@" + SemVersion},
			mustNotContain: []string{"ast-grep@", "inspect@", HerdrInstallerURL, PiInstallerURL, "integration install"},
		},
		{
			name:           "inspect-stale-only",
			target:         "all",
			stubs:          `target_managed_mise_tool_ready() { [[ $1 != inspect\|* ]]; }`,
			mustContain:    []string{"mise --yes install --force inspect@" + InspectVersion},
			mustNotContain: []string{"ast-grep@", "sem@", HerdrInstallerURL, PiInstallerURL, "integration install"},
		},
		{
			name:           "git-gh-stale-only",
			target:         "git",
			stubs:          `target_managed_mise_tool_ready() { [[ $1 != gh\|* ]]; }`,
			mustContain:    []string{"mise --yes install gh@" + GitHubCLIVersion},
			mustNotContain: []string{"node@", PiInstallerURL, HerdrInstallerURL},
		},
	}
}

// runInstallRepairCase stubs every readiness probe healthy except the case's
// failures, then captures what install_user_tools_for_target hands the target.
func runInstallRepairCase(t *testing.T, tc installRepairCase) {
	t.Helper()
	capture := filepath.Join(t.TempDir(), "capture")
	snippet := `
BOOTSTRAP_TARGET=` + tc.target + `
TARGET_USER=deploy
TARGET_HOME=/home/deploy
TARGET_GID=1000
ensure_mise_shell_activation() { :; }
repair_mise_config_for_user() { :; }
configure_user_tools_for_target() { :; }
run_as_target() { printf '%s\n' "$1" >>"$CAPTURE"; }
target_node_ready() { return 0; }
target_pi_ready() { return 0; }
target_herdr_ready() { return 0; }
target_herdr_pi_integration_ready() { return 0; }
` + tc.stubs + `
install_user_tools_for_target ` + tc.target + `
`
	env := append(manifestEnv(), "CAPTURE="+capture)
	code, _, stderr := runHelper(t, snippet, env...)
	if code != tc.wantCode {
		t.Fatalf("exit = %d, want %d (stderr: %s)", code, tc.wantCode, stderr)
	}
	if tc.wantLog != "" && !strings.Contains(stderr, tc.wantLog) {
		t.Fatalf("stderr missing %q: %s", tc.wantLog, stderr)
	}
	_, captured, _ := runHelper(t, `cat "$CAPTURE"`, "CAPTURE="+capture)
	for _, want := range tc.mustContain {
		if !strings.Contains(captured, want) {
			t.Fatalf("captured commands missing %q:\n%s", want, captured)
		}
	}
	for _, unwanted := range tc.mustNotContain {
		if strings.Contains(captured, unwanted) {
			t.Fatalf("captured commands contain %q:\n%s", unwanted, captured)
		}
	}
}

// TestInstallUserToolsRepairsWrongNPMWithoutReinstallingPi proves a Node
// repair converges npm and leaves the vendor-managed Pi alone: Pi lives
// outside the Node tree now, and its updates belong to `pi update`.
func TestInstallUserToolsRepairsWrongNPMWithoutReinstallingPi(t *testing.T) {
	for _, target := range []string{"node", "pi", "all"} {
		t.Run(target, func(t *testing.T) {
			dir := t.TempDir()
			binDir := filepath.Join(dir, "bin")
			miseBinDir := filepath.Join(dir, ".local", "bin")
			for _, path := range []string{binDir, miseBinDir} {
				if err := os.MkdirAll(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			npmState := filepath.Join(dir, "npm-version")
			miseLog := filepath.Join(dir, "mise.log")
			if err := os.WriteFile(npmState, []byte("0.0.0\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			fakeMise := `#!/bin/sh
set -eu
printf '%s\n' "$*" >>"$MISE_LOG"
[ "${1:-}" != --yes ] || shift
if [ "${1:-}" = install ] && [ "${2:-}" = --force ]; then
  case " $* " in *" node@"*) printf '%s\n' "$EXPECTED_NPM" >"$NPM_STATE" ;; esac
fi
`
			for _, path := range []string{filepath.Join(binDir, "mise"), filepath.Join(miseBinDir, "mise")} {
				if err := os.WriteFile(path, []byte(fakeMise), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			snippet := `
TARGET_USER=deploy
TARGET_HOME="$FAKE_HOME"
TARGET_GID=1000
ensure_mise_shell_activation() { :; }
repair_mise_config_for_user() { :; }
configure_user_tools_for_target() { :; }
run_as_target() { HOME="$FAKE_HOME" PATH="$FAKE_BIN:$PATH" NPM_STATE="$NPM_STATE" MISE_LOG="$MISE_LOG" EXPECTED_NPM="$EXPECTED_NPM" bash -c "$1"; }
target_node_ready() { [[ $(cat "$NPM_STATE") == "$EXPECTED_NPM" ]]; }
target_managed_mise_tool_ready() { case "$1" in node\|*) target_node_ready ;; *) return 0 ;; esac; }
target_pi_ready() { return 0; }
target_herdr_ready() { return 0; }
target_herdr_pi_integration_ready() { return 0; }
install_user_tools_for_target "$TEST_TARGET"
target_node_ready
`
			code, _, stderr := runHelper(t, snippet, append(manifestEnv(),
				"FAKE_HOME="+dir,
				"FAKE_BIN="+binDir,
				"NPM_STATE="+npmState,
				"MISE_LOG="+miseLog,
				"EXPECTED_NPM="+NPMVersion,
				"TEST_TARGET="+target,
			)...)
			if code != 0 {
				t.Fatalf("%s failed to converge npm state: %s", target, stderr)
			}
			log, err := os.ReadFile(miseLog)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(log), "install --force node@"+NodeVersion) {
				t.Fatalf("%s did not force Node replacement: %s", target, log)
			}
			if strings.Contains(string(log), "setsid") {
				t.Fatalf("%s reran the Pi installer after a Node repair: %s", target, log)
			}
		})
	}
}
