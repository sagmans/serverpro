package bootstraptools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// miseVersionCases is the shared version matrix for every mise version reader:
// root readiness, target-user readiness, and the doctor check must all apply
// the same release-date stripping semantics.
var miseVersionCases = []struct {
	name    string
	version string
	wantOK  bool
}{
	{"equal", MinimumMiseVersion, true},
	{"release-date-suffix", MinimumMiseVersion + " (2026-11-12)", true},
	{"newer", "2026.12.0", true},
	{"older", "2026.7.17", false},
}

// writeFakeMise installs a stub mise at path that reports the given version and
// accepts every other subcommand (e.g. `bootstrap --help`).
func writeFakeMise(t *testing.T, path, version string) {
	t.Helper()
	stub := "#!/bin/sh\n" +
		"if [ \"${1:-}\" = --version ]; then printf 'mise " + version + "\\n'; exit 0; fi\n" +
		"exit 0\n"
	if err := os.WriteFile(path, []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
}

// fakeMiseHome creates a HOME layout with .local/bin/mise reporting version.
func fakeMiseHome(t *testing.T, version string) (home, binDir string) {
	t.Helper()
	home = t.TempDir()
	binDir = filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFakeMise(t, filepath.Join(binDir, "mise"), version)
	return home, binDir
}

func TestShellTargetNodeReadyRejectsWrongNPMVersion(t *testing.T) {
	for _, tc := range []struct {
		name, npmVersion string
		wantOK           bool
	}{
		{name: "exact-npm", npmVersion: NPMVersion, wantOK: true},
		{name: "wrong-npm", npmVersion: "0.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			miseBin := filepath.Join(home, ".local", "bin")
			toolBin := filepath.Join(home, "tools")
			for _, dir := range []string{miseBin, toolBin} {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(miseBin, "mise"), []byte("#!/bin/sh\nshift\n[ \"${1:-}\" != -- ] || shift\nexec \"$@\"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(toolBin, "node"), []byte("#!/bin/sh\nprintf 'v%s\\n' \"$FAKE_NODE_VERSION\"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(toolBin, "npm"), []byte("#!/bin/sh\nprintf '%s\\n' \"$FAKE_NPM_VERSION\"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			code, stdout, stderr := runHelper(t, `
TARGET_USER=deploy
run_as_target() { HOME="$FAKE_HOME" PATH="$FAKE_TOOL_BIN:$PATH" bash -c "$1"; }
ready=0; target_node_ready >/dev/null || ready=$?
verified=0; verify_node >/dev/null || verified=$?
printf '%s %s' "$ready" "$verified"
`, append(manifestEnv(), "FAKE_HOME="+home, "FAKE_TOOL_BIN="+toolBin, "FAKE_NODE_VERSION="+NodeVersion, "FAKE_NPM_VERSION="+tc.npmVersion)...)
			if code != 0 {
				t.Fatalf("node/npm harness failed: %d (stderr: %s)", code, stderr)
			}
			want := "1 1"
			if tc.wantOK {
				want = "0 0"
			}
			if stdout != want {
				t.Fatalf("npm %q readiness/verification = %q, want %q", tc.npmVersion, stdout, want)
			}
		})
	}
}

func TestShellTargetUVReadyVersionMatrix(t *testing.T) {
	cases := []struct {
		name    string
		version string
		wantOK  bool
	}{
		{name: "exact", version: UVVersion, wantOK: true},
		{name: "release-metadata", version: UVVersion + " (fixture build metadata)", wantOK: true},
		{name: "older", version: "0.11.0"},
		{name: "newer", version: "0.13.0"},
		{name: "malformed", version: "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home, toolBin := writeFakeMiseToolsHome(t, map[string]string{
				"uv": "#!/bin/sh\nprintf 'uv %s\\n' \"$FAKE_UV_VERSION\"\n",
			})
			code, stdout, stderr := runHelper(t, `
TARGET_USER=deploy
run_as_target() { HOME="$FAKE_HOME" PATH="$FAKE_TOOL_BIN:$PATH" bash -c "$1"; }
ready=0; target_managed_mise_tool_ready "$(managed_mise_tool_row uv)" >/dev/null || ready=$?
verified=0; verify_managed_mise_tool uv >/dev/null || verified=$?
printf '%s %s' "$ready" "$verified"
`, append(manifestEnv(), "FAKE_HOME="+home, "FAKE_TOOL_BIN="+toolBin, "FAKE_UV_VERSION="+tc.version)...)
			if code != 0 {
				t.Fatalf("uv matrix harness failed: %d (stderr: %s)", code, stderr)
			}
			want := "1 1"
			if tc.wantOK {
				want = "0 0"
			}
			if stdout != want {
				t.Fatalf("uv %q readiness/verification = %q, want %q", tc.version, stdout, want)
			}
		})
	}
}

func TestShellTargetRustReadyComponentMatrix(t *testing.T) {
	cases := []struct {
		name          string
		rustVersion   string
		cargoStatus   string
		rustfmtStatus string
		clippyStatus  string
		components    string
		wantOK        bool
	}{
		{name: "default-profile", rustVersion: RustVersion, components: "rust-docs-x86_64-unknown-linux-gnu (installed)", wantOK: true},
		{name: "wrong-rustc", rustVersion: "1.96.0", components: "rust-docs-x86_64-unknown-linux-gnu (installed)"},
		{name: "missing-cargo", rustVersion: RustVersion, cargoStatus: "1", components: "rust-docs-x86_64-unknown-linux-gnu (installed)"},
		{name: "missing-rustfmt", rustVersion: RustVersion, rustfmtStatus: "1", components: "rust-docs-x86_64-unknown-linux-gnu (installed)"},
		{name: "missing-clippy", rustVersion: RustVersion, clippyStatus: "1", components: "rust-docs-x86_64-unknown-linux-gnu (installed)"},
		{name: "missing-docs", rustVersion: RustVersion},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home, toolBin := writeFakeMiseToolsHome(t, map[string]string{
				"rustc":   "#!/bin/sh\nprintf 'rustc %s (fixture)\\n' \"$FAKE_RUST_VERSION\"\n",
				"cargo":   "#!/bin/sh\nif [ \"${1:-}\" = clippy ]; then exit \"${FAKE_CLIPPY_STATUS:-0}\"; fi\nexit \"${FAKE_CARGO_STATUS:-0}\"\n",
				"rustfmt": "#!/bin/sh\nexit \"${FAKE_RUSTFMT_STATUS:-0}\"\n",
				"rustup":  "#!/bin/sh\nprintf '%s\\n' \"${FAKE_RUST_COMPONENTS:-}\"\n",
			})
			code, stdout, stderr := runHelper(t, `
TARGET_USER=deploy
run_as_target() { HOME="$FAKE_HOME" PATH="$FAKE_TOOL_BIN:$PATH" bash -c "$1"; }
ready=0; target_managed_mise_tool_ready "$(managed_mise_tool_row rust)" >/dev/null || ready=$?
verified=0; verify_managed_mise_tool rust >/dev/null || verified=$?
printf '%s %s' "$ready" "$verified"
`, append(manifestEnv(),
				"FAKE_HOME="+home,
				"FAKE_TOOL_BIN="+toolBin,
				"FAKE_RUST_VERSION="+tc.rustVersion,
				"FAKE_CARGO_STATUS="+tc.cargoStatus,
				"FAKE_RUSTFMT_STATUS="+tc.rustfmtStatus,
				"FAKE_CLIPPY_STATUS="+tc.clippyStatus,
				"FAKE_RUST_COMPONENTS="+tc.components,
			)...)
			if code != 0 {
				t.Fatalf("rust matrix harness failed: %d (stderr: %s)", code, stderr)
			}
			want := "1 1"
			if tc.wantOK {
				want = "0 0"
			}
			if stdout != want {
				t.Fatalf("rust readiness/verification = %q, want %q", stdout, want)
			}
		})
	}
}

func TestManagedMiseDoctorProbeMatrix(t *testing.T) {
	home := t.TempDir()
	miseDir := filepath.Join(home, ".local", "bin")
	toolDir := filepath.Join(home, "tools")
	for _, dir := range []string{miseDir, toolDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	scripts := map[string]string{
		"mise":      "#!/bin/sh\nshift\n[ \"${1:-}\" != -- ] || shift\nexec \"$@\"\n",
		"node":      "#!/bin/sh\nprintf 'v%s\\n' \"$FAKE_NODE_VERSION\"\n",
		"npm":       "#!/bin/sh\nprintf '" + NPMVersion + "\\n'\n",
		"uv":        "#!/bin/sh\nprintf 'uv %s (fixture metadata)\\n' \"$FAKE_UV_VERSION\"\n",
		"rustc":     "#!/bin/sh\nprintf 'rustc %s (fixture)\\n' \"$FAKE_RUST_VERSION\"\n",
		"cargo":     "#!/bin/sh\nif [ \"${1:-}\" = clippy ]; then printf 'clippy 0.1.100\\n'; else printf 'cargo 1.100.0\\n'; fi\n",
		"rustfmt":   "#!/bin/sh\nprintf 'rustfmt 1.8.0\\n'\n",
		"rustup":    "#!/bin/sh\nprintf 'rust-docs-x86_64-unknown-linux-gnu (installed)\\n'\n",
		"tmux":      "#!/bin/sh\nprintf 'tmux %s\\n' \"$FAKE_TMUX_VERSION\"\n",
		"gh":        "#!/bin/sh\nprintf 'gh version %s (fixture)\\n' \"$FAKE_GH_VERSION\"\n",
		"rg":        "#!/bin/sh\nprintf 'ripgrep %s (fixture)\\n' \"$FAKE_RG_VERSION\"\n",
		"fd":        "#!/bin/sh\nprintf 'fd %s\\n' \"$FAKE_FD_VERSION\"\n",
		"ast-grep":  "#!/bin/sh\nprintf 'ast-grep %s (fixture)\\n' \"$FAKE_AST_GREP_VERSION\"\n",
		"sem":       "#!/bin/sh\nprintf 'sem %s\\n' \"$FAKE_SEM_VERSION\"\n",
		"inspect":   "#!/bin/sh\nprintf 'Entity-level code review\\n'\n",
		"uname":     "#!/bin/sh\nprintf 'x86_64\\n'\n",
		"sha256sum": "#!/bin/sh\nprintf '%s  %s\\n' \"$FAKE_INSPECT_SHA\" \"${1:-}\"\n",
	}
	for name, script := range scripts {
		dir := toolDir
		if name == "mise" {
			dir = miseDir
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	valid := map[string]string{
		"node":     NodeVersion,
		"uv":       UVVersion,
		"rust":     RustVersion,
		"tmux":     TmuxVersion,
		"gh":       GitHubCLIVersion,
		"rg":       RipgrepVersion,
		"fd":       FdVersion,
		"ast-grep": AstGrepVersion,
		"sem":      SemVersion,
		"inspect":  InspectLinuxX64SHA256,
	}
	envName := map[string]string{
		"node":     "FAKE_NODE_VERSION",
		"uv":       "FAKE_UV_VERSION",
		"rust":     "FAKE_RUST_VERSION",
		"tmux":     "FAKE_TMUX_VERSION",
		"gh":       "FAKE_GH_VERSION",
		"rg":       "FAKE_RG_VERSION",
		"fd":       "FAKE_FD_VERSION",
		"ast-grep": "FAKE_AST_GREP_VERSION",
		"sem":      "FAKE_SEM_VERSION",
		"inspect":  "FAKE_INSPECT_SHA",
	}
	baseEnv := append(os.Environ(), "HOME="+home, "PATH="+toolDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	for key, version := range valid {
		baseEnv = append(baseEnv, envName[key]+"="+version)
	}
	for _, tool := range managedMiseTools {
		validValue := tool.version
		if tool.key == "inspect" {
			validValue = InspectLinuxX64SHA256
		}
		for _, tc := range []struct {
			name    string
			version string
			wantOK  bool
		}{
			{name: "valid", version: validValue, wantOK: true},
			{name: "wrong-version", version: "0.0.0"},
		} {
			t.Run(tool.key+"/"+tc.name, func(t *testing.T) {
				out, err := runBashScript(t, managedMiseProbeCommand(tool), append(baseEnv, envName[tool.key]+"="+tc.version))
				if tc.wantOK && err != nil {
					t.Fatalf("valid probe failed: %v: %s", err, out)
				}
				if !tc.wantOK && err == nil {
					t.Fatalf("wrong version passed: %s", out)
				}
			})
		}
	}
}

// TestShellVersionAtLeast is the regression guard for the mise minimum-version
// gate. `mise --version` prints "mise <version>[( release-date)]"; the gate
// must compare the version token, not the literal "mise" or the date. The
// snippet mirrors the exact production parse used by
// mise_binary_bootstrap_capable, target_mise_ready, and miseCheckCommand: a
// drifted test parse (e.g. ${current##* }) can pass for the wrong reason.
func TestShellVersionAtLeast(t *testing.T) {
	cases := []struct {
		name        string
		miseVersion string
		wantOK      bool
	}{
		{"equal-minimum", MinimumMiseVersion, true},
		{"release-date-suffix", MinimumMiseVersion + " (2026-11-12)", true},
		{"newer-patch", "2026.11.8", true},
		{"newer-minor", "2026.12.1", true},
		{"newer-year", "2027.1.1", true},
		{"older-patch", "2026.7.17", false},
		{"older-with-release-date", "2026.7.17 (2026-07-30)", false},
		{"ancient", "2020.1.1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, _ := runHelper(t,
				`current="mise `+tc.miseVersion+`"; current=${current#mise }; current=${current%% *}; version_at_least "$current" "`+MinimumMiseVersion+`"`)
			if tc.wantOK && code != 0 {
				t.Fatalf("version %q: want pass against min %q, got exit %d", tc.miseVersion, MinimumMiseVersion, code)
			}
			if !tc.wantOK && code == 0 {
				t.Fatalf("version %q: want reject against min %q, got exit 0", tc.miseVersion, MinimumMiseVersion)
			}
		})
	}
}

// TestShellTargetMiseReadyVersionMatrix executes the production target-user
// readiness probe against a fake mise and pins the release-date parse.
func TestShellTargetMiseReadyVersionMatrix(t *testing.T) {
	for _, tc := range miseVersionCases {
		t.Run(tc.name, func(t *testing.T) {
			fakeHome, _ := fakeMiseHome(t, tc.version)
			code, _, stderr := runHelper(t, `
TARGET_USER=deploy
run_as_target() { HOME="$FAKE_HOME" bash -c "$1"; }
target_mise_ready
`, append(manifestEnv(), "FAKE_HOME="+fakeHome)...)
			if tc.wantOK && code != 0 {
				t.Fatalf("version %q: want ready, got %d (stderr: %s)", tc.version, code, stderr)
			}
			if !tc.wantOK && code == 0 {
				t.Fatalf("version %q: want not-ready, got exit 0", tc.version)
			}
		})
	}
}

// TestShellMiseBinaryBootstrapCapableVersionMatrix pins the root-readiness
// capability gate across the same version matrix.
func TestShellMiseBinaryBootstrapCapableVersionMatrix(t *testing.T) {
	for _, tc := range miseVersionCases {
		t.Run(tc.name, func(t *testing.T) {
			fake := filepath.Join(t.TempDir(), "mise")
			writeFakeMise(t, fake, tc.version)
			code, _, _ := runHelper(t,
				`mise_binary_bootstrap_capable "$FAKE_MISE"`,
				"FAKE_MISE="+fake,
				"SERVERPRO_BOOTSTRAP_MIN_MISE_VERSION="+MinimumMiseVersion)
			if tc.wantOK && code != 0 {
				t.Fatalf("version %q: want capable, got %d", tc.version, code)
			}
			if !tc.wantOK && code == 0 {
				t.Fatalf("version %q: want rejection, got exit 0", tc.version)
			}
		})
	}
}

// TestShellMiseCheckCommandVersionMatrix executes the exact doctor mise check
// command against a fake mise so the doctor parse cannot drift from the
// bootstrap parse (same stripping semantics in every version reader).
func TestShellMiseCheckCommandVersionMatrix(t *testing.T) {
	for _, tc := range miseVersionCases {
		t.Run(tc.name, func(t *testing.T) {
			fakeHome, binDir := fakeMiseHome(t, tc.version)
			env := os.Environ()
			for i, entry := range env {
				if strings.HasPrefix(entry, "HOME=") {
					env[i] = "HOME=" + fakeHome
				}
				if strings.HasPrefix(entry, "PATH=") {
					env[i] = "PATH=" + binDir + string(os.PathListSeparator) + strings.TrimPrefix(entry, "PATH=")
				}
			}
			_, err := runBashScript(t, "set -euo pipefail; cd \"$HOME\"; "+miseCheckCommand(), env)
			if tc.wantOK && err != nil {
				t.Fatalf("version %q: doctor check failed: %v", tc.version, err)
			}
			if !tc.wantOK && err == nil {
				t.Fatalf("version %q: doctor check passed unexpectedly", tc.version)
			}
		})
	}
}
