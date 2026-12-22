package bootstraptools

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fetchFixtureStubs fakes download, checksum, extraction, and install stages so
// fetch_verified_mise_binary runs hermetically; tests override one stage to
// exercise a specific failure gate.
const fetchFixtureStubs = `
bootstrap_min_mise_version() { printf '` + MinimumMiseVersion + `'; }
mise_release_arch() { printf 'x64'; }
bootstrap_sha256_env() { printf '%064d' 0; }
mktemp() {
  if [[ ${1:-} == -d ]]; then
    mkdir -p "$TEST_TMP/download"
    printf '%s' "$TEST_TMP/download"
  else
    : >"$TEST_TMP/published"
    printf '%s' "$TEST_TMP/published"
  fi
}
curl() {
  local out
  while [[ $# -gt 0 ]]; do
    if [[ $1 == -o ]]; then out=$2; break; fi
    shift
  done
  printf 'archive' >"$out"
}
sha256sum() { printf 'mise-v` + MinimumMiseVersion + `-linux-x64.tar.gz: OK\n'; }
tar() {
  mkdir -p "$TEST_TMP/download/mise/bin"
  printf 'binary' >"$TEST_TMP/download/mise/bin/mise"
}
install() {
  local -a args=("$@")
  local last=$((${#args[@]} - 1))
  cp "${args[$((last - 1))]}" "${args[$last]}"
}
`

// TestFetchVerifiedMiseBinaryReturnsOnlyPath pins a live-host regression:
// sha256sum -c writes a success line to stdout, while callers use command
// substitution and require stdout to contain only the verified binary path.
func TestFetchVerifiedMiseBinaryReturnsOnlyPath(t *testing.T) {
	dir := t.TempDir()
	code, stdout, stderr := runHelper(t, fetchFixtureStubs+`
actual=$(fetch_verified_mise_binary)
printf '%s' "$actual"
`, "TEST_TMP="+dir)
	if code != 0 {
		t.Fatalf("fetch_verified_mise_binary failed: exit %d, stderr: %s", code, stderr)
	}
	want := filepath.Join(dir, "published")
	if stdout != want {
		t.Fatalf("fetch output = %q, want only %q", stdout, want)
	}
}

// TestFetchVerifiedMiseBinaryFailurePaths proves every download, checksum, and
// extraction failure gate aborts without publishing a path and without leaving
// temp state behind (audit: failure-path proof for the verified fetch).
func TestFetchVerifiedMiseBinaryFailurePaths(t *testing.T) {
	cases := []struct {
		name string
		stub string
	}{
		{"curl-fails", "curl() { return 1; }"},
		{"checksum-fails", "sha256sum() { return 1; }"},
		{"extract-fails", "tar() { return 1; }"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			_, stdout, _ := runHelper(t, fetchFixtureStubs+tc.stub+`
if actual=$(fetch_verified_mise_binary); then rc=0; else rc=$?; fi
printf 'rc=%d out=[%s]' "$rc" "$actual"
`, "TEST_TMP="+dir)
			if strings.HasPrefix(stdout, "rc=0 ") {
				t.Fatalf("%s: fetch succeeded unexpectedly: %s", tc.name, stdout)
			}
			if !strings.Contains(stdout, "out=[]") {
				t.Fatalf("%s: failure leaked a published path: %s", tc.name, stdout)
			}
			for _, leftover := range []string{"download", "published"} {
				if _, err := os.Stat(filepath.Join(dir, leftover)); !os.IsNotExist(err) {
					t.Fatalf("%s: temp state %q left behind", tc.name, leftover)
				}
			}
		})
	}
}

// TestShellValidateBootstrapEnvRejectsUnsupportedReleaseArch pins the audit
// fix: the default `all` target must fail before any host mutation when the
// machine architecture has no pinned release binary.
func TestShellValidateBootstrapEnvRejectsUnsupportedReleaseArch(t *testing.T) {
	cases := []struct {
		name    string
		target  string
		arch    string
		wantErr bool
	}{
		{"all-x86_64", "all", "x86_64", false},
		{"all-arm64", "all", "arm64", false},
		{"all-armv7l", "all", "armv7l", true},
		{"all-riscv64", "all", "riscv64", true},
		{"pi-armv7l", "pi", "armv7l", false},
		{"mise-armv7l", "mise", "armv7l", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := append(manifestEnv(), "TESTTARGET="+tc.target, "TESTARCH="+tc.arch)
			code, _, stderr := runHelper(t,
				`BOOTSTRAP_TARGET="$TESTTARGET"; uname() { printf '%s' "$TESTARCH"; }; validate_bootstrap_env`,
				env...)
			if tc.wantErr && code == 0 {
				t.Fatalf("target %s arch %s: want rejection before mutation, got exit 0", tc.target, tc.arch)
			}
			if !tc.wantErr && code != 0 {
				t.Fatalf("target %s arch %s: want exit 0, got %d (stderr: %s)", tc.target, tc.arch, code, stderr)
			}
		})
	}
}

func TestConfigureUserToolsForTargetExecutesCanonicalSettings(t *testing.T) {
	home := t.TempDir()
	binDir := filepath.Join(home, "bin")
	if err := os.Mkdir(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	miseLog := filepath.Join(home, "mise.log")
	fakeMise := "#!/bin/sh\nset -eu\nif [ \"${1:-}\" = config ] && [ \"${2:-}\" = get ]; then exit 1; fi\nprintf '%s\\n' \"$*\" >>\"$MISE_LOG\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "mise"), []byte(fakeMise), 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runHelper(t, `
TARGET_USER=deploy
TARGET_HOME="$FAKE_HOME"
ensure_mise_config_file() { :; }
run_as_target() { HOME="$FAKE_HOME" PATH="$FAKE_BIN:$PATH" MISE_LOG="$MISE_LOG" bash -c "$1"; }
uname() { printf 'x86_64'; }
configure_user_tools_for_target all
`, append(manifestEnv(), "FAKE_HOME="+home, "FAKE_BIN="+binDir, "MISE_LOG="+miseLog)...)
	if code != 0 {
		t.Fatalf("configure managed tools failed: %s", stderr)
	}
	config := filepath.Join(home, ".config", "mise", "config.toml")
	want := []string{
		"config set --file " + config + " tools.node " + NodeVersion,
		"config set --file " + config + " tool_alias.uv " + UVMiseBackend,
		"config set --file " + config + " tools.uv " + UVVersion,
		"config set --file " + config + " tool_alias.rust " + RustMiseBackend,
		"config set --file " + config + " tools.rust.version " + RustVersion,
		"config set --file " + config + " tools.rust.profile " + RustProfile,
		"config set --file " + config + " tools.tmux " + TmuxVersion,
		"config set --file " + config + " tools.gh " + GitHubCLIVersion,
		"config set --file " + config + " tools.rg " + RipgrepVersion,
		"config set --file " + config + " tools.fd " + FdVersion,
		"config set --file " + config + " tool_alias.ast-grep " + AstGrepMiseBackend,
		"config set --file " + config + " tools.ast-grep.version " + AstGrepVersion,
		"config set --file " + config + " tools.ast-grep.checksum sha256:" + AstGrepLinuxX64SHA256,
		"config set --file " + config + " tool_alias.sem " + SemMiseBackend,
		"config set --file " + config + " tools.sem.version " + SemVersion,
		"config set --file " + config + " tools.sem.checksum sha256:" + SemLinuxX64SHA256,
		"config set --file " + config + " tool_alias.inspect " + InspectMiseBackend,
		"config set --file " + config + " tools.inspect.version " + InspectVersion,
		"config set --file " + config + " tools.inspect.checksum sha256:" + InspectLinuxX64SHA256,
	}
	contents, err := os.ReadFile(miseLog)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Split(strings.TrimSpace(string(contents)), "\n"); !slices.Equal(got, want) {
		t.Fatalf("mise config calls = %#v, want %#v", got, want)
	}
}

// TestRemoveLegacyMiseToolsForTarget covers each retired mise tool: sg moved
// to ast-grep, and herdr moved to its vendor installer so `herdr update` works.
func TestRemoveLegacyMiseToolsForTarget(t *testing.T) {
	for _, tool := range []struct{ key, function string }{
		{key: "sg", function: "remove_legacy_sg_tool_for_target"},
		{key: "herdr", function: "remove_legacy_herdr_tool_for_target"},
	} {
		t.Run(tool.key, func(t *testing.T) { testRemoveLegacyMiseTool(t, tool.key, tool.function) })
	}
}

func testRemoveLegacyMiseTool(t *testing.T, key, function string) {
	for _, tc := range []struct {
		name       string
		legacySG   string
		unuseFails string
		wantCode   int
		wantUnuse  bool
	}{
		{name: "absent"},
		{name: "present", legacySG: "1", wantUnuse: true},
		{name: "unuse-fails", legacySG: "1", unuseFails: "1", wantCode: 1, wantUnuse: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			binDir := filepath.Join(home, "bin")
			if err := os.Mkdir(binDir, 0o700); err != nil {
				t.Fatal(err)
			}
			miseLog := filepath.Join(home, "mise.log")
			fakeMise := `#!/bin/sh
set -eu
if [ "${1:-}" = config ] && [ "${2:-}" = get ]; then
  [ "${LEGACY_SG:-}" = 1 ]
  exit
fi
printf '%s\n' "$*" >>"$MISE_LOG"
if [ "${1:-}" = --yes ] && [ "${2:-}" = unuse ] && [ "${UNUSE_FAILS:-}" = 1 ]; then exit 1; fi
`
			if err := os.WriteFile(filepath.Join(binDir, "mise"), []byte(fakeMise), 0o755); err != nil {
				t.Fatal(err)
			}
			code, _, stderr := runHelper(t, `
TARGET_USER=deploy
TARGET_HOME="$FAKE_HOME"
run_as_target() { HOME="$FAKE_HOME" PATH="$FAKE_BIN:$PATH" MISE_LOG="$MISE_LOG" LEGACY_SG="$LEGACY_SG" UNUSE_FAILS="$UNUSE_FAILS" bash -c "$1"; }
`+function+`
`, "FAKE_HOME="+home, "FAKE_BIN="+binDir, "MISE_LOG="+miseLog, "LEGACY_SG="+tc.legacySG, "UNUSE_FAILS="+tc.unuseFails)
			if code != tc.wantCode {
				t.Fatalf("exit = %d, want %d (stderr: %s)", code, tc.wantCode, stderr)
			}
			contents, err := os.ReadFile(miseLog)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			config := filepath.Join(home, ".config", "mise", "config.toml")
			want := "--yes unuse --path " + config + " " + key
			if strings.Contains(string(contents), want) != tc.wantUnuse {
				t.Fatalf("mise log = %q, want unuse=%v", contents, tc.wantUnuse)
			}
		})
	}
}
