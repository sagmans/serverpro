package bootstraptools

// Executable regression tests for the canonical bootstrap shell helpers.
// Shared bash test runners and validator matrix tests live here.

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	// canonicalScriptPath is the shell script under test, relative to this package.
	canonicalScriptPath = "serverpro-bootstrap-tools.sh"
	// sourceOnlyEnv suppresses the top-level main invocation while sourcing.
	sourceOnlyEnv = "SERVERPRO_BOOTSTRAP_SOURCE_ONLY=1"
	// minNamerefMajor/minNamerefMinor is the first bash release exposing
	// `local -n` namerefs (4.3); older bash (e.g. macOS system 3.2) cannot run
	// read_package_env, so the suite skips there rather than reporting a false
	// failure. CI runs bash 5.x and executes every case.
	minNamerefMajor = 4
	minNamerefMinor = 3
	// testDockerGPGFingerprint mirrors the reviewed key identity so executable
	// tests can prove exact primary-key set handling without network access.
	testDockerGPGFingerprint     = "9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
	candidatePolicyTrailingLines = "100000"
)

// bashSupportsNamerefs reports whether PATH's bash is new enough to expose
// `local -n` namerefs (>= 4.3). Keeping the command literal avoids teaching the
// test to execute arbitrary binaries from test data.
func bashSupportsNamerefs() bool {
	out, err := exec.Command("bash", "-c", "printf '%s %s' \"${BASH_VERSINFO[0]}\" \"${BASH_VERSINFO[1]}\"").Output()
	if err != nil {
		return false
	}
	fields := strings.Fields(string(out))
	if len(fields) != 2 {
		return false
	}
	major, err1 := strconv.Atoi(fields[0])
	minor, err2 := strconv.Atoi(fields[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return major > minNamerefMajor || (major == minNamerefMajor && minor >= minNamerefMinor)
}

// requireBash skips the calling test when this host cannot run the shell suite.
func requireBash(t *testing.T) {
	t.Helper()
	if !bashSupportsNamerefs() {
		t.Skip("no bash >= 4.3 available")
	}
}

// runHelper sources the canonical script and runs the given bash snippet against
// it, returning the process exit code, stdout, and stderr. extraEnv entries are
// appended to the child environment; on duplicate keys os/exec keeps the last
// value, so test overrides simply append after manifestEnv().
func runHelper(t *testing.T, snippet string, extraEnv ...string) (int, string, string) {
	t.Helper()
	requireBash(t)
	abs, err := filepath.Abs(canonicalScriptPath)
	if err != nil {
		t.Fatal(err)
	}
	// $1 carries the script path so the snippet can `source "$1"`; bash reads the
	// helper body from stdin so exec.Command never receives a dynamic `-c` string.
	program := `source "$1"; ` + snippet
	cmd := exec.Command("bash", "-s", "--", abs)
	cmd.Stdin = strings.NewReader(program)
	cmd.Env = append(os.Environ(), sourceOnlyEnv)
	cmd.Env = append(cmd.Env, extraEnv...)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	code := 0
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("running helper failed: %v (stderr: %s)", err, stderr.String())
		}
		code = exitErr.ExitCode()
	}
	return code, stdout.String(), stderr.String()
}

// runBashScript executes a bash script over stdin so exec.Command never runs dynamic -c strings.
func runBashScript(t *testing.T, script string, env []string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command("bash", "-s")
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = env
	return cmd.CombinedOutput()
}

// writeFakeMiseToolsHome writes a shim mise binary and fake tool executables for readiness probes.
func writeFakeMiseToolsHome(t *testing.T, toolScripts map[string]string) (string, string) {
	t.Helper()
	home := t.TempDir()
	miseBin := filepath.Join(home, ".local", "bin")
	toolBin := filepath.Join(home, "tools")
	for _, dir := range []string{miseBin, toolBin} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	miseScript := "#!/bin/sh\nshift\n[ \"${1:-}\" != -- ] || shift\nexec \"$@\"\n"
	if err := os.WriteFile(filepath.Join(miseBin, "mise"), []byte(miseScript), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range toolScripts {
		if err := os.WriteFile(filepath.Join(toolBin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return home, toolBin
}

// manifestEnv returns the complete pinned manifest validate_bootstrap_env
// requires, derived from the same single authority remote delivery uses.
func manifestEnv() []string {
	pairs := manifestEnvPairs()
	env := make([]string, 0, len(pairs))
	for _, kv := range pairs {
		env = append(env, kv[0]+"="+kv[1])
	}
	return env
}

func TestShellVerifyGPGFingerprintRequiresExactPrimaryKeySet(t *testing.T) {
	requireBash(t)
	const subkeyFingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	cases := []struct {
		name    string
		records string
		wantOK  bool
	}{
		{
			name:    "approved-primary-with-subkey",
			records: "pub:::::::::\nfpr:::::::::" + testDockerGPGFingerprint + ":\nsub:::::::::\nfpr:::::::::" + subkeyFingerprint + ":\n",
			wantOK:  true,
		},
		{
			name:    "mismatched-primary",
			records: "pub:::::::::\nfpr:::::::::" + subkeyFingerprint + ":\n",
		},
		{
			name:    "additional-primary",
			records: "pub:::::::::\nfpr:::::::::" + testDockerGPGFingerprint + ":\npub:::::::::\nfpr:::::::::" + subkeyFingerprint + ":\n",
		},
		{
			name:    "subkey-only",
			records: "sub:::::::::\nfpr:::::::::" + testDockerGPGFingerprint + ":\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			keyPath := filepath.Join(dir, "key.gpg")
			if err := os.WriteFile(keyPath, []byte("fixture"), 0o600); err != nil {
				t.Fatal(err)
			}
			binDir := filepath.Join(dir, "bin")
			if err := os.Mkdir(binDir, 0o700); err != nil {
				t.Fatal(err)
			}
			fakeGPG := filepath.Join(binDir, "gpg")
			if err := os.WriteFile(fakeGPG, []byte("#!/bin/sh\nset -eu\nprintf '%s' \"$GPG_RECORDS\"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			code, _, _ := runHelper(t,
				`verify_gpg_fingerprint "$KEYFILE" "$EXPECTED" docker`,
				"KEYFILE="+keyPath,
				"EXPECTED="+testDockerGPGFingerprint,
				"GPG_RECORDS="+tc.records,
				"PATH="+binDir+":"+os.Getenv("PATH"))
			if tc.wantOK && code != 0 {
				t.Fatalf("approved key set rejected with exit %d", code)
			}
			if !tc.wantOK && code == 0 {
				t.Fatal("unapproved primary-key set accepted")
			}
		})
	}
}

type validatorCase struct {
	name    string
	value   string
	wantErr bool
}

// assertShellValidator drives one shell token validator through its case
// matrix: every value must exit non-zero exactly when the case says reject.
func assertShellValidator(t *testing.T, snippet string, cases []validatorCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, _ := runHelper(t, snippet, "TESTVAL="+tc.value)
			if tc.wantErr && code == 0 {
				t.Fatalf("value %q: want rejection, got exit 0", tc.value)
			}
			if !tc.wantErr && code != 0 {
				t.Fatalf("value %q: want exit 0, got %d", tc.value, code)
			}
		})
	}
}

func TestShellValidateVersionToken(t *testing.T) {
	assertShellValidator(t, `validate_version_token NAME "$TESTVAL"`, []validatorCase{
		{"semver", "1.2.3", false},
		{"calver", "2026.6.14", false},
		{"prefixed", "v1.64.5", false},
		{"plus-build", "1.0.0+build", false},
		{"empty", "", true},
		{"space", "1.2 3", true},
		{"shell-meta", "1;rm", true},
		{"dollar", "1$x", true},
	})
}

func TestShellValidateSHA256Token(t *testing.T) {
	assertShellValidator(t, `validate_sha256_token NAME "$TESTVAL"`, []validatorCase{
		{"valid-64-hex", strings.Repeat("a", 64), false},
		{"uppercase-hex", strings.Repeat("F", 64), false},
		{"too-short", strings.Repeat("a", 63), true},
		{"too-long", strings.Repeat("a", 65), true},
		{"non-hex", strings.Repeat("g", 64), true},
		{"empty", "", true},
	})
}

// TestShellValidateUserToken pins the username sanitizer that runs before the
// value reaches runuser -u / getent / run_as_target. A broken character class here
// is a root command-injection vector, so every shell metacharacter must reject.
func TestShellValidateUserToken(t *testing.T) {
	assertShellValidator(t, `validate_user_token NAME "$TESTVAL"`, []validatorCase{
		{"simple", "deploy", false},
		{"hyphen", "my-user", false},
		{"underscore", "_deploy", false},
		{"dotted", "deploy.ops", false},
		{"alnum", "deploy123", false},
		{"empty", "", true},
		{"semicolon-injection", "deploy;rm", true},
		{"dollar", "deploy$HOME", true},
		{"backtick", "deploy`id`", true},
		{"pipe", "a|b", true},
		{"ampersand", "a&b", true},
		{"space", "de ploy", true},
		{"slash", "a/b", true},
		{"paren", "a(b", true},
		{"newline", "deploy\n", true},
	})
}

func TestShellValidateMiseToolBackend(t *testing.T) {
	assertShellValidator(t, `validate_mise_tool_backend NAME "$TESTVAL"`, []validatorCase{
		{"aqua-repository", "aqua:astral-sh/uv", false},
		{"core-tool", "core:rust", false},
		{"github-release", "github:Ataraxy-Labs/sem", false},
		{"missing-source", "core:", true},
		{"unsupported-backend", "asdf:rust", true},
		{"absolute-source", "aqua:/astral-sh/uv", true},
		{"duplicate-slash", "aqua:astral-sh//uv", true},
		{"shell-metacharacter", "core:rust;id", true},
	})
}

func TestShellValidateManagedMiseManifestRejectsStructuralDrift(t *testing.T) {
	const (
		backendEnvField     = 3
		checksumX64EnvField = 8
		forceRepairField    = 10
	)
	manifest := managedMiseManifest()
	rows := strings.Split(manifest, "\n")
	withLastRowField := func(index int, value string) string {
		changedRows := slices.Clone(rows)
		fields := strings.Split(changedRows[len(changedRows)-1], "|")
		fields[index] = value
		changedRows[len(changedRows)-1] = strings.Join(fields, "|")
		return strings.Join(changedRows, "\n")
	}
	cases := []struct {
		name     string
		manifest string
		wantOK   bool
	}{
		{name: "canonical", manifest: manifest, wantOK: true},
		{name: "duplicate", manifest: manifest + "\n" + rows[0]},
		{name: "missing", manifest: strings.Join(rows[:len(rows)-1], "\n")},
		{name: "probe-mismatch", manifest: strings.Replace(manifest, "|false|uv", "|false|node", 1)},
		{name: "invalid-force", manifest: strings.Replace(manifest, "|true|rust", "|sometimes|rust", 1)},
		{name: "unpaired-checksum", manifest: withLastRowField(checksumX64EnvField, "-")},
		{name: "checksum-without-github-backend", manifest: withLastRowField(backendEnvField, "SERVERPRO_BOOTSTRAP_UV_BACKEND")},
		{name: "checksum-without-forced-repair", manifest: withLastRowField(forceRepairField, "false")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := append(manifestEnv(), managedMiseManifestEnv+"="+tc.manifest)
			code, _, _ := runHelper(t, `validate_managed_mise_manifest`, env...)
			if tc.wantOK && code != 0 {
				t.Fatal("canonical manifest rejected")
			}
			if !tc.wantOK && code == 0 {
				t.Fatal("invalid manifest accepted")
			}
		})
	}
}

func TestShellValidateManagedReleaseChecksums(t *testing.T) {
	for _, tc := range []struct {
		name    string
		envName string
		value   string
		wantErr bool
	}{
		{name: "valid", envName: "SERVERPRO_BOOTSTRAP_INSPECT_SHA256_LINUX_X64", value: InspectLinuxX64SHA256},
		{name: "short", envName: "SERVERPRO_BOOTSTRAP_INSPECT_SHA256_LINUX_X64", value: strings.Repeat("a", 63), wantErr: true},
		{name: "non-hex", envName: "SERVERPRO_BOOTSTRAP_INSPECT_SHA256_LINUX_X64", value: strings.Repeat("z", 64), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := append(manifestEnv(), tc.envName+"="+tc.value)
			code, _, _ := runHelper(t, `validate_managed_mise_manifest`, env...)
			if tc.wantErr && code == 0 {
				t.Fatal("invalid managed release checksum accepted")
			}
			if !tc.wantErr && code != 0 {
				t.Fatal("valid managed release checksum rejected")
			}
		})
	}
}

func TestShellManagedMiseToolSHA256ForArch(t *testing.T) {
	row := managedMiseToolRowForTest(t, "inspect")
	for _, tc := range []struct {
		name    string
		arch    string
		want    string
		wantErr bool
	}{
		{name: "x86-64", arch: "x86_64", want: InspectLinuxX64SHA256},
		{name: "aarch64", arch: "aarch64", want: InspectLinuxArm64SHA256},
		{name: "arm64", arch: "arm64", want: InspectLinuxArm64SHA256},
		{name: "unsupported", arch: "armv7l", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, _ := runHelper(t, `managed_mise_tool_sha256_for_arch "$TESTROW" "$TESTARCH"`, append(manifestEnv(), "TESTROW="+row, "TESTARCH="+tc.arch)...)
			if tc.wantErr {
				if code == 0 {
					t.Fatalf("arch %q: want rejection, got %q", tc.arch, stdout)
				}
				return
			}
			if code != 0 || stdout != tc.want {
				t.Fatalf("arch %q: got code=%d sha=%q, want %q", tc.arch, code, stdout, tc.want)
			}
		})
	}
}

func managedMiseToolRowForTest(t *testing.T, key string) string {
	t.Helper()
	for _, row := range strings.Split(managedMiseManifest(), "\n") {
		if strings.HasPrefix(row, key+"|") {
			return row
		}
	}
	t.Fatalf("managed mise manifest missing %s", key)
	return ""
}

func TestShellValidateRustProfile(t *testing.T) {
	cases := []validatorCase{
		{"default", "default", false},
		{"minimal", "minimal", true},
		{"complete", "complete", true},
		{"empty", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := append(manifestEnv(), "SERVERPRO_BOOTSTRAP_RUST_PROFILE="+tc.value)
			code, _, _ := runHelper(t, `validate_managed_mise_manifest`, env...)
			if tc.wantErr && code == 0 {
				t.Fatalf("profile %q unexpectedly passed", tc.value)
			}
			if !tc.wantErr && code != 0 {
				t.Fatalf("profile %q unexpectedly failed", tc.value)
			}
		})
	}
}

// TestShellValidateToolName guards the pi tool-name token before it reaches
// npm and the Pi link path. Scoped npm names (@scope/pkg) and dotted/suffixed names
// pass; shell metacharacters reject.
func TestShellValidateToolName(t *testing.T) {
	assertShellValidator(t, `validate_tool_name NAME "$TESTVAL"`, []validatorCase{
		{"scoped", "@scope/pkg", false},
		{"plain", "ripgrep", false},
		{"hyphenated", "pi-coding-agent", false},
		{"dotted", "pkg.name", false},
		{"plus-suffix", "pkg+beta", false},
		{"empty", "", true},
		{"semicolon", "pkg;rm", true},
		{"dollar", "pkg$x", true},
		{"pipe", "pkg|x", true},
		{"space", "pk g", true},
	})
}

func TestShellValidatePackageToken(t *testing.T) {
	assertShellValidator(t, `validate_package_token "$TESTVAL"`, []validatorCase{
		{"apt-simple", "apt:git", false},
		{"apt-dotted", "apt:docker-ce.cli", false},
		{"missing-prefix", "git", true},
		{"wrong-prefix", "npm:foo", true},
		{"empty-name", "apt:", true},
		{"shell-meta", "apt:git;rm", true},
	})
}

func TestShellValidatePackageVersionToken(t *testing.T) {
	assertShellValidator(t, `validate_package_version_token NAME "$TESTVAL"`, []validatorCase{
		{"ubuntu", "8.5.0-2ubuntu10.15", false},
		{"epoch", "1:2.43.0-1ubuntu7.3", false},
		{"tilde", "5:29.8.2-1~ubuntu.24.04~noble", false},
		{"plus", "2.9.1+nmu4ubuntu1", false},
		{"empty", "", true},
		{"space", "1.0 bad", true},
		{"semicolon", "1.0;id", true},
		{"dollar", "1.0$x", true},
		{"pipe", "1.0|bad", true},
	})
}
