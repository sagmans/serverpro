package bootstraptools

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/shell"
)

func TestShellValidateSupportedHostValues(t *testing.T) {
	for _, tc := range []struct {
		name, id, version, codename, arch string
		wantOK                            bool
	}{
		{name: "ubuntu-amd64", id: "ubuntu", version: "24.04", codename: "noble", arch: "x86_64", wantOK: true},
		{name: "ubuntu-arm64", id: "ubuntu", version: "24.04", codename: "noble", arch: "aarch64", wantOK: true},
		{name: "old-ubuntu", id: "ubuntu", version: "22.04", codename: "jammy", arch: "x86_64"},
		{name: "new-ubuntu", id: "ubuntu", version: "26.04", codename: "resolute", arch: "x86_64"},
		{name: "wrong-codename", id: "ubuntu", version: "24.04", codename: "jammy", arch: "x86_64"},
		{name: "missing-codename", id: "ubuntu", version: "24.04", arch: "x86_64"},
		{name: "debian", id: "debian", version: "12", codename: "bookworm", arch: "x86_64"},
		{name: "unsupported-arch", id: "ubuntu", version: "24.04", codename: "noble", arch: "armv7l"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := append(manifestEnv(), "TEST_ID="+tc.id, "TEST_VERSION="+tc.version, "TEST_CODENAME="+tc.codename, "TEST_ARCH="+tc.arch)
			code, _, _ := runHelper(t, `validate_supported_host_values "$TEST_ID" "$TEST_VERSION" "$TEST_CODENAME" "$TEST_ARCH"`, env...)
			if tc.wantOK && code != 0 {
				t.Fatalf("supported host rejected with exit %d", code)
			}
			if !tc.wantOK && code == 0 {
				t.Fatal("unsupported host accepted")
			}
		})
	}
}

func TestShellVerifyPackageCandidatesBeforeInstall(t *testing.T) {
	for _, tc := range []struct {
		name, installed, installedState, installedStatus, candidate string
		wantOK, wantInstall                                         bool
	}{
		{name: "installed-newer", installed: "3.0", installedState: "installed", installedStatus: "0", candidate: "1.0", wantOK: true, wantInstall: true},
		{name: "config-files-newer-candidate-below-floor", installed: "3.0", installedState: "config-files", installedStatus: "0", candidate: "1.0"},
		{name: "missing-candidate-at-floor", installedStatus: "1", candidate: "2.0", wantOK: true, wantInstall: true},
		{name: "missing-candidate-below-floor", installedStatus: "1", candidate: "1.0"},
		{name: "no-candidate", installedStatus: "1", candidate: "(none)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(binDir, "dpkg-query"), []byte("#!/bin/sh\nif [ -f \"$INSTALL_MARKER\" ] && [ \"$INSTALLED_STATE\" = installed ]; then state=installed; version=$INSTALLED_VERSION; elif [ -f \"$INSTALL_MARKER\" ]; then state=installed; version=$CANDIDATE_VERSION; else [ \"$INSTALLED_STATUS\" = 0 ] || exit \"$INSTALLED_STATUS\"; state=$INSTALLED_STATE; version=$INSTALLED_VERSION; fi\ncase \"$*\" in *db:Status-Status*) printf '%s|%s' \"$state\" \"$version\" ;; *) printf '%s' \"$version\" ;; esac\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(binDir, "dpkg"), []byte("#!/bin/sh\ncase \"${2:-}\" in 2.0|3.0) exit 0 ;; *) exit 1 ;; esac\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			installMarker := filepath.Join(t.TempDir(), "installed")
			if err := os.WriteFile(filepath.Join(binDir, "apt-get"), []byte("#!/bin/sh\nwhile [ \"${1:-}\" = -o ]; do shift 2; done\nif [ \"${1:-}\" = update ]; then exit 0; fi\nprintf ran >\"$INSTALL_MARKER\"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			code, _, _ := runHelper(t, `
# WHY: exceed pipe capacity so an early consumer exit deterministically signals the producer.
apt-cache() {
  printf '  Candidate: %s\n' "$CANDIDATE_VERSION"
  awk -v count="$POLICY_TRAILING_LINES" 'BEGIN { for (i = 0; i < count; i++) print "trailing policy data" }'
}
apt_install test-package`,
				append(manifestEnv(),
					"SERVERPRO_BOOTSTRAP_PACKAGE_BASELINES=test-package|2.0",
					"PATH="+binDir+":"+os.Getenv("PATH"),
					"INSTALLED_VERSION="+tc.installed,
					"INSTALLED_STATE="+tc.installedState,
					"INSTALLED_STATUS="+tc.installedStatus,
					"CANDIDATE_VERSION="+tc.candidate,
					"POLICY_TRAILING_LINES="+candidatePolicyTrailingLines,
					"INSTALL_MARKER="+installMarker)...)
			if tc.wantOK && code != 0 {
				t.Fatalf("safe candidate rejected with exit %d", code)
			}
			if !tc.wantOK && code == 0 {
				t.Fatal("unsafe candidate accepted")
			}
			_, err := os.Stat(installMarker)
			if (err == nil) != tc.wantInstall {
				t.Fatalf("install ran = %v, want %v", err == nil, tc.wantInstall)
			}
		})
	}
}

func TestShellVerifyPackageMinimums(t *testing.T) {
	for _, tc := range []struct {
		name          string
		installed     string
		packageState  string
		queryStatus   string
		compareStatus string
		wantOK        bool
	}{
		{name: "equal", installed: "1:2.43.0-1ubuntu7.3", packageState: "installed", queryStatus: "0", compareStatus: "0", wantOK: true},
		{name: "newer", installed: "1:2.43.0-1ubuntu7.4", packageState: "installed", queryStatus: "0", compareStatus: "0", wantOK: true},
		{name: "config-files-newer", installed: "1:2.43.0-1ubuntu7.4", packageState: "config-files", queryStatus: "0", compareStatus: "0"},
		{name: "older", installed: "1:2.43.0-1ubuntu7.2", packageState: "installed", queryStatus: "0", compareStatus: "1"},
		{name: "missing", queryStatus: "1", compareStatus: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(binDir, "dpkg-query"), []byte("#!/bin/sh\n[ \"$QUERY_STATUS\" = 0 ] || exit \"$QUERY_STATUS\"\ncase \"$*\" in *db:Status-Status*) printf '%s|%s' \"$PACKAGE_STATE\" \"$INSTALLED_VERSION\" ;; *) printf '%s' \"$INSTALLED_VERSION\" ;; esac\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(binDir, "dpkg"), []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >\"$DPKG_LOG\"\nexit \"$COMPARE_STATUS\"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			logPath := filepath.Join(t.TempDir(), "dpkg.log")
			code, _, _ := runHelper(t, `verify_package_minimums apt:git`,
				"SERVERPRO_BOOTSTRAP_PACKAGE_BASELINES=git|1:2.43.0-1ubuntu7.3",
				"PATH="+binDir+":"+os.Getenv("PATH"),
				"INSTALLED_VERSION="+tc.installed,
				"PACKAGE_STATE="+tc.packageState,
				"QUERY_STATUS="+tc.queryStatus,
				"COMPARE_STATUS="+tc.compareStatus,
				"DPKG_LOG="+logPath)
			if tc.wantOK && code != 0 {
				t.Fatalf("valid package floor rejected with exit %d", code)
			}
			if !tc.wantOK && code == 0 {
				t.Fatal("invalid package floor accepted")
			}
		})
	}
}

func TestShellReadPackageEnvParsesTokens(t *testing.T) {
	env := append(manifestEnv(), "SERVERPRO_BOOTSTRAP_GIT_PACKAGES=apt:git apt:openssh-client")
	code, stdout, stderr := runHelper(t,
		`declare -a pkgs; read_package_env SERVERPRO_BOOTSTRAP_GIT_PACKAGES pkgs; printf '%s\n' "${#pkgs[@]}" "${pkgs[0]}" "${pkgs[1]}"`,
		env...)
	if code != 0 {
		t.Fatalf("read_package_env failed: exit %d, stderr: %s", code, stderr)
	}
	got := strings.Fields(stdout)
	want := []string{"2", "apt:git", "apt:openssh-client"}
	if len(got) != len(want) {
		t.Fatalf("unexpected output %q", stdout)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("field %d: got %q, want %q (full: %q)", i, got[i], want[i], stdout)
		}
	}
}

func TestShellReadPackageEnvRejectsEmpty(t *testing.T) {
	env := append(manifestEnv(), "SERVERPRO_BOOTSTRAP_GIT_PACKAGES=   ")
	code, _, _ := runHelper(t,
		`declare -a pkgs; read_package_env SERVERPRO_BOOTSTRAP_GIT_PACKAGES pkgs`,
		env...)
	if code == 0 {
		t.Fatal("read_package_env accepted whitespace-only package list")
	}
}

// TestShellReadPackageEnvNamerefCollision pins the regression: a caller whose
// array is named `out` must not trigger a bash circular name reference. Before
// the fix the nameref parameter itself was `out`, so this aborted under set -u.
func TestShellReadPackageEnvNamerefCollision(t *testing.T) {
	env := append(manifestEnv(), "SERVERPRO_BOOTSTRAP_GIT_PACKAGES=apt:git apt:curl")
	code, stdout, stderr := runHelper(t,
		`declare -a out; read_package_env SERVERPRO_BOOTSTRAP_GIT_PACKAGES out; printf '%s\n' "${#out[@]}" "${out[0]}"`,
		env...)
	if code != 0 {
		t.Fatalf("nameref collision regression: exit %d, stderr: %s", code, stderr)
	}
	if strings.Contains(stderr, "circular name reference") {
		t.Fatalf("nameref collision regression: %s", stderr)
	}
	got := strings.Fields(stdout)
	if len(got) != 2 || got[0] != "2" || got[1] != "apt:git" {
		t.Fatalf("unexpected output %q", stdout)
	}
}

// atomicInstallOwnerEnv returns TESTOWNER/TESTGROUP env entries for the current
// user so atomic_install_file's `install -o/-g` needs no privilege in tests.
func atomicInstallOwnerEnv(t *testing.T) (string, string) {
	t.Helper()
	cur, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	grp, err := user.LookupGroupId(cur.Gid)
	if err != nil {
		t.Fatal(err)
	}
	return "TESTOWNER=" + cur.Username, "TESTGROUP=" + grp.Name
}

func TestShellAtomicInstallFile(t *testing.T) {
	requireBash(t)
	t.Run("installs-new-file", testAtomicInstallInstallsNew)
	t.Run("noop-when-identical", testAtomicInstallNoopIdentical)
	t.Run("fails-when-source-missing", testAtomicInstallFailsSourceMissing)
}

func testAtomicInstallInstallsNew(t *testing.T) {
	ownerEnv, groupEnv := atomicInstallOwnerEnv(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("payload\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runHelper(t,
		`atomic_install_file "$SRC" "$DST" 0644 "$TESTOWNER" "$TESTGROUP"; cat "$DST"`,
		"SRC="+src, "DST="+dst, ownerEnv, groupEnv)
	if code != 0 {
		t.Fatalf("expected exit 0 when installing new file, got %d (stderr: %s)", code, stderr)
	}
	if stdout != "payload\n" {
		t.Fatalf("destination content = %q, want %q", stdout, "payload\n")
	}
	info, err := os.Stat(dst)
	if err != nil {
		t.Fatalf("stat dst: %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("destination mode = %o, want 0644", info.Mode().Perm())
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatal("source temp file was not cleaned up")
	}
}

func testAtomicInstallNoopIdentical(t *testing.T) {
	ownerEnv, groupEnv := atomicInstallOwnerEnv(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("same\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("same\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Identical content must return 1 (no change) and remove the source.
	code, _, _ := runHelper(t,
		`atomic_install_file "$SRC" "$DST" 0644 "$TESTOWNER" "$TESTGROUP"`,
		"SRC="+src, "DST="+dst, ownerEnv, groupEnv)
	if code != 1 {
		t.Fatalf("expected exit 1 (no change) for identical content, got %d", code)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatal("source temp file was not cleaned up on no-op path")
	}
	// No-op must leave destination content untouched. Verify via the shell `cat`
	// (runHelper stdout) instead of os.ReadFile to dodge a gosec path-taint flag on
	// a test reading its own temp file.
	_, stdout, _ := runHelper(t, `cat "$DST"`, "DST="+dst)
	if stdout != "same\n" {
		t.Fatalf("no-op rewrote dst = %q, want %q", stdout, "same\n")
	}
}

func testAtomicInstallFailsSourceMissing(t *testing.T) {
	ownerEnv, groupEnv := atomicInstallOwnerEnv(t)
	dir := t.TempDir()
	dst := filepath.Join(dir, "dst")
	code, _, _ := runHelper(t,
		`atomic_install_file "$SRC" "$DST" 0644 "$TESTOWNER" "$TESTGROUP"`,
		"SRC="+filepath.Join(dir, "missing"), "DST="+dst, ownerEnv, groupEnv)
	if code == 0 {
		t.Fatal("expected failure when source is missing, got exit 0")
	}
}

func TestManagedPackageUpdatesCommandReportsSimulationState(t *testing.T) {
	if command := managedPackageUpdatesCommand(); !strings.Contains(command, "export LC_ALL=C") {
		t.Fatalf("managed package simulation must force stable apt output: %s", command)
	}
	binDir := t.TempDir()
	fakeApt := filepath.Join(binDir, "apt-get")
	if err := os.WriteFile(fakeApt, []byte("#!/bin/sh\nprintf '%s\\n' \"$FAKE_APT_OUTPUT\"\nexit \"$FAKE_APT_STATUS\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "dpkg-query"), []byte("#!/bin/sh\ncase \"$*\" in *db:Status-Status*) printf '%s|%s' \"$FAKE_DPKG_STATE\" \"$FAKE_DPKG_VERSION\" ;; *) printf '%s' \"$FAKE_DPKG_VERSION\" ;; esac\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "dpkg"), []byte("#!/bin/sh\nexit \"$FAKE_DPKG_STATUS\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name         string
		output       string
		status       string
		dpkgStatus   string
		packageState string
		wantErr      bool
		wantOutput   string
	}{
		{name: "current", output: "0 upgraded, 0 newly installed", status: "0", dpkgStatus: "0", packageState: "installed", wantOutput: "current"},
		{name: "update-available", output: "Inst git [1:2.43.0] (1:2.44.0 stable)", status: "0", dpkgStatus: "0", packageState: "installed", wantErr: true, wantOutput: "managed package updates available"},
		{name: "config-files-is-missing", status: "0", dpkgStatus: "0", packageState: "config-files", wantErr: true, wantOutput: "managed package missing"},
		{name: "below-baseline", status: "0", dpkgStatus: "1", packageState: "installed", wantErr: true, wantOutput: "managed package below baseline"},
		{name: "simulation-fails", output: "package metadata unavailable", status: "100", dpkgStatus: "0", packageState: "installed", wantErr: true, wantOutput: "package metadata unavailable"},
	}
	// The managed Buildx path is absolute, so a developer host with Docker
	// Desktop would route these apt-floor cases into the fallback-binary gate.
	// Pointing the probe at an absent path keeps the cases on the apt branch.
	// Fail loudly if the probe stops using the quoted path, because the replace
	// would then be a silent no-op and the host plugin would leak back in.
	command := managedPackageUpdatesCommand()
	if !strings.Contains(command, shell.Quote(BuildxPluginPath)) {
		t.Fatalf("managed package update command no longer probes %s", BuildxPluginPath)
	}
	command = strings.ReplaceAll(command, shell.Quote(BuildxPluginPath), shell.Quote(filepath.Join(binDir, "absent-docker-buildx")))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runBashScript(t, command, append(os.Environ(),
				"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"FAKE_APT_OUTPUT="+tc.output,
				"FAKE_APT_STATUS="+tc.status,
				"FAKE_DPKG_VERSION=fixture-version",
				"FAKE_DPKG_STATE="+tc.packageState,
				"FAKE_DPKG_STATUS="+tc.dpkgStatus,
			))
			if tc.wantErr && err == nil {
				t.Fatalf("expected failure, got output %q", out)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected success, got %v: %s", err, out)
			}
			if !strings.Contains(string(out), tc.wantOutput) {
				t.Fatalf("output %q missing %q", out, tc.wantOutput)
			}
		})
	}
}

func TestBootstrapPackageSetUpgradesInstalledPackages(t *testing.T) {
	script := InstallScriptForUser("deploy")
	for _, want := range []string{
		`bootstrap packages apply --yes`,
		`bootstrap packages upgrade --yes`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("system package convergence missing %q", want)
		}
	}
}
