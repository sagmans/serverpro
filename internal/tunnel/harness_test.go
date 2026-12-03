package tunnel

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/sagmans/serverpro/internal/hostplatform"
)

const (
	// testReinstalledDigest is the digest the fake apt-get gives the binary it
	// installs, so a repaired receipt is told apart from the original build.
	testReinstalledDigest = "fedcba9876543210"
	// testForeignDigest names a receipt recorded for some other build.
	testForeignDigest = "feedface00000000"
	// testPgrepNoMatch is pgrep's exit status when no process matches.
	testPgrepNoMatch = "1"
	// testDpkgQueryUnknownPackage is dpkg-query's status for a package dpkg
	// has no record of; any other failure status is a query error.
	testDpkgQueryUnknownPackage = "1"
)

// Receipt shapes an unmanaged-host case can start from.
const (
	receiptNone = iota
	receiptMatching
	receiptForeign
)

// unmanagedHost is the live state an unmanaged-host case starts from. The
// fakes read and write it through files, so a repair's apt and systemctl
// calls are visible to the recheck that follows it.
type unmanagedHost struct {
	dpkgState, version         string
	packagedBinary, stray      bool
	receipt                    int
	load, unitFile, active     string
	env, needReload, mainPID   string
	procEnviron                string
	envShowStatus              string
	pgrepStatus, queryStatus   string
	unit, token, changedSource bool
	enableOnInstall            bool
	// legacySource writes the line older provisioning used, which repair
	// must migrate rather than refuse.
	legacySource bool
}

// unmanagedHarness is a scratch host for the unmanaged check and repair:
// fake dpkg, apt, systemd, and process tools on a PATH that holds only the
// system directories, so a developer's own cloudflared cannot leak in.
type unmanagedHarness struct {
	dir, stateDir, binDir, usrBin, procRoot, binaryPath, receiptPath string
	env                                                              []string
}

// dormantHost is a present package whose service was never enabled or
// started, the shape a leftover connector install leaves behind.
func dormantHost(version string, receipt int) unmanagedHost {
	return unmanagedHost{dpkgState: "installed", version: version, packagedBinary: true, receipt: receipt, load: "loaded", unitFile: "disabled", active: "inactive"}
}

// activeHost is a present package whose service runs and has the unit, token,
// and strict post-quantum environment the managed check and repair require.
func activeHost(version string, receipt int) unmanagedHost {
	return unmanagedHost{dpkgState: "installed", version: version, packagedBinary: true, receipt: receipt, load: "loaded", unitFile: "enabled", active: "active", env: cloudflaredPQEnvAssignment, needReload: "no", mainPID: "4242", procEnviron: cloudflaredPQEnvAssignment + "\x00", unit: true, token: true}
}

const (
	fakeDpkgQueryScript = `state=$(cat "$STATE_DIR/state")
[ -n "$state" ] || exit "$DPKG_QUERY_MISSING_STATUS"
case "$*" in
  *'|${Version}'*) printf '%s|%s' "$state" "$(cat "$STATE_DIR/version")" ;;
  *) printf '%s' "$state" ;;
esac
`
	fakeSystemctlScript = `case "$1" in
  show)
    case "$2" in
      --property=LoadState) cat "$STATE_DIR/load" ;;
      --property=UnitFileState) cat "$STATE_DIR/unit_file" ;;
      --property=ActiveState) cat "$STATE_DIR/active" ;;
      --property=NeedDaemonReload) cat "$STATE_DIR/need_reload" ;;
      --property=MainPID) cat "$STATE_DIR/main_pid" ;;
      --property=Environment)
        if [ -n "${ENV_SHOW_STATUS:-}" ] && [ "${ENV_SHOW_STATUS}" != "0" ]; then
          exit "${ENV_SHOW_STATUS}"
        fi
        cat "$STATE_DIR/env"
        ;;
      *) echo "unsupported fake systemctl call: $*" >&2; exit 2 ;;
    esac
    ;;
  is-active)
    state=$(cat "$STATE_DIR/active")
    if [ "${2:-}" = --quiet ]; then
      [ "$state" = active ]
      exit $?
    fi
    printf '%s\n' "$state"
    [ "$state" = active ]
    ;;
  daemon-reload)
    printf '%s\n' "$*" >> "$STATE_DIR/systemctl.log"
    printf 'no' > "$STATE_DIR/need_reload"
    if [ -d "$PQ_DROPIN_DIR" ]; then
      loaded=""
      for conf in "$PQ_DROPIN_DIR"/*.conf; do
        [ -r "$conf" ] || continue
        while IFS= read -r line; do
          case "$line" in
            Environment=*)
              entry=${line#Environment=}
              if [ -n "$loaded" ]; then loaded="${loaded} ${entry}"; else loaded="${entry}"; fi
              ;;
          esac
        done < "$conf"
      done
      if [ -n "$loaded" ]; then printf '%s' "$loaded" > "$STATE_DIR/env"; fi
    fi
    ;;
  enable|restart)
    printf '%s\n' "$*" >> "$STATE_DIR/systemctl.log"
    if [ "$1" = enable ]; then
      printf enabled > "$STATE_DIR/unit_file"
    else
      printf active > "$STATE_DIR/active"
      pid=$(cat "$STATE_DIR/main_pid")
      [ -n "$pid" ] || { pid=4242; printf '%s' "$pid" > "$STATE_DIR/main_pid"; }
      mkdir -p "$PROC_ROOT/$pid"
      : > "$PROC_ROOT/$pid/environ"
      for token in $(cat "$STATE_DIR/env"); do
        printf '%s\0' "$token" >> "$PROC_ROOT/$pid/environ"
      done
    fi
    ;;
  *) echo "unsupported fake systemctl call: $*" >&2; exit 2 ;;
esac
`
	fakeAptGetScript = `printf '%s\n' "$*" >> "$STATE_DIR/apt.log"
for arg; do last=$arg; done
case "$last" in
  update) ;;
  cloudflared=*)
    printf installed > "$STATE_DIR/state"
    printf '%s' "${last#cloudflared=}" > "$STATE_DIR/version"
    printf '%s' "$REINSTALLED_DIGEST" > "$STATE_DIR/digest"
    if [ -n "$ENABLE_ON_INSTALL" ]; then printf enabled > "$STATE_DIR/unit_file"; fi
    ;;
  *) echo "unsupported fake apt-get call: $*" >&2; exit 2 ;;
esac
`
)

func newUnmanagedHarness(t *testing.T, host unmanagedHost) unmanagedHarness {
	t.Helper()
	for _, systemPath := range []string{"/usr/bin/cloudflared", "/bin/cloudflared"} {
		if _, err := os.Stat(systemPath); err == nil {
			t.Skipf("%s exists on this machine and would shadow the scratch host", systemPath)
		}
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := unmanagedHarness{
		dir:         dir,
		stateDir:    filepath.Join(dir, "state"),
		binDir:      filepath.Join(dir, "bin"),
		usrBin:      filepath.Join(dir, "usr-bin"),
		procRoot:    filepath.Join(dir, "proc"),
		receiptPath: filepath.Join(dir, "cloudflared.receipt"),
	}
	h.binaryPath = filepath.Join(h.usrBin, "cloudflared")
	strayBin := filepath.Join(dir, "stray-bin")
	for _, d := range []string{h.stateDir, h.binDir, h.usrBin, h.procRoot, strayBin} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeUnmanagedHostState(t, h, strayBin, host)
	writeUnmanagedFakeCommands(t, h.binDir)
	h.env = buildUnmanagedHarnessEnv(h, strayBin, host)
	return h
}

func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func writeUnmanagedHostState(t *testing.T, h unmanagedHarness, strayBin string, host unmanagedHost) {
	t.Helper()
	files := map[string]string{
		"state": host.dpkgState, "version": host.version, "digest": testBinaryDigest,
		"load": host.load, "unit_file": host.unitFile, "active": host.active,
		"env": host.env, "need_reload": defaultString(host.needReload, "no"), "main_pid": host.mainPID,
	}
	for name, content := range files {
		writeTestFile(t, filepath.Join(h.stateDir, name), content)
	}
	if host.mainPID != "" && host.mainPID != "0" {
		pidDir := filepath.Join(h.procRoot, host.mainPID)
		if err := os.MkdirAll(pidDir, 0o700); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(pidDir, "environ"), host.procEnviron)
	}
	switch host.receipt {
	case receiptMatching:
		writeTestFile(t, h.receiptPath, host.version+" "+testBinaryDigest+"\n")
	case receiptForeign:
		writeTestFile(t, h.receiptPath, host.version+" "+testForeignDigest+"\n")
	}
	if host.packagedBinary {
		writeFakeCommand(t, h.usrBin, "cloudflared", "exit 0\n")
	}
	if host.stray {
		writeFakeCommand(t, strayBin, "cloudflared", "exit 0\n")
	}
	if host.unit {
		writeTestFile(t, filepath.Join(h.dir, "cloudflared.service"), "[Unit]\n")
	}
	if host.token {
		writeTestFile(t, filepath.Join(h.dir, "token"), "scratch-token")
	}
	source := cloudflaredAPTSource()
	if host.changedSource {
		source = "deb " + testMirrorURL + " noble main"
	}
	if host.legacySource {
		source = cloudflaredLegacyAPTSource()
	}
	writeTestFile(t, filepath.Join(h.dir, "cloudflared.list"), source+"\n")
	writeTestFile(t, filepath.Join(h.dir, "cloudflare-main.gpg"), "scratch keyring")
}

func writeUnmanagedFakeCommands(t *testing.T, binDir string) {
	t.Helper()
	writeFakeCommand(t, binDir, "dpkg-query", fakeDpkgQueryScript)
	writeFakeCommand(t, binDir, "dpkg", fakeDpkgCompareVersions)
	writeFakeCommand(t, binDir, "apt-cache", fakeAptCachePolicy)
	writeFakeCommand(t, binDir, "sha256sum", `printf '%s  %s\n' "$(cat "$STATE_DIR/digest")" "$1"`+"\n")
	writeFakeCommand(t, binDir, "pgrep", `exit "$PGREP_STATUS"`+"\n")
	writeFakeCommand(t, binDir, "gpg", "printf 'pub:::::::::\\nfpr:::::::::"+cloudflareAPTKeyFingerprint+":\\n'\n")
	writeFakeCommand(t, binDir, "systemctl", fakeSystemctlScript)
	writeFakeCommand(t, binDir, "apt-get", fakeAptGetScript)
}

func buildUnmanagedHarnessEnv(h unmanagedHarness, strayBin string, host unmanagedHost) []string {
	path := h.binDir
	if host.stray {
		path += ":" + strayBin
	}
	baseline := hostplatform.CloudflaredPackageBaseline()
	return append(os.Environ(),
		"PATH="+path+":"+h.usrBin+":/usr/bin:/bin",
		"STATE_DIR="+h.stateDir,
		"PROC_ROOT="+h.procRoot,
		"PQ_DROPIN_DIR="+filepath.Join(h.dir, CloudflaredUnit+".d"),
		"ENV_SHOW_STATUS="+host.envShowStatus,
		"PGREP_STATUS="+defaultString(host.pgrepStatus, testPgrepNoMatch),
		"DPKG_QUERY_MISSING_STATUS="+defaultString(host.queryStatus, testDpkgQueryUnknownPackage),
		"REINSTALLED_DIGEST="+testReinstalledDigest,
		"ENABLE_ON_INSTALL="+flagEnv(host.enableOnInstall),
		"INSTALLED_STATE="+host.dpkgState,
		"INSTALLED_VERSION="+host.version,
		"CANDIDATE_VERSION="+baseline.MinimumVersion,
		"ORIGINS="+cloudflareAPTRepositoryURL,
		"CANDIDATE_MARKED=",
		"CANDIDATE_STATUS=",
	)
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// posixShell prefers dash because the sudo transport runs scripts with the
// managed host's /bin/sh, which is dash on Ubuntu.
func posixShell() string {
	if _, err := exec.LookPath("dash"); err == nil {
		return "dash"
	}
	return "sh"
}

func (h unmanagedHarness) managedCheck(t *testing.T) (string, error) {
	t.Helper()
	cmd := exec.Command(posixShell(), "-c", checkCommand(h.binaryPath, h.receiptPath, h.procRoot))
	cmd.Env = h.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (h unmanagedHarness) check(t *testing.T) (string, error) {
	t.Helper()
	cmd := exec.Command(posixShell(), "-c", unmanagedCheckCommand(h.binaryPath, h.receiptPath, h.procRoot))
	cmd.Env = h.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// repair runs the rendered repair with its host paths pointed at the scratch
// tree and the supported-host gate stubbed, since the test machine is not a
// managed Ubuntu host.
func (h unmanagedHarness) repair(t *testing.T) (string, error) {
	return h.runRepairScript(t, UnmanagedRepairScript())
}

// runRepairScript executes either UpgradeScript or UnmanagedRepairScript
// against the scratch host tree.
func (h unmanagedHarness) runRepairScript(t *testing.T, script string) (string, error) {
	t.Helper()
	scriptPath := filepath.Join(h.dir, "repair.sh")
	writeTestFile(t, scriptPath, script)
	cmd := exec.Command(posixShell(), "-c", `. "$1"
CLOUDFLARED_BINARY=$2
CLOUDFLARED_RECEIPT=$3
CLOUDFLARED_UNIT=$4/cloudflared.service
CLOUDFLARED_PQ_DROPIN_PATH=$4/`+CloudflaredUnit+`.d/`+cloudflaredPQDropinName+`
CLOUDFLARED_PROC_ROOT=$5
CLOUDFLARED_TOKEN=$4/token
CLOUDFLARE_KEYRING=$4/cloudflare-main.gpg
CLOUDFLARED_APT_SOURCE_PATH=$4/cloudflared.list
CLOUDFLARED_APT_PREFERENCES_PATH=$4/preferences.d/serverpro-cloudflared
require_supported_host() { :; }
main`, "test", scriptPath, h.binaryPath, h.receiptPath, h.dir, h.procRoot)
	cmd.Env = append(h.env, "SERVERPRO_TUNNEL_SOURCE_ONLY=1")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// stateLog returns a fake's call log, empty when the fake was never called.
func (h unmanagedHarness) stateLog(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.stateDir, name))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(data)
}
