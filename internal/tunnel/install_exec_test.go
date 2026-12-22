package tunnel

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/hostplatform"
)

// TestScriptsPinCloudflaredOriginAndWaitForAptLock covers both apt paths:
// provisioning and the doctor repair write the origin pin before apt runs,
// install only the verified candidate version, wait on the dpkg lock, and
// refresh lists through the host-wide lists-lock wait.
func TestScriptsPinCloudflaredOriginAndWaitForAptLock(t *testing.T) {
	for name, s := range map[string]string{"install": InstallScript("cf-tunnel-token"), "upgrade": UpgradeScript()} {
		t.Run(name, func(t *testing.T) {
			body := s[strings.Index(s, "main() {"):]
			pin := strings.Index(body, "write_cloudflared_apt_pin")
			update := strings.Index(body, "apt_update")
			candidate := strings.Index(body, "verify_cloudflared_candidate")
			install := strings.Index(body, "install_cloudflared_candidate")
			if pin < 0 || update < 0 || candidate < 0 || install < 0 || pin > update || update > candidate || candidate > install {
				t.Fatalf("want pin < apt update < candidate check < install\n%s", body)
			}
			if strings.Contains(body, "apt-get ") {
				t.Fatalf("main must call apt through apt_get so it waits for the dpkg lock\n%s", body)
			}
			for _, want := range []string{
				`apt-get -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT}"`,
				"APT_LOCK_TIMEOUT=" + strconv.Itoa(hostplatform.APTLockTimeoutSeconds),
				hostplatform.APTUpdateShellFunction(),
				`apt_get install -y "$@" "${CLOUDFLARED_PACKAGE}=${candidate_version}"`,
				"CLOUDFLARED_APT_PREFERENCES_PATH=/etc/apt/preferences.d/serverpro-cloudflared",
				"CLOUDFLARED_APT_REPOSITORY_URL=" + cloudflareAPTRepositoryURL,
			} {
				if !strings.Contains(s, want) {
					t.Fatalf("script missing %q", want)
				}
			}
		})
	}
}

func TestWriteCloudflaredAptPinWritesOriginPreference(t *testing.T) {
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "upgrade.sh")
	if err := os.WriteFile(scriptPath, []byte(UpgradeScript()), 0o600); err != nil {
		t.Fatal(err)
	}
	prefs := filepath.Join(dir, "preferences.d", "serverpro-cloudflared")
	cmd := exec.Command("bash", "-s", "--", scriptPath, prefs)
	cmd.Stdin = strings.NewReader(`source "$1"; CLOUDFLARED_APT_PREFERENCES_PATH="$2"; write_cloudflared_apt_pin; write_cloudflared_apt_pin`)
	cmd.Env = append(os.Environ(), "SERVERPRO_TUNNEL_SOURCE_ONLY=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("write pin: %v\n%s", err, out)
	}
	got, err := os.ReadFile(prefs)
	if err != nil {
		t.Fatal(err)
	}
	want := "Package: cloudflared\nPin: origin \"pkg.cloudflare.com\"\nPin-Priority: 990\n"
	if string(got) != want {
		t.Fatalf("preferences = %q, want %q", got, want)
	}
	info, err := os.Stat(prefs)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("preferences mode = %v, %v", info.Mode(), err)
	}
	if _, err := os.Stat(prefs + stagingSuffix); !os.IsNotExist(err) {
		t.Fatalf("temp preferences file left behind: %v", err)
	}
}

// TestUpgradeScriptAPTUpdateWaitsForListsLock runs the rendered helper under
// dash, as the sudo transport does, so a held lists lock delays the repair's
// refresh instead of failing it.
func TestUpgradeScriptAPTUpdateWaitsForListsLock(t *testing.T) {
	if _, err := exec.LookPath("dash"); err != nil {
		t.Skip("dash is required to mirror supported Ubuntu/Debian /bin/sh")
	}
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "upgrade.sh")
	if err := os.WriteFile(scriptPath, []byte(UpgradeScript()), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	callsPath := filepath.Join(dir, "calls")
	writeFakeCommand(t, binDir, "apt-get", `count=$(cat "$APT_CALLS" 2>/dev/null || printf 0)
count=$((count + 1))
printf '%s' "$count" > "$APT_CALLS"
if [ "$count" -eq 1 ]; then
  printf 'E: %s. It is held by process 42 (apt-get)\n' "$LOCK_ERROR" >&2
  exit 100
fi
`)
	writeFakeCommand(t, binDir, "sleep", "exit 0\n")
	cmd := exec.Command("dash", "-s", "--", scriptPath)
	cmd.Stdin = strings.NewReader(`. "$1"; apt_update`)
	cmd.Env = append(os.Environ(),
		"SERVERPRO_TUNNEL_SOURCE_ONLY=1",
		"PATH="+binDir+":"+os.Getenv("PATH"),
		"APT_CALLS="+callsPath,
		"LOCK_ERROR="+hostplatform.APTListsLockError,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("apt_update after a released lists lock: %v\n%s", err, out)
	}
	if calls, err := os.ReadFile(callsPath); err != nil || string(calls) != "2" {
		t.Fatalf("apt-get calls = %q, %v; want one retry after the lock error", calls, err)
	}
}

// TestUnmanagedCheckCommandExecutableMatrix runs the rendered ingress-"none"
// audit against absent, active, and dormant hosts and the states it must
// refuse to classify, so an unexpected host never reads as absent.
func TestUnmanagedCheckCommandExecutableMatrix(t *testing.T) {
	baseline := hostplatform.CloudflaredPackageBaseline()
	belowFloor := baseline.MinimumVersion + "~"
	activeStopped := activeHost(baseline.MinimumVersion, receiptMatching)
	activeStopped.active = "failed"
	dormantNoUnit := dormantHost(baseline.MinimumVersion, receiptMatching)
	dormantNoUnit.load, dormantNoUnit.unitFile = "not-found", ""
	runningOutside := dormantHost(baseline.MinimumVersion, receiptMatching)
	runningOutside.pgrepStatus = "0"
	staticUnit := dormantHost(baseline.MinimumVersion, receiptMatching)
	staticUnit.unitFile = "static"
	halfInstalled := dormantHost(baseline.MinimumVersion, receiptMatching)
	halfInstalled.dpkgState = "half-installed"
	strayBinary := dormantHost(baseline.MinimumVersion, receiptMatching)
	strayBinary.stray = true
	for _, tc := range []struct {
		name    string
		host    unmanagedHost
		wantOK  bool
		wantOut string
	}{
		{name: "absent", host: unmanagedHost{}, wantOK: true, wantOut: "cloudflared not installed"},
		{name: "absent-config-files", host: unmanagedHost{dpkgState: "config-files", version: belowFloor}, wantOK: true, wantOut: "cloudflared not installed"},
		{name: "binary-without-package", host: unmanagedHost{packagedBinary: true, load: "not-found", active: "inactive"}, wantOut: "cloudflared package is not installed"},
		{name: "stray-binary-on-path", host: strayBinary, wantOut: "cloudflared on PATH is"},
		{name: "active-at-floor", host: activeHost(baseline.MinimumVersion, receiptMatching), wantOK: true, wantOut: "cloudflared " + baseline.MinimumVersion + " active"},
		{name: "active-below-floor", host: activeHost(belowFloor, receiptMatching), wantOut: "is below minimum"},
		{name: "active-without-receipt", host: activeHost(baseline.MinimumVersion, receiptNone), wantOut: "install receipt is missing"},
		{name: "enabled-but-stopped", host: activeStopped, wantOut: "cloudflared service is not active: failed"},
		{name: "dormant-at-floor", host: dormantHost(baseline.MinimumVersion, receiptMatching), wantOK: true, wantOut: "cloudflared " + baseline.MinimumVersion + " dormant"},
		{name: "dormant-without-unit", host: dormantNoUnit, wantOK: true, wantOut: "dormant"},
		{name: "dormant-below-floor", host: dormantHost(belowFloor, receiptNone), wantOut: "is below minimum"},
		{name: "dormant-foreign-receipt", host: dormantHost(baseline.MinimumVersion, receiptForeign), wantOut: "is not the build serverpro installed"},
		{name: "half-installed", host: halfInstalled, wantOut: "package status is half-installed"},
		{name: "half-installed-without-binary", host: unmanagedHost{dpkgState: "half-installed", version: belowFloor}, wantOut: "package status is half-installed"},
		{name: "process-outside-service", host: runningOutside, wantOut: "running outside cloudflared.service"},
		{name: "unclassified-unit-state", host: staticUnit, wantOut: "unit state is loaded/static"},
		{name: "dpkg-query-error", host: unmanagedHost{queryStatus: "2"}, wantOut: "dpkg-query cloudflared failed with status 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := newUnmanagedHarness(t, tc.host).check(t)
			if tc.wantOK != (err == nil) {
				t.Fatalf("check err = %v, wantOK %v\n%s", err, tc.wantOK, out)
			}
			if !strings.Contains(out, tc.wantOut) {
				t.Fatalf("check output = %q, want %q", out, tc.wantOut)
			}
		})
	}
}

// TestUnmanagedRepairScriptExecutableMatrix runs the rendered ingress-"none"
// repair and then the audit again. An active connector gets the managed
// repair and restart; a dormant one is reinstalled from the trusted origin
// without a token and is never enabled or started; anything the repair
// cannot trust stops before apt.
func TestUnmanagedRepairScriptExecutableMatrix(t *testing.T) {
	baseline := hostplatform.CloudflaredPackageBaseline()
	belowFloor := baseline.MinimumVersion + "~"
	activeNoToken := activeHost(belowFloor, receiptNone)
	activeNoToken.token = false
	enabledByInstall := dormantHost(belowFloor, receiptNone)
	enabledByInstall.enableOnInstall = true
	changedSource := dormantHost(belowFloor, receiptNone)
	changedSource.changedSource = true
	activeLegacySource := activeHost(belowFloor, receiptNone)
	activeLegacySource.legacySource = true
	dormantLegacySource := dormantHost(belowFloor, receiptNone)
	dormantLegacySource.legacySource = true
	halfInstalled := dormantHost(belowFloor, receiptNone)
	halfInstalled.dpkgState = "half-installed"
	runningOutside := dormantHost(belowFloor, receiptNone)
	runningOutside.pgrepStatus = "0"
	dormantNoUnit := dormantHost(belowFloor, receiptNone)
	dormantNoUnit.load, dormantNoUnit.unitFile = "not-found", ""
	for _, tc := range []struct {
		name                   string
		host                   unmanagedHost
		wantOK                 bool
		wantOut, wantRecheck   string
		wantInstall, wantStart bool
	}{
		{name: "absent", host: unmanagedHost{}, wantOK: true, wantOut: "cloudflared not installed", wantRecheck: "not installed"},
		{name: "active-below-floor", host: activeHost(belowFloor, receiptNone), wantOK: true, wantInstall: true, wantStart: true, wantRecheck: baseline.MinimumVersion + " active"},
		{name: "active-without-token", host: activeNoToken, wantOut: "reprovision the server"},
		{name: "dormant-below-floor", host: dormantHost(belowFloor, receiptNone), wantOK: true, wantInstall: true, wantOut: baseline.MinimumVersion + " dormant", wantRecheck: baseline.MinimumVersion + " dormant"},
		{name: "dormant-without-unit-or-token", host: dormantNoUnit, wantOK: true, wantInstall: true, wantRecheck: "dormant"},
		{name: "dormant-foreign-receipt", host: dormantHost(baseline.MinimumVersion, receiptForeign), wantOK: true, wantInstall: true, wantRecheck: "dormant"},
		{name: "dormant-enabled-by-install", host: enabledByInstall, wantInstall: true, wantOut: "no longer dormant"},
		{name: "dormant-changed-source", host: changedSource, wantOut: "apt source is missing or changed"},
		{name: "active-legacy-source", host: activeLegacySource, wantOK: true, wantInstall: true, wantStart: true, wantRecheck: baseline.MinimumVersion + " active"},
		{name: "dormant-legacy-source", host: dormantLegacySource, wantOK: true, wantInstall: true, wantRecheck: "dormant"},
		{name: "half-installed", host: halfInstalled, wantOut: "package status is half-installed"},
		{name: "process-outside-service", host: runningOutside, wantOut: "running outside cloudflared.service"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newUnmanagedHarness(t, tc.host)
			out, err := h.repair(t)
			if tc.wantOK != (err == nil) {
				t.Fatalf("repair err = %v, wantOK %v\n%s", err, tc.wantOK, out)
			}
			if !strings.Contains(out, tc.wantOut) {
				t.Fatalf("repair output = %q, want %q", out, tc.wantOut)
			}
			installed := strings.Contains(h.stateLog(t, "apt.log"), "install -y")
			if installed != tc.wantInstall {
				t.Fatalf("apt install ran = %v, want %v\n%s", installed, tc.wantInstall, h.stateLog(t, "apt.log"))
			}
			started := h.stateLog(t, "systemctl.log") != ""
			if started != tc.wantStart {
				t.Fatalf("service enable/restart ran = %v, want %v\n%s", started, tc.wantStart, h.stateLog(t, "systemctl.log"))
			}
			if tc.wantInstall && tc.wantOK {
				receipt, err := os.ReadFile(h.receiptPath)
				if want := baseline.MinimumVersion + " " + testReinstalledDigest + "\n"; err != nil || string(receipt) != want {
					t.Fatalf("receipt = %q, %v; want %q", receipt, err, want)
				}
			}
			if !tc.wantOK {
				return
			}
			// A repaired host must end on the current source line, whether it
			// started there or on the migrated legacy line.
			if source, err := os.ReadFile(filepath.Join(h.dir, "cloudflared.list")); tc.wantInstall && (err != nil || string(source) != cloudflaredAPTSource()+"\n") {
				t.Fatalf("apt source after repair = %q, %v; want %q", source, err, cloudflaredAPTSource())
			}
			recheck, err := h.check(t)
			if err != nil || !strings.Contains(recheck, tc.wantRecheck) {
				t.Fatalf("recheck after repair = %v\n%s\nwant %q", err, recheck, tc.wantRecheck)
			}
		})
	}
}
