package doctor

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/config"
	"github.com/sagmans/serverpro/internal/lifecycle"
	"github.com/sagmans/serverpro/internal/network"
	"github.com/sagmans/serverpro/internal/rebootgate"
)

// driftProbe runs a drift command under sh with fake host tools first on
// PATH, after pointing the command's absolute host paths at test files.
type driftProbe struct {
	command      string
	replacements map[string]string
	tools        map[string]string
	env          []string
}

func (p driftProbe) run(t *testing.T) (string, error) {
	t.Helper()
	bin := t.TempDir()
	for name, body := range p.tools {
		writeExecutable(t, bin, name, body)
	}
	command := p.command
	for from, to := range p.replacements {
		command = strings.ReplaceAll(command, from, to)
	}
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(command)
	cmd.Env = append([]string{"PATH=" + bin + ":/usr/bin:/bin"}, p.env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestDriftResultFoldsProbeLinesIntoOneVerdict(t *testing.T) {
	for _, tc := range []struct {
		name, out    string
		err          error
		want         Status
		wantEvidence string
		wantFix      string
	}{
		{name: "probe error", out: "permission denied", err: errors.New("exit status 1"), want: Fail, wantEvidence: "permission denied", wantFix: driftProbeFailedRemediation},
		{name: "fail and warn", out: "warn: second\nfail: first\ndetail", want: Fail, wantEvidence: "first; second", wantFix: "lead"},
		{name: "warn only", out: "detail\nwarn: drifted\n", want: Warn, wantEvidence: "drifted", wantFix: "lead"},
		{name: "details", out: "one\n\ntwo\n", want: Pass, wantEvidence: "one; two"},
		{name: "no output", out: "\n", want: Pass, wantEvidence: "ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := driftResult("probe", tc.out, tc.err, "lead")
			if result.Status != tc.want || !strings.Contains(result.Evidence, tc.wantEvidence) || !strings.Contains(result.Remediation, tc.wantFix) {
				t.Fatalf("result = %+v, want %s with %q and remediation %q", result, tc.want, tc.wantEvidence, tc.wantFix)
			}
		})
	}
}

func TestRemoteDriftSpecificationsProbeEgressOnlyWhenRestricted(t *testing.T) {
	cfg := config.Example("prod")
	cfg.Network.Egress.Mode = "restricted"
	if !specificationsRead(remoteDriftSpecifications(cfg, Options{}), egressRestrictedCommand()) {
		t.Fatal("restricted egress is not probed")
	}
	// Only checks whose wanted result provisioning already writes have a
	// repair, and each repair writes what provisioning writes, not a
	// doctor-only variant.
	assertRepairs := func(repairs map[string]string) {
		t.Helper()
		for _, specification := range remoteDriftSpecifications(cfg, Options{}) {
			want := ""
			for read, repair := range repairs {
				if specificationsRead([]remoteCheckSpecification{specification}, read) {
					want = repair
				}
			}
			switch {
			case want == "" && len(specification.liveCommands) != 0:
				t.Fatalf("drift check %v declares a repair: %v", specification.readCommands, specification.liveCommands)
			case want != "" && (len(specification.liveCommands) != 1 || specification.liveCommands[0] != want):
				t.Fatalf("drift check %v repairs with %v, want the provisioning step", specification.readCommands, specification.liveCommands)
			}
		}
	}
	openSSHRepair := lifecycle.OpenSSHDisableScript(cfg.Admin.Username, nil)
	rebootRead, err := rebootSurvivabilityCommand(cfg.Reboot)
	if err != nil {
		t.Fatal(err)
	}
	rebootRepair, err := rebootgate.InstallScript(cfg.Reboot)
	if err != nil {
		t.Fatal(err)
	}
	assertRepairs(map[string]string{egressRestrictedCommand(): network.LockdownScript(cfg), openSSHDisabledCommand(): openSSHRepair, unattendedUpgradesConfigCommand(): unattendedUpgradesConfigFixCommand(), rebootRead: rebootRepair})
	cfg.Network.Egress.Mode = "open"
	if specificationsRead(remoteDriftSpecifications(cfg, Options{}), egressRestrictedCommand()) {
		t.Fatal("open egress is probed as restricted")
	}
	assertRepairs(map[string]string{openSSHDisabledCommand(): openSSHRepair, unattendedUpgradesConfigCommand(): unattendedUpgradesConfigFixCommand(), rebootRead: rebootRepair})
	// A config that opts back in to OpenSSH is neither probed nor repaired.
	cfg.Access.OpenSSH = config.OpenSSHEnabled
	if specificationsRead(remoteDriftSpecifications(cfg, Options{}), openSSHDisabledCommand()) {
		t.Fatal("enabled OpenSSH is probed as disabled")
	}
	assertRepairs(map[string]string{unattendedUpgradesConfigCommand(): unattendedUpgradesConfigFixCommand(), rebootRead: rebootRepair})
	// With the gated reboot off, doctor still runs its preflight but never
	// installs the gate.
	cfg.Reboot.Enabled = false
	assertRepairs(map[string]string{unattendedUpgradesConfigCommand(): unattendedUpgradesConfigFixCommand()})
}

func TestRemoteFixableDriftSpecificationRepairsOnlyReadableDrift(t *testing.T) {
	const (
		probe = "probe"
		fix   = "fix"
	)
	drift := remoteCall{out: "fail: drifted"}
	clean := remoteCall{out: "converged"}
	for _, tc := range []struct {
		name         string
		calls        map[string][]remoteCall
		opt          Options
		guard        func(context.Context, Options) error
		want         Status
		wantEvidence string
		wantFixRuns  int
	}{
		{name: "clean", calls: map[string][]remoteCall{probe: {clean}}, opt: Options{Fix: true}, want: Pass, wantEvidence: "converged"},
		{name: "report only", calls: map[string][]remoteCall{probe: {drift}}, want: Fail, wantEvidence: "drifted"},
		{name: "probe failed", calls: map[string][]remoteCall{probe: {{out: "denied", err: errors.New("exit status 1")}}}, opt: Options{Fix: true}, want: Fail, wantEvidence: "denied"},
		{name: "fixed", calls: map[string][]remoteCall{probe: {drift, clean}}, opt: Options{Fix: true}, want: Pass, wantEvidence: "fixed: converged", wantFixRuns: 1},
		// A repair that succeeds can still print a warning the operator must
		// act on; the OpenSSH-off repair prints them with its own prefix.
		{name: "fixed with warning", calls: map[string][]remoteCall{probe: {drift, clean}, fix: {{out: "masked\n" + lifecycle.OpenSSHWarningPrefix + "recovery path changed"}}}, opt: Options{Fix: true}, want: Warn, wantEvidence: "fixed: converged; recovery path changed", wantFixRuns: 1},
		{name: "fix failed", calls: map[string][]remoteCall{probe: {drift}, fix: {{out: "lockdown did not take effect", err: errors.New("exit status 1")}}}, opt: Options{Fix: true}, want: Fail, wantEvidence: "lockdown did not take effect", wantFixRuns: 1},
		{name: "drift remains", calls: map[string][]remoteCall{probe: {drift, drift}}, opt: Options{Fix: true}, want: Fail, wantEvidence: "fix applied but drift remains: drifted", wantFixRuns: 1},
		{name: "repair already ran", calls: map[string][]remoteCall{probe: {drift}}, opt: Options{Fix: true, fixRan: func(string) bool { return true }}, want: Fail, wantEvidence: repairAlreadyRanEvidence},
		// The OpenSSH-off guard: a server without a tunnel has no remote
		// ingress to read, while a tunnel whose ingress doctor cannot read
		// keeps the repair from running, since a route there could need sshd.
		{name: "guard without tunnel", calls: map[string][]remoteCall{probe: {drift, clean}}, opt: Options{Fix: true}, guard: tunnelSSHIngressGuard, want: Pass, wantEvidence: "fixed: converged", wantFixRuns: 1},
		{name: "guard refused", calls: map[string][]remoteCall{probe: {drift}}, opt: Options{Fix: true, tunnelID: "tun1"}, guard: tunnelSSHIngressGuard, want: Fail, wantEvidence: lifecycle.ErrTunnelIngressUnread.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &scriptedRemote{responses: tc.calls}
			results := remoteGuardedFixableDriftSpecification("drift", probe, "lead", fix, nil, tc.guard).run(context.Background(), runner, "deploy", "prod-01", tc.opt)
			fixRuns := 0
			for _, command := range runner.commands {
				if command == fix {
					fixRuns++
				}
			}
			if len(results) != 1 || results[0].Status != tc.want || !strings.Contains(results[0].Evidence, tc.wantEvidence) || fixRuns != tc.wantFixRuns {
				t.Fatalf("results = %+v fix runs = %d, want %s with %q and %d fix runs", results, fixRuns, tc.want, tc.wantEvidence, tc.wantFixRuns)
			}
		})
	}
}

func specificationsRead(specifications []remoteCheckSpecification, command string) bool {
	for _, specification := range specifications {
		for _, read := range specification.readCommands {
			if read == command {
				return true
			}
		}
	}
	return false
}

func TestRemoteDriftSpecificationReportsProbeOutput(t *testing.T) {
	command := rebootPendingCommand()
	runner := &scriptedRemote{responses: map[string][]remoteCall{command: {{out: "warn: /var/run/reboot-required present"}}}}
	results := remoteDriftSpecification(rebootPendingCheckName, command, rebootPendingRemediation("demo", "web")).run(context.Background(), runner, "deploy", "prod-01", Options{})
	if len(results) != 1 || results[0].Status != Warn || results[0].Name != rebootPendingCheckName {
		t.Fatalf("results = %+v", results)
	}
	// Doctor names the reboot but never runs one, even with --fix.
	if !strings.Contains(results[0].Remediation, "serverpro server ssh web -n demo, then "+rebootCommand) {
		t.Fatalf("remediation = %q, want the exact operator commands", results[0].Remediation)
	}
	for _, specification := range remoteDriftSpecifications(config.ExampleServer("demo", "web"), Options{}) {
		if specificationsRead([]remoteCheckSpecification{specification}, command) && len(specification.liveCommands) != 0 {
			t.Fatalf("reboot pending declares a repair: %v", specification.liveCommands)
		}
	}
}

func TestEgressRestrictedCommandProvesPolicyAndEffect(t *testing.T) {
	// The rule lines mirror ufw's own "To  Action  From" layout, v6 rows
	// included, so the anchored rule match is tested against real shapes.
	var rules strings.Builder
	for _, rule := range network.RestrictedAllowOut() {
		rules.WriteString(rule + "                         ALLOW OUT   Anywhere\n")
		rules.WriteString(rule + " (v6)                    ALLOW OUT   Anywhere (v6)\n")
	}
	denyStatus := "Status: active\nDefault: deny (incoming), deny (outgoing), deny (routed)\n\nTo                         Action      From\n--                         ------      ----\n" + rules.String()
	withoutDNS := strings.ReplaceAll(denyStatus, "\n53 ", "\n5353 ")
	for _, tc := range []struct {
		name, ufw, timeoutStatus string
		ufwStatus                string
		want                     Status
		wantEvidence             string
	}{
		{name: "locked down", ufw: denyStatus, ufwStatus: "0", timeoutStatus: "124", want: Pass, wantEvidence: "tcp 1.1.1.1:853 blocked"},
		{name: "outgoing allowed", ufw: "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n", ufwStatus: "0", timeoutStatus: "124", want: Fail, wantEvidence: "ufw default outgoing is allow"},
		{name: "ufw inactive", ufw: "Status: inactive\n", ufwStatus: "0", timeoutStatus: "124", want: Fail, wantEvidence: "unset (ufw inactive?)"},
		{name: "allow rule missing", ufw: withoutDNS, ufwStatus: "0", timeoutStatus: "124", want: Fail, wantEvidence: "ufw allow out 53 missing"},
		{name: "probe connects", ufw: denyStatus, ufwStatus: "0", timeoutStatus: "0", want: Fail, wantEvidence: "connected; non-allowlisted egress is open"},
		{name: "ufw unreadable", ufwStatus: "1", timeoutStatus: "124", want: Fail, wantEvidence: driftProbeFailedRemediation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := driftProbe{
				command: egressRestrictedCommand(),
				tools: map[string]string{
					"ufw":     `printf '%s' "$TEST_UFW"; exit "$TEST_UFW_STATUS"`,
					"timeout": `exit "$TEST_TIMEOUT_STATUS"`,
				},
				env: []string{"TEST_UFW=" + tc.ufw, "TEST_UFW_STATUS=" + tc.ufwStatus, "TEST_TIMEOUT_STATUS=" + tc.timeoutStatus},
			}.run(t)
			result := driftResult(egressRestrictedCheckName, out, err, egressRestrictedRemediation)
			if result.Status != tc.want || !strings.Contains(result.Evidence+result.Remediation, tc.wantEvidence) {
				t.Fatalf("result = %+v, want %s with %q", result, tc.want, tc.wantEvidence)
			}
		})
	}
}

func TestRebootPendingCommandReportsFlagAndNewerKernel(t *testing.T) {
	for _, tc := range []struct {
		name, flag, pkgs string
		kernels          []string
		want             Status
		wantEvidence     string
	}{
		{name: "current", kernels: []string{"6.8.0-40-generic", "6.8.0-41-generic"}, want: Pass, wantEvidence: "running kernel 6.8.0-41-generic"},
		{name: "flag with packages", flag: "*** System restart required ***\n", pkgs: "linux-base\nlibc6\nlibc6\n", kernels: []string{"6.8.0-41-generic"}, want: Warn, wantEvidence: "present for libc6 linux-base"},
		{name: "newer kernel without flag", kernels: []string{"6.8.0-41-generic", "6.8.0-100-generic"}, want: Warn, wantEvidence: "older than installed kernel 6.8.0-100-generic"},
		{name: "no kernel images", want: Pass, wantEvidence: "running kernel"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			flagPath := filepath.Join(dir, "reboot-required")
			if tc.flag != "" {
				writeFile(t, flagPath, tc.flag)
			}
			if tc.pkgs != "" {
				writeFile(t, flagPath+".pkgs", tc.pkgs)
			}
			imagePrefix := filepath.Join(dir, "vmlinuz-")
			for _, kernel := range tc.kernels {
				writeFile(t, imagePrefix+kernel, "")
			}
			out, err := driftProbe{
				command:      rebootPendingCommand(),
				replacements: map[string]string{rebootRequiredPath: flagPath, kernelImagePrefix: imagePrefix},
				tools:        map[string]string{"uname": `printf '6.8.0-41-generic\n'`},
			}.run(t)
			result := driftResult(rebootPendingCheckName, out, err, rebootPendingRemediation("demo", "web"))
			if result.Status != tc.want || !strings.Contains(result.Evidence, tc.wantEvidence) {
				t.Fatalf("result = %+v, want %s with %q", result, tc.want, tc.wantEvidence)
			}
		})
	}
}

// fakeGetent answers from files under $FAKE_ETC like the libc databases do,
// exiting 2 for a missing key as getent does, so the scan can tell a missing
// group from a failed read.
const fakeGetent = `case "$1:$#" in
passwd:1) cat "$FAKE_ETC/passwd" ;;
*) grep "^$2:" "$FAKE_ETC/$1" || exit 2 ;;
esac`

func fakeEtc(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		writeFile(t, filepath.Join(dir, name), body)
	}
	return dir
}
