package bootstraptools

import (
	"strings"
	"testing"
)

// TestInstallScriptExportsNativeAgentManifest pins the vendor installer
// origins and proves no pinned Herdr or Pi release survives in the manifest:
// a pin would fight `herdr update` and `pi update`.
func TestInstallScriptExportsNativeAgentManifest(t *testing.T) {
	script := InstallScriptForUser("deploy")
	for _, want := range []string{
		"SERVERPRO_BOOTSTRAP_PI_INSTALLER_URL='https://pi.dev/install.sh'",
		"SERVERPRO_BOOTSTRAP_HERDR_INSTALLER_URL='https://herdr.dev/install.sh'",
	} {
		if !contains(script, want) {
			t.Fatalf("install script missing native installer manifest %q", want)
		}
	}
	for _, retired := range []string{"SERVERPRO_BOOTSTRAP_HERDR_VERSION", "SERVERPRO_BOOTSTRAP_HERDR_SHA256", "SERVERPRO_BOOTSTRAP_PI_VERSION", "SERVERPRO_BOOTSTRAP_PI_LOCK", "configure_mise_value_for_target tools.herdr"} {
		if contains(script, retired) {
			t.Fatalf("install script retains retired agent pin %q", retired)
		}
	}
}

func TestInstallScriptInstallsNativeHerdrAndPiIntegration(t *testing.T) {
	script := InstallScriptForUser("deploy")
	for _, want := range []string{
		`remove_legacy_herdr_tool_for_target`,
		`target_herdr_ready || install_herdr=1`,
		`native_installer_commands Herdr`,
		// The shell repeats the Go-owned entrypoint; deriving these markers
		// from herdrEntrypoint makes a path change in one place fail here
		// instead of failing every host's doctor probe.
		`HERDR_INSTALL_DIR="` + strings.TrimSuffix(herdrEntrypoint, "/herdr") + `"`,
		`if ! target_herdr_pi_integration_ready; then`,
		`Herdr readiness check failed before Pi integration`,
		`install -d -m 0700 "$HOME/.pi/agent"`,
		`"` + herdrEntrypoint + `" integration install pi`,
	} {
		if !contains(script, want) {
			t.Fatalf("install script missing native Herdr marker %q", want)
		}
	}
	for _, forbidden := range []string{"herdr@latest", "mise --yes install --force herdr@"} {
		if contains(script, forbidden) {
			t.Fatalf("install script contains forbidden Herdr marker %q", forbidden)
		}
	}
}

func TestInstallScriptInstallsPiWithVendorInstaller(t *testing.T) {
	script, err := InstallScriptForUserTarget("deploy", TargetPi)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`force_mise_installs+=("node@${node_version}")`,
		`mise --yes install --force ${force_mise_installs[*]}`,
		`configure_managed_mise_tool "$(managed_mise_tool_row node)"`,
		`legacy_pi_cleanup_commands`,
		`native_installer_commands Pi`,
		`"$HOME/.local/bin/mise" exec --`,
		`curl -fsSL --proto '=https' --tlsv1.2`,
	} {
		if !contains(script, want) {
			t.Fatalf("install script missing native Pi marker %q", want)
		}
	}
	for _, forbidden := range []string{
		`mise --yes install node@${node_version} ${pi_tool}@${pi_version}`,
		`\"tools.${pi_tool}\"`,
		"npm ci --omit=dev",
		"mise --yes bootstrap --only tools",
	} {
		if contains(script, forbidden) {
			t.Fatalf("install script contains retired Pi install marker %q", forbidden)
		}
	}
}

func TestChecksUsePinnedToolsAndTargetUser(t *testing.T) {
	checks := Checks("deploy")
	if len(checks) != 20 {
		t.Fatalf("expected 20 checks, got %d", len(checks))
	}
	assertCheck(t, checks, "git", "git --version")
	assertCheck(t, checks, "managed package updates", "apt-get -s")
	assertCheck(t, checks, "managed package updates", "docker-compose-plugin")
	assertCheck(t, checks, "git", "ssh -V")
	assertCheck(t, checks, "docker engine", "systemctl is-active docker")
	assertCheck(t, checks, "docker compose", "docker compose version")
	assertCheck(t, checks, "htop", "htop --version")
	assertCheck(t, checks, "mise", `test -x "$HOME/.local/bin/mise"`)
	assertCheck(t, checks, "mise", MinimumMiseVersion)
	assertCheck(t, checks, "mise", `MISE_EXPERIMENTAL=1 mise bootstrap --help`)
	assertCheck(t, checks, "node "+NodeVersion, `expected_version="`+NodeVersion+`"`)
	assertCheck(t, checks, "node "+NodeVersion, "runuser -u \"$target_user\"")
	assertCheck(t, checks, "node "+NodeVersion, `cd "$HOME"`)
	assertCheck(t, checks, "npm "+NPMVersion, "expected npm "+NPMVersion)
	assertCheck(t, checks, PiCheckName, "expected pi at")
	assertCheck(t, checks, PiCheckName, "pi-managed-install")
	assertCheck(t, checks, PiCheckName, "pi --version")
	assertCheck(t, checks, "uv "+UVVersion, "uv --version")
	assertCheck(t, checks, "uv "+UVVersion, `expected_version="`+UVVersion+`"`)
	assertCheck(t, checks, "uv "+UVVersion, `case "$uv_version" in "uv $expected_version"|"uv $expected_version "*)`)
	assertCheck(t, checks, "rust "+RustVersion, "rustc --version")
	assertCheck(t, checks, "rust "+RustVersion, "cargo --version")
	assertCheck(t, checks, "rust "+RustVersion, "rustfmt --version")
	assertCheck(t, checks, "rust "+RustVersion, "cargo clippy --version")
	assertCheck(t, checks, "rust "+RustVersion, "rustup component list --installed")
	assertCheck(t, checks, "tmux "+TmuxVersion, `expected_version="`+TmuxVersion+`"`)
	assertCheck(t, checks, "gh "+GitHubCLIVersion, `expected_version="`+GitHubCLIVersion+`"`)
	assertCheck(t, checks, "rg "+RipgrepVersion, `case "$tool_version" in "ripgrep $expected_version"|"ripgrep $expected_version "*)`)
	assertCheck(t, checks, "fd "+FdVersion, `expected_version="`+FdVersion+`"`)
	assertCheck(t, checks, "ast-grep "+AstGrepVersion, `expected_version="`+AstGrepVersion+`"`)
	assertCheck(t, checks, "ast-grep "+AstGrepVersion, "ast-grep --version")
	assertCheck(t, checks, "sem "+SemVersion, `expected_version="`+SemVersion+`"`)
	assertCheck(t, checks, "sem "+SemVersion, "sem --version")
	assertCheck(t, checks, "inspect "+InspectVersion, `expected_version="`+InspectVersion+`"`)
	assertCheck(t, checks, "inspect "+InspectVersion, InspectLinuxX64SHA256)
	assertCheck(t, checks, "inspect "+InspectVersion, InspectLinuxArm64SHA256)
	assertCheck(t, checks, "inspect "+InspectVersion, "inspect --help")
	assertCheck(t, checks, HerdrCheckName, "expected herdr at")
	assertCheck(t, checks, HerdrCheckName, "--version")
	assertCheck(t, checks, HerdrPiIntegrationCheck, "pi: current")
}

func TestInspectCheckHashesBinaryBeforeExecution(t *testing.T) {
	for _, check := range Checks("deploy") {
		if check.Name != "inspect "+InspectVersion {
			continue
		}
		digestIndex := strings.Index(check.Command, "sha256sum")
		helpIndex := strings.Index(check.Command, "inspect --help")
		if digestIndex < 0 || helpIndex < 0 || digestIndex > helpIndex {
			t.Fatalf("inspect check must verify digest before execution: %s", check.Command)
		}
		return
	}
	t.Fatal("missing inspect check")
}

// TestNativeAgentChecksResolveBeforeExecution pins the fail-closed order:
// each check proves the vendor-managed path before it runs the CLI, so a
// shadowing copy fails as itself and is never executed.
func TestNativeAgentChecksResolveBeforeExecution(t *testing.T) {
	for name, run := range map[string]string{PiCheckName: "pi --version", HerdrCheckName: `"$expected_herdr" --version`, HerdrPiIntegrationCheck: "integration status"} {
		found := false
		for _, check := range Checks("deploy") {
			if check.Name != name {
				continue
			}
			found = true
			resolveIndex := strings.Index(check.Command, "command -v")
			runIndex := strings.Index(check.Command, run)
			if resolveIndex < 0 || runIndex < 0 || resolveIndex > runIndex {
				t.Fatalf("%s check must resolve the vendor path before execution: %s", name, check.Command)
			}
		}
		if !found {
			t.Fatalf("missing %s check", name)
		}
	}
}

func TestHerdrIntegrationCheckKeepsEvidencePathFree(t *testing.T) {
	checks := Checks("deploy")
	for _, check := range checks {
		if check.Name != "herdr pi integration" {
			continue
		}
		if strings.Count(check.Command, "integration_status") != 2 {
			t.Fatalf("integration check exposes raw status paths: %s", check.Command)
		}
		if strings.Count(check.Command, "pi: current") != 2 {
			t.Fatalf("integration check missing sanitized evidence: %s", check.Command)
		}
		return
	}
	t.Fatal("missing Herdr Pi integration check")
}
