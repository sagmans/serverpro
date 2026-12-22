package bootstraptools

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/hostplatform"
)

func TestInstallScriptTargetSelectsSingleFamily(t *testing.T) {
	script, err := InstallScriptForUserTarget("deploy", TargetGit)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"SERVERPRO_BOOTSTRAP_TARGET='git'", "git) verify_git", "install_git"} {
		if !contains(script, want) {
			t.Fatalf("git target script missing %q", want)
		}
	}
	if _, err := InstallScriptForUserTarget("deploy", Target("bad")); err == nil || !contains(err.Error(), "unsupported bootstrap target") {
		t.Fatalf("expected invalid target error, got %v", err)
	}
}

func TestGitTargetIncludesAccountAccessPrerequisites(t *testing.T) {
	script, err := InstallScriptForUserTarget("deploy", TargetGit)
	if err != nil {
		t.Fatal(err)
	}
	runStart := strings.Index(script, "run_bootstrap_target() {")
	verifyStart := strings.Index(script, "verify_installation() {")
	mainStart := strings.Index(script, "main() {")
	if runStart < 0 || verifyStart <= runStart || mainStart <= verifyStart {
		t.Fatal("missing bootstrap target boundaries")
	}
	runBody := script[runStart:verifyStart]
	verifyBody := script[verifyStart:mainStart]
	for _, want := range []string{"git)\n      install_mise\n      install_git\n      install_user_tools_for_target git", "git) verify_git; verify_mise; verify_managed_mise_tool gh ;;"} {
		body := runBody
		if strings.HasPrefix(want, "git) verify") {
			body = verifyBody
		}
		if !strings.Contains(body, want) {
			t.Fatalf("git target missing prerequisite sequence %q", want)
		}
	}
}

func TestParseTargetDefaultsAndRejectsUnknown(t *testing.T) {
	got, err := ParseTarget("")
	if err != nil {
		t.Fatal(err)
	}
	if got != TargetAll {
		t.Fatalf("empty target = %q", got)
	}
	got, err = ParseTarget(" Git ")
	if err != nil {
		t.Fatal(err)
	}
	if got != TargetGit {
		t.Fatalf("git target = %q", got)
	}
	if _, err := ParseTarget("gh"); err == nil || !contains(err.Error(), "unsupported bootstrap target") {
		t.Fatalf("expected parse error, got %v", err)
	}
}

func TestTargetIncludesGitOnlyForGitFamily(t *testing.T) {
	for _, target := range []Target{TargetAll, TargetGit} {
		if !target.IncludesGit() {
			t.Fatalf("%s should include git deploy follow-up", target)
		}
	}
	for _, target := range []Target{TargetDocker, TargetMise, TargetNode, TargetPi} {
		if target.IncludesGit() {
			t.Fatalf("%s should not include git deploy follow-up", target)
		}
	}
}

func TestDefaultToolsetDescriptionNamesPinnedTools(t *testing.T) {
	description := DefaultToolsetDescription()
	for _, want := range []string{"Git " + hostplatform.GitPackageBaselines()[0].MinimumVersion, "OpenSSH " + hostplatform.GitPackageBaselines()[1].MinimumVersion, "Docker " + hostplatform.DockerPackageBaselines()[0].MinimumVersion, "Compose " + hostplatform.DockerPackageBaselines()[4].MinimumVersion, "mise", "Node " + NodeVersion, "npm " + NPMVersion, "uv " + UVVersion, "Rust " + RustVersion, "tmux " + TmuxVersion, "gh " + GitHubCLIVersion, "rg " + RipgrepVersion, "fd " + FdVersion, "ast-grep " + AstGrepVersion, "sem " + SemVersion, "inspect " + InspectVersion, "htop " + hostplatform.HtopPackageBaselines()[0].MinimumVersion, "latest Pi and Herdr from their vendor installers"} {
		if !contains(description, want) {
			t.Fatalf("description missing %q: %s", want, description)
		}
	}
}

func TestManagedAstGrepContractOmitsDeprecatedSGIdentity(t *testing.T) {
	contract := DefaultToolsetDescription() + "\n" + InstallScriptForUser("deploy")
	for _, retired := range []string{"sg/ast-grep", "SERVERPRO_BOOTSTRAP_SG_", "tool_alias.sg", "tools.sg.", "sg --version"} {
		if strings.Contains(contract, retired) {
			t.Fatalf("managed ast-grep contract retains deprecated %q", retired)
		}
	}
}

func TestManagedVersionManifestPinsApprovedReleases(t *testing.T) {
	want := map[string]string{
		"node":     "24.24.0",
		"npm":      "11.21.3",
		"uv":       "0.13.8",
		"rust":     "1.100.0",
		"tmux":     "3.8",
		"gh":       "2.104.0",
		"rg":       "15.2.0",
		"fd":       "10.5.2",
		"ast-grep": "0.51.2",
		"sem":      "0.30.1",
		"inspect":  "0.1.1",
	}
	got := map[string]string{
		"node":     NodeVersion,
		"npm":      NPMVersion,
		"uv":       UVVersion,
		"rust":     RustVersion,
		"tmux":     TmuxVersion,
		"gh":       GitHubCLIVersion,
		"rg":       RipgrepVersion,
		"fd":       FdVersion,
		"ast-grep": AstGrepVersion,
		"sem":      SemVersion,
		"inspect":  InspectVersion,
	}
	for tool, version := range want {
		if got[tool] != version {
			t.Fatalf("%s version = %q, want %q", tool, got[tool], version)
		}
	}
	for _, pin := range []string{"SERVERPRO_BOOTSTRAP_NODE_VERSION='24.24.0'", "SERVERPRO_BOOTSTRAP_NPM_VERSION='11.21.3'", "SERVERPRO_BOOTSTRAP_UV_VERSION='0.13.8'", "SERVERPRO_BOOTSTRAP_RUST_VERSION='1.100.0'", "SERVERPRO_BOOTSTRAP_AST_GREP_VERSION='0.51.2'", "SERVERPRO_BOOTSTRAP_SEM_VERSION='0.30.1'", "SERVERPRO_BOOTSTRAP_INSPECT_VERSION='0.1.1'"} {
		if !contains(InstallScriptForUser("deploy"), pin) {
			t.Fatalf("managed version manifest missing %q", pin)
		}
	}
}

func TestManagedReleaseChecksumsPinApprovedAssets(t *testing.T) {
	want := map[string][2]string{
		"ast-grep": {"40604c21c38d4c7581c56bdddeef277c56bf3c0113620aa96e78ae87e82366df", "c3ab2bd43959db28621dc1551c13ea5fe5db4c1fc7b18086dade6b65042c78d0"},
		"sem":      {"a673a8448d24294ea63c2a366dbc425beeb63b7653322094f6b4d4345406ffb9", "336193dfe156d05eaa9b06c41f69d8798221e29351bc9373f5279c914a9af36e"},
		"inspect":  {"99cf4ea2a2a1048d8e9369a6a5a11e5f84ee3f3c706e0bde072f9b2bd44e96ba", "2327c1de10ecf40e5199c15fdc4c4b3c173735640294e779c635f4c15771e4f6"},
	}
	got := map[string][2]string{
		"ast-grep": {AstGrepLinuxX64SHA256, AstGrepLinuxArm64SHA256},
		"sem":      {SemLinuxX64SHA256, SemLinuxArm64SHA256},
		"inspect":  {InspectLinuxX64SHA256, InspectLinuxArm64SHA256},
	}
	for tool, digests := range want {
		if got[tool] != digests {
			t.Fatalf("%s digests = %q, want %q", tool, got[tool], digests)
		}
	}
}

func TestManagedMiseSpecificationDrivesManifestAndDoctorChecks(t *testing.T) {
	manifestRows := strings.Split(strings.TrimSpace(managedMiseManifest()), "\n")
	if len(manifestRows) != len(managedMiseTools) {
		t.Fatalf("manifest rows = %d, want %d", len(manifestRows), len(managedMiseTools))
	}
	pairs := make(map[string]string)
	for _, pair := range manifestEnvPairs() {
		pairs[pair[0]] = pair[1]
	}
	checks := Checks("deploy")
	for i, tool := range managedMiseTools {
		assertManifestRowMatchesTool(t, i, manifestRows[i], tool)
		if pairs[tool.versionEnv] != tool.version {
			t.Fatalf("%s env = %q, want %q", tool.key, pairs[tool.versionEnv], tool.version)
		}
		wantCommand := userHomeCommand("deploy", managedMiseProbeCommand(tool))
		if !slices.Contains(checks, (Check{Name: tool.checkName(), Command: wantCommand})) {
			t.Fatalf("missing canonical check %q", tool.checkName())
		}
	}
}

func assertManifestRowMatchesTool(t *testing.T, rowIndex int, row string, tool managedMiseTool) {
	t.Helper()
	cols := strings.Split(row, "|")
	if len(cols) != 12 {
		t.Fatalf("manifest row %d column count = %d, want 12 (%q)", rowIndex, len(cols), row)
	}
	nonEmpty := func(v string) string {
		if v == "" {
			return "-"
		}
		return v
	}
	checks := [][2]string{
		{cols[0], tool.key},
		{cols[1], tool.versionEnv},
		{cols[2], nonEmpty(tool.aliasKey)},
		{cols[3], nonEmpty(tool.backendEnv)},
		{cols[4], tool.versionKey},
		{cols[5], nonEmpty(tool.profileKey)},
		{cols[6], nonEmpty(tool.profileEnv)},
		{cols[7], nonEmpty(tool.checksumKey)},
		{cols[8], nonEmpty(tool.checksumX64Env)},
		{cols[9], nonEmpty(tool.checksumArm64Env)},
		{cols[10], strconv.FormatBool(tool.forceRepair)},
		{cols[11], string(tool.probe)},
	}
	for idx, pair := range checks {
		if pair[0] != pair[1] {
			t.Fatalf("manifest row %d col %d = %q, want %q", rowIndex, idx, pair[0], pair[1])
		}
	}
}

func TestSystemPackageBaselinesReachRemoteManifest(t *testing.T) {
	script := InstallScriptForUser("deploy")
	for _, pkg := range hostplatform.BootstrapPackageBaselines() {
		want := pkg.Name + "|" + pkg.MinimumVersion
		if !contains(script, want) {
			t.Fatalf("bootstrap manifest missing package baseline %q", want)
		}
	}
}

func TestSystemPackagesForTarget(t *testing.T) {
	assertStrings(t, SystemPackagesForTarget(TargetGit), []string{"apt:git", "apt:openssh-client"})
	assertStrings(t, SystemPackagesForTarget(TargetDocker), []string{"apt:docker-ce", "apt:docker-ce-cli", "apt:containerd.io", "apt:docker-buildx-plugin", "apt:docker-compose-plugin"})
	assertStrings(t, SystemPackagesForTarget(TargetAll), []string{"apt:ca-certificates", "apt:curl", "apt:gnupg", "apt:ufw", "apt:apparmor", "apt:unattended-upgrades", "apt:jq", "apt:libbrotli1", "apt:git", "apt:openssh-client", "apt:docker-ce", "apt:docker-ce-cli", "apt:containerd.io", "apt:docker-buildx-plugin", "apt:docker-compose-plugin", "apt:htop"})
	assertStrings(t, SystemPackagesForTarget(TargetNode), nil)
	assertStrings(t, SystemPackagesForTarget(TargetMise), nil)
	assertStrings(t, SystemPackagesForTarget(TargetPi), nil)
}

// TestInstallScriptStagesOnlyFailedComponents pins the component-idempotent
// repair contract: every managed tool is probed and only failures are staged,
// so doctor repair never reinstalls healthy tools.
func TestInstallScriptPreflightsDockerBeforeConflictRemoval(t *testing.T) {
	script := InstallScriptForUser("deploy")
	start := strings.Index(script, "install_docker() {")
	end := strings.Index(script, "target_mise_ready() {")
	if start < 0 || end <= start {
		t.Fatal("missing Docker install boundary")
	}
	body := script[start:end]
	repository := strings.Index(body, "install_docker_repo")
	candidate := strings.Index(body, `verify_package_candidates "${packages[@]}"`)
	removeConflicts := strings.Index(body, "remove_docker_conflicts")
	if repository < 0 || candidate < repository || removeConflicts < candidate {
		t.Fatalf("Docker candidate proof must precede conflict removal: %s", body)
	}
}

func TestInstallScriptAllConvergesBasePackagesFirst(t *testing.T) {
	script := InstallScriptForUser("deploy")
	start := strings.Index(script, "run_bootstrap_target() {")
	end := strings.Index(script, "verify_installation() {")
	if start < 0 || end <= start {
		t.Fatal("missing bootstrap run boundary")
	}
	body := script[start:end]
	basePackages := strings.Index(body, "install_base_packages")
	mise := strings.Index(body, "install_mise")
	if basePackages < 0 || mise < basePackages {
		t.Fatalf("all target must converge base packages before tools: %s", body)
	}
}

func TestInstallScriptStagesOnlyFailedComponents(t *testing.T) {
	script := InstallScriptForUser("deploy")
	for _, want := range []string{
		`while IFS= read -r row; do`,
		`target_managed_mise_tool_ready "${row}"`,
		`mise_installs+=("${key}@${version}")`,
		`force_mise_installs+=("${key}@${version}")`,
		`force_mise_installs+=("node@${node_version}")`,
		`mise --yes install ${mise_installs[*]}`,
		`mise --yes install --force ${force_mise_installs[*]}`,
		`target_pi_ready || install_pi=1`,
		`target_herdr_ready || install_herdr=1`,
	} {
		if !contains(script, want) {
			t.Fatalf("install script missing component staging marker %q", want)
		}
	}
}

// TestInstallScriptRegistersVerifiedMiseTemps pins parent-shell temp cleanup:
// fetch_verified_mise_binary runs under command substitution, so its
// register_tmp calls would be lost; callers must register the published path.
func TestInstallScriptRegistersVerifiedMiseTemps(t *testing.T) {
	script := InstallScriptForUser("deploy")
	for _, want := range []string{
		`register_tmp "${verified_root_mise}"`,
		`register_tmp "${verified_user_mise}"`,
	} {
		if !contains(script, want) {
			t.Fatalf("install script missing temp registration %q", want)
		}
	}
}

func TestInstallScriptValidatesManagedReleaseArchBeforeMutation(t *testing.T) {
	script := InstallScriptForUser("deploy")
	start := strings.Index(script, "validate_bootstrap_env() {")
	end := strings.Index(script, "resolve_target_user() {")
	if start < 0 || end <= start {
		t.Fatal("missing validate_bootstrap_env boundary")
	}
	body := script[start:end]
	if !contains(body, `managed_mise_tool_sha256_for_arch "${row}" "$(uname -m)" >/dev/null`) {
		t.Fatalf("validate_bootstrap_env missing managed release arch gate: %s", body)
	}
}

func TestInstallScriptConfiguresCuratedManagedTools(t *testing.T) {
	script := InstallScriptForUser("deploy")
	for _, want := range []string{
		`configure_managed_mise_tool() {`,
		`configure_mise_value_for_target "${alias_key}" "${backend}"`,
		`configure_mise_value_for_target "${version_key}" "${version}"`,
		`configure_mise_value_for_target "${profile_key}" "${profile}"`,
		`configure_mise_value_for_target "${checksum_key}" "sha256:${checksum}"`,
		`done <<<"$(managed_mise_tool_rows)"`,
	} {
		if !contains(script, want) {
			t.Fatalf("install script missing curated uv/Rust config %q", want)
		}
	}
}

func TestMiseReleaseManifestPinsRequiredVersion(t *testing.T) {
	if MinimumMiseVersion != "2026.11.7" {
		t.Fatalf("mise version = %q, want 2026.11.7", MinimumMiseVersion)
	}
	want := map[string]string{
		"linux-x64":   "3198a5ed5716ca8c17ecfc54521e2769d6cacbf2d13f24f0c2f9706620ec0024",
		"linux-arm64": "b8de6c8e7aa85752a6a2368df32393552a2d8947b6f4072ecd29a1ad972e5c40",
	}
	got := map[string]string{
		"linux-x64":   MiseLinuxX64TarGzSHA256,
		"linux-arm64": MiseLinuxArm64TarGzSHA256,
	}
	for platform, digest := range want {
		if got[platform] != digest {
			t.Fatalf("mise %s digest = %q, want %q", platform, got[platform], digest)
		}
	}
}

func assertStrings(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func assertCheck(t *testing.T, checks []Check, name, sub string) {
	t.Helper()
	for _, check := range checks {
		if check.Name == name && contains(check.Command, sub) {
			return
		}
	}
	t.Fatalf("missing check %q containing %q: %+v", name, sub, checks)
}
