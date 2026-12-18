package bootstraptools

import (
	_ "embed"
	"encoding/base64"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/sagmans/serverpro/internal/hostplatform"
	"github.com/sagmans/serverpro/internal/shell"
)

const (
	// Older mise skips pinned-checksum, Node-signature, and attestation checks
	// when a file is missing, sends the GitHub token to any /api/v3 host, and
	// passes untrusted git refs as options; 2026.10.24 and later fail closed on all.
	MinimumMiseVersion        = "2026.11.7"
	MiseLinuxX64TarGzSHA256   = "3198a5ed5716ca8c17ecfc54521e2769d6cacbf2d13f24f0c2f9706620ec0024"
	MiseLinuxArm64TarGzSHA256 = "b8de6c8e7aa85752a6a2368df32393552a2d8947b6f4072ecd29a1ad972e5c40"
	// 24.24.0 carries the 2026-12-09 Node.js LTS security fixes (16 CVEs, including
	// CVE-2026-143941, CVE-2026-143942, CVE-2026-143943, and CVE-2026-143948) and
	// keeps prior security fixes from 24.22.3 and 24.22.1.
	NodeVersion = "24.24.0"
	// Bundled npm release pinned to match NodeVersion for exact runtime drift checks.
	NPMVersion = "11.21.3"
	// 0.13.8 restricts Unix plaintext credential files to owner-only mode and
	// keeps the CVE-2026-115557 eMudhra CPython denylist.
	UVVersion       = "0.13.8"
	UVMiseBackend   = "aqua:astral-sh/uv"
	RustVersion     = "1.100.0"
	RustMiseBackend = "core:rust"
	RustProfile     = "default"
	TmuxVersion     = "3.8"
	// 2.103.1 and later carry the digitorus/pkcs7 fix for GHSA-3xqc-rpq8-wgp9.
	GitHubCLIVersion        = "2.104.0"
	RipgrepVersion          = "15.2.0"
	FdVersion               = "10.5.2"
	AstGrepVersion          = "0.51.2"
	AstGrepMiseBackend      = "github:ast-grep/ast-grep"
	AstGrepLinuxX64SHA256   = "40604c21c38d4c7581c56bdddeef277c56bf3c0113620aa96e78ae87e82366df"
	AstGrepLinuxArm64SHA256 = "c3ab2bd43959db28621dc1551c13ea5fe5db4c1fc7b18086dade6b65042c78d0"
	// 0.28.2 and later ship webpki-roots without the compromised eMudhra CAs.
	SemVersion              = "0.30.1"
	SemMiseBackend          = "github:Ataraxy-Labs/sem"
	SemLinuxX64SHA256       = "a673a8448d24294ea63c2a366dbc425beeb63b7653322094f6b4d4345406ffb9"
	SemLinuxArm64SHA256     = "336193dfe156d05eaa9b06c41f69d8798221e29351bc9373f5279c914a9af36e"
	InspectVersion          = "0.1.1"
	InspectMiseBackend      = "github:Ataraxy-Labs/inspect"
	InspectLinuxX64SHA256   = "99cf4ea2a2a1048d8e9369a6a5a11e5f84ee3f3c706e0bde072f9b2bd44e96ba"
	InspectLinuxArm64SHA256 = "2327c1de10ecf40e5199c15fdc4c4b3c173735640294e779c635f4c15771e4f6"
	// PiToolName is the npm package that older serverpro releases installed
	// into the mise Node tree; bootstrap removes that copy before it runs the
	// vendor installer, which refuses to replace an unmanaged pi.
	PiToolName              = "@earendil-works/pi-coding-agent"
	ManagedPackageCheckName = "managed package updates"
	AuthenticationBoundary  = "Pi authentication remains operator-owned; full GitHub development access requires a PAT, and serverpro stores gh credentials only on the managed remote host"
)

type Target string

const (
	TargetAll    Target = "all"
	TargetGit    Target = "git"
	TargetDocker Target = "docker"
	TargetMise   Target = "mise"
	TargetNode   Target = "node"
	TargetPi     Target = "pi"
)

var (
	baseSystemPackages   = hostplatform.APTTokens(hostplatform.BasePackageBaselines())
	gitSystemPackages    = hostplatform.APTTokens(hostplatform.GitPackageBaselines())
	dockerSystemPackages = hostplatform.APTTokens(hostplatform.DockerPackageBaselines())
	htopSystemPackages   = hostplatform.APTTokens(hostplatform.HtopPackageBaselines())
)

//go:embed serverpro-bootstrap-tools.sh
var installScript string

func ParseTarget(s string) (Target, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		s = string(TargetAll)
	}
	target := Target(s)
	if !target.Valid() {
		return "", unsupportedTargetError(s)
	}
	return target, nil
}

func (t Target) Valid() bool {
	switch t {
	case TargetAll, TargetGit, TargetDocker, TargetMise, TargetNode, TargetPi:
		return true
	default:
		return false
	}
}

func (t Target) IncludesGit() bool {
	return t == TargetAll || t == TargetGit
}

func SystemPackagesForTarget(target Target) []string {
	switch target {
	case TargetAll:
		return slices.Concat(baseSystemPackages, gitSystemPackages, dockerSystemPackages, htopSystemPackages)
	case TargetGit:
		return slices.Clone(gitSystemPackages)
	case TargetDocker:
		return slices.Clone(dockerSystemPackages)
	default:
		return nil
	}
}

func DefaultToolsetDescription() string {
	gitPackages := hostplatform.GitPackageBaselines()
	dockerPackages := hostplatform.DockerPackageBaselines()
	htopPackage := hostplatform.HtopPackageBaselines()[0]
	return "Git " + gitPackages[0].MinimumVersion + ", OpenSSH " + gitPackages[1].MinimumVersion + ", Docker " + dockerPackages[0].MinimumVersion + ", Docker CLI " + dockerPackages[1].MinimumVersion + ", containerd " + dockerPackages[2].MinimumVersion + ", Buildx " + dockerPackages[3].MinimumVersion + ", Compose " + dockerPackages[4].MinimumVersion + ", mise " + MinimumMiseVersion + "+, Node " + NodeVersion + ", npm " + NPMVersion + ", uv " + UVVersion + ", Rust " + RustVersion + ", tmux " + TmuxVersion + ", gh " + GitHubCLIVersion + ", rg " + RipgrepVersion + ", fd " + FdVersion + ", ast-grep " + AstGrepVersion + ", sem " + SemVersion + ", inspect " + InspectVersion + ", htop " + htopPackage.MinimumVersion + ", and the latest Pi and Herdr from their vendor installers"
}

func InstallScriptForUser(user string) string {
	script, err := InstallScriptForUserTarget(user, TargetAll)
	if err != nil {
		panic(err)
	}
	return script
}

// manifestEnvPairs returns the pinned bootstrap manifest as ordered name/value
// pairs. It is the single authority consumed by remote script delivery
// (InstallScriptForUserTarget) and the generated manual wrapper
// (WrapperScript), so a pin bump cannot drift between the two paths.
func manifestEnvPairs() [][2]string {
	pairs := [][2]string{
		{"SERVERPRO_BOOTSTRAP_HOST_OS", hostplatform.ManagedHostOS},
		{"SERVERPRO_BOOTSTRAP_HOST_VERSION", hostplatform.ManagedHostVersion},
		{"SERVERPRO_BOOTSTRAP_HOST_CODENAME", hostplatform.ManagedHostCodename},
		{"SERVERPRO_BOOTSTRAP_HOST_ARCHITECTURES", strings.Join(hostplatform.ManagedHostKernelArchitectures(), " ")},
		{"SERVERPRO_BOOTSTRAP_PACKAGE_BASELINES", hostplatform.PackageBaselineManifest(hostplatform.BootstrapPackageBaselines())},
		{"SERVERPRO_BOOTSTRAP_APT_LOCK_TIMEOUT", strconv.Itoa(hostplatform.APTLockTimeoutSeconds)},
		{"SERVERPRO_BOOTSTRAP_APT_LISTS_LOCK_RETRY_SECONDS", strconv.Itoa(hostplatform.APTListsLockRetrySeconds)},
		{"SERVERPRO_BOOTSTRAP_APT_LISTS_LOCK_ERROR", hostplatform.APTListsLockError},
		{"SERVERPRO_BOOTSTRAP_MIN_MISE_VERSION", MinimumMiseVersion},
		{"SERVERPRO_BOOTSTRAP_BUILDX_VERSION", BuildxVersion},
		{"SERVERPRO_BOOTSTRAP_BUILDX_SHA256_AMD64", BuildxLinuxAMD64SHA256},
		{"SERVERPRO_BOOTSTRAP_BUILDX_SHA256_ARM64", BuildxLinuxARM64SHA256},
		{"SERVERPRO_BOOTSTRAP_BUILDX_PROBE_BASE64", base64.StdEncoding.EncodeToString([]byte(buildxCheckCommand()))},
		{"SERVERPRO_BOOTSTRAP_MISE_SHA256_LINUX_X64", MiseLinuxX64TarGzSHA256},
		{"SERVERPRO_BOOTSTRAP_MISE_SHA256_LINUX_ARM64", MiseLinuxArm64TarGzSHA256},
	}
	pairs = append(pairs, managedMiseEnvPairs()...)
	pairs = append(pairs,
		[2]string{"SERVERPRO_BOOTSTRAP_NPM_VERSION", NPMVersion},
	)
	pairs = append(pairs, nativeAgentEnvPairs()...)
	return append(pairs,
		[2]string{"SERVERPRO_BOOTSTRAP_PI_TOOL", PiToolName},
		[2]string{"SERVERPRO_BOOTSTRAP_BASE_PACKAGES", strings.Join(baseSystemPackages, " ")},
		[2]string{"SERVERPRO_BOOTSTRAP_GIT_PACKAGES", strings.Join(gitSystemPackages, " ")},
		[2]string{"SERVERPRO_BOOTSTRAP_DOCKER_PACKAGES", strings.Join(dockerSystemPackages, " ")},
		[2]string{"SERVERPRO_BOOTSTRAP_HTOP_PACKAGES", strings.Join(htopSystemPackages, " ")},
	)
}

func InstallScriptForUserTarget(user string, target Target) (string, error) {
	if !target.Valid() {
		return "", unsupportedTargetError(string(target))
	}
	env := append([][2]string{
		{"SERVERPRO_BOOTSTRAP_USER", user},
		{"SERVERPRO_BOOTSTRAP_TARGET", string(target)},
	}, manifestEnvPairs()...)
	var b strings.Builder
	exportNames := make([]string, 0, len(env))
	for _, variable := range env {
		writeScriptEnv(&b, variable[0], variable[1])
		exportNames = append(exportNames, variable[0])
	}
	b.WriteString("export ")
	b.WriteString(strings.Join(exportNames, " "))
	b.WriteByte('\n')
	b.WriteString(installScript)
	return b.String(), nil
}

// WrapperScript renders scripts/serverpro-bootstrap-tools.sh: the manual
// entrypoint that seeds the pinned manifest as overridable defaults, then
// delegates to the canonical script. Generated from manifestEnvPairs so the
// wrapper can never drift from remote delivery; regenerate via
// cmd/genbootstrapwrapper.
func WrapperScript() string {
	pairs := manifestEnvPairs()
	var b strings.Builder
	b.WriteString("#!/bin/sh\n# Code generated by go run ./cmd/genbootstrapwrapper from the internal/bootstraptools\n# manifest. DO NOT EDIT: bump tool pins in internal/bootstraptools/bootstrap.go and\n# host/package baselines in internal/hostplatform/platform.go instead.\nset -eu\n\n")
	names := make([]string, 0, len(pairs))
	for _, kv := range pairs {
		fmt.Fprintf(&b, "%s=\"${%s:-%s}\"\n", kv[0], kv[0], kv[1])
		names = append(names, kv[0])
	}
	b.WriteString("export ")
	b.WriteString(strings.Join(names, " "))
	b.WriteString("\n\n")
	b.WriteString(`script_dir=$(unset CDPATH; cd -- "$(dirname -- "$0")" && pwd)
canonical=${script_dir}/../internal/bootstraptools/serverpro-bootstrap-tools.sh
if [ ! -f "${canonical}" ]; then
  printf 'missing canonical bootstrap script: %s\n' "${canonical}" >&2
  exit 1
fi
exec sh "${canonical}" "$@"
`)
	return b.String()
}

type Check struct {
	Name    string
	Command string
}

func Checks(user string) []Check {
	checks := []Check{
		{Name: "git", Command: userHomeCommand(user, "command -v git >/dev/null && git --version && command -v ssh >/dev/null && ssh -V 2>&1")},
		{Name: "docker engine", Command: "command -v docker >/dev/null && docker --version && systemctl is-active docker || exit 1; " + buildxCheckCommand()},
		{Name: "docker compose", Command: "docker compose version"},
		{Name: "htop", Command: "command -v htop >/dev/null && htop --version | head -n1"},
		{Name: ManagedPackageCheckName, Command: managedPackageUpdatesCommand()},
		{Name: "mise", Command: userHomeCommand(user, miseCheckCommand())},
	}
	for _, tool := range managedMiseTools {
		checks = append(checks, Check{Name: tool.checkName(), Command: userHomeCommand(user, managedMiseProbeCommand(tool))})
		if tool.key == "node" {
			checks = append(checks,
				Check{Name: "npm " + NPMVersion, Command: userHomeCommand(user, `actual_npm=$("$HOME/.local/bin/mise" exec -- npm --version); test "$actual_npm" = "`+NPMVersion+`" || { printf 'expected npm `+NPMVersion+`, got %s\n' "$actual_npm" >&2; exit 1; }; printf '%s\n' "$actual_npm"`)},
				Check{Name: PiCheckName, Command: userHomeCommand(user, piCheckCommand())},
			)
		}
	}
	return append(checks,
		Check{Name: HerdrCheckName, Command: userHomeCommand(user, herdrCheckCommand())},
		Check{Name: HerdrPiIntegrationCheck, Command: userHomeCommand(user, herdrPiIntegrationCommand())},
	)
}

// ManagedPackageRefreshCommand refreshes apt metadata before doctor trusts a
// clean package simulation. It reuses the host-wide apt_update so a doctor run
// that meets apt-daily waits for the package-lists lock instead of failing.
func ManagedPackageRefreshCommand() string {
	return hostplatform.APTUpdateShellFunction() + "apt_update"
}

func managedPackageUpdatesCommand() string {
	packages := hostplatform.BootstrapPackageBaselines()
	quoted := make([]string, 0, len(packages))
	var baselineChecks strings.Builder
	baselineChecks.WriteString(`export LC_ALL=C; installed_package_version() { package_record=$(dpkg-query -W -f='${db:Status-Status}|${Version}' "$1" 2>/dev/null) || return 1; case "$package_record" in installed'|'*) printf '%s' "${package_record#installed|}" ;; *) return 1 ;; esac; }; `)
	// Only the managed namespace substitutes for an otherwise mandatory apt floor.
	baselineChecks.WriteString("buildx_source=apt; if test -L " + shell.Quote(BuildxPluginPath) + "; then " + buildxCheckCommand() + "; fi; ")
	for _, pkg := range packages {
		name := shell.Quote(pkg.Name)
		minimum := shell.Quote(pkg.MinimumVersion)
		if pkg.Name == BuildxPackage {
			baselineChecks.WriteString(`if test "$buildx_source" = apt; then `)
		} else {
			quoted = append(quoted, name)
		}
		fmt.Fprintf(&baselineChecks, `installed=$(installed_package_version %s) || { printf 'managed package missing: %s\n' >&2; exit 1; }; dpkg --compare-versions "$installed" ge %s || { printf 'managed package below baseline: %s %%s < %s\n' "$installed" >&2; exit 1; }; `, name, pkg.Name, minimum, pkg.Name, pkg.MinimumVersion)
		if pkg.Name == BuildxPackage {
			baselineChecks.WriteString("fi; ")
		}
	}
	// A newly-safe apt candidate must displace the managed fallback on repair.
	baselineChecks.WriteString(`if test "$buildx_source" = managed; then candidate=$(apt-cache policy ` + BuildxPackage + ` | awk '$1 == "Candidate:" {print $2}'); if test -n "$candidate" && test "$candidate" != '(none)' && dpkg --compare-versions "$candidate" ge "$buildx_package_minimum"; then printf 'Buildx apt migration available\n' >&2; exit 1; fi; fi; `)
	return baselineChecks.String() + "set -- " + strings.Join(quoted, " ") + `; if test "$buildx_source" = apt; then set -- "$@" ` + shell.Quote(BuildxPackage) + `; fi; out=$(apt-get -s -o Debug::NoLocking=1 --no-install-recommends install "$@" 2>&1) || { printf '%s\n' "$out" >&2; exit 1; }; if printf '%s\n' "$out" | grep -q '^Inst '; then printf 'managed package updates available\n' >&2; exit 1; fi; printf 'current\n'`
}

func miseCheckCommand() string {
	return `test -x "$HOME/.local/bin/mise"; current=$(mise --version); current=${current#mise }; current=${current%% *}; test "$(printf '%s\n%s\n' "` + MinimumMiseVersion + `" "$current" | sort -V | head -n1)" = "` + MinimumMiseVersion + `"; MISE_EXPERIMENTAL=1 mise bootstrap --help >/dev/null; mise --version`
}

func userHomeCommand(user, command string) string {
	quotedUser := shell.Quote(user)
	return "target_user=" + quotedUser + "; target_home=$(getent passwd \"$target_user\" | cut -d: -f6); test -n \"$target_home\" && runuser -u \"$target_user\" -- env -i HOME=\"$target_home\" USER=\"$target_user\" LOGNAME=\"$target_user\" PATH=\"$target_home/.local/bin:$target_home/.local/share/mise/shims:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\" MISE_EXPERIMENTAL=1 bash -c " + shell.Quote(`set -euo pipefail; cd "$HOME"; `+command)
}

func writeScriptEnv(b *strings.Builder, name, value string) {
	fmt.Fprintf(b, "%s=%s\n", name, shell.Quote(value))
}

func unsupportedTargetError(target string) error {
	return fmt.Errorf("unsupported bootstrap target %q (want all, git, docker, mise, node, or pi)", target)
}
