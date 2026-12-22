// Package tunnel owns the Cloudflare Tunnel connector contract on managed
// hosts: the provisioning install, the doctor check, and the doctor repair all
// render from one set of shell helpers so trust pinning and the package floor
// cannot drift between them.
package tunnel

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/sagmans/serverpro/internal/hostplatform"
	"github.com/sagmans/serverpro/internal/shell"
)

const (
	// CheckName is the doctor result name; doctor evidence summaries and
	// specifications key on it, so it lives next to the check it names.
	CheckName = "cloudflared"

	// scriptTransferMargin covers the connector script's own apt work: index
	// download, package download, and install once the locks are free.
	scriptTransferMargin = 5 * time.Minute
	// ScriptTimeout is the SSH deadline for the install and repair scripts.
	// Both may spend the full shared apt wait on the package-lists lock and
	// again on the dpkg lock before their own work, so provisioning and doctor
	// wrap them in this deadline instead of the short default, which would cut
	// off a wait the script would survive.
	ScriptTimeout = 2*hostplatform.APTLockTimeout + scriptTransferMargin

	cloudflareAPTKeyURL        = "https://pkg.cloudflare.com/cloudflare-main.gpg"
	cloudflareAPTRepositoryURL = "https://pkg.cloudflare.com/cloudflared"
	cloudflareAPTComponent     = "main"
	cloudflareKeyringPath      = "/usr/share/keyrings/cloudflare-main.gpg"
	cloudflaredAPTSourcePath   = "/etc/apt/sources.list.d/cloudflared.list"
	// cloudflareLegacyAPTSuite is the suite provisioning wrote before it
	// pinned the host codename. Hosts provisioned then still carry it, so
	// repair recognises exactly that one legacy line instead of refusing them.
	cloudflareLegacyAPTSuite = "any"
	// cloudflaredAPTPreferencesPath holds the origin pin rendered by
	// cloudflaredAPTPreferences; install and repair both (re)write it.
	cloudflaredAPTPreferencesPath = "/etc/apt/preferences.d/serverpro-cloudflared"
	// cloudflaredAPTPinPriority ranks the Cloudflare origin above the default
	// 500 of every other repository yet below 1000, so the pin never asks apt
	// to downgrade an installed newer connector.
	cloudflaredAPTPinPriority = "990"
	// stagingSuffix names the sibling file staged writes (apt pin, apt source
	// migration, install receipt, and PQ systemd drop-in) use so the rename
	// that publishes each is atomic and neither apt, systemd, nor doctor ever
	// reads a half-written file.
	stagingSuffix = ".serverpro-new"
	// cloudflaredReceiptPath records the version and binary digest of the
	// connector serverpro installed from the Cloudflare repository. The signed
	// index lists only the latest release, so once Cloudflare ships a newer
	// one apt can no longer vouch for the installed version; the receipt is
	// what still tells serverpro's build apart from a connector placed by
	// dpkg -i or another repository. It lives in cloud-init's serverpro state
	// directory.
	cloudflaredReceiptPath = "/var/lib/serverpro/cloudflared.receipt"
	// dpkgStatusPath is the pseudo-repository apt-cache policy lists for the
	// installed version. The origin gate skips it: it records what is already
	// on disk, not a source apt can fetch the candidate from.
	dpkgStatusPath         = "/var/lib/dpkg/status"
	cloudflaredServiceName = "cloudflared"
	cloudflaredServiceUser = "cloudflared"
	// CloudflaredConfigDir also holds any locally managed ingress file, which
	// the OpenSSH preflight reads before it turns sshd off.
	CloudflaredConfigDir = "/etc/cloudflared"
	cloudflaredTokenPath = CloudflaredConfigDir + "/token"
	cloudflaredUnitPath  = "/etc/systemd/system/" + CloudflaredUnit
	// CloudflaredUnit is the unit provisioning installs. The OpenSSH preflight
	// reads its settings by name, so a stopped unit that a boot would start
	// still counts.
	CloudflaredUnit       = cloudflaredServiceName + ".service"
	cloudflaredBinaryPath = "/usr/bin/cloudflared"
)

// cloudflareAPTKeyFingerprint pins Cloudflare's primary APT signing key fingerprint
// in OpenPGP 4-character blocks so scanners do not mistake the public verification key for a secret.
var cloudflareAPTKeyFingerprint = strings.ReplaceAll("CC94 B39C 77AE 7342 A68B 8962 8A68 2D30 8D4E 5E73", " ", "")

// cloudflaredAPTSource is the exact source line provisioning writes. The
// repair compares against it so a hand-edited or signed-by-less source can
// never be treated as the trusted repository.
func cloudflaredAPTSource() string {
	return cloudflaredAPTSourceForSuite(hostplatform.ManagedHostCodename)
}

// cloudflaredLegacyAPTSource is the exact line older provisioning wrote. It
// names the same keyring, repository, and component as the current line, so
// migrating it to the codename suite keeps the trust anchor unchanged.
func cloudflaredLegacyAPTSource() string {
	return cloudflaredAPTSourceForSuite(cloudflareLegacyAPTSuite)
}

// cloudflaredAPTSourceForSuite keeps the current and legacy lines on one
// template, so they can differ only in the suite.
func cloudflaredAPTSourceForSuite(suite string) string {
	return "deb [signed-by=" + cloudflareKeyringPath + "] " + cloudflareAPTRepositoryURL + " " + suite + " " + cloudflareAPTComponent
}

// cloudflareAPTOrigin is the apt origin the pin names. apt takes a
// repository's origin from its URL host, so deriving it from
// cloudflareAPTRepositoryURL keeps the pin and the source line on one host.
func cloudflareAPTOrigin() string {
	repository, err := url.Parse(cloudflareAPTRepositoryURL)
	if err != nil || repository.Hostname() == "" {
		panic(fmt.Sprintf("invalid Cloudflare apt repository URL %q: %v", cloudflareAPTRepositoryURL, err))
	}
	return repository.Hostname()
}

// cloudflaredAPTPreferences makes apt prefer Cloudflare's cloudflared over
// the same package from any other configured repository. A pin only ranks
// versions; it excludes no source. Another repository's version still becomes
// the candidate when Cloudflare offers none or when the installed version is
// newer than Cloudflare's (a pin below 1000 never downgrades), so the
// install and repair choose their target from the versions only Cloudflare
// offers rather than from apt's candidate.
func cloudflaredAPTPreferences() string {
	return "Package: " + hostplatform.CloudflaredPackageBaseline().Name + "\nPin: origin \"" + cloudflareAPTOrigin() + "\"\nPin-Priority: " + cloudflaredAPTPinPriority + "\n"
}

// CheckCommand prints exactly one reason when the connector is unhealthy.
// Doctor evidence carries this output because the batch error alone only
// reports an exit status, which cannot tell a missing package from an
// outdated one, a connector serverpro did not install, a stopped service, or
// a service missing strict post-quantum enforcement.
// The provenance step compares the installed version and binary digest with
// the install receipt, so a dpkg -i or other-repository connector fails even
// above the package floor. The PQ step also checks /proc/<MainPID>/environ
// (as root, without printing environ values) so EnvironmentFile overrides and
// un-restarted processes fail closed.
func CheckCommand() string {
	return checkCommand(cloudflaredBinaryPath, cloudflaredReceiptPath, cloudflaredProcRoot)
}

// checkCommand takes the on-disk paths so tests can execute the managed check
// against a scratch binary, receipt, proc root, and fake systemctl.
func checkCommand(binaryPath, receiptPath, procRoot string) string {
	return checkVariables(binaryPath, receiptPath) + checkActiveServiceHelper(procRoot) + checkProvenance + "check_active_cloudflared || exit 1\n" + checkSummary
}

// UnmanagedCheckCommand audits a connector on a host whose configured ingress
// is "none". That setting only says serverpro set up no tunnel; another tool
// can still install or run cloudflared, and such a connector carries the same
// trust-store and PQ risk as a managed one. The host decides its own state at
// read time: no package and no binary passes, an enabled or active service
// gets the full managed check, and a dormant package gets the floor and
// receipt check without a running service.
func UnmanagedCheckCommand() string {
	return unmanagedCheckCommand(cloudflaredBinaryPath, cloudflaredReceiptPath, cloudflaredProcRoot)
}

// unmanagedCheckCommand takes the on-disk paths so tests can execute the
// rendered check against a scratch binary, receipt, and proc root.
func unmanagedCheckCommand(binaryPath, receiptPath, procRoot string) string {
	return checkVariables(binaryPath, receiptPath) + hostStateHelper + checkActiveServiceHelper(procRoot) + unmanagedCheckDispatch + checkProvenance + unmanagedCheckService + checkSummary
}

// checkVariables pins every value the read checks share. The paths are
// parameters only so tests can point them at scratch files.
func checkVariables(binaryPath, receiptPath string) string {
	cloudflared := hostplatform.CloudflaredPackageBaseline()
	return fmt.Sprintf(`export LC_ALL=C
package_name=%s
minimum_version=%s
service_name=%s
receipt_path=%s
binary_path=%s
repository_url=%s
`,
		shell.Quote(cloudflared.Name),
		shell.Quote(cloudflared.MinimumVersion),
		shell.Quote(cloudflaredServiceName),
		shell.Quote(receiptPath),
		shell.Quote(binaryPath),
		shell.Quote(cloudflareAPTRepositoryURL),
	)
}

// checkProvenance is the floor and receipt gate both read checks share, so a
// managed and an unmanaged connector are held to one provenance standard.
const checkProvenance = `package_record=$(dpkg-query -W -f='${db:Status-Status}|${Version}' "${package_name}" 2>/dev/null) || package_record=
package_status=${package_record%%|*}
case "${package_record}" in
  installed'|'*) installed_version=${package_record#installed|} ;;
  ''|not-installed'|'*) printf '%s package is not installed\n' "${package_name}"; exit 1 ;;
  *) printf '%s package status is %s, want installed\n' "${package_name}" "${package_status}"; exit 1 ;;
esac
if ! dpkg --compare-versions "${installed_version}" ge "${minimum_version}"; then
  printf '%s %s is below minimum %s\n' "${package_name}" "${installed_version}" "${minimum_version}"
  exit 1
fi
receipt_version=
receipt_digest=
if [ -r "${receipt_path}" ]; then
  read -r receipt_version receipt_digest < "${receipt_path}"
fi
if [ -z "${receipt_version}" ]; then
  printf '%s install receipt is missing: %s\n' "${package_name}" "${receipt_path}"
  exit 1
fi
binary_digest=$(sha256sum "${binary_path}" 2>/dev/null | awk '{ print $1 }')
if [ -z "${binary_digest}" ] || [ "${receipt_version}" != "${installed_version}" ] || [ "${receipt_digest}" != "${binary_digest}" ]; then
  printf '%s %s is not the build serverpro installed from %s\n' "${package_name}" "${installed_version}" "${repository_url}"
  exit 1
fi
`

// checkActiveServiceHelper defines the single active-service gate shared by
// CheckCommand and active UnmanagedCheckCommand: the systemd service must be
// active and satisfy strict post-quantum verification.
func checkActiveServiceHelper(procRoot string) string {
	return checkPostQuantumHelper() + `
check_active_cloudflared() {
  if ! service_state=$(systemctl is-active "${service_name}" 2>&1); then
    printf '%s service is not active: %s\n' "${service_name}" "${service_state:-unknown}"
    return 1
  fi
  check_cloudflared_post_quantum ` + shell.Quote(procRoot) + `
}
`
}

// checkSummary is the one line a passing check prints; doctor shows it as
// evidence, so a repair visibly lands on the version and service state.
const checkSummary = `printf '%s %s %s\n' "${package_name}" "${installed_version}" "${service_state}"`

// unmanagedCheckDispatch classifies the host before any gate runs. An absent
// connector passes here; every other outcome falls through to the shared
// provenance gate, and an unclassifiable host fails with its reason.
const unmanagedCheckDispatch = `if ! host_state=$(cloudflared_host_state "${package_name}" "${service_name}" "${binary_path}"); then
  printf '%s\n' "${host_state}"
  exit 1
fi
case "${host_state}" in
  ` + hostStateAbsent + `) printf '%s not installed\n' "${package_name}"; exit 0 ;;
  ` + hostStateActive + `|` + hostStateDormant + `) ;;
  *) printf '%s host state is %s\n' "${package_name}" "${host_state}"; exit 1 ;;
esac
`

// unmanagedCheckService requires a running service with strict PQ loaded only
// when someone enabled or started the connector. A dormant package must stay
// stopped, so its summary names the state instead of a systemd result.
const unmanagedCheckService = `service_state=` + hostStateDormant + `
if [ "${host_state}" = ` + hostStateActive + ` ]; then
  check_active_cloudflared || exit 1
fi
`

const (
	// hostStateAbsent, hostStateActive, and hostStateDormant are the only
	// states cloudflared_host_state prints; the read check and the repair
	// dispatch on them, so they must agree on the spelling.
	hostStateAbsent  = "absent"
	hostStateActive  = "active"
	hostStateDormant = "dormant"
)

// hostStateHelper is shared by the unmanaged read check and repair, so both
// decide from the live host and the repair never trusts a stale read. It
// fails closed: any dpkg, PATH, systemd, or process state outside the known
// absent/active/dormant shapes prints one reason and returns 1.
const hostStateHelper = `
# cloudflared_host_state prints absent, active, or dormant for the connector.
# Arguments: package name, systemd service name, packaged binary path.
# Absent means dpkg holds no installed package and no binary of that name is
# on PATH. Active means the service is enabled or running. Dormant means the
# package is present but the service is neither, and no connector process
# runs outside it, so a binary swap without a restart leaves nothing stale.
cloudflared_host_state() {
  host_package=$1
  host_service=$2
  host_binary=$3
  host_command=${host_binary##*/}
  host_present=
  if host_package_status=$(dpkg-query -W -f='${db:Status-Status}' "${host_package}" 2>/dev/null); then
    :
  else
    # dpkg-query exits 1 only when dpkg has no record of the package; any
    # other status is a query failure that must not read as absent.
    host_query_status=$?
    if [ "${host_query_status}" -ne 1 ]; then
      printf 'dpkg-query %s failed with status %s\n' "${host_package}" "${host_query_status}"
      return 1
    fi
    host_package_status=
  fi
  case "${host_package_status}" in
    installed) host_present=1 ;;
    # dpkg removed the files in both states, so only a binary on PATH can
    # still make the connector present.
    ''|not-installed|config-files) ;;
    *)
      printf '%s package status is %s, want installed or not-installed\n' "${host_package}" "${host_package_status}"
      return 1
      ;;
  esac
  # A binary elsewhere on PATH is not what the package floor, receipt, or
  # repair cover, so it is reported instead of counted as the package.
  if host_path=$(command -v "${host_command}" 2>/dev/null) && [ -n "${host_path}" ]; then
    host_path_resolved=$(readlink -f "${host_path}" 2>/dev/null) || host_path_resolved=${host_path}
    host_binary_resolved=$(readlink -f "${host_binary}" 2>/dev/null) || host_binary_resolved=${host_binary}
    if [ "${host_path_resolved}" != "${host_binary_resolved}" ]; then
      printf '%s on PATH is %s, not the packaged %s\n' "${host_command}" "${host_path}" "${host_binary}"
      return 1
    fi
    host_present=1
  fi
  if [ -z "${host_present}" ]; then
    printf '` + hostStateAbsent + `'
    return 0
  fi
  # systemctl show succeeds for a unit that does not exist (LoadState
  # not-found), so a failure here is a systemd problem, not an answer.
  if ! host_load=$(systemctl show --property=LoadState --value "${host_service}" 2>/dev/null) ||
    ! host_unit_file=$(systemctl show --property=UnitFileState --value "${host_service}" 2>/dev/null) ||
    ! host_active=$(systemctl show --property=ActiveState --value "${host_service}" 2>/dev/null); then
    printf 'systemctl show %s failed\n' "${host_service}"
    return 1
  fi
  case "${host_active}" in
    active|activating|reloading|refreshing|deactivating) host_running=1 ;;
    inactive|failed) host_running= ;;
    *)
      printf '%s service active state is %s, want a known systemd state\n' "${host_service}" "${host_active:-empty}"
      return 1
      ;;
  esac
  case "${host_load}:${host_unit_file}" in
    *:enabled|*:enabled-runtime) host_enabled=1 ;;
    *:disabled|*:masked|*:masked-runtime|not-found:) host_enabled= ;;
    *)
      printf '%s unit state is %s/%s, want enabled, disabled, masked, or not-found\n' "${host_service}" "${host_load:-empty}" "${host_unit_file:-empty}"
      return 1
      ;;
  esac
  if [ -n "${host_running}" ] || [ -n "${host_enabled}" ]; then
    printf '` + hostStateActive + `'
    return 0
  fi
  # pgrep exits 1 only when nothing matches; any other failure must not read
  # as "no connector running".
  if pgrep -x "${host_command}" >/dev/null 2>&1; then
    printf '%s is running outside %s.service\n' "${host_command}" "${host_service}"
    return 1
  else
    host_pgrep_status=$?
    if [ "${host_pgrep_status}" -ne 1 ]; then
      printf 'pgrep %s failed with status %s\n' "${host_command}" "${host_pgrep_status}"
      return 1
    fi
  fi
  printf '` + hostStateDormant + `'
}
`

// scriptHeader pins every value the shared helpers read, so install and
// repair agree on host, package floor, key fingerprint, and repository.
func scriptHeader() string {
	cloudflared := hostplatform.CloudflaredPackageBaseline()
	return fmt.Sprintf(`set -eu
umask 077
export LC_ALL=C

EXPECTED_HOST_OS=%s
EXPECTED_HOST_VERSION=%s
EXPECTED_HOST_CODENAME=%s
EXPECTED_HOST_ARCHITECTURES=%s
CLOUDFLARED_PACKAGE=%s
CLOUDFLARED_MINIMUM_VERSION=%s
CLOUDFLARED_SERVICE=%s
CLOUDFLARE_KEY_FINGERPRINT=%s
CLOUDFLARE_KEY_URL=%s
CLOUDFLARE_KEYRING=%s
CLOUDFLARED_APT_SOURCE_PATH=%s
CLOUDFLARED_APT_SOURCE=%s
CLOUDFLARED_LEGACY_APT_SOURCE=%s
CLOUDFLARED_APT_REPOSITORY_URL=%s
CLOUDFLARED_APT_PREFERENCES_PATH=%s
STAGING_SUFFIX=%s
DPKG_STATUS_PATH=%s
CLOUDFLARED_APT_PREFERENCES=%s
APT_LOCK_TIMEOUT=%d
CLOUDFLARED_UNIT=%s
CLOUDFLARED_PQ_DROPIN_PATH=%s
CLOUDFLARED_PQ_DROPIN=%s
CLOUDFLARED_PROC_ROOT=%s
CLOUDFLARED_PQ_STARTUP_WAIT=%d
CLOUDFLARED_TOKEN=%s
CLOUDFLARED_BINARY=%s
CLOUDFLARED_RECEIPT=%s
`,
		hostplatform.ManagedHostOS,
		hostplatform.ManagedHostVersion,
		hostplatform.ManagedHostCodename,
		shell.Quote(strings.Join(hostplatform.ManagedHostKernelArchitectures(), " ")),
		cloudflared.Name,
		cloudflared.MinimumVersion,
		cloudflaredServiceName,
		cloudflareAPTKeyFingerprint,
		cloudflareAPTKeyURL,
		cloudflareKeyringPath,
		cloudflaredAPTSourcePath,
		shell.Quote(cloudflaredAPTSource()),
		shell.Quote(cloudflaredLegacyAPTSource()),
		cloudflareAPTRepositoryURL,
		cloudflaredAPTPreferencesPath,
		stagingSuffix,
		dpkgStatusPath,
		shell.Quote(cloudflaredAPTPreferences()),
		hostplatform.APTLockTimeoutSeconds,
		cloudflaredUnitPath,
		cloudflaredPQDropinPath,
		shell.Quote(cloudflaredPQDropinContent),
		cloudflaredProcRoot,
		cloudflaredPQStartupWaitSeconds,
		cloudflaredTokenPath,
		cloudflaredBinaryPath,
		cloudflaredReceiptPath,
	)
}
