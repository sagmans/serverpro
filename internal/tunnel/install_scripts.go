package tunnel

import (
	"fmt"
	"path"

	"github.com/sagmans/serverpro/internal/hostplatform"
	"github.com/sagmans/serverpro/internal/shell"
)

// scriptHelpers holds the trust and version gates shared by install and
// repair. It contains no format verbs on purpose so shell printf strings stay
// readable without fmt escaping.
const scriptHelpers = `
cloudflare_key_tmp=
cloudflare_key_publish_tmp=
staged_file_tmp=
cleanup() {
  if [ -n "${cloudflare_key_tmp}" ]; then
    rm -f "${cloudflare_key_tmp}"
  fi
  if [ -n "${cloudflare_key_publish_tmp}" ]; then
    rm -f "${cloudflare_key_publish_tmp}"
  fi
  if [ -n "${staged_file_tmp}" ]; then
    rm -f "${staged_file_tmp}"
  fi
}

# write_staged_file publishes a world-readable managed file via a sibling temp
# file and atomic rename, keeping staged_file_tmp tracked for cleanup on error.
write_staged_file() {
  staged_dest=$1
  staged_fmt=$2
  shift 2
  staged_file_tmp=${staged_dest}${STAGING_SUFFIX}
  install -d -m 0755 "$(dirname "${staged_dest}")"
  # shellcheck disable=SC2059
  printf "${staged_fmt}" "$@" > "${staged_file_tmp}"
  chmod 0644 "${staged_file_tmp}"
  mv -f "${staged_file_tmp}" "${staged_dest}"
  staged_file_tmp=
}

require_supported_host() {
  . /etc/os-release
  if [ "${ID:-}" != "${EXPECTED_HOST_OS}" ] || [ "${VERSION_ID:-}" != "${EXPECTED_HOST_VERSION}" ] || [ "${VERSION_CODENAME:-}" != "${EXPECTED_HOST_CODENAME}" ]; then
    printf 'unsupported managed host: %s %s (%s)\n' "${ID:-unknown}" "${VERSION_ID:-unknown}" "${VERSION_CODENAME:-unknown}" >&2
    return 1
  fi
  case " ${EXPECTED_HOST_ARCHITECTURES} " in
    *" $(uname -m) "*) ;;
    *)
      printf 'unsupported managed-host architecture: %s\n' "$(uname -m)" >&2
      return 1
      ;;
  esac
}

installed_cloudflared_version() {
  package_record=$(dpkg-query -W -f='${db:Status-Status}|${Version}' "${CLOUDFLARED_PACKAGE}" 2>/dev/null) || return 1
  case "${package_record}" in
    installed'|'*) printf '%s' "${package_record#installed|}" ;;
    *) return 1 ;;
  esac
}

verify_cloudflared_minimum() {
  installed_version=$(installed_cloudflared_version) || {
    printf 'required package is not installed: %s\n' "${CLOUDFLARED_PACKAGE}" >&2
    return 1
  }
  if ! dpkg --compare-versions "${installed_version}" ge "${CLOUDFLARED_MINIMUM_VERSION}"; then
    printf 'package %s is below minimum %s: %s\n' "${CLOUDFLARED_PACKAGE}" "${CLOUDFLARED_MINIMUM_VERSION}" "${installed_version}" >&2
    return 1
  fi
}

# apt_get waits for a concurrent apt or unattended-upgrades run instead of
# failing on the dpkg lock, and never prompts. Package-list refreshes go
# through apt_update because that lock is not covered here.
apt_get() {
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT}" "$@"
}

# write_cloudflared_apt_pin makes apt prefer the Cloudflare origin. The pin
# ranks repositories but excludes none, so it cannot widen trust and the
# repair may (re)write it; verify_cloudflared_candidate is what refuses a
# version another repository offers.
write_cloudflared_apt_pin() {
  write_staged_file "${CLOUDFLARED_APT_PREFERENCES_PATH}" '%s' "${CLOUDFLARED_APT_PREFERENCES}"
}

# write_cloudflared_pq_dropin publishes the strict PQ systemd drop-in without
# modifying cloudflared.service, preserving host-customized base units.
write_cloudflared_pq_dropin() {
  write_staged_file "${CLOUDFLARED_PQ_DROPIN_PATH}" '%s' "${CLOUDFLARED_PQ_DROPIN}"
}

# cloudflared_versions_from_trusted_origin prints each version that only the
# Cloudflare repository offers, so apt cannot fetch it from anywhere else. It
# is the enforcing origin control: the origin pin only ranks repositories.
#
# In the version table a version line is "[***] <version> <priority>" and each
# source under it is "<priority> <url> <suite> <arch> Packages" or
# "<priority> <dpkg status path>". The status line also has two fields, so it
# is matched before the version line or it would end the version being read.
# The status line is skipped because it records what is on disk, not a
# source. A version listed twice (a dpkg -i package whose control fields
# differ from Cloudflare's) is judged across both entries. Any other line
# under a version counts as an untrusted source, so an unexpected format
# fails closed. The policy is read before parsing because a pipeline would
# report awk's status and hide an apt-cache failure as "no trusted version".
cloudflared_versions_from_trusted_origin() {
  policy=$(apt-cache policy "${CLOUDFLARED_PACKAGE}") || return 1
  printf '%s\n' "${policy}" | awk -v repo="${CLOUDFLARED_APT_REPOSITORY_URL}" -v status="${DPKG_STATUS_PATH}" '
    /Version table:/ { table = 1; next }
    !table { next }
    {
      line = $0
      sub(/^[[:space:]]*[*][*][*][[:space:]]+/, "", line)
      n = split(line, field, " ")
      if (n == 0) { next }
      if (n == 2 && field[1] ~ /^-?[0-9]+$/ && field[2] == status) { next }
      if (n == 2 && field[2] ~ /^-?[0-9]+$/) { current = field[1]; next }
      if (current == "") { next }
      total[current]++
      if (field[1] ~ /^-?[0-9]+$/ && field[2] == repo && field[n] == "Packages") { trusted[current]++ }
    }
    END { for (version in total) if (total[version] == trusted[version]) print version }
  '
}

# newest_cloudflared_version_from_trusted_origin picks the install target
# instead of apt's Candidate: below priority 1000 apt keeps an installed newer
# connector from another source as Candidate, which would leave the repair
# nothing trusted to restore.
newest_cloudflared_version_from_trusted_origin() {
  newest=
  trusted_versions=$(cloudflared_versions_from_trusted_origin) || return 1
  for version in ${trusted_versions}; do
    if [ -z "${newest}" ] || ! dpkg --compare-versions "${newest}" ge "${version}"; then
      newest=${version}
    fi
  done
  printf '%s' "${newest}"
}

# cloudflared_binary_digest names the connector by content, because a
# same-version package from another source differs only in its bytes.
cloudflared_binary_digest() {
  digest=$(sha256sum "${CLOUDFLARED_BINARY}") || return 1
  printf '%s' "${digest%% *}"
}

# cloudflared_receipt_matches succeeds only when the installed connector is
# the exact build install_cloudflared_candidate recorded. Without it a
# connector at or above the floor would pass however it got onto the host.
cloudflared_receipt_matches() {
  installed_version=$(installed_cloudflared_version) || return 1
  [ -r "${CLOUDFLARED_RECEIPT}" ] || return 1
  read -r receipt_version receipt_digest < "${CLOUDFLARED_RECEIPT}" || return 1
  actual_digest=$(cloudflared_binary_digest 2>/dev/null) || return 1
  [ -n "${actual_digest}" ] && [ "${receipt_version}" = "${installed_version}" ] && [ "${receipt_digest}" = "${actual_digest}" ]
}

# record_cloudflared_receipt runs only after apt installed the verified
# Cloudflare version, so the receipt never vouches for another build.
record_cloudflared_receipt() {
  receipt_digest=$(cloudflared_binary_digest)
  write_staged_file "${CLOUDFLARED_RECEIPT}" '%s %s\n' "${candidate_version}" "${receipt_digest}"
}

# verify_cloudflared_candidate keeps a connector only when it is above the
# floor and matches the receipt. Anything else, including a newer connector
# from another source, is replaced by the newest version only Cloudflare
# offers.
verify_cloudflared_candidate() {
  candidate_version=
  if installed_version=$(installed_cloudflared_version) && dpkg --compare-versions "${installed_version}" ge "${CLOUDFLARED_MINIMUM_VERSION}" && cloudflared_receipt_matches; then
    return 0
  fi
  if ! candidate_version=$(newest_cloudflared_version_from_trusted_origin); then
    printf 'apt-cache policy %s failed\n' "${CLOUDFLARED_PACKAGE}" >&2
    return 1
  fi
  if [ -z "${candidate_version}" ]; then
    printf 'no cloudflared version is offered only by %s\n' "${CLOUDFLARED_APT_REPOSITORY_URL}" >&2
    return 1
  fi
  if ! dpkg --compare-versions "${candidate_version}" ge "${CLOUDFLARED_MINIMUM_VERSION}"; then
    printf 'cloudflared candidate is below minimum %s: %s\n' "${CLOUDFLARED_MINIMUM_VERSION}" "${candidate_version}" >&2
    return 1
  fi
}

# install_cloudflared_candidate installs the exact verified version and then
# records it. --reinstall replaces a same-version build from another source,
# and --allow-downgrades is added only to replace a newer untrusted connector,
# because the exact version is already verified as Cloudflare-only.
install_cloudflared_candidate() {
  if [ -z "${candidate_version:-}" ]; then
    return 0
  fi
  set -- --reinstall
  if installed_version=$(installed_cloudflared_version) && ! dpkg --compare-versions "${candidate_version}" ge "${installed_version}"; then
    set -- "$@" --allow-downgrades
  fi
  apt_get install -y "$@" "${CLOUDFLARED_PACKAGE}=${candidate_version}"
  installed_version=$(installed_cloudflared_version) || installed_version=none
  if [ "${installed_version}" != "${candidate_version}" ]; then
    printf 'cloudflared %s is installed after installing %s\n' "${installed_version}" "${candidate_version}" >&2
    return 1
  fi
  record_cloudflared_receipt
}

# Trust exactly one approved primary key; subkeys cannot satisfy identity and
# an appended primary key cannot hide behind the first fingerprint.
cloudflare_key_fingerprint() {
  gpg --show-keys --with-colons "$1" 2>/dev/null | awk -F: '
    $1 == "pub" { primary = 1; next }
    $1 == "sub" { primary = 0; next }
    $1 == "fpr" && primary { print $10; primary = 0 }
  ' | tr -d ' '
}

install_cloudflare_apt_key() {
  destination=$1
  expected=${CLOUDFLARE_KEY_FINGERPRINT}
  cloudflare_key_tmp=$(mktemp)
  curl -fsSL "${CLOUDFLARE_KEY_URL}" -o "${cloudflare_key_tmp}"
  actual=$(cloudflare_key_fingerprint "${cloudflare_key_tmp}")
  if [ "${actual}" != "${expected}" ]; then
    printf 'Cloudflare GPG key fingerprint mismatch: expected %s, got %s\n' "${expected}" "${actual:-none}" >&2
    rm -f "${cloudflare_key_tmp}"
    cloudflare_key_tmp=
    return 1
  fi
  cloudflare_key_publish_tmp=$(mktemp "${destination}.serverpro.XXXXXX")
  install -m 0644 "${cloudflare_key_tmp}" "${cloudflare_key_publish_tmp}"
  mv -f "${cloudflare_key_publish_tmp}" "${destination}"
  cloudflare_key_publish_tmp=
  rm -f "${cloudflare_key_tmp}"
  cloudflare_key_tmp=
}

# Repair trusts only what provisioning already pinned: it re-verifies the
# installed keyring instead of fetching a new key, so a repair can never widen
# trust on a host whose keyring was removed or replaced.
verify_trusted_cloudflare_apt_key() {
  if [ ! -s "${CLOUDFLARE_KEYRING}" ]; then
    printf 'trusted Cloudflare apt key is missing: %s; reprovision the server\n' "${CLOUDFLARE_KEYRING}" >&2
    return 1
  fi
  actual=$(cloudflare_key_fingerprint "${CLOUDFLARE_KEYRING}")
  if [ "${actual}" != "${CLOUDFLARE_KEY_FINGERPRINT}" ]; then
    printf 'Cloudflare GPG key fingerprint mismatch: expected %s, got %s\n' "${CLOUDFLARE_KEY_FINGERPRINT}" "${actual:-none}" >&2
    return 1
  fi
}

verify_cloudflared_apt_source() {
  actual_source=$(cat "${CLOUDFLARED_APT_SOURCE_PATH}" 2>/dev/null) || actual_source=
  # Only the exact legacy line is migrated: it trusts the same keyring and
  # repository, so the rewrite cannot widen trust. Any other content still
  # stops the repair.
  if [ "${actual_source}" = "${CLOUDFLARED_LEGACY_APT_SOURCE}" ]; then
    write_staged_file "${CLOUDFLARED_APT_SOURCE_PATH}" '%s\n' "${CLOUDFLARED_APT_SOURCE}"
    actual_source=$(cat "${CLOUDFLARED_APT_SOURCE_PATH}")
  fi
  if [ "${actual_source}" != "${CLOUDFLARED_APT_SOURCE}" ]; then
    printf 'cloudflared apt source is missing or changed: %s; reprovision the server\n' "${CLOUDFLARED_APT_SOURCE_PATH}" >&2
    return 1
  fi
}

# Repair restarts the connector but never rewrites its token or unit; those
# come only from provisioning, so their absence must stop the repair.
require_cloudflared_service_setup() {
  if [ ! -f "${CLOUDFLARED_UNIT}" ] || [ ! -s "${CLOUDFLARED_TOKEN}" ]; then
    printf 'cloudflared tunnel service is not set up (%s, %s); reprovision the server\n' "${CLOUDFLARED_UNIT}" "${CLOUDFLARED_TOKEN}" >&2
    return 1
  fi
}

# Both provisioning and active repairs publish the strict PQ drop-in, reload
# systemd, restart the connector, and verify live enforcement through one
# sequence so ordering never drifts across flows.
activate_cloudflared_service() {
  write_cloudflared_pq_dropin
  systemctl daemon-reload
  # Restart even when enabled so the running connector loads the new binary and drop-in.
  systemctl enable "${CLOUDFLARED_SERVICE}"
  systemctl restart "${CLOUDFLARED_SERVICE}"
  systemctl is-active "${CLOUDFLARED_SERVICE}"
  check_cloudflared_post_quantum "${CLOUDFLARED_PROC_ROOT}" "${CLOUDFLARED_PQ_STARTUP_WAIT}"
}
`

// scriptPreamble joins the pinned values, the connector helpers, and the
// host-wide apt_update so install and repair refresh package lists with the
// same lists-lock wait as every other managed-host script.
func scriptPreamble() string {
	return scriptHeader() + scriptHelpers + checkPostQuantumHelper() + "\n" + hostplatform.APTUpdateShellFunction()
}

// scriptFooter keeps sourcing side-effect free.
const scriptFooter = `
# The guard lets tests execute trust helpers without running privileged setup.
if [ -z "${SERVERPRO_TUNNEL_SOURCE_ONLY:-}" ]; then
  main
fi
`

// InstallScript is the provisioning-time setup: it pins the Cloudflare apt
// key, installs the connector at or above the floor, and writes the token and
// unit that the doctor repair later relies on but never rewrites.
func InstallScript(token string) string {
	return scriptPreamble() + fmt.Sprintf(`
main() {
  require_supported_host
  trap cleanup EXIT
  trap 'exit 1' HUP INT TERM PIPE
  install -d -m 0755 %[1]s %[2]s
  install -d -m 0700 %[3]s
  install_cloudflare_apt_key %[4]s
  printf '%%s\n' "${CLOUDFLARED_APT_SOURCE}" > %[5]s
  chmod 0644 %[5]s
  write_cloudflared_apt_pin
  apt_update
  verify_cloudflared_candidate
  install_cloudflared_candidate
  verify_cloudflared_minimum
  id -u %[6]s >/dev/null 2>&1 || useradd --system --home %[3]s --shell /usr/sbin/nologin %[6]s
  printf '%%s' %[7]s > %[8]s
  chown -R %[6]s:%[6]s %[3]s
  chmod 0700 %[3]s
  chmod 0600 %[8]s
  cat > %[9]s <<'UNIT'
[Unit]
Description=Cloudflare Tunnel connector
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
User=%[6]s
Group=%[6]s
ExecStart=%[10]s --no-autoupdate tunnel run --token-file %[8]s
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
UNIT
  activate_cloudflared_service
}
`,
		path.Dir(cloudflareKeyringPath),
		path.Dir(cloudflaredAPTSourcePath),
		CloudflaredConfigDir,
		cloudflareKeyringPath,
		cloudflaredAPTSourcePath,
		cloudflaredServiceUser,
		shell.Quote(token),
		cloudflaredTokenPath,
		cloudflaredUnitPath,
		cloudflaredBinaryPath,
	) + scriptFooter
}

// trustedReinstallSteps reinstalls the connector from the trusted Cloudflare
// repository when it is below the floor or does not match its receipt. It
// reuses only the keyring and source provisioning pinned, so it can never
// widen trust, and it touches neither the token nor the service. Both repairs
// share it so a dormant connector is held to the managed trust gates.
const trustedReinstallSteps = `  if ! verify_cloudflared_minimum || ! cloudflared_receipt_matches; then
    verify_trusted_cloudflare_apt_key
    verify_cloudflared_apt_source
    write_cloudflared_apt_pin
    apt_update
    verify_cloudflared_candidate
    install_cloudflared_candidate
    verify_cloudflared_minimum
  fi
`

// serviceRepairSteps is the repair for a connector that is meant to run: it
// needs the provisioned unit and token, reinstalls when needed, ensures the
// strict PQ systemd drop-in is in place without rewriting cloudflared.service,
// reloads systemd, and restarts so the running process loads both.
const serviceRepairSteps = `  require_cloudflared_service_setup
` + trustedReinstallSteps + `  activate_cloudflared_service
`

// UpgradeScript is the doctor repair for an outdated, untrusted, or stopped
// connector. A connector that does not match the install receipt is
// reinstalled from Cloudflare, so a dpkg -i or other-repository build is
// replaced even when it is newer.
// Provisioning pins cloudflared with --no-autoupdate and stock unattended
// upgrades skip pkg.cloudflare.com, so a raised package floor otherwise never
// reaches existing hosts. It reuses provisioning's trusted repository and
// never touches the tunnel token, so it cannot rotate or leak credentials.
func UpgradeScript() string {
	return scriptPreamble() + `
main() {
  require_supported_host
  trap cleanup EXIT
  trap 'exit 1' HUP INT TERM PIPE
` + serviceRepairSteps + `}
` + scriptFooter
}

// UnmanagedRepairScript is the doctor repair paired with
// UnmanagedCheckCommand. It reclassifies the host itself instead of trusting
// the earlier read: an active connector gets the managed repair, so it still
// needs the provisioned unit and token; a dormant one is only reinstalled
// from the trusted repository and verified to still be dormant, because
// starting a connector nobody runs would open ingress serverpro was told not
// to have. An absent connector is left alone.
func UnmanagedRepairScript() string {
	return scriptPreamble() + hostStateHelper + `
repair_active_cloudflared() {
` + serviceRepairSteps + `}

repair_dormant_cloudflared() {
` + trustedReinstallSteps + `  # The package scripts must not have enabled or started the connector.
  if ! host_state=$(cloudflared_host_state "${CLOUDFLARED_PACKAGE}" "${CLOUDFLARED_SERVICE}" "${CLOUDFLARED_BINARY}") || [ "${host_state}" != ` + hostStateDormant + ` ]; then
    printf '%s is no longer dormant after the reinstall: %s\n' "${CLOUDFLARED_PACKAGE}" "${host_state}" >&2
    return 1
  fi
  printf '%s %s %s\n' "${CLOUDFLARED_PACKAGE}" "$(installed_cloudflared_version)" "${host_state}"
}

main() {
  require_supported_host
  trap cleanup EXIT
  trap 'exit 1' HUP INT TERM PIPE
  if ! host_state=$(cloudflared_host_state "${CLOUDFLARED_PACKAGE}" "${CLOUDFLARED_SERVICE}" "${CLOUDFLARED_BINARY}"); then
    printf '%s\n' "${host_state}" >&2
    return 1
  fi
  case "${host_state}" in
    ` + hostStateAbsent + `) printf '%s not installed\n' "${CLOUDFLARED_PACKAGE}" ;;
    ` + hostStateActive + `) repair_active_cloudflared ;;
    ` + hostStateDormant + `) repair_dormant_cloudflared ;;
    *)
      printf '%s host state is %s\n' "${CLOUDFLARED_PACKAGE}" "${host_state}" >&2
      return 1
      ;;
  esac
}
` + scriptFooter
}
