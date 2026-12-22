package lifecycle

import (
	"path"
	"strconv"
	"strings"

	"github.com/sagmans/serverpro/internal/hostplatform"
	"github.com/sagmans/serverpro/internal/shell"
	"github.com/sagmans/serverpro/internal/tunnel"
)

// openSSHDisablePreamble renders shell bindings and helper functions for disabling OpenSSH.
func openSSHDisablePreamble() string {
	return `set -eu
export LC_ALL=C
umask 077
units="` + hostplatform.OpenSSHSocketUnit + ` ` + hostplatform.OpenSSHServiceUnit + `"
state_file=` + shell.Quote(OpenSSHStatePath) + `
state_dir=` + shell.Quote(path.Dir(OpenSSHStatePath)) + `
condition=` + shell.Quote(OpenSSHConditionPath) + `
cloudflared_defaults=` + shell.Quote(cloudflaredDefaultsPath) + `
# The lists hold one entry per line, so the loops split them on newlines
# alone and a home path with a space stays one entry.
system_config_dirs=` + shell.Quote(tunnel.CloudflaredConfigDir+"\n"+cloudflaredLocalConfigDir) + `
home_config_dirs=` + shell.Quote(strings.Join(cloudflaredHomeConfigDirs, "\n")) + `
config_files=` + shell.Quote(strings.Join(cloudflaredConfigFiles, "\n")) + `
newline='
'
host_scan=` + shell.Quote(hostScanProgram()) + `
stop() {
  printf '` + openSSHStoppedPrefix + `%s\n' "$1" >&2
  exit 1
}
warn() {
  printf '` + OpenSSHWarningPrefix + `%s\n' "$1"
}
`
}

// openSSHDisableSessionChecks verifies Tailscale SSH is active and no recent OpenSSH sessions exist.
func openSSHDisableSessionChecks(port string) string {
	return `
systemctl is-active --quiet ` + tailscaledUnit + ` || stop "tailscaled is not active"
prefs=$(tailscale debug prefs 2>/dev/null) || stop "tailscale debug prefs failed"
printf '%s\n' "$prefs" | grep -Eq '"RunSSH":[[:space:]]*true' || stop "Tailscale SSH is off (RunSSH is not true)"
sessions=$(ss -Htn state established '( sport = :` + port + ` )') || stop "ss could not list established sessions"
[ -z "$sessions" ] || stop "an OpenSSH session is established on port ` + port + `; end it and rerun"
journal=$(journalctl -q -o cat --no-pager --since '` + strconv.Itoa(openSSHLoginWindowDays) + ` days ago' _COMM=sshd _COMM=sshd-session) || stop "journalctl could not read sshd logs"
authlog=$(find /var/log -maxdepth 1 -type f -name 'auth.log*' -mtime -` + strconv.Itoa(openSSHLoginWindowDays) + ` -exec zcat -f {} +) || stop "auth.log could not be read"
cutoff=$(date -u -d '` + strconv.Itoa(openSSHLoginWindowDays) + ` days ago' +%Y-%m-%dT%H:%M:%S)
# An auth.log line with an ISO timestamp counts only inside the window. A
# line in the classic syslog format has no year, so it always counts: that
# can stop the script for an old login, never miss a recent one.
logins=$({
  printf '%s\n' "$journal"
  printf '%s\n' "$authlog" | awk -v cutoff="$cutoff" '/ sshd(-session)?\[[0-9]+\]: Accepted / { if ($1 ~ /^[0-9][0-9][0-9][0-9]-/ && substr($1, 1, 19) < cutoff) next; print }'
} | awk '{ for (i = 1; i < NF; i++) if ($i == "Accepted" && $(i + 2) == "for") { print $(i + 1) " for " $(i + 3); break } }' | sort -u | awk 'NR > 1 { printf ", " } { printf "%s", $0 }')
[ -z "$logins" ] || stop "OpenSSH logins in the last ` + strconv.Itoa(openSSHLoginWindowDays) + ` days: $logins"
`
}

// openSSHDisableTunnelUnitChecks scans cloudflared units and environment files for SSH origins or configs.
func openSSHDisableTunnelUnitChecks(sshPort string) string {
	return `# scan_config stops when the cloudflared config at $1, a file or a
# directory, may reach SSH or cannot be read. A path that does not exist is
# skipped: cloudflared skips it too. find, like grep -r, follows a symlink
# only when it is $1 itself; the config file names are scanned outright.
scan_config() {
  [ -e "$1" ] || return 0
  rc=0
  grep -rEiqs '` + tunnelSSHScheme + tunnelURLSeparator + `|` + sshPort + `' "$1" || rc=$?
  case $rc in
    0) stop "a cloudflared ingress in $1 routes to SSH" ;;
    1) ;;
    *) stop "$1 could not be read" ;;
  esac
  reason=$(find -H "$1" -type f -exec awk -v mode=` + hostScanConfigMode + ` "$host_scan" {} +) || stop "$1 could not be read"
  [ -z "$reason" ] || stop "a cloudflared config in $1 may reach SSH (${reason%%"$newline"*}); remove or retarget it, then rerun"
}
# A legacy or quick tunnel takes its origin, or bastion or SOCKS5 mode, from
# a flag or its variable, in the unit or in an environment file it reads.
# These settings also carry the tunnel token, so the checks only print a
# label or a path, never a value. The grep's port match is tied to the flag,
# because the unit's ExecStart also shows start times such as 12:22:05.
unit_settings=$(systemctl show -p ExecStart -p Environment --value ` + shell.Quote(tunnel.CloudflaredUnit) + ` ` + shell.Quote(cloudflaredUnitPattern) + `) || stop "systemctl could not read the cloudflared units"
env_files=$(systemctl show -p EnvironmentFiles --value ` + shell.Quote(tunnel.CloudflaredUnit) + ` ` + shell.Quote(cloudflaredUnitPattern) + `) || stop "systemctl could not read the cloudflared environment files"
env_files=$(printf '%s\n%s\n' "$cloudflared_defaults" "$env_files" | sed 's/ (ignore_errors=[a-z]*)$//') || stop "the cloudflared environment files could not be listed"
settings=$unit_settings
set -f
old_ifs=$IFS
IFS=$newline
for env_file in $env_files; do
  [ -e "$env_file" ] || continue
  content=$(cat "$env_file") || stop "$env_file could not be read"
  settings=$settings$newline$content
done
IFS=$old_ifs
set +f
rc=0
printf '%s\n' "$settings" | grep -Eiq '` + tunnelSSHScheme + tunnelURLSeparator + `|(--` + cloudflaredURLFlag + `[= ]+|` + cloudflaredURLEnv + `=)["'"'"']?[^ ;"'"'"']*` + sshPort + `' || rc=$?
case $rc in
  0) stop "a cloudflared unit or one of its environment files routes to SSH" ;;
  1) ;;
  *) stop "the cloudflared unit settings could not be searched" ;;
esac
reason=$(printf '%s\n' "$settings" | awk -v mode=` + hostScanSettingsMode + ` "$host_scan") || stop "the cloudflared unit settings could not be searched"
[ -z "$reason" ] || stop "a cloudflared unit or one of its environment files may reach SSH ($reason); remove or retarget it, then rerun"
# A --config path, in the unit or in an environment variable it expands,
# replaces the default search. Only an absolute path can be read the way
# cloudflared reads it, and a named config that is missing cannot be proven
# safe, so both stop the script.
rc=0
config_args=$(printf '%s\n' "$settings" | grep -oE -- '(^|[^A-Za-z0-9_-])--?config[= ]+["'"'"']?[^ ;"'"'"']+') || rc=$?
case $rc in
  0|1) ;;
  *) stop "the cloudflared unit settings could not be searched for --config" ;;
esac
configs=$(printf '%s\n' "$config_args" | sed -E 's/^[^-]*--?config[= ]+["'"'"']?//') || stop "the cloudflared --config paths could not be read"
# cloudflared expands ~ with HOME, which a unit can set apart from the
# account database, so those homes are searched too.
unit_homes=$(printf '%s\n' "$settings" | awk -v mode=` + hostScanHomeMode + ` "$host_scan") || stop "the cloudflared unit settings could not be searched for HOME"
settings=
`
}

// openSSHDisableTunnelConfigAndProcessChecks scans config directories and process cgroups.
func openSSHDisableTunnelConfigAndProcessChecks() string {
	return `passwd_db=$(getent passwd) || stop "the account database could not be read"
passwd_homes=$(printf '%s\n' "$passwd_db" | cut -d: -f6) || stop "the home directories could not be listed"
homes=$(printf '%s\n%s\n' "$passwd_homes" "$unit_homes" | sort -u) || stop "the home directories could not be listed"
set -f
old_ifs=$IFS
IFS=$newline
for home in $unit_homes; do
  case $home in
    (/*) ;;
    (*) stop "a cloudflared unit sets HOME to a path that is not absolute, so its config search cannot be read here" ;;
  esac
done
for config in $configs; do
  case $config in
    (/*) ;;
    (*) stop "a cloudflared unit names config $config, which is not an absolute path" ;;
  esac
  [ -e "$config" ] || stop "cloudflared config $config, named by a cloudflared unit, does not exist"
  scan_config "$config"
done
search_dirs=
for home in $homes; do
  [ -n "$home" ] || continue
  for dir in $home_config_dirs; do
    search_dirs=$search_dirs$newline$home/$dir
  done
done
for dir in $system_config_dirs; do
  search_dirs=$search_dirs$newline$dir
done
# grep -r does not follow a symlink inside a directory, while cloudflared
# reads a symlinked config file, so the config file names are scanned
# outright as well.
for dir in $search_dirs; do
  [ -n "$dir" ] || continue
  scan_config "$dir"
  for file in $config_files; do
    scan_config "$dir/$file"
  done
done
IFS=$old_ifs
set +f
rc=0
pids=$(pgrep -x ` + cloudflaredProcessName + `) || rc=$?
case $rc in
  0|1) ;;
  *) stop "pgrep could not list the cloudflared processes" ;;
esac
# pgrep matches the process name, which a launcher run through a symlink or
# under another name changes, so the executable each process runs counts
# too. A process without one (a kernel thread) or gone by now is skipped.
for proc in /proc/[0-9]*; do
  exe=$(readlink "$proc/exe" 2>/dev/null) || continue
  case ${exe##*/} in
    (` + cloudflaredProcessName + `*) pids="$pids ${proc##*/}" ;;
  esac
done
pids=$(printf '%s\n' $pids | sort -nu)
for pid in $pids; do
  if ! cgroup=$(cat "/proc/$pid/cgroup" 2>/dev/null); then
    [ -d "/proc/$pid" ] || continue
    stop "the cgroup of cloudflared process $pid could not be read"
  fi
  unit=$(printf '%s\n' "$cgroup" | awk -F: '$1 == "0" || $2 == "name=systemd" { n = split($3, part, "/"); print part[n]; exit }') || stop "the cgroup of cloudflared process $pid could not be parsed"
  case $unit in
    (` + cloudflaredUnitPattern + `) ;;
    (*) stop "cloudflared process $pid runs outside the cloudflared units (in ${unit:-an unknown cgroup}), for example in a container; its ingress cannot be read here: make sure it does not route to SSH, stop it, and rerun" ;;
  esac
done
`
}

// openSSHDisableApplySection warns on recovery caveats, records initial state, and masks OpenSSH units.
func openSSHDisableApplySection(admin, socket, service, port string, agents []string) string {
	return `
admin=` + shell.Quote(admin) + `
password_status=$(passwd -S "$admin" 2>/dev/null | awk '{ print $2 }') || true
[ "$password_status" = ` + passwordStatusUsable + ` ] || warn "admin user $admin has no usable password: a provider console cannot log in, so recovery needs rescue mode"
for agent in ` + strings.Join(agents, " ") + `; do
  if systemctl is-active --quiet "$agent"; then
    warn "$agent is active: the provider console it serves logs in through sshd and stops working; use the provider's recovery console"
  fi
done

if [ ! -e "$state_file" ]; then
  [ -d "$state_dir" ] || install -d -m 0700 "$state_dir"
  tmp=$(mktemp "$state_dir/.openssh-disabled.XXXXXX")
  trap 'rm -f "$tmp"' EXIT
  for unit in $units; do
    unit_state=$(systemctl is-enabled "$unit" 2>/dev/null) || true
    printf '%s=%s\n' "$unit" "${unit_state:-unknown}" >>"$tmp"
  done
  if [ -e "$condition" ]; then condition_state=present; else condition_state=absent; fi
  printf 'condition=%s\n' "$condition_state" >>"$tmp"
  chmod 0600 "$tmp"
  mv -f "$tmp" "$state_file"
  trap - EXIT
fi

systemctl disable --now ` + socket + ` ` + service + `
systemctl mask ` + socket + ` ` + service + `
touch "$condition"

for unit in $units; do
  if systemctl is-active --quiet "$unit"; then stop "$unit is still active"; fi
done
remaining=$(` + OpenSSHListenersCommand() + `) || stop "ss could not list TCP listeners"
remaining=$(printf '%s' "$remaining" | tr '\n' ' ')
[ -z "$remaining" ] || stop "a TCP listener on port ` + port + ` or an sshd listener remains: ${remaining% }"
printf 'OpenSSH off: %s masked; state in %s\n' "$units" "$state_file"
`
}
