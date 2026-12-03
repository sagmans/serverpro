package tunnel

import "github.com/sagmans/serverpro/internal/shell"

const (
	// cloudflaredPQEnvKey and cloudflaredPQEnvValue hold the cloudflared
	// environment variable that enforces fail-closed post-quantum edge
	// negotiation (PostQuantumStrict) instead of falling back to classical
	// key exchange.
	cloudflaredPQEnvKey        = "TUNNEL_POST_QUANTUM"
	cloudflaredPQEnvValue      = "true"
	cloudflaredPQEnvAssignment = cloudflaredPQEnvKey + "=" + cloudflaredPQEnvValue
	// cloudflaredPQDropinPath applies strict post-quantum mode through a
	// systemd drop-in instead of rewriting cloudflared.service, so existing
	// host-customized base units keep their ExecStart and options intact.
	cloudflaredPQDropinName    = "10-post-quantum.conf"
	cloudflaredPQDropinPath    = "/etc/systemd/system/" + CloudflaredUnit + ".d/" + cloudflaredPQDropinName
	cloudflaredPQDropinContent = "[Service]\nEnvironment=" + cloudflaredPQEnvAssignment + "\n"
	// cloudflaredProcRoot locates /proc/<MainPID>/environ so checks can verify
	// the running process's actual environment (catching EnvironmentFile=
	// overrides and un-restarted processes after daemon-reload).
	cloudflaredProcRoot = "/proc"
	// cloudflaredPQStartupWaitSeconds bounds the post-restart retry window for
	// existing Type=simple units while systemd-executor finishes fork->execve
	// and populates /proc/<MainPID>/environ. Read-only checks pass 0.
	cloudflaredPQStartupWaitSeconds = 5
)

// checkPostQuantumHelper defines check_cloudflared_post_quantum, a
// self-contained POSIX helper used by managed checks, active unmanaged checks,
// installs, and active service repairs. It takes the proc root ($1) and an
// optional runtime-readiness retry budget in seconds ($2, default 0) and fails
// closed unless:
//   - systemd reports NeedDaemonReload=no (single-shot; catches un-reloaded
//     drop-in drift immediately),
//   - systemd's loaded Environment sets TUNNEL_POST_QUANTUM=true as the
//     effective entry (single-shot; rejects quoted decoys, malformed quoting,
//     and later overrides such as TUNNEL_POST_QUANTUM=false immediately), and
//   - the running MainPID's NUL-delimited environ contains exact
//     TUNNEL_POST_QUANTUM=true (catching EnvironmentFile= overrides and stale
//     processes not restarted after daemon-reload) without printing any
//     environment values.
func checkPostQuantumHelper() string {
	return "\ncheck_cloudflared_post_quantum() {\n" +
		"  pq_proc_root=$1\n" +
		"  pq_max_wait=${2:-0}\n" +
		"  pq_unit=" + shell.Quote(CloudflaredUnit) + "\n" +
		"  pq_env_key=" + shell.Quote(cloudflaredPQEnvKey) + "\n" +
		"  pq_env_value=" + shell.Quote(cloudflaredPQEnvValue) + "\n" +
		checkPostQuantumBody
}

const checkPostQuantumBody = `  pq_assignment="${pq_env_key}=${pq_env_value}"
  if ! pq_reload=$(systemctl show --property=NeedDaemonReload --value "${pq_unit}" 2>/dev/null); then
    printf 'systemctl show NeedDaemonReload for %s failed\n' "${pq_unit}"
    return 1
  fi
  if [ "${pq_reload}" != no ]; then
    printf '%s unit configuration needs systemd daemon-reload (NeedDaemonReload=%s)\n' "${pq_unit}" "${pq_reload:-unknown}"
    return 1
  fi
  if ! pq_service_env=$(systemctl show --property=Environment --value "${pq_unit}" 2>/dev/null); then
    printf 'systemctl show Environment for %s failed\n' "${pq_unit}"
    return 1
  fi
  if ! printf '%s\n' "${pq_service_env}" | awk -v key="${pq_env_key}" -v want="${pq_env_value}" '
    {
      s = $0
      n = length(s)
      i = 1
      while (i <= n) {
        while (i <= n && (substr(s, i, 1) == " " || substr(s, i, 1) == "\t")) i++
        if (i > n) break
        tok = ""
        in_q = 0
        while (i <= n) {
          c = substr(s, i, 1)
          if (in_q) {
            if (c == "\\" && i < n) {
              i++
              esc = substr(s, i, 1)
              if (esc == "\"" || esc == "\\") { tok = tok esc } else { tok = tok "\\" esc }
            } else if (c == "\"") {
              in_q = 0
            } else {
              tok = tok c
            }
          } else if (c == "\"") {
            in_q = 1
          } else if (c == " " || c == "\t") {
            break
          } else {
            tok = tok c
          }
          i++
        }
        if (in_q) { bad = 1; break }
        eq = index(tok, "=")
        if (eq > 1 && substr(tok, 1, eq - 1) == key) {
          found = 1
          val = substr(tok, eq + 1)
        }
      }
    }
    END { exit !(!bad && found && val == want) }
  '; then
    printf '%s is missing %s in systemd Environment\n' "${pq_unit}" "${pq_assignment}"
    return 1
  fi
  pq_waited=0
  while :; do
    if ! pq_main_pid=$(systemctl show --property=MainPID --value "${pq_unit}" 2>/dev/null); then
      printf 'systemctl show MainPID for %s failed\n' "${pq_unit}"
      return 1
    fi
    pq_runtime_err=
    case "${pq_main_pid}" in
      ''|0|*[!0-9]*)
        pq_runtime_err="${pq_unit} has no running MainPID (got ${pq_main_pid:-empty})"
        ;;
      *)
        pq_environ_path="${pq_proc_root}/${pq_main_pid}/environ"
        if [ ! -r "${pq_environ_path}" ]; then
          pq_runtime_err="${pq_unit} process environment is unreadable: ${pq_environ_path}"
        elif LC_ALL=C tr '\n\0' '\001\n' < "${pq_environ_path}" | grep -Fxq "${pq_assignment}"; then
          return 0
        else
          pq_runtime_err="${pq_unit} running process pid ${pq_main_pid} is missing ${pq_assignment} in runtime environment"
        fi
        ;;
    esac
    if [ "${pq_waited}" -ge "${pq_max_wait}" ] || ! systemctl is-active --quiet "${pq_unit}" 2>/dev/null; then
      printf '%s\n' "${pq_runtime_err}"
      return 1
    fi
    sleep 1
    pq_waited=$((pq_waited + 1))
  done
}
`
