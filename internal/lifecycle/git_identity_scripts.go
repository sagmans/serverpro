package lifecycle

import (
	"strings"

	"github.com/sagmans/serverpro/internal/config"
	"github.com/sagmans/serverpro/internal/shell"
)

const (
	// githubEd25519HostKey and githubRSAHostKey are GitHub's published SSH
	// host keys from https://api.github.com/meta. Pinning both avoids trusting
	// a live key scan while letting OpenSSH clients negotiate either RSA
	// (3072-bit) or Ed25519 host verification without TOFU prompts.
	// Fingerprints:
	//   Ed25519:  SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU
	//   RSA 3072: SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s
	githubEd25519HostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	githubRSAHostKey     = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk="

	// gitAccountSSHBlockMarker delimits the managed GitHub account stanza in
	// ~/.ssh/config so selection and rotation operate on one canonical marker.
	gitAccountSSHBlockMarker = "# serverpro github account access"
)

func githubKnownHostsScript(hosts ...string) string {
	var b strings.Builder
	b.WriteString("github_ed25519_key='" + githubEd25519HostKey + "'\n")
	b.WriteString("github_rsa_key='" + githubRSAHostKey + "'\n")
	b.WriteString(`add_known_host_key() {
  host_entry=$1
  host_key=$2
  known_host_line="${host_entry} ${host_key}"
  if ! grep -Fxq "${known_host_line}" "${known_hosts_path}"; then
    printf '%s\n' "${known_host_line}" >>"${known_hosts_path}"
  fi
}
add_known_host() {
  add_known_host_key "$1" "${github_ed25519_key}"
  add_known_host_key "$1" "${github_rsa_key}"
}
`)
	b.WriteString("# GitHub-published host keys: Ed25519 SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU, RSA 3072 SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s.\n")
	for _, host := range hosts {
		b.WriteString("add_known_host '" + host + "'\n")
	}
	return b.String()
}

// targetUserHomeScript resolves the admin home/gid once so every git setup
// snippet can install files with correct ownership instead of leaking root
// ownership into the user's ssh/git configuration.
func targetUserHomeScript(user string) string {
	return `set -eu
TARGET_USER=` + shell.Quote(user) + `
user_record="$(getent passwd "${TARGET_USER}")"
TARGET_HOME="$(printf '%s' "${user_record}" | cut -d: -f6)"
TARGET_GID="$(printf '%s' "${user_record}" | cut -d: -f4)"
if [ -z "${TARGET_HOME}" ] || [ ! -d "${TARGET_HOME}" ]; then
  echo "target user home missing: user=${TARGET_USER} home=${TARGET_HOME}" >&2
  exit 1
fi
`
}

// managedKeySelectionScript selects preferredName for newly provisioned hosts
// while keeping legacyName on already-provisioned hosts that still hold it.
func managedKeySelectionScript(preferredName, legacyName string) string {
	return `key_name=` + shell.Quote(preferredName) + `
legacy_key_name=` + shell.Quote(legacyName) + `
if [ ! -f "${ssh_dir}/${key_name}" ] && [ -f "${ssh_dir}/${legacy_key_name}" ]; then
  key_name=${legacy_key_name}
fi
key_path="${ssh_dir}/${key_name}"
`
}

// sshKeyConvergenceScript creates an ECDSA P-384 key when key_path is absent,
// or preserves an existing key (such as an already-provisioned Ed25519 key)
// and regenerates a missing .pub file from it.
func sshKeyConvergenceScript(comment string) string {
	return `if [ ! -f "${key_path}" ]; then
  runuser -u "${TARGET_USER}" -- ssh-keygen -q -t ` + managedSSHKeyAlgorithm + ` -b ` + managedSSHKeyBits + ` -N '' -C ` + shell.Quote(comment) + ` -f "${key_path}"
elif [ ! -f "${key_path}.pub" ]; then
  runuser -u "${TARGET_USER}" -- sh -c 'ssh-keygen -y -f "$1" >"$1.pub"' sh "${key_path}"
fi
chown "${TARGET_USER}:${TARGET_GID}" "${key_path}" "${key_path}.pub"
chmod 0600 "${key_path}"
chmod 0644 "${key_path}.pub"
`
}

// gitAccountBlockHelper defines managed_account_block, a single
// stanza-bounded parser for both reading and rewriting the managed GitHub
// account block in ~/.ssh/config. With no argument it prints the block's
// IdentityFile (or nothing when the block is absent); with a replacement path
// it emits the full config with that IdentityFile substituted. Both modes fail
// closed on duplicate markers, missing "Host github.com", blank lines,
// comments, column-0 or indented Host/Match directives, non-canonical
// IdentityFile variants, empty IdentityFile values, or != 1 IdentityFile entry.
const gitAccountBlockHelper = `managed_account_block() {
  new_identity=${1:-}
  if [ -z "${new_identity}" ] && [ ! -f "${config_path}" ]; then
    return 0
  fi
  awk -v marker="${marker}" -v new_id="${new_identity}" '
    BEGIN { rewrite = (new_id != "") }
    {
      out = $0
      if ($0 == marker) {
        blocks++
        if (blocks > 1 || in_block) { bad = 1; exit 1 }
        in_block = 1
        expect_host = 1
        id_count = 0
      } else if (in_block && expect_host) {
        if ($0 != "Host github.com") { bad = 1; exit 1 }
        expect_host = 0
      } else if (in_block) {
        if ($0 == "  IdentitiesOnly yes") {
          if (id_count != 1) { bad = 1; exit 1 }
          in_block = 0
        } else if ($0 == "" || $0 ~ /^[^[:space:]]/ || $0 ~ /^[[:space:]]*#/ || tolower($1) ~ /^(host|match)(=|$)/) {
          bad = 1; exit 1
        } else if ($0 ~ /^  IdentityFile /) {
          id_count++
          identity = substr($0, 16)
          if (identity ~ /^[[:space:]]*$/) { bad = 1; exit 1 }
          out = "  IdentityFile " new_id
        } else if (tolower($1) ~ /^identityfile(=|$)/) {
          bad = 1; exit 1
        }
      }
      if (rewrite) print out
    }
    END {
      if (bad || in_block || blocks > 1 || (blocks == 1 && id_count != 1)) exit 1
      if (rewrite) {
        if (blocks != 1) exit 1
      } else if (blocks == 1) {
        print identity
      }
    }
  ' "${config_path}"
}

read_managed_account_identity() {
  if ! managed_identity="$(managed_account_block)"; then
    echo 'managed GitHub account SSH block is incomplete; refusing account key setup' >&2
    exit 1
  fi
}
`

// gitAccountKeySelectionScript validates any existing managed block before
// mutation, composes on managedKeySelectionScript, and preserves a pinned
// legacy key when it still exists alongside an unrelated new key.
func gitAccountKeySelectionScript() string {
	return gitAccountBlockHelper + `read_managed_account_identity
` + managedKeySelectionScript(managedAccountKeyName, legacyManagedAccountKeyName) + `if [ "${managed_identity}" = "~/.ssh/${legacy_key_name}" ] && [ -f "${ssh_dir}/${legacy_key_name}" ]; then
  key_name=${legacy_key_name}
  key_path="${ssh_dir}/${key_name}"
fi
`
}

// gitAccountConfigConvergenceScript appends the managed GitHub SSH block when
// absent, skips rewriting when it already targets key_name, or stages and
// atomically renames a sibling file in ~/.ssh when rotating to a new key.
const gitAccountConfigConvergenceScript = `if [ -z "${managed_identity}" ]; then
  cat >>"${config_path}" <<EOF

${marker}
Host github.com
  HostName github.com
  User git
  IdentityFile ~/.ssh/${key_name}
  IdentitiesOnly yes
EOF
elif [ "${managed_identity}" != "~/.ssh/${key_name}" ]; then
  account_config_tmp="$(mktemp "${config_path}.serverpro.XXXXXX")"
  if ! managed_account_block "~/.ssh/${key_name}" >"${account_config_tmp}"; then
    rm -f "${account_config_tmp}"
    account_config_tmp=
    echo 'managed GitHub account SSH block is incomplete; refusing config update' >&2
    exit 1
  fi
  chmod 0600 "${account_config_tmp}"
  chown "${TARGET_USER}:${TARGET_GID}" "${account_config_tmp}"
  mv -f "${account_config_tmp}" "${config_path}"
  account_config_tmp=
fi
`

func gitAccountKeyScript(user string, deployRepo *githubSSHRepo) string {
	deployCleanup := ""
	if deployRepo != nil {
		deployCleanup = gitDeployAccessCleanupScript(*deployRepo) + "read_managed_account_identity\n"
	}
	return targetUserHomeScript(user) + `
ssh_dir="${TARGET_HOME}/.ssh"
config_path="${ssh_dir}/config"
known_hosts_path="${ssh_dir}/known_hosts"
marker=` + shell.Quote(gitAccountSSHBlockMarker) + `
account_config_tmp=
cleanup_account_config() {
  if [ -n "${account_config_tmp}" ]; then
    rm -f "${account_config_tmp}"
  fi
}
trap cleanup_account_config EXIT
trap 'exit 1' HUP INT TERM PIPE
` + gitAccountKeySelectionScript() + `install -d -m 0700 -o "${TARGET_USER}" -g "${TARGET_GID}" "${ssh_dir}"
` + sshKeyConvergenceScript("serverpro account key "+user) + `touch "${config_path}" "${known_hosts_path}"
chown "${TARGET_USER}:${TARGET_GID}" "${config_path}" "${known_hosts_path}"
chmod 0600 "${config_path}"
chmod 0644 "${known_hosts_path}"
` + deployCleanup + gitAccountConfigConvergenceScript + githubKnownHostsScript("github.com") + `
chown "${TARGET_USER}:${TARGET_GID}" "${known_hosts_path}"
chmod 0644 "${known_hosts_path}"
cat "${key_path}.pub"
`
}

// verifyGitHubSSHScript treats "successfully authenticated" as success because
// GitHub's SSH endpoint always exits 1, even for valid auth.
func verifyGitHubSSHScript(user string) string {
	return targetUserHomeScript(user) + `
out="$(runuser -u "${TARGET_USER}" -- env HOME="${TARGET_HOME}" ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -T git@github.com 2>&1)" && status=0 || status=$?
printf '%s\n' "${out}"
case "${out}" in
  *"successfully authenticated"*) exit 0 ;;
esac
echo "GitHub SSH authentication failed" >&2
exit "${status:-1}"
`
}

func gitIdentityScript(user string, identity config.GitIdentity) string {
	return targetUserHomeScript(user) +
		"runuser -u \"${TARGET_USER}\" -- env HOME=\"${TARGET_HOME}\" git config --global user.name " + shell.Quote(identity.Name) + "\n" +
		"runuser -u \"${TARGET_USER}\" -- env HOME=\"${TARGET_HOME}\" git config --global user.email " + shell.Quote(identity.Email) + "\n"
}

func gitSigningKeyScript(user string) string {
	return targetUserHomeScript(user) + `
ssh_dir="${TARGET_HOME}/.ssh"
` + managedKeySelectionScript(managedSigningKeyName, legacyManagedSigningKeyName) + `install -d -m 0700 -o "${TARGET_USER}" -g "${TARGET_GID}" "${ssh_dir}"
` + sshKeyConvergenceScript("serverpro signing key "+user) + `git_config() { runuser -u "${TARGET_USER}" -- env HOME="${TARGET_HOME}" git config --global "$@"; }
git_config gpg.format ssh
git_config user.signingkey "${key_path}.pub"
git_config commit.gpgsign true
cat "${key_path}.pub"
`
}

// GHAuthorizationHeaderScript defines the helper that renders curl's stdin
// config for an authenticated api.github.com request. The PAT must never reach
// curl through -H: SSH keeps the script text off argv, but an expanded header
// would still publish the token in /proc/<pid>/cmdline to every local process.
// Exported so doctor's parity probe quotes the credential by the same rule.
func GHAuthorizationHeaderScript() string {
	return `gh_authorization_header() {
  printf 'header = "Authorization: Bearer %s"\n' "$1"
}
`
}

// GHTokenScript reads the PAT from stdin (never argv/script text) and stores
// it root-protected; git_protocol ssh keeps gh repo operations on SSH.
// Exported so doctor can redeploy the locally stored PAT through the single
// writer of hosts.yml instead of growing a second credential-handling script.
// Validation talks to api.github.com with curl on purpose: routing it through
// `mise exec -- gh` made validation impossible while hosts.yml held a stale
// token, because mise prefers the gh CLI credential over GH_TOKEN and tries to
// resolve github-backed tools before running any command.
func GHTokenScript(user string) string {
	return targetUserHomeScript(user) + GHAuthorizationHeaderScript() + `
IFS= read -r GH_PAT
if [ -z "${GH_PAT}" ]; then
  echo 'GitHub PAT required on stdin' >&2
  exit 1
fi
case "${GH_PAT}" in
  *'"'*|*'\'*)
    echo 'GitHub PAT contains characters that cannot be quoted safely' >&2
    exit 1
    ;;
esac
login="$(gh_authorization_header "${GH_PAT}" | curl -fsS -K - https://api.github.com/user | jq -r .login)" || { echo 'GitHub PAT validation failed' >&2; exit 1; }
if [ -z "${login}" ] || [ "${login}" = "null" ]; then
  echo 'GitHub PAT validation failed' >&2
  exit 1
fi
gh_dir="${TARGET_HOME}/.config/gh"
install -d -m 0700 -o "${TARGET_USER}" -g "${TARGET_GID}" "${gh_dir}"
hosts_yml="${gh_dir}/hosts.yml"
cat >"${hosts_yml}" <<EOF
github.com:
    user: ${login}
    oauth_token: ${GH_PAT}
    git_protocol: ssh
EOF
chown "${TARGET_USER}:${TARGET_GID}" "${hosts_yml}"
chmod 0600 "${hosts_yml}"
stored="$(awk '/^github\.com:/{f=1;next} f && /^[[:space:]]*oauth_token:/{sub(/^[[:space:]]*oauth_token:[[:space:]]*/,""); print; exit}' "${hosts_yml}")"
if [ "${stored}" != "${GH_PAT}" ] || ! gh_authorization_header "${stored}" | curl -fsS -K - -o /dev/null https://api.github.com/user; then
  echo 'stored GitHub PAT verification failed' >&2
  exit 1
fi
printf 'gh authenticated as %s\n' "${login}"
`
}
