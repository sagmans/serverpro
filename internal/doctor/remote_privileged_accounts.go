package doctor

import (
	"strconv"
	"strings"

	"github.com/sagmans/serverpro/internal/lifecycle"
	"github.com/sagmans/serverpro/internal/shell"
)

const (
	// privilegedGroupsCheckedLead starts the privileged accounts probe's
	// last line, which names the scanned groups so a clean result still
	// shows what was looked at.
	privilegedGroupsCheckedLead = "checked groups: "

	// Stock-host answer of the privileged accounts probe, for remote fakes. The
	// policy is what cvtsudoers prints for Ubuntu's packaged /etc/sudoers, which
	// every provider image starts from, and the admin uid is the first one
	// useradd hands out there.
	privilegedAccountsIdleSecurePath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"
	privilegedAccountsIdleAdminUID   = "1000"
	privilegedAccountsIdlePolicy     = `{"Defaults": [{"Options": [{"env_reset": true}]}, {"Options": [{"mail_badpass": true}]}, {"Options": [{"secure_path": "` + privilegedAccountsIdleSecurePath + `"}]}, {"Options": [{"use_pty": true}]}], ` +
		`"User_Specs": [` +
		`{"User_List": [{"username": "root"}], "Host_List": [{"hostname": "ALL"}], "Cmnd_Specs": [{"runasusers": [{"username": "ALL"}], "runasgroups": [{"usergroup": "ALL"}], "Options": [{"setenv": true}], "Commands": [{"command": "ALL"}]}]}, ` +
		`{"User_List": [{"usergroup": "admin"}], "Host_List": [{"hostname": "ALL"}], "Cmnd_Specs": [{"runasusers": [{"username": "ALL"}], "Options": [{"setenv": true}], "Commands": [{"command": "ALL"}]}]}, ` +
		`{"User_List": [{"usergroup": "sudo"}], "Host_List": [{"hostname": "ALL"}], "Cmnd_Specs": [{"runasusers": [{"username": "ALL"}], "runasgroups": [{"usergroup": "ALL"}], "Options": [{"setenv": true}], "Commands": [{"command": "ALL"}]}]}` +
		`]}`
)

// privilegedGroups grant root or a root-equivalent: sudo and admin through
// Ubuntu's sudoers, lxd and docker through privileged containers.
var privilegedGroups = []string{"sudo", "admin", "lxd", "docker"}

// rootEquivalentCommands are command names that hand out a root shell or
// root file writes even when a sudoers rule lists them by absolute path: a
// shell or interpreter runs anything, an editor or pager escapes to a shell,
// a file writer can rewrite sudoers, and a package, service, or container
// manager runs code as root. Fixed arguments do not make them safe, because
// a pager or editor still opens and sudo's argument matching is easy to get
// wrong, so a rule that names one fails whatever its arguments. The probe
// matches on the base name normalized by commandNamePatterns, so
// /usr/bin/python3.12, /usr/bin/vim.basic, and /usr/bin/sqlite3 match too;
// each entry is therefore the normalized name (sqlite, not sqlite3). The
// list follows the sudo entries in GTFOBins (see WEB_SOURCES.md) for tools
// commonly found on Ubuntu servers, plus the Debian alternatives (editor,
// pager) that point at one of them.
var rootEquivalentCommands = []string{
	// Shells and command runners.
	"sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox",
	"rbash", "su", "sudo", "pkexec", "env", "nice", "nohup", "timeout",
	"stdbuf", "xargs", "find", "script", "expect", "tmux", "screen", "watch",
	"flock", "setsid", "chroot", "nsenter", "unshare", "setpriv", "runuser",
	"capsh", "strace", "gdb", "ssh", "socat", "start-stop-daemon", "run-parts",
	"ip", "tcpdump",
	// Editors and pagers.
	"vi", "vim", "view", "rvim", "nvim", "nano", "ed", "ex", "emacs",
	"editor", "sensible-editor", "vipw", "vigr",
	"less", "more", "most", "man", "pager", "journalctl",
	// Interpreters, compilers, and database clients.
	"awk", "gawk", "mawk", "nawk", "sed", "perl", "python", "ruby", "lua",
	"node", "nodejs", "php", "tclsh", "wish", "gcc", "cc", "sqlite", "psql",
	"mysql",
	// File writers and permission changers.
	"tee", "dd", "cp", "mv", "install", "ln", "rsync", "tar", "zip", "unzip",
	"cpio", "chmod", "chown", "chgrp", "setfacl", "curl", "wget", "scp",
	"sftp", "mount", "openssl", "debugfs",
	// Account, package, service, and container managers.
	"passwd", "chpasswd", "gpasswd", "usermod", "useradd", "adduser",
	"visudo", "crontab", "apt", "apt-get", "dpkg", "update-alternatives",
	"snap", "pip", "npm", "gem", "make", "git", "systemctl", "systemd-run",
	"systemd-nspawn", "busctl", "loginctl", "service", "docker", "podman",
	"ctr", "nerdctl", "kubectl", "lxc",
	// Commands that read or write any file, load kernel code or file
	// capabilities, open a network shell, trace or load a program, run a
	// job later, or take a config path; ld is the dynamic loader (ld.so)
	// and the linker, both of which run or write chosen code.
	"sort", "uniq", "shuf", "gpg", "setcap", "insmod", "modprobe", "kmod",
	"ssh-keygen", "nc", "ncat", "ltrace", "valgrind", "at",
	"systemd-tmpfiles", "logrotate", "ld", "vimdiff", "rview", "mksh",
}

// rootEquivalentPrefixes match normalized names whose suffix names a CPU
// architecture: the dynamic loader is ld-linux-x86-64.so.2 or
// ld-linux-aarch64.so.1, which normalize to different names.
var rootEquivalentPrefixes = []string{"ld-linux"}

// commandNamePatterns turn a command's base name into the name
// rootEquivalentCommands holds, in order: a GNU target prefix
// (x86_64-linux-gnu-gcc-13 is what /usr/bin/gcc resolves to), a dotted
// suffix (vim.basic, python3.12), trailing version digits (sqlite3), and a
// dash those digits leave (gcc-13). Go applies them to a listed path and
// the host's sed to the path it resolves to, so each pattern only uses
// syntax that RE2 and POSIX basic regular expressions read the same way,
// and none holds a "/".
var commandNamePatterns = []string{`^[a-z0-9_]*-linux-gnu[a-z]*-`, `[.].*$`, `[0-9]*$`, `-$`}

// commandNameSed is the sed expression arguments for the normalization Go
// applies with commandNameExpressions.
func commandNameSed() string {
	var expressions strings.Builder
	for _, pattern := range commandNamePatterns {
		expressions.WriteString(" -e " + shell.Quote("s/"+pattern+"//"))
	}
	return expressions.String()
}

// sudoersPathChecks is the shell that prints the host's verdict on every
// path the Defaults path options name, read out of cvtsudoers' JSON with
// sed. A value with an escaped character does not match, gets no verdict,
// and Go fails it. secure_path is split into its directories the way sudo
// splits it, and each line is checked as the kind its option names.
func sudoersPathChecks() string {
	var checks strings.Builder
	for _, name := range sudoersPathOptions {
		kind, split := sudoersPathDirectory, ""
		switch sudoersSafeDefaults[name] {
		case defaultsFile:
			kind = sudoersPathFile
		case defaultsDirectoryList:
			split = " | tr " + shell.Quote(sudoersSecurePathSeparator) + " '\\n'"
		}
		checks.WriteString("printf '%s\\n' \"$sudoers\" | sed -n " + shell.Quote(`s/^.*"`+name+`": "\([^"\\]*\)".*$/\1/p`) + split +
			" | while IFS= read -r value; do check_path " + kind + " \"$value\" || exit 1; done || exit 1\n")
	}
	return checks.String()
}

// getentNotFoundStatus and grepNoMatchStatus are the exits that mean "no
// such entry" rather than a failed read: the privileged accounts scan skips
// only those, so a broken account database cannot read as an empty one.
const (
	getentNotFoundStatus = "2"
	grepNoMatchStatus    = "1"
)

// privilegedAccountsCommand lists every account other than the admin user
// that holds root through a group, a sudoers rule, or uid 0. It counts
// primary-group members too, because getent group lists only supplementary
// ones, and provider images add their default user (for example linuxuser)
// this way or the other. It also lists each provider image account that still
// exists, privileged or not, because it is a second login path with its own
// keys that serverpro does not manage.
func privilegedAccountsCommand(admin string, imageUsers []string) string {
	return privilegedAccountsHeader(admin) +
		privilegedAccountsPathWalkScript() +
		privilegedAccountsCommandCheckScript() +
		privilegedAccountsPolicyAndAccountScans(privilegedAccountsImageChecks(imageUsers))
}

// privilegedAccountsHeader binds admin, fail-closed reader, and sudoers source helper definitions.
func privilegedAccountsHeader(admin string) string {
	return "export LC_ALL=C\n" +
		"admin=" + shell.Quote(admin) + "\n" +
		"unreadable() {\n" +
		"  printf 'could not evaluate privileged accounts: cannot read %s\\n' \"$1\"\n" +
		"  exit 1\n" +
		"}\n" +
		lifecycle.SudoersSourceGapsFunction() +
		"root_equivalent_names=" + shell.Quote(strings.Join(rootEquivalentCommands, " ")) + "\n" +
		"root_equivalent_prefixes=" + shell.Quote(strings.Join(rootEquivalentPrefixes, " ")) + "\n"
}

// privilegedAccountsPathWalkScript defines shell functions verifying every symlink hop and ownership on a path.
func privilegedAccountsPathWalkScript() string {
	// entry_gap prints why ls -ldn entry $2 of path $1 lets someone other
	// than root change it. A symlink's own mode bits mean nothing, so
	// only its owner counts.
	return "entry_gap() {\n" +
		"  set -f; set -- \"$1\" $2; set +f\n" +
		"  case $2 in\n" +
		"    (l*) ;;\n" +
		"    (*+) printf '%s has an ACL' \"$1\"; return 0 ;;\n" +
		"    (?????w*|????????w*) printf '%s is writable by group or others' \"$1\"; return 0 ;;\n" +
		"  esac\n" +
		"  [ \"$4\" = 0 ] || printf '%s is not owned by root' \"$1\"\n" +
		"}\n" +
		"walk_path() {\n" +
		"  real=\n" +
		"  entry=$(ls -ldn -- /) || return 1\n" +
		"  gap=$(entry_gap / \"$entry\")\n" +
		"  [ -z \"$gap\" ] || { printf 'whose path %s' \"$gap\"; return 2; }\n" +
		"  rest=$1 dir= hops=0\n" +
		"  while :; do\n" +
		"    while :; do case $rest in (/*) rest=${rest#/} ;; (*) break ;; esac; done\n" +
		"    [ -n \"$rest\" ] || break\n" +
		"    name=${rest%%/*}\n" +
		"    rest=${rest#\"$name\"}\n" +
		"    case $name in\n" +
		"      (.) continue ;;\n" +
		"      (..) dir=${dir%/*}; continue ;;\n" +
		"    esac\n" +
		"    next=$dir/$name\n" +
		"    [ -e \"$next\" ] || [ -L \"$next\" ] || return 0\n" +
		"    entry=$(ls -ldn -- \"$next\") || return 1\n" +
		"    gap=$(entry_gap \"$next\" \"$entry\")\n" +
		"    [ -z \"$gap\" ] || { printf 'whose path %s' \"$gap\"; return 2; }\n" +
		"    case $entry in\n" +
		"      (l*)\n" +
		"        hops=$((hops + 1))\n" +
		"        [ \"$hops\" -le " + strconv.Itoa(sudoCommandMaxHops) + " ] || { printf 'whose symlinks do not end'; return 2; }\n" +
		"        target=$(readlink -- \"$next\") || return 1\n" +
		"        case $target in (/*) dir= ;; esac\n" +
		"        rest=$target$rest\n" +
		"        ;;\n" +
		"      (*) dir=$next ;;\n" +
		"    esac\n" +
		"  done\n" +
		"  real=${dir:-/}\n" +
		"}\n"
}

// privilegedAccountsCommandCheckScript validates sudo command binaries and Defaults path options.
func privilegedAccountsCommandCheckScript() string {
	return "path_gap() {\n" +
		"  status=0; walk_path \"$2\" || status=$?\n" +
		"  case $status in (0) ;; (2) return 0 ;; (*) return 1 ;; esac\n" +
		"  [ -n \"$real\" ] || return 0\n" +
		"  entry=$(ls -ldn -- \"$real\") || return 1\n" +
		"  case $1:$entry in\n" +
		"    (" + sudoersPathDirectory + ":d*|" + sudoersPathFile + ":-*) ;;\n" +
		"    (*) printf 'which does not resolve to a %s' \"$1\" ;;\n" +
		"  esac\n" +
		"}\n" +
		"check_path() {\n" +
		"  case $2 in (/*) ;; (*) return 0 ;; esac\n" +
		"  case $2 in (*" + sudoersPathEscape + "*) return 0 ;; esac\n" +
		"  gap=$(path_gap \"$1\" \"$2\") || return 1\n" +
		"  printf '%s\\t%s\\t%s\\n' \"$1\" \"$2\" \"${gap:-" + sudoCommandSafe + "}\"\n" +
		"}\n" +
		"command_gap() {\n" +
		"  for twin in \"$1 \"*; do\n" +
		"    if [ -e \"$twin\" ] || [ -L \"$twin\" ]; then printf 'whose path is ambiguous: %s also exists' \"$twin\"; return 0; fi\n" +
		"  done\n" +
		"  status=0; walk_path \"$1\" || status=$?\n" +
		"  case $status in (0) ;; (2) return 0 ;; (*) return 1 ;; esac\n" +
		"  [ -n \"$real\" ] || { printf 'which does not resolve to a file'; return 0; }\n" +
		"  entry=$(ls -ldn -- \"$real\") || return 1\n" +
		"  case $entry in (-*) ;; (*) printf 'which does not resolve to a file'; return 0 ;; esac\n" +
		"  base=$(printf '%s\\n' \"${real##*/}\" | sed" + commandNameSed() + ") || return 1\n" +
		"  case \" $root_equivalent_names \" in (*\" $base \"*) printf 'which resolves to root-equivalent %s' \"$real\"; return 0 ;; esac\n" +
		"  for prefix in $root_equivalent_prefixes; do\n" +
		"    case $base in (\"$prefix\"*) printf 'which resolves to root-equivalent %s' \"$real\"; return 0 ;; esac\n" +
		"  done\n" +
		"}\n"
}

// privilegedAccountsImageChecks formats shell checks verifying provider default image accounts are absent.
func privilegedAccountsImageChecks(imageUsers []string) string {
	if len(imageUsers) == 0 {
		return "images=\n"
	}
	quoted := make([]string, len(imageUsers))
	for i, user := range imageUsers {
		quoted[i] = shell.Quote(user)
	}
	return "images=$(\n" +
		"for user in " + strings.Join(quoted, " ") + "; do\n" +
		"  status=0\n" +
		"  printf '%s\\n' \"$accounts\" | cut -d: -f1 | grep -Fqx -- \"$user\" || status=$?\n" +
		"  case $status in\n" +
		"    (0) printf '" + driftFailPrefix + "provider image account %s exists\\n' \"$user\" ;;\n" +
		"    (" + grepNoMatchStatus + ") ;;\n" +
		"    (*) exit 1 ;;\n" +
		"  esac\n" +
		"done\n" +
		") || unreadable 'the provider image accounts'\n"
}

// privilegedAccountsPolicyAndAccountScans captures sudoers policy, groups, UID 0 accounts, and sudoers source gaps.
func privilegedAccountsPolicyAndAccountScans(imageAccounts string) string {
	return "accounts=$(getent passwd) || unreadable 'the account database'\n" +
		"[ -x " + lifecycle.SudoersParserPath + " ] || unreadable 'the sudoers rules: " + lifecycle.SudoersParserPath + " (sudo package) is missing'\n" +
		"sudoers=$(" + lifecycle.SudoersPolicyCommand + ") || unreadable 'the sudoers rules: cvtsudoers failed'\n" +
		"commands=$(\n" +
		"printf '%s\\n' \"$sudoers\" | sed -n " + shell.Quote(`s/^.*"command": "\([^" \\]*\)[ "].*$/\1/p`) + " | while IFS= read -r cmd; do\n" +
		"  path=${cmd%% *}\n" +
		"  case $path in (/*) ;; (*) continue ;; esac\n" +
		"  case $path in (*[*?[]*) continue ;; esac\n" +
		"  gap=$(command_gap \"$path\") || exit 1\n" +
		"  printf '%s\\t%s\\n' \"$path\" \"${gap:-" + sudoCommandSafe + "}\"\n" +
		"done\n" +
		") || unreadable 'the listed sudo commands'\n" +
		"paths=$(\n" + sudoersPathChecks() + ") || unreadable 'the sudoers paths'\n" +
		"admin_uid=$(printf '%s\\n' \"$accounts\" | awk -F: -v user=\"$admin\" '$1 == user { print $3; exit }') || unreadable 'the admin uid'\n" +
		imageAccounts +
		"groups=$(\n" +
		"for group in " + strings.Join(privilegedGroups, " ") + "; do\n" +
		"  status=0\n" +
		"  entry=$(getent group \"$group\") || status=$?\n" +
		"  [ \"$status\" -eq " + getentNotFoundStatus + " ] && continue\n" +
		"  [ \"$status\" -eq 0 ] || exit 1\n" +
		"  gid=$(printf '%s\\n' \"$entry\" | cut -d: -f3)\n" +
		"  primary=$(printf '%s\\n' \"$accounts\" | awk -F: -v gid=\"$gid\" '$4 == gid { print $1 }') || exit 1\n" +
		"  for member in $(printf '%s\\n' \"$entry\" | cut -d: -f4 | tr ',' ' ') $primary; do\n" +
		"    [ \"$member\" = \"$admin\" ] && continue\n" +
		"    printf '" + driftFailPrefix + "%s is in privileged group %s\\n' \"$member\" \"$group\"\n" +
		"  done\n" +
		"done\n" +
		") || unreadable 'the privileged groups'\n" +
		"uids=$(printf '%s\\n' \"$accounts\" | awk -F: '$3 == 0 && $1 != \"root\" { printf \"" + driftFailPrefix + "%s has uid 0\\n\", $1 }') || unreadable 'the uid 0 accounts'\n" +
		"sources=$(sudoers_source_gaps " + shell.Quote(driftFailPrefix+sudoersSourceFindingLead) + ") || unreadable 'the sudo.conf or nsswitch.conf settings'\n" +
		"printf '%s\\n' " + shell.Quote(sudoersSectionMarker) + " \"$sudoers\" " + shell.Quote(sudoCommandsSectionMarker) + " \"$commands\" " + shell.Quote(sudoersPathsSectionMarker) + " \"$paths\" " + shell.Quote(adminUIDSectionMarker) + " \"$admin_uid\" " + shell.Quote(accountsSectionMarker) + " \"$images\" \"$groups\" \"$uids\" \"$sources\"\n" +
		"printf '" + privilegedGroupsCheckedLead + "%s\\n' " + shell.Quote(strings.Join(privilegedGroups, " "))
}

// PrivilegedAccountsCommand is the privileged accounts probe. It is exported,
// with PrivilegedAccountsIdleOutput, for remote fakes that answer by script:
// the grader fails closed on output without its sections, so a generic
// success string fails the check.
func PrivilegedAccountsCommand(admin string, imageUsers []string) string {
	return privilegedAccountsCommand(admin, imageUsers)
}

// PrivilegedAccountsIdleOutput is PrivilegedAccountsCommand's answer on a
// host with only the packaged sudoers policy, root-owned secure_path
// directories, and no account beyond the admin in a privileged group. Its
// layout follows the probe's final printf lines, one line per value.
func PrivilegedAccountsIdleOutput() string {
	var paths []string
	for _, dir := range strings.Split(privilegedAccountsIdleSecurePath, sudoersSecurePathSeparator) {
		paths = append(paths, sudoersPathDirectory+"\t"+dir+"\t"+sudoCommandSafe)
	}
	return strings.Join([]string{
		sudoersSectionMarker, privilegedAccountsIdlePolicy,
		sudoCommandsSectionMarker, "",
		sudoersPathsSectionMarker, strings.Join(paths, "\n"),
		adminUIDSectionMarker, privilegedAccountsIdleAdminUID,
		// Empty image, group, uid 0, and sudo source findings.
		accountsSectionMarker, "", "", "", "",
		privilegedGroupsCheckedLead + strings.Join(privilegedGroups, " "),
	}, "\n") + "\n"
}
