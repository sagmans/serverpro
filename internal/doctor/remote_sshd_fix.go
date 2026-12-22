package doctor

import (
	"strconv"
	"strings"

	"github.com/sagmans/serverpro/internal/shell"
)

// sshdSettingsFixCommand is shared by every sshd hardening check. Doctor runs
// it at most once per run: later sshd checks re-read the host after it ran
// (refreshAfterSSHDRepair), and a check it did not settle fails instead of
// running it again (remoteFixableCheck), because a second run of the same
// script cannot change the outcome and only reloads sshd once more.
func sshdSettingsFixCommand() string {
	return sshdSettingsFixScript(sshdConfigDir, sshdPrivsepDir)
}

// sshdManagedDropin is the serverpro drop-in body. The repair writes it and
// compares it byte for byte, so a rerun on a settled host rewrites nothing.
func sshdManagedDropin() string {
	var body strings.Builder
	for _, setting := range sshdHardening {
		body.WriteString(setting.keyword + " " + setting.value + "\n")
	}
	return body.String()
}

// sshdSettingsFixScript keeps the host's SSH login path working while it
// changes sshd's config, since a broken config locks out every new session:
//   - it builds the candidate main config and drop-in in a private temp
//     directory and validates them with sshd -t -f against a copy of the
//     drop-in directory, so a rejected candidate never touches the live files;
//   - it writes the drop-in before the main config. Until the main config
//     includes the drop-in directory the new drop-in is inert, so a repair
//     killed between the two writes leaves either the old config or the
//     validated one, never an unvalidated mix;
//   - each write goes through a same-directory temp file and mv. After them it
//     runs sshd -t on the live config and restores the backups if that fails
//     (for example when another drop-in changed meanwhile). A failed rollback
//     exits with sshdRestoreFailedExit and names the files to fix by hand,
//     because only an operator still logged in can repair them then;
//   - the EXIT trap removes temp files. dash skips EXIT traps on fatal
//     signals, so the signal traps exit explicitly to run it, for example when
//     the SSH session drops at the doctor deadline.
//
// It then reloads ssh.service only while it runs (sshd supports reload, and
// reloads do not count towards the start limit). An inactive unit needs no
// job: a socket-spawned sshd reads the new config when it starts, and the
// masked unit OpenSSH off leaves behind may refuse any job but stop, which
// would fail the repair after its write and skip the check below. A unit
// masked while its sshd still runs takes no reload job either: systemd drops
// it and reports success, so that sshd gets SIGHUP straight from systemctl
// kill, which is what the unit's own reload sends. A running daemon is
// reloaded even when the files already match, because an earlier reload may
// have failed after its write and sshd -T only proves the on-disk config. Last, it checks every managed value through sshd -T: a
// valid config can still hide the drop-in (a lower-numbered drop-in sets the
// keyword first, or the Include sits inside a Match block), and reporting
// success then would leave every sshd check failing with no explanation.
func sshdSettingsFixScript(sshDir, runDir string) string {
	var expected strings.Builder
	for _, setting := range sshdHardening {
		expected.WriteString(" " + shell.Quote(sshdEffectiveLine(setting.keyword)))
	}
	dropinDir := sshDir + "/" + sshdDropinDirName
	return sshdSettingsFixPreamble(sshDir, dropinDir, runDir) +
		sshdSettingsFixCommitScript() +
		sshdSettingsFixReloadAndVerifyScript(expected.String())
}

// sshdSettingsFixPreamble sets config paths, signal cleanup traps, and builds candidate config files.
func sshdSettingsFixPreamble(sshDir, dropinDir, runDir string) string {
	return `main=` + shell.Quote(sshDir+"/"+sshdMainConfigName) + `
dropin_dir=` + shell.Quote(dropinDir) + `
dropin=` + shell.Quote(dropinDir+"/"+sshdManagedDropinName) + `
abs_include=` + shell.Quote(dropinDir+"/*.conf") + `
rel_include=` + shell.Quote(sshdDropinGlob) + `
stage=` + shell.Quote(sshdStageSuffix) + `
restore_suffix=` + shell.Quote(sshdRestoreSuffix) + `
work=
cleanup() {
  if [ -n "$work" ]; then rm -rf "$work"; fi
  rm -f "$main$stage" "$dropin$stage" "$main$restore_suffix" "$dropin$restore_suffix"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM PIPE
mkdir -p "$dropin_dir" ` + shell.Quote(runDir) + ` || exit 1
work="$(mktemp -d)" || { echo 'sshd repair: cannot create a temp directory; live config unchanged' >&2; exit 1; }
cat > "$work/managed" <<'EOF' || exit 1
` + sshdManagedDropin() + `EOF
main_changed=0
dropin_changed=0
if awk -v abs="$abs_include" -v rel="$rel_include" ` + shell.Quote(sshdTopLevelIncludeAwk) + ` "$main"; then
  cp "$main" "$work/main" || exit 1
else
  { printf 'Include %s\n' "$abs_include"; cat "$main"; } > "$work/main" || exit 1
  main_changed=1
fi
cmp -s "$work/managed" "$dropin" || dropin_changed=1
`
}

// sshdSettingsFixCommitScript validates candidate configs with sshd -t and swaps files atomically with rollback.
func sshdSettingsFixCommitScript() string {
	return `if [ "$main_changed" -eq 1 ] || [ "$dropin_changed" -eq 1 ]; then
  mkdir "$work/d" || exit 1
  for conf in "$dropin_dir"/*.conf; do
    [ -e "$conf" ] || continue
    cp "$conf" "$work/d/" || exit 1
  done
  cp "$work/managed" "$work/d/` + sshdManagedDropinName + `" || exit 1
  awk -v abs="$abs_include" -v rel="$rel_include" -v to="$work/d/*.conf" ` + shell.Quote(sshdIncludeRewriteAwk) + ` "$work/main" > "$work/candidate" || exit 1
  if ! sshd -t -f "$work/candidate"; then
    echo 'sshd repair: candidate config failed sshd -t; live config unchanged' >&2
    exit 1
  fi
  cp -p "$main" "$work/main.bak" || exit 1
  had_dropin=0
  if [ -e "$dropin" ]; then cp -p "$dropin" "$work/dropin.bak" || exit 1; had_dropin=1; fi
  commit() {
    cp "$1" "$2$stage" && chmod ` + sshdManagedFileMode + ` "$2$stage" && mv -f "$2$stage" "$2"
  }
  put_back() {
    cp -p "$1" "$2$restore_suffix" && mv -f "$2$restore_suffix" "$2"
  }
  restore() {
    rc=0
    put_back "$work/main.bak" "$main" || rc=1
    if [ "$had_dropin" -eq 1 ]; then
      put_back "$work/dropin.bak" "$dropin" || rc=1
    else
      rm -f "$dropin" || rc=1
    fi
    return "$rc"
  }
  abort() {
    if ! restore; then
      printf 'sshd repair: %s; restoring the previous files FAILED: check %s and %s with sshd -t before closing this session\n' "$1" "$main" "$dropin" >&2
      exit ` + strconv.Itoa(sshdRestoreFailedExit) + `
    fi
    if ! sshd -t; then
      printf 'sshd repair: %s; restored the previous files, but they fail sshd -t too: check %s and %s before closing this session\n' "$1" "$main" "$dropin" >&2
      exit ` + strconv.Itoa(sshdRestoreFailedExit) + `
    fi
    printf 'sshd repair: %s; restored the previous files\n' "$1" >&2
    exit 1
  }
  if [ "$dropin_changed" -eq 1 ]; then
    commit "$work/managed" "$dropin" || abort 'cannot write the serverpro drop-in'
  fi
  if [ "$main_changed" -eq 1 ]; then
    commit "$work/main" "$main" || abort 'cannot write the main config'
  fi
  sshd -t || abort 'live config failed sshd -t after the write'
fi
`
}

// sshdSettingsFixReloadAndVerifyScript reloads any active ssh service and confirms effective settings via sshd -T.
func sshdSettingsFixReloadAndVerifyScript(expected string) string {
	return `if systemctl is-active --quiet ` + sshServiceUnit + `; then
  if [ "$(systemctl show -p LoadState --value ` + sshServiceUnit + `)" = masked ]; then
    sshd -t && systemctl kill --kill-who=main --signal=HUP ` + sshServiceUnit + ` || exit 1
  else
    sshd -t && systemctl try-reload-or-restart ` + sshServiceUnit + ` || exit 1
  fi
else
  sshd -t || exit 1
fi
effective="$(sshd -T 2>&1)" || { printf '%s\n' "$effective" >&2; exit 1; }
missing=
for want in` + expected + `; do
  printf '%s\n' "$effective" | grep -Fxq "$want" || missing="$missing [$want]"
done
if [ -n "$missing" ]; then
  printf 'sshd repair: config is valid but sshd -T lacks%s: a lower-numbered drop-in or an Include inside a Match block overrides %s\n' "$missing" "$dropin" >&2
  exit 1
fi`
}
