#!/usr/bin/env bash
# Shared staged-index snapshot setup and pinned Go toolchain resolution for
# pre-commit Go hooks (20-go-vet and 30-lint-fast).
#
# Why: exporting regular staged files into a guarded scratch directory and
# rejecting symlinks ensures commit-time checks verify staged bytes, not dirty worktrees.
set -euo pipefail

readonly STAGED_GO_MISE_CONFIG='mise.toml'
readonly STAGED_GO_LIB_MISE_PIN='scripts/lib-mise-pin.sh'
readonly STAGED_GO_MOD='go.mod'
readonly STAGED_GO_DEFAULT_HUP=129
readonly STAGED_GO_DEFAULT_INT=130
readonly STAGED_GO_DEFAULT_TERM=143

staged_go_top="$(cd -- "$(git rev-parse --show-toplevel)" && pwd -P)"
staged_go_snapshot=''
staged_go_prefix=''
staged_go_symlink_list=''

# Restore signal traps cleared by run_with_timeout/run_step so parent EXIT
# cleanup removes the staged snapshot on SIGHUP/SIGINT/SIGTERM.
staged_go_install_signal_traps() {
	trap 'exit "${SIGNAL_STATUS_HUP:-$STAGED_GO_DEFAULT_HUP}"' HUP
	trap 'exit "${SIGNAL_STATUS_INT:-$STAGED_GO_DEFAULT_INT}"' INT
	trap 'exit "${SIGNAL_STATUS_TERM:-$STAGED_GO_DEFAULT_TERM}"' TERM
}

# Cleanup only this invocation's scratch snapshot directory while preserving $?.
# shellcheck disable=SC2329  # invoked via EXIT trap
staged_go_cleanup() {
	local rc=$?
	if [ -n "$staged_go_symlink_list" ]; then
		case "$staged_go_symlink_list" in
		*/serverpro-symlinks.*) rm -f -- "$staged_go_symlink_list" ;;
		esac
	fi
	if [ -n "$staged_go_snapshot" ] && [ -n "$staged_go_prefix" ]; then
		case "$staged_go_snapshot" in
		*/"${staged_go_prefix}".*) rm -rf -- "$staged_go_snapshot" ;;
		esac
	fi
	return "$rc"
}

# Fail closed when a required Go control file is missing, empty, or symlinked in index.
staged_go_require_index_file() {
	local path="$1" entry
	entry="$(staged_git ls-files -s -- "$path")"
	case "$entry" in
	100644\ * | 100755\ *) ;;
	*)
		echo "pre-commit: $path must be a tracked regular file in the staged index" >&2
		exit 1
		;;
	esac
	if [ "$(staged_git cat-file -s ":$path")" -eq 0 ]; then
		echo "pre-commit: staged $path is empty" >&2
		exit 1
	fi
}

# Scan the staged index once, failing closed on any symlink (120000) and
# optionally writing regular tracked paths (100644/100755) NUL-separated to $1.
staged_go_scan_index() {
	local export_list="${1:-}" raw_list entry mode path
	raw_list="$(mktemp "${TMPDIR:-/tmp}/serverpro-symlinks.XXXXXX")" || return 1
	trap 'rm -f -- "${raw_list:-}"' RETURN
	if [ -n "$export_list" ]; then
		: >"$export_list"
	fi
	staged_git ls-files --stage -z >"$raw_list"
	while IFS= read -r -d '' entry; do
		mode="${entry%% *}"
		path="${entry#*	}"
		if [ "$mode" = '120000' ]; then
			echo "pre-commit: staged symlink not allowed: $path" >&2
			exit 1
		fi
		if [ -n "$export_list" ]; then
			case "$mode" in
			100644 | 100755) printf '%s\0' "$path" >>"$export_list" ;;
			esac
		fi
	done <"$raw_list"
}

# Fail closed on any staged symlink (including replacing a directory with a symlink).
staged_go_reject_symlinks() {
	staged_go_scan_index
}

# Export regular staged files into an isolated snapshot, rejecting any staged
# symlinks, and prepend the pinned Go binary from staged mise.toml.
staged_go_setup_snapshot() {
	local prefix="$1" export_list go_pin required
	staged_go_prefix="$prefix"
	staged_go_snapshot="$(mktemp -d "${TMPDIR:-/tmp}/${prefix}.XXXXXX")"
	trap staged_go_cleanup EXIT
	staged_go_install_signal_traps
	staged_go_snapshot="$(cd -- "$staged_go_snapshot" && pwd -P)"

	staged_go_require_index_file "$STAGED_GO_MISE_CONFIG"
	staged_go_require_index_file "$STAGED_GO_LIB_MISE_PIN"
	staged_go_require_index_file "$STAGED_GO_MOD"

	export_list="$staged_go_snapshot/.staged-export"
	staged_go_scan_index "$export_list"

	if [ ! -s "$export_list" ]; then
		echo 'pre-commit: staged index exported no files' >&2
		exit 1
	fi
	staged_git checkout-index -f -z --stdin --prefix="$staged_go_snapshot/" <"$export_list"
	rm -f -- "$export_list"

	for required in "$STAGED_GO_MISE_CONFIG" "$STAGED_GO_LIB_MISE_PIN" "$STAGED_GO_MOD"; do
		if [ ! -s "$staged_go_snapshot/$required" ] || [ -L "$staged_go_snapshot/$required" ]; then
			echo "pre-commit: staged $required is missing, empty, or a symlink" >&2
			exit 1
		fi
	done

	# shellcheck source=scripts/lib-mise-pin.sh
	. "$staged_go_snapshot/$STAGED_GO_LIB_MISE_PIN"
	go_pin="$(parse_mise_pin "$staged_go_snapshot/$STAGED_GO_MISE_CONFIG" go)"
	prepend_pinned_mise_paths "$staged_go_snapshot" "go@$go_pin"
	unset GOROOT
	export GOENV=off
	export MISE_IGNORED_CONFIG_PATHS="${MISE_IGNORED_CONFIG_PATHS:+$MISE_IGNORED_CONFIG_PATHS:}$staged_go_top"
	require_pinned_tool go "$go_pin" 'version' 's/^go version go\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p'
}
