#!/usr/bin/env bash
# Fail-closed Trivy filesystem scan for pushed commits. Runs vulnerability,
# secret, and misconfiguration checks against an isolated export of regular
# tracked files from the target commit so untracked files, symlinks, working-tree
# ignore files, or caller environment overrides cannot weaken the gate.
#
# Usage: trivy-scan.sh [commit <sha>]
set -euo pipefail

readonly TRIVY_BIN='trivy'
# Minimum version fixes golang.org/x/net (CVE-2026-78661, CVE-2026-97045),
# go-jose, and eMudhra intermediate CA distrust.
readonly TRIVY_MIN_VERSION='0.76.2'
readonly TRIVY_SCANNERS='vuln,secret,misconfig'
readonly TRIVY_PKG_TYPES='os,library'
readonly TRIVY_SEVERITIES='UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL'
# Paired with TRIVY_SCAN_TIMEOUT_SECONDS=240 in .githooks/pre-push.d/35-trivy-scan
# so the outer hook watchdog leaves 60s of headroom for pre-scan git work and
# Trivy can emit its own timeout diagnostic before being killed.
readonly TRIVY_TIMEOUT='180s'
readonly TRIVY_INSTALL_HINT="install trivy >= ${TRIVY_MIN_VERSION} (https://trivy.dev/), e.g. brew install trivy"
readonly SCRATCH_PREFIX='serverpro-trivy-scan'
readonly SIGNAL_STATUS_HUP=129
readonly SIGNAL_STATUS_INT=130
readonly SIGNAL_STATUS_TERM=143
# Lowercase names; compared against lowercased basenames so case-insensitive
# macOS filesystems cannot admit variants like Trivy.yaml.
readonly DISALLOWED_FILES=(
	'.trivyignore'
	'.trivyignore.yaml'
	'.trivyignore.yml'
	'trivy.yaml'
	'trivy-secret.yaml'
)

# Pure-bash dotted-version comparison so BSD/busybox hosts need no sort -V.
version_ge() {
	local i
	local -a a b
	[[ "$1" =~ ^[0-9]+(\.[0-9]+)*$ ]] || return 1
	[[ "$2" =~ ^[0-9]+(\.[0-9]+)*$ ]] || return 1
	IFS=. read -r -a a <<<"$1" || return 1
	IFS=. read -r -a b <<<"$2" || return 1
	for ((i = 0; i < ${#a[@]} || i < ${#b[@]}; i++)); do
		if ((10#${a[i]:-0} > 10#${b[i]:-0})); then return 0; fi
		if ((10#${a[i]:-0} < 10#${b[i]:-0})); then return 1; fi
	done
	return 0
}

require_trivy() {
	local out version
	if ! command -v "$TRIVY_BIN" >/dev/null 2>&1; then
		echo >&2 "trivy-scan: $TRIVY_BIN not found; $TRIVY_INSTALL_HINT"
		exit 1
	fi
	if ! out="$("$TRIVY_BIN" --version)"; then
		echo >&2 "trivy-scan: $TRIVY_BIN --version failed; $TRIVY_INSTALL_HINT"
		exit 1
	fi
	version="$(sed -n '1s/^Version: //p' <<<"$out")"
	if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
		echo >&2 "trivy-scan: cannot read an exact release version from '$TRIVY_BIN --version'"
		exit 1
	fi
	if ! version_ge "$version" "$TRIVY_MIN_VERSION"; then
		echo >&2 "trivy-scan: $TRIVY_BIN $version is older than the minimum $TRIVY_MIN_VERSION; $TRIVY_INSTALL_HINT"
		exit 1
	fi
}

case "$#" in
0)
	target_ref='HEAD'
	;;
2)
	if [ "$1" != 'commit' ]; then
		echo >&2 "usage: $0 [commit <sha>]"
		exit 2
	fi
	target_ref="$2"
	;;
*)
	echo >&2 "usage: $0 [commit <sha>]"
	exit 2
	;;
esac

target_sha="$(git rev-parse --verify -q "${target_ref}^{commit}")" || {
	echo >&2 "trivy-scan: unknown commit ${target_ref}"
	exit 1
}

require_trivy

tmp="$(mktemp -d "${TMPDIR:-/tmp}/${SCRATCH_PREFIX}.XXXXXX")"
# Remove only this invocation's scratch tree while preserving exit status.
# shellcheck disable=SC2329  # invoked via EXIT trap
cleanup() {
	local rc=$?
	case "${tmp:-}" in
	*/"${SCRATCH_PREFIX}".*) rm -rf -- "$tmp" ;;
	esac
	return "$rc"
}
trap cleanup EXIT
trap 'exit "$SIGNAL_STATUS_HUP"' HUP
trap 'exit "$SIGNAL_STATUS_INT"' INT
trap 'exit "$SIGNAL_STATUS_TERM"' TERM

tree="$tmp/tree"
empty="$tmp/empty"
entries="$tmp/entries"
export_list="$tmp/export"
mkdir "$tree" "$empty"

# Materialize git ls-tree output first so set -e fails closed on git errors
# (process substitution hides producer exit status under Bash).
git ls-tree -r -z "$target_sha" >"$entries"

# Single pass: reject disallowed config/waiver names across every entry mode
# (including symlinks and case variants) before exporting only regular blobs.
while IFS= read -r -d '' entry; do
	mode="${entry%% *}"
	path="${entry#*$'\t'}"
	base="${path##*/}"
	lower_base="$(printf '%s' "$base" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
	for disallowed in "${DISALLOWED_FILES[@]}"; do
		if [ "$lower_base" = "$disallowed" ]; then
			echo >&2 "trivy-scan: tracked $path is not allowed at ${target_sha:0:12}; waivers require review"
			exit 1
		fi
	done
	case "$mode" in
	100644 | 100755) printf '%s\0' "$path" ;;
	esac
done <"$entries" >"$export_list"

if [ ! -s "$export_list" ]; then
	echo >&2 "trivy-scan: commit ${target_sha:0:12} has no regular tracked files to scan"
	exit 1
fi

GIT_INDEX_FILE="$tmp/index" git read-tree "$target_sha"
GIT_INDEX_FILE="$tmp/index" git checkout-index -f -z --stdin --prefix="$tree/" <"$export_list"

# Strip every exported TRIVY_* variable dynamically so neither current nor future
# Trivy environment bindings can redirect caches/DBs, skip checks, or hide findings.
env_names="$(compgen -e)" || {
	echo >&2 "trivy-scan: cannot inspect environment variables"
	exit 1
}
env_args=()
while IFS= read -r name; do
	case "$name" in
	TRIVY_*) env_args+=(-u "$name") ;;
	esac
done <<<"$env_names"

# Run from an empty directory with empty config/ignore/policy flags so
# working-tree files cannot suppress findings either.
(
	cd "$empty"
	env ${env_args[@]+"${env_args[@]}"} \
		"$TRIVY_BIN" fs \
		--config '' \
		--ignorefile '' \
		--ignore-policy '' \
		--secret-config '' \
		--scanners "$TRIVY_SCANNERS" \
		--pkg-types "$TRIVY_PKG_TYPES" \
		--include-dev-deps \
		--severity "$TRIVY_SEVERITIES" \
		--exit-code 1 \
		--no-progress \
		--disable-telemetry \
		--skip-version-check \
		--timeout "$TRIVY_TIMEOUT" \
		"$tree"
)
