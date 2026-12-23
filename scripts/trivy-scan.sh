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
readonly TRIVY_SEVERITIES='UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL'
readonly TRIVY_TIMEOUT='180s'
readonly TRIVY_INSTALL_HINT='install trivy >= 0.76.2 (https://trivy.dev/), e.g. brew install trivy'
readonly SCRATCH_PREFIX='serverpro-trivy-scan'
readonly SIGNAL_STATUS_HUP=129
readonly SIGNAL_STATUS_INT=130
readonly SIGNAL_STATUS_TERM=143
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
	out="$("$TRIVY_BIN" --version 2>&1 || true)"
	if ! [[ "$out" =~ ([0-9]+(\.[0-9]+)+) ]]; then
		echo >&2 "trivy-scan: cannot read the $TRIVY_BIN version from '$TRIVY_BIN --version'"
		exit 1
	fi
	version="${BASH_REMATCH[1]}"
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

# Refuse tracked Trivy config or ignore files so waivers cannot enter unreviewed.
while IFS= read -r -d '' path; do
	base="${path##*/}"
	for disallowed in "${DISALLOWED_FILES[@]}"; do
		if [ "$base" = "$disallowed" ]; then
			echo >&2 "trivy-scan: tracked $path is not allowed at ${target_sha:0:12}; waivers require review"
			exit 1
		fi
	done
done < <(git ls-tree -r -z --name-only "$target_sha")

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
export_list="$tmp/export"
mkdir "$tree" "$empty"
: >"$export_list"

# Export only regular tracked blobs so symlinks and untracked files never enter the scan.
while IFS= read -r -d '' entry; do
	mode="${entry%% *}"
	path="${entry#*$'\t'}"
	case "$mode" in
	100644 | 100755) printf '%s\0' "$path" >>"$export_list" ;;
	esac
done < <(git ls-tree -r -z "$target_sha")

if [ ! -s "$export_list" ]; then
	echo >&2 "trivy-scan: commit ${target_sha:0:12} has no regular tracked files to scan"
	exit 1
fi

GIT_INDEX_FILE="$tmp/index" git read-tree "$target_sha"
GIT_INDEX_FILE="$tmp/index" git checkout-index -f -z --stdin --prefix="$tree/" <"$export_list"

# Run from an empty directory with cleared Trivy env overrides and empty config flags
# so neither working-tree files nor host env vars can suppress findings.
(
	cd "$empty"
	env \
		-u TRIVY_CONFIG \
		-u TRIVY_IGNOREFILE \
		-u TRIVY_SECRET_CONFIG \
		-u TRIVY_EXIT_CODE \
		-u TRIVY_SEVERITY \
		-u TRIVY_SCANNERS \
		-u TRIVY_SKIP_DIRS \
		-u TRIVY_SKIP_FILES \
		-u TRIVY_IGNORE_UNFIXED \
		-u TRIVY_IGNORE_STATUS \
		-u TRIVY_SKIP_DB_UPDATE \
		"$TRIVY_BIN" fs \
		--config '' \
		--ignorefile '' \
		--secret-config '' \
		--scanners "$TRIVY_SCANNERS" \
		--severity "$TRIVY_SEVERITIES" \
		--exit-code 1 \
		--no-progress \
		--disable-telemetry \
		--skip-version-check \
		--timeout "$TRIVY_TIMEOUT" \
		"$tree"
)
