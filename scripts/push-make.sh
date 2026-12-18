#!/bin/sh
# Shared by the Make-based push gates so a range can cross the introduction
# of pinned tools without letting their later removal restore unpinned builds.
# shellcheck source=.githooks/lib/helpers.sh
. "${HOOK_HELPERS:?run from .githooks (scripts/setup-hooks)}"
# shellcheck source=scripts/clean-git-env.sh
. "$(dirname -- "$0")/../../scripts/clean-git-env.sh"

# Run pinned Make inside the checked-out worktree (already entered via at_sha).
# Kept named make_at_commit so stack audits trace `make <target>` through the wrapper.
make_at_commit() (
	sha=$1
	shift
	# Clear stale host GOROOT/GOENV so pinned toolchains from each commit resolve cleanly.
	unset GOROOT
	export GOENV=off
	runner=scripts/run-pinned-make.sh
	history=$(git log --full-history -1 --format=%H "$sha" -- "$runner") || return 1
	if [ -n "$history" ]; then
		bash "$runner" "$@"
		return
	fi
	shallow=$(git rev-parse --is-shallow-repository) || return 1
	if [ "$shallow" != false ]; then
		echo >&2 "pre-push: fetch full history to verify the legacy build at $sha"
		return 1
	fi
	make "$@"
)
