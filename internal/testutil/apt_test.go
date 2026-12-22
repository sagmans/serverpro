package testutil

import (
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

const aptHarnessScript = `#!/bin/sh
set -eu
retries=0
while :; do
  set +e
  out=$(apt-get 2>&1)
  rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    printf '%s\n' "$out"
    exit 0
  fi
  case "$out" in
    *"$LOCK_ERROR"*)
      if [ "$retries" -eq 0 ]; then
        printf 'waiting up to %s seconds for apt\n' "$LOCK_TIMEOUT" >&2
      fi
      if [ "$retries" -ge "$MAX_SLEEPS" ]; then
        printf 'apt package lists stayed locked for %s seconds: %s\n' "$LOCK_TIMEOUT" "$LOCK_ERROR" >&2
        exit "$rc"
      fi
      sleep "$RETRY_SECONDS"
      retries=$((retries + 1))
      ;;
    *)
      printf '%s\n' "$out" >&2
      exit "$rc"
      ;;
  esac
done
`

func TestAPTHarnessHelpers(t *testing.T) {
	const (
		lockError    = "Could not get lock /var/lib/apt/lists/lock"
		lockTimeout  = 10
		retrySeconds = 5
	)
	runHarness := func(lockedAttempts int, failure string) APTUpdateRun {
		return RunAPTUpdate(t, lockedAttempts, failure, lockError, func(dir, _ string, env []string) (int, string, string) {
			runner := filepath.Join(dir, "apt-harness.sh")
			WritePrivateExecutable(t, runner, aptHarnessScript)
			AssertPrivateFileMode(t, runner, 0o700)
			cmd := exec.Command(runner)
			cmd.Env = append(env,
				"LOCK_TIMEOUT="+strconv.Itoa(lockTimeout),
				"RETRY_SECONDS="+strconv.Itoa(retrySeconds),
				"MAX_SLEEPS="+strconv.Itoa(lockTimeout/retrySeconds),
			)
			return RunExecCapture(t, cmd)
		})
	}
	AssertAPTUpdateWaitsThenSucceeds(t, runHarness(2, ""), lockTimeout, retrySeconds)
	AssertAPTUpdateBudgetExhausted(t, runHarness(APTAlwaysLocked, ""), lockTimeout, retrySeconds, lockError)
	AssertAPTUpdateFailsFast(t, runHarness(0, APTRepositoryError), APTRepositoryError)
}
