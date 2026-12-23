// Package testutil provides isolated execution fixtures shared across package test suites.
package testutil

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	// APTFailureStatus is apt-get's exit code on lock contention or repository errors.
	APTFailureStatus = 100
	// APTSuccessOutput is stdout printed by fake apt-get after acquiring locks.
	APTSuccessOutput = "Reading package lists..."
	// APTRepositoryError simulates a non-retryable repository failure.
	APTRepositoryError = "E: The repository 'https://example.invalid noble Release' does not have a Release file."
	// APTAlwaysLocked exceeds any retry budget when passed as lockedAttempts.
	APTAlwaysLocked = 1000
)

const fakeAPTGetScript = `#!/bin/sh
set -eu
count=$(cat "$APT_CALLS" 2>/dev/null || printf 0)
count=$((count + 1))
printf '%s' "$count" > "$APT_CALLS"
printf '%s' "${LC_ALL:-unset}" > "$APT_LOCALE"
if [ "$count" -le "$LOCKED_ATTEMPTS" ]; then
  printf 'E: %s. It is held by process 42 (apt-get)\nE: Unable to lock directory /var/lib/apt/lists/\n' "$LOCK_ERROR" >&2
  exit "$FAILURE_STATUS"
fi
if [ -n "$APT_FAILURE" ]; then
  printf '%s\n' "$APT_FAILURE" >&2
  exit "$FAILURE_STATUS"
fi
printf '%s\n' "$SUCCESS_OUTPUT"
`

const fakeSleepScript = `#!/bin/sh
set -eu
printf '%s\n' "$1" >> "$SLEEP_LOG"
`

// APTUpdateRun holds the captured exit code, streams, call count, sleep durations, and locale.
type APTUpdateRun struct {
	Status         int
	Stdout, Stderr string
	Calls          int
	Sleeps         []string
	Locale         string
}

// RunAPTUpdate creates fake apt-get and sleep binaries in a temp dir and invokes runFn with prepared env vars.
func RunAPTUpdate(t *testing.T, lockedAttempts int, failure, lockError string, runFn func(dir, binDir string, env []string) (int, string, string)) APTUpdateRun {
	t.Helper()
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.Mkdir(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"apt-get": fakeAPTGetScript, "sleep": fakeSleepScript} {
		WritePrivateExecutable(t, filepath.Join(binDir, name), body)
	}
	callsPath := filepath.Join(dir, "calls")
	localePath := filepath.Join(dir, "locale")
	sleepLog := filepath.Join(dir, "sleeps")
	env := []string{
		"PATH=" + binDir + ":" + os.Getenv("PATH"),
		"APT_CALLS=" + callsPath,
		"APT_LOCALE=" + localePath,
		"SLEEP_LOG=" + sleepLog,
		"LOCKED_ATTEMPTS=" + strconv.Itoa(lockedAttempts),
		"APT_FAILURE=" + failure,
		"LOCK_ERROR=" + lockError,
		"FAILURE_STATUS=" + strconv.Itoa(APTFailureStatus),
		"SUCCESS_OUTPUT=" + APTSuccessOutput,
	}
	code, stdout, stderr := runFn(dir, binDir, env)
	run := APTUpdateRun{Status: code, Stdout: stdout, Stderr: stderr}
	callsRaw, err := os.ReadFile(callsPath) //nolint:gosec // G304: test fixture output log created inside t.TempDir().
	if err != nil {
		t.Fatal(err)
	}
	if run.Calls, err = strconv.Atoi(strings.TrimSpace(string(callsRaw))); err != nil {
		t.Fatal(err)
	}
	if localeRaw, err := os.ReadFile(localePath); err == nil { //nolint:gosec // G304: test fixture output log created inside t.TempDir().
		run.Locale = string(localeRaw)
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if sleepsRaw, err := os.ReadFile(sleepLog); err == nil { //nolint:gosec // G304: test fixture output log created inside t.TempDir().
		run.Sleeps = strings.Fields(string(sleepsRaw))
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return run
}

// RunExecCapture runs cmd, captures stdout/stderr, and extracts the exit status cleanly.
func RunExecCapture(t *testing.T, cmd *exec.Cmd) (int, string, string) {
	t.Helper()
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run command: %v", err)
		}
		return exitErr.ExitCode(), stdout.String(), stderr.String()
	}
	return 0, stdout.String(), stderr.String()
}

// AssertAPTUpdateWaitsThenSucceeds verifies retry count, sleep interval, passthrough stdout, and lock notice.
func AssertAPTUpdateWaitsThenSucceeds(t *testing.T, run APTUpdateRun, lockTimeout, retrySeconds int) {
	t.Helper()
	if run.Status != 0 {
		t.Fatalf("exit = %d, want 0\nstderr: %s", run.Status, run.Stderr)
	}
	if run.Calls != 3 || len(run.Sleeps) != 2 || run.Sleeps[0] != strconv.Itoa(retrySeconds) {
		t.Fatalf("calls = %d, sleeps = %v; want 3 calls and 2 waits of %d seconds", run.Calls, run.Sleeps, retrySeconds)
	}
	if !strings.Contains(run.Stdout, APTSuccessOutput) {
		t.Fatalf("apt stdout was not passed through: %q", run.Stdout)
	}
	if strings.Count(run.Stderr, "waiting up to "+strconv.Itoa(lockTimeout)+" seconds") != 1 {
		t.Fatalf("want one wait notice on stderr, got %q", run.Stderr)
	}
}

// AssertAPTUpdateBudgetExhausted verifies apt_update aborts with apt's status after spending the retry budget.
func AssertAPTUpdateBudgetExhausted(t *testing.T, run APTUpdateRun, lockTimeout, retrySeconds int, lockError string) {
	t.Helper()
	if run.Status != APTFailureStatus {
		t.Fatalf("exit = %d, want apt's %d", run.Status, APTFailureStatus)
	}
	wantSleeps := lockTimeout / retrySeconds
	if len(run.Sleeps) != wantSleeps || run.Calls != wantSleeps+1 {
		t.Fatalf("calls = %d, sleeps = %d; want %d calls and %d sleeps", run.Calls, len(run.Sleeps), wantSleeps+1, wantSleeps)
	}
	if want := "apt package lists stayed locked for " + strconv.Itoa(lockTimeout) + " seconds"; !strings.Contains(run.Stderr, want) || !strings.Contains(run.Stderr, lockError) {
		t.Fatalf("stderr must carry apt's lock error and %q, got %q", want, run.Stderr)
	}
}

// AssertAPTUpdateFailsFast verifies non-lock failures return immediately without retries or lock wait notices.
func AssertAPTUpdateFailsFast(t *testing.T, run APTUpdateRun, expectedErr string) {
	t.Helper()
	if run.Status != APTFailureStatus {
		t.Fatalf("exit = %d, want apt's %d", run.Status, APTFailureStatus)
	}
	if run.Calls != 1 || len(run.Sleeps) != 0 {
		t.Fatalf("calls = %d, sleeps = %v; a non-lock failure must not retry", run.Calls, run.Sleeps)
	}
	if !strings.Contains(run.Stderr, expectedErr) || strings.Contains(run.Stderr, "waiting up to") {
		t.Fatalf("want only apt's own error on stderr, got %q", run.Stderr)
	}
}

// WritePrivateExecutable creates a 0700 fixture script without triggering G306 on WriteFile.
func WritePrivateExecutable(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o700); err != nil { //nolint:gosec // G302: test fixture stub script inside t.TempDir() requires owner execute bit (0700).
		t.Fatal(err)
	}
}

// AssertPrivateFileMode verifies that path exists and has exact permission bits want.
func AssertPrivateFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != want {
		t.Fatalf("mode = %o, want %o", info.Mode().Perm(), want)
	}
}
