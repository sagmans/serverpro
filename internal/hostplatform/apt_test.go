package hostplatform

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/sagmans/serverpro/internal/testutil"
)

func runAPTUpdate(t *testing.T, interpreter string, lockedAttempts int, failure string) testutil.APTUpdateRun {
	t.Helper()
	if _, err := exec.LookPath(interpreter); err != nil {
		t.Skipf("%s is not available", interpreter)
	}
	return testutil.RunAPTUpdate(t, lockedAttempts, failure, APTListsLockError, func(dir, _ string, env []string) (int, string, string) {
		scriptPath := filepath.Join(dir, "update.sh")
		if err := os.WriteFile(scriptPath, []byte("set -eu\n"+APTUpdateShellFunction()+"apt_update\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(interpreter, scriptPath)
		cmd.Env = append(append(os.Environ(), env...), "LC_ALL=tr_TR.UTF-8")
		return testutil.RunExecCapture(t, cmd)
	})
}

// aptUpdateInterpreters covers dash, which runs the rendered scripts on
// Ubuntu, and bash, which runs them in the remote test harnesses.
var aptUpdateInterpreters = []string{"dash", "bash"}

func TestAPTUpdateShellFunctionWaitsForListsLockThenSucceeds(t *testing.T) {
	for _, interpreter := range aptUpdateInterpreters {
		t.Run(interpreter, func(t *testing.T) {
			run := runAPTUpdate(t, interpreter, 2, "")
			testutil.AssertAPTUpdateWaitsThenSucceeds(t, run, APTLockTimeoutSeconds, APTListsLockRetrySeconds)
			if run.Locale != "C" {
				t.Fatalf("apt-get ran under LC_ALL=%q, want C so lock error matching holds in non-English locales", run.Locale)
			}
		})
	}
}

func TestAPTUpdateShellFunctionGivesUpAfterBudget(t *testing.T) {
	for _, interpreter := range aptUpdateInterpreters {
		t.Run(interpreter, func(t *testing.T) {
			run := runAPTUpdate(t, interpreter, testutil.APTAlwaysLocked, "")
			testutil.AssertAPTUpdateBudgetExhausted(t, run, APTLockTimeoutSeconds, APTListsLockRetrySeconds, APTListsLockError)
		})
	}
}

func TestAPTUpdateShellFunctionFailsFastOnOtherErrors(t *testing.T) {
	for _, interpreter := range aptUpdateInterpreters {
		t.Run(interpreter, func(t *testing.T) {
			run := runAPTUpdate(t, interpreter, 0, testutil.APTRepositoryError)
			testutil.AssertAPTUpdateFailsFast(t, run, testutil.APTRepositoryError)
		})
	}
}

func TestAPTLockTimeoutOptionUsesSharedBudget(t *testing.T) {
	if got, want := APTLockTimeoutOption(), "DPkg::Lock::Timeout="+strconv.Itoa(APTLockTimeoutSeconds); got != want {
		t.Fatalf("APTLockTimeoutOption() = %q, want %q", got, want)
	}
	if APTLockTimeout.Seconds() != APTLockTimeoutSeconds {
		t.Fatalf("APTLockTimeout = %v, want %d seconds", APTLockTimeout, APTLockTimeoutSeconds)
	}
}
