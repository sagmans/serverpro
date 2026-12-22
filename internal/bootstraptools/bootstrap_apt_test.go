package bootstraptools

import (
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/hostplatform"
	"github.com/sagmans/serverpro/internal/testutil"
)

func runBootstrapAPTUpdate(t *testing.T, lockedAttempts int, failure string) testutil.APTUpdateRun {
	t.Helper()
	return testutil.RunAPTUpdate(t, lockedAttempts, failure, hostplatform.APTListsLockError, func(_, _ string, env []string) (int, string, string) {
		return runHelper(t, `apt_update`, append(manifestEnv(), env...)...)
	})
}

func TestShellAPTUpdateWaitsForListsLockThenSucceeds(t *testing.T) {
	run := runBootstrapAPTUpdate(t, 2, "")
	testutil.AssertAPTUpdateWaitsThenSucceeds(t, run, hostplatform.APTLockTimeoutSeconds, hostplatform.APTListsLockRetrySeconds)
}

func TestShellAPTUpdateGivesUpAfterBudget(t *testing.T) {
	run := runBootstrapAPTUpdate(t, testutil.APTAlwaysLocked, "")
	testutil.AssertAPTUpdateBudgetExhausted(t, run, hostplatform.APTLockTimeoutSeconds, hostplatform.APTListsLockRetrySeconds, hostplatform.APTListsLockError)
}

func TestShellAPTUpdateFailsFastOnOtherErrors(t *testing.T) {
	run := runBootstrapAPTUpdate(t, 0, testutil.APTRepositoryError)
	testutil.AssertAPTUpdateFailsFast(t, run, testutil.APTRepositoryError)
}

// TestShellBootstrapSecondsEnvRejectsUnsafeWaits keeps the wait settings to
// positive decimal seconds: zero would retry without spending the budget.
func TestShellBootstrapSecondsEnvRejectsUnsafeWaits(t *testing.T) {
	assertShellValidator(t, `SERVERPRO_TEST_SECONDS="$TESTVAL" bootstrap_seconds_env SERVERPRO_TEST_SECONDS`, []validatorCase{
		{"budget", "300", false},
		{"interval", "5", false},
		{"zero", "0", true},
		{"leading-zero", "05", true},
		{"negative", "-5", true},
		{"fraction", "1.5", true},
		{"empty", "", true},
	})
}

func TestManagedPackageRefreshCommand(t *testing.T) {
	if got, want := ManagedPackageRefreshCommand(), hostplatform.APTUpdateShellFunction()+"apt_update"; got != want {
		t.Fatalf("ManagedPackageRefreshCommand() = %q, want the shared apt_update helper and its call", got)
	}
}

// TestBootstrapScriptRoutesDpkgLockWaitsThroughAPTGet keeps the dpkg-lock
// budget in one helper fed by the manifest, so no call site can drift back to
// a literal timeout or skip the wait.
func TestBootstrapScriptRoutesDpkgLockWaitsThroughAPTGet(t *testing.T) {
	if got := strings.Count(installScript, "-o DPkg::Lock::Timeout"); got != 1 {
		t.Fatalf("DPkg::Lock::Timeout appears %d times, want only inside apt_get", got)
	}
	if !strings.Contains(installScript, `apt-get -o DPkg::Lock::Timeout="${timeout}" "$@"`) {
		t.Fatal("apt_get must pass the manifest lock timeout")
	}
}
