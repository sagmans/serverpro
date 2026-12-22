package tailscaletools

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/hostplatform"
	"github.com/sagmans/serverpro/internal/testutil"
)

// runTailscaleAPTUpdate sources the rendered updater so apt_update runs with
// the exact values UpdateScript ships; a fake sleep keeps the full budget fast.
func runTailscaleAPTUpdate(t *testing.T, lockedAttempts int, failure string) testutil.APTUpdateRun {
	t.Helper()
	return testutil.RunAPTUpdate(t, lockedAttempts, failure, hostplatform.APTListsLockError, func(dir, _ string, env []string) (int, string, string) {
		scriptPath := filepath.Join(dir, "update.sh")
		if err := os.WriteFile(scriptPath, []byte(UpdateScript()), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", "-s", "--", scriptPath)
		cmd.Stdin = strings.NewReader(`source "$1"; apt_update`)
		cmd.Env = append(append(os.Environ(), "SERVERPRO_TAILSCALE_SOURCE_ONLY=1"), env...)
		return testutil.RunExecCapture(t, cmd)
	})
}

func TestUpdateScriptAPTUpdateWaitsForListsLockThenSucceeds(t *testing.T) {
	run := runTailscaleAPTUpdate(t, 2, "")
	testutil.AssertAPTUpdateWaitsThenSucceeds(t, run, hostplatform.APTLockTimeoutSeconds, hostplatform.APTListsLockRetrySeconds)
}

func TestUpdateScriptAPTUpdateGivesUpAfterBudget(t *testing.T) {
	run := runTailscaleAPTUpdate(t, testutil.APTAlwaysLocked, "")
	testutil.AssertAPTUpdateBudgetExhausted(t, run, hostplatform.APTLockTimeoutSeconds, hostplatform.APTListsLockRetrySeconds, hostplatform.APTListsLockError)
}

func TestUpdateScriptAPTUpdateFailsFastOnOtherErrors(t *testing.T) {
	run := runTailscaleAPTUpdate(t, 0, testutil.APTRepositoryError)
	testutil.AssertAPTUpdateFailsFast(t, run, testutil.APTRepositoryError)
}

// TestUpdateScriptShipsSharedAPTWaitValues keeps the updater on the
// host-wide budget instead of a copied literal.
func TestUpdateScriptShipsSharedAPTWaitValues(t *testing.T) {
	script := UpdateScript()
	for _, want := range []string{
		"SERVERPRO_TAILSCALE_APT_LOCK_TIMEOUT='" + strconv.Itoa(hostplatform.APTLockTimeoutSeconds) + "'",
		"SERVERPRO_TAILSCALE_APT_LISTS_LOCK_RETRY_SECONDS='" + strconv.Itoa(hostplatform.APTListsLockRetrySeconds) + "'",
		"SERVERPRO_TAILSCALE_APT_LISTS_LOCK_ERROR='" + hostplatform.APTListsLockError + "'",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("update script missing %q", want)
		}
	}
	if strings.Contains(script, "Lock::Timeout=300") {
		t.Fatal("update script still carries a literal lock timeout")
	}
}
