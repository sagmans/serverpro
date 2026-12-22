package lifecycle

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func newKeyConvergenceRunner(t *testing.T) func(string) string {
	t.Helper()
	script := `set -eu
TARGET_USER=fixture
TARGET_GID=fixture
ssh_dir="${TEST_SSH_DIR}"
runuser() {
  shift
  shift
  if [ "${1:-}" = -- ]; then shift; fi
  "$@"
}
chown() { :; }
` + managedKeySelectionScript(managedAccountKeyName, legacyManagedAccountKeyName) +
		sshKeyConvergenceScript("serverpro fixture key") +
		`printf '%s\n' "${key_name}"`

	return func(dir string) string {
		t.Helper()
		cmd := exec.Command("sh", "-s")
		cmd.Stdin = strings.NewReader(script)
		cmd.Env = append(os.Environ(), "TEST_SSH_DIR="+dir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("key convergence failed: %v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
}

func assertKeyFileModes(t *testing.T, keyPath string) {
	t.Helper()
	for path, wantMode := range map[string]os.FileMode{keyPath: 0o600, keyPath + ".pub": 0o644} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != wantMode {
			t.Fatalf("%s mode = %o, want %o", path, info.Mode().Perm(), wantMode)
		}
	}
}

func assertValidECDSA384PubFile(t *testing.T, pubPath, label string) {
	t.Helper()
	pub, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parseSSHPublicKey(string(pub)); !ok || !strings.HasPrefix(string(pub), sshKeyTypeECDSA384+" ") {
		t.Fatalf("%s = %q, want valid %s", label, pub, sshKeyTypeECDSA384)
	}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestSSHKeyConvergenceHandlesFreshECDSA384RerunMissingPubAndLegacyEd25519(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen unavailable")
	}
	run := newKeyConvergenceRunner(t)
	sshDir := t.TempDir()

	// Fresh host generates an ECDSA P-384 key at id_ecdsa.
	if got := run(sshDir); got != managedAccountKeyName {
		t.Fatalf("fresh key name = %q, want %q", got, managedAccountKeyName)
	}
	keyPath := filepath.Join(sshDir, managedAccountKeyName)
	privateBefore := readTestFile(t, keyPath)
	assertKeyFileModes(t, keyPath)
	assertValidECDSA384PubFile(t, keyPath+".pub", "fresh public key")

	// Rerun preserves existing private key bytes.
	run(sshDir)
	if readTestFile(t, keyPath) != privateBefore {
		t.Fatal("rerun replaced existing private key")
	}

	// Missing .pub file is regenerated from the existing private key.
	if err := os.Remove(keyPath + ".pub"); err != nil {
		t.Fatal(err)
	}
	run(sshDir)
	assertValidECDSA384PubFile(t, keyPath+".pub", "regenerated public key")

	// Already-provisioned legacy host with id_ed25519 preserves it cleanly.
	legacyDir := t.TempDir()
	legacyKey := filepath.Join(legacyDir, legacyManagedAccountKeyName)
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "legacy key", "-f", legacyKey).CombinedOutput(); err != nil {
		t.Fatalf("seed legacy ed25519 key: %v: %s", err, out)
	}
	legacyPrivBefore := readTestFile(t, legacyKey)
	if got := run(legacyDir); got != legacyManagedAccountKeyName {
		t.Fatalf("legacy host key name = %q, want %q", got, legacyManagedAccountKeyName)
	}
	if readTestFile(t, legacyKey) != legacyPrivBefore {
		t.Fatal("legacy ed25519 key was overwritten")
	}
	if _, err := os.Stat(filepath.Join(legacyDir, managedAccountKeyName)); !os.IsNotExist(err) {
		t.Fatalf("legacy host unexpectedly created %s: %v", managedAccountKeyName, err)
	}
}

func TestGitHubKnownHostsScriptPinsEd25519AndRSAIdempotently(t *testing.T) {
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	script := `set -eu
known_hosts_path="${TEST_KNOWN_HOSTS}"
touch "${known_hosts_path}"
` + githubKnownHostsScript("github.com", "[ssh.github.com]:443")

	for range 2 {
		cmd := exec.Command("sh", "-s")
		cmd.Stdin = strings.NewReader(script)
		cmd.Env = append(os.Environ(), "TEST_KNOWN_HOSTS="+knownHosts)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("known_hosts script failed: %v: %s", err, out)
		}
	}

	raw := readTestFile(t, knownHosts)
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	wantLines := []string{
		"github.com " + githubEd25519HostKey,
		"github.com " + githubRSAHostKey,
		"[ssh.github.com]:443 " + githubEd25519HostKey,
		"[ssh.github.com]:443 " + githubRSAHostKey,
	}
	if len(lines) != len(wantLines) {
		t.Fatalf("known_hosts has %d lines, want %d:\n%s", len(lines), len(wantLines), raw)
	}
	for i, want := range wantLines {
		if lines[i] != want {
			t.Fatalf("line %d = %q, want %q", i, lines[i], want)
		}
	}
}

type accountKeyTestHarness struct {
	decoyHome string
	binDir    string
}

func newAccountKeyTestHarness(t *testing.T) accountKeyTestHarness {
	t.Helper()
	h := accountKeyTestHarness{decoyHome: t.TempDir(), binDir: t.TempDir()}
	writeStub := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(h.binDir, name), []byte("#!/bin/sh\n"+body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeStub("getent", `printf '%s:x:1000:1000::%s:/bin/sh\n' "$2" "$FIXTURE_HOME"`)
	writeStub("runuser", `shift; shift; if [ "${1:-}" = -- ]; then shift; fi; exec "$@"`)
	writeStub("chown", "exit 0\n")
	writeStub("install", `if [ "${1:-}" = -d ]; then
  for last do :; done
  mkdir -p "$last"
  chmod 0700 "$last"
else
  while [ "$#" -gt 2 ]; do shift; done
  cp "$1" "$2"
  chmod 0600 "$2"
fi
`)
	// Reuse the package's fail-closed git stub with a decoy HOME so full-script
	// runs can never touch host or XDG Git configuration.
	if err := os.WriteFile(filepath.Join(h.binDir, "git"), []byte(rewriteFixtureGitStub), 0o700); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h accountKeyTestHarness) run(home string, deployRepo *githubSSHRepo) (string, error) {
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(gitAccountKeyScript("fixture", deployRepo))
	cmd.Env = append(os.Environ(),
		"HOME="+h.decoyHome,
		"XDG_CONFIG_HOME="+filepath.Join(h.decoyHome, "xdg"),
		"FIXTURE_HOME="+home,
		"PATH="+h.binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
	)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func setupFixtureSSHDir(t *testing.T, configContent string) (string, string) {
	t.Helper()
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(configContent), 0o600); err != nil {
		t.Fatal(err)
	}
	return home, sshDir
}

func seedFixtureKey(t *testing.T, keyPath string, extraArgs ...string) {
	t.Helper()
	args := append([]string{"-q"}, extraArgs...)
	args = append(args, "-N", "", "-f", keyPath)
	if out, err := exec.Command("ssh-keygen", args...).CombinedOutput(); err != nil {
		t.Fatalf("seed %s: %v: %s", keyPath, err, out)
	}
}

func TestAccountKeySelectionAndConfigConvergenceHandlesRotationCoexistenceAndMalformedBlock(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen unavailable")
	}
	h := newAccountKeyTestHarness(t)
	legacyBlock := "Host unrelated.example.com\n  User deploy\n\n" +
		gitAccountSSHBlockMarker + "\nHost github.com\n  HostName github.com\n  User git\n  IdentityFile ~/.ssh/id_ed25519\n  IdentitiesOnly yes\n"

	// Coexistence: legacy id_ed25519 pinned in config stays selected even when
	// an unrelated id_ecdsa file also exists in ~/.ssh.
	t.Run("coexistence-keeps-pinned-legacy-key", func(t *testing.T) {
		home, sshDir := setupFixtureSSHDir(t, legacyBlock)
		seedFixtureKey(t, filepath.Join(sshDir, "id_ed25519"), "-t", "ed25519", "-C", "legacy")
		seedFixtureKey(t, filepath.Join(sshDir, "id_ecdsa"), "-t", "ecdsa", "-b", "384", "-C", "unrelated")
		got, err := h.run(home, nil)
		if err != nil {
			t.Fatalf("coexistence run failed: %v: %s", err, got)
		}
		wantPub := strings.TrimSpace(readTestFile(t, filepath.Join(sshDir, legacyManagedAccountKeyName+".pub")))
		if got != wantPub {
			t.Fatalf("returned pubkey = %q, want legacy %q", got, wantPub)
		}
		if cfg := readTestFile(t, filepath.Join(sshDir, "config")); cfg != legacyBlock {
			t.Fatalf("config unexpectedly changed:\n%s", cfg)
		}
	})

	// Rotation: removing id_ed25519* and rerunning generates id_ecdsa and
	// atomically rewrites IdentityFile inside the managed block without
	// touching other hosts or leaving staging files behind.
	t.Run("rotation-updates-identityfile-in-managed-block", func(t *testing.T) {
		home, sshDir := setupFixtureSSHDir(t, legacyBlock)
		got, err := h.run(home, nil)
		if err != nil {
			t.Fatalf("rotation run failed: %v: %s", err, got)
		}
		wantPub := strings.TrimSpace(readTestFile(t, filepath.Join(sshDir, managedAccountKeyName+".pub")))
		if got != wantPub || !strings.HasPrefix(got, "ecdsa-sha2-nistp384 ") {
			t.Fatalf("rotated pubkey = %q, want ecdsa-384 %q", got, wantPub)
		}
		cfg := readTestFile(t, filepath.Join(sshDir, "config"))
		if !strings.Contains(cfg, "Host unrelated.example.com") {
			t.Fatalf("unrelated host dropped:\n%s", cfg)
		}
		if !strings.Contains(cfg, "  IdentityFile ~/.ssh/id_ecdsa\n") || strings.Contains(cfg, "id_ed25519") {
			t.Fatalf("config IdentityFile not updated:\n%s", cfg)
		}
		if matches, err := filepath.Glob(filepath.Join(sshDir, "config.serverpro.*")); err != nil || len(matches) != 0 {
			t.Fatalf("staging files left behind: %v %v", matches, err)
		}
	})

	// Deploy-to-account migration re-reads managed_identity after deployCleanup
	// so even if a pre-existing corrupted deploy block swallows the account
	// block, convergence re-appends a valid github.com stanza instead of skipping.
	t.Run("deploy-cleanup-rechecks-managed-account-block", func(t *testing.T) {
		repo := &githubSSHRepo{url: "git@github.com:acme/app.git", owner: "acme", name: "app"}
		corruptedDeployThenAccount := "# serverpro git deploy access acme/app\nHost serverpro-github-acme-app\n  HostName github.com\n\n" +
			gitAccountSSHBlockMarker + "\nHost github.com\n  HostName github.com\n  User git\n  IdentityFile ~/.ssh/id_ecdsa\n  IdentitiesOnly yes\n"
		home, sshDir := setupFixtureSSHDir(t, corruptedDeployThenAccount)
		if out, err := h.run(home, repo); err != nil {
			t.Fatalf("deploy migration failed: %v: %s", err, out)
		}
		cfg := readTestFile(t, filepath.Join(sshDir, "config"))
		if !strings.Contains(cfg, gitAccountSSHBlockMarker+"\nHost github.com\n") || !strings.Contains(cfg, "  IdentityFile ~/.ssh/id_ecdsa\n") {
			t.Fatalf("account block not re-appended after deploy cleanup:\n%s", cfg)
		}
	})

	assertMalformedAccountBlocksFailClosed(t, h, legacyBlock)
}

func assertMalformedAccountBlocksFailClosed(t *testing.T, h accountKeyTestHarness, legacyBlock string) {
	t.Helper()
	// Malformed/incomplete/duplicate managed blocks fail closed BEFORE key
	// generation and never bleed into a subsequent Host or Match stanza.
	for _, tc := range []struct {
		name, content string
	}{
		{
			name:    "incomplete-at-eof",
			content: gitAccountSSHBlockMarker + "\nHost github.com\n  IdentityFile ~/.ssh/id_ed25519\n",
		},
		{
			name: "incomplete-before-next-host-stanza",
			content: gitAccountSSHBlockMarker + "\nHost github.com\n  HostName github.com\n  User git\n  IdentityFile ~/.ssh/id_ed25519\n\n" +
				"Host gitlab.com\n  HostName gitlab.com\n  User git\n  IdentityFile ~/.ssh/id_gitlab\n  IdentitiesOnly yes\n",
		},
		{
			name: "indented-host-stanza-without-blank-line",
			content: gitAccountSSHBlockMarker + "\nHost github.com\n  HostName github.com\n  User git\n  IdentityFile ~/.ssh/id_ed25519\n" +
				"  Host gitlab.com\n  IdentityFile ~/.ssh/id_gitlab\n  IdentitiesOnly yes\n",
		},
		{
			name: "indented-match-stanza-without-blank-line",
			content: gitAccountSSHBlockMarker + "\nHost github.com\n  IdentityFile ~/.ssh/id_ed25519\n" +
				"  Match all\n  IdentitiesOnly yes\n",
		},
		{
			name:    "case-variant-identityfile",
			content: gitAccountSSHBlockMarker + "\nHost github.com\n  IdentityFile ~/.ssh/id_ed25519\n  identityfile ~/.ssh/extra\n  IdentitiesOnly yes\n",
		},
		{
			name:    "equals-form-identityfile",
			content: gitAccountSSHBlockMarker + "\nHost github.com\n  IdentityFile=~/.ssh/id_ed25519\n  IdentitiesOnly yes\n",
		},
		{
			name:    "empty-identity-file",
			content: gitAccountSSHBlockMarker + "\nHost github.com\n  IdentityFile \n  IdentitiesOnly yes\n",
		},
		{
			name:    "duplicate-managed-marker",
			content: legacyBlock + "\n" + legacyBlock,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, sshDir := setupFixtureSSHDir(t, tc.content)
			if out, err := h.run(home, nil); err == nil {
				t.Fatalf("%s should fail closed, got %q", tc.name, out)
			}
			if cfg := readTestFile(t, filepath.Join(sshDir, "config")); cfg != tc.content {
				t.Fatalf("%s mutated config:\n%s", tc.name, cfg)
			}
			if _, err := os.Stat(filepath.Join(sshDir, managedAccountKeyName)); !os.IsNotExist(err) {
				t.Fatalf("%s generated a key before failing closed: %v", tc.name, err)
			}
		})
	}
}
