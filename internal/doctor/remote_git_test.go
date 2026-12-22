package doctor

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/config"
)

func TestRemoteChecksGitIdentityGatedOnAccountKeyAccess(t *testing.T) {
	cfg := config.Example("prod")
	results := remoteChecksWithOptions(context.Background(), cfg, &fakeRemote{}, "prod-01", Options{})
	for _, name := range []string{"git identity", "github ssh auth", "gh auth", "git signing"} {
		if hasResult(Report{Results: results}, name, Pass, "") {
			t.Fatalf("%q should be skipped without git.access account-key", name)
		}
	}

	cfg.Git.Access = "account-key"
	cfg.Git.Identity = config.GitIdentity{Name: "buzz", Email: "buzz@example.com"}
	cfg.Git.Signing = true
	results = remoteChecksWithOptions(context.Background(), cfg, &fakeRemote{}, "prod-01", Options{})
	for _, name := range []string{"git identity", "github ssh auth", "gh auth", "git signing"} {
		if !hasResult(Report{Results: results}, name, Pass, "") {
			t.Fatalf("missing %q result with account-key access: %+v", name, results)
		}
	}
}

func TestGitIdentityCommandsRunAsAdminUser(t *testing.T) {
	identity := config.GitIdentity{Name: "buzz o'hara", Email: "buzz@example.com"}
	read := gitIdentityReadCommand("deploy", identity)
	fix := gitIdentityFixCommand("deploy", identity)
	for _, want := range []string{"runuser -u 'deploy'", "git config --global", "user.name", "user.email", "buzz o'\\''hara", "buzz@example.com"} {
		if !strings.Contains(read, want) {
			t.Fatalf("read command missing %q: %s", want, read)
		}
	}
	for _, want := range []string{"user.name 'buzz o'\\''hara'", "user.email 'buzz@example.com'"} {
		if !strings.Contains(fix, want) {
			t.Fatalf("fix command missing %q: %s", want, fix)
		}
	}
	signing := gitSigningReadCommand("deploy")
	for _, want := range []string{"gpg.format", "user.signingkey", ".ssh", ".pub", "commit.gpgsign"} {
		if !strings.Contains(signing, want) {
			t.Fatalf("signing read command missing %q: %s", want, signing)
		}
	}
	if strings.Contains(signing, "id_ed25519_sign.pub") {
		t.Fatalf("signing read command should not hardcode id_ed25519_sign.pub: %s", signing)
	}
	auth := githubSSHAuthReadCommand("deploy")
	for _, want := range []string{"BatchMode=yes", "successfully authenticated"} {
		if !strings.Contains(auth, want) {
			t.Fatalf("ssh auth command missing %q: %s", want, auth)
		}
	}
	gh := ghAuthReadCommand("deploy")
	if !strings.Contains(gh, "mise\\\" exec -- gh auth status") && !strings.Contains(gh, "exec -- gh auth status") {
		t.Fatalf("gh auth command unexpected: %s", gh)
	}
}

func TestGitIdentityReadAndFixCommandsEnforceExactIntent(t *testing.T) {
	fixture := newDoctorGitCommandFixture(t)
	identity := config.GitIdentity{Name: "buzz", Email: "buzz@example.com"}
	if err := fixture.run(gitIdentityFixCommand("deploy", identity)); err != nil {
		t.Fatalf("identity fix failed: %v", err)
	}
	if err := fixture.run(gitIdentityReadCommand("deploy", identity)); err != nil {
		t.Fatalf("exact identity rejected: %v", err)
	}
	for _, drift := range []struct {
		key   string
		value string
	}{
		{key: "user.name", value: "wrong"},
		{key: "user.email", value: "wrong@example.com"},
	} {
		t.Run(drift.key, func(t *testing.T) {
			fixture.gitConfig(t, drift.key, drift.value)
			if err := fixture.run(gitIdentityReadCommand("deploy", identity)); err == nil {
				t.Fatalf("%s drift passed doctor", drift.key)
			}
			if err := fixture.run(gitIdentityFixCommand("deploy", identity)); err != nil {
				t.Fatalf("identity repair failed: %v", err)
			}
		})
	}
}

func TestGitSigningReadAndFixCommandsEnforceExactIntent(t *testing.T) {
	fixture := newDoctorGitCommandFixture(t)
	fixture.writeSSHFile(t, "id_ecdsa_sign.pub", "ecdsa-sha2-nistp384 AAAATEST signing key\n")
	if err := fixture.run(gitSigningFixCommand("deploy")); err != nil {
		t.Fatalf("signing fix failed: %v", err)
	}
	if err := fixture.run(gitSigningReadCommand("deploy")); err != nil {
		t.Fatalf("exact signing intent rejected: %v", err)
	}
	outsidePub := filepath.Join(t.TempDir(), "outside.pub")
	if err := os.WriteFile(outsidePub, []byte("ssh-ed25519 AAAATEST outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture.writeSSHFile(t, "id_ecdsa_sign", "private-key-placeholder\n")
	fixture.writeSSHFile(t, "empty.pub", "")
	fixture.writeSSHFile(t, filepath.Join("sub", "nested.pub"), "ssh-ed25519 AAAATEST nested\n")
	if err := os.Symlink(outsidePub, filepath.Join(fixture.home, ".ssh", "escape.pub")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(fixture.home, ".ssh", "id_ecdsa_sign"), filepath.Join(fixture.home, ".ssh", "priv-link.pub")); err != nil {
		t.Fatal(err)
	}
	for _, drift := range []struct {
		name  string
		key   string
		value string
	}{
		{name: "gpg.format", key: "gpg.format", value: "openpgp"},
		{name: "outside-path", key: "user.signingkey", value: outsidePub},
		{name: "traversal", key: "user.signingkey", value: fixture.home + "/.ssh/../wrong.pub"},
		{name: "nested-subdir", key: "user.signingkey", value: filepath.Join(fixture.home, ".ssh", "sub", "nested.pub")},
		{name: "non-pub-file", key: "user.signingkey", value: filepath.Join(fixture.home, ".ssh", "id_ecdsa_sign")},
		{name: "missing-pub", key: "user.signingkey", value: filepath.Join(fixture.home, ".ssh", "missing.pub")},
		{name: "empty-pub", key: "user.signingkey", value: filepath.Join(fixture.home, ".ssh", "empty.pub")},
		{name: "symlink-escape", key: "user.signingkey", value: filepath.Join(fixture.home, ".ssh", "escape.pub")},
		{name: "symlink-to-private", key: "user.signingkey", value: filepath.Join(fixture.home, ".ssh", "priv-link.pub")},
		{name: "commit.gpgsign", key: "commit.gpgsign", value: "false"},
	} {
		t.Run(drift.name, func(t *testing.T) {
			fixture.gitConfig(t, drift.key, drift.value)
			if err := fixture.run(gitSigningReadCommand("deploy")); err == nil {
				t.Fatalf("%s drift (%s=%q) passed doctor", drift.name, drift.key, drift.value)
			}
			if err := fixture.run(gitSigningFixCommand("deploy")); err != nil {
				t.Fatalf("signing repair failed: %v", err)
			}
			if err := fixture.run(gitSigningReadCommand("deploy")); err != nil {
				t.Fatalf("signing read after repair failed: %v", err)
			}
		})
	}
}

func TestGitSigningAcceptsLegacyCustomAndTildeKeysAndFailsClosedWithoutKey(t *testing.T) {
	t.Run("legacy-ed25519-key", func(t *testing.T) {
		fixture := newDoctorGitCommandFixture(t)
		fixture.writeSSHFile(t, "id_ed25519_sign.pub", "ssh-ed25519 AAAATEST legacy signing\n")
		if err := fixture.run(gitSigningFixCommand("deploy")); err != nil {
			t.Fatalf("legacy signing fix failed: %v", err)
		}
		if err := fixture.run(gitSigningReadCommand("deploy")); err != nil {
			t.Fatalf("legacy signing read failed: %v", err)
		}
	})

	t.Run("custom-pub-key-and-tilde-path", func(t *testing.T) {
		fixture := newDoctorGitCommandFixture(t)
		fixture.writeSSHFile(t, "id_mldsa44_sign.pub", "ssh-mldsa44-ed25519 AAAATEST pq signing\n")
		fixture.gitConfig(t, "gpg.format", "ssh")
		fixture.gitConfig(t, "user.signingkey", "~/.ssh/id_mldsa44_sign.pub")
		fixture.gitConfig(t, "commit.gpgsign", "true")
		if err := fixture.run(gitSigningReadCommand("deploy")); err != nil {
			t.Fatalf("tilde custom signing key rejected: %v", err)
		}
		fixture.gitConfig(t, "commit.gpgsign", "false")
		if err := fixture.run(gitSigningFixCommand("deploy")); err != nil {
			t.Fatalf("fix with custom signing key failed: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(fixture.home, "user.signingkey"))
		if err != nil || strings.TrimSpace(string(got)) != "~/.ssh/id_mldsa44_sign.pub" {
			t.Fatalf("fix clobbered custom user.signingkey = %q, %v", got, err)
		}
	})

	t.Run("missing-all-keys-fails-fix", func(t *testing.T) {
		fixture := newDoctorGitCommandFixture(t)
		if err := fixture.run(gitSigningFixCommand("deploy")); err == nil {
			t.Fatal("fix succeeded with no readable signing key in ~/.ssh")
		}
	})
}

func TestGitIdentityFixCommandPreservesFirstFailure(t *testing.T) {
	fixture := newDoctorGitCommandFixture(t)
	fakeGit := `#!/bin/sh
case "$*" in *user.name*) exit 1 ;; esac
exit 0
`
	fixture.writeExecutable(t, "git", fakeGit)
	identity := config.GitIdentity{Name: "buzz", Email: "buzz@example.com"}
	if err := fixture.run(gitIdentityFixCommand("deploy", identity)); err == nil {
		t.Fatal("failed user.name update was masked by later user.email update")
	}
}

type doctorGitCommandFixture struct {
	binDir    string
	home      string
	decoyHome string
}

func newDoctorGitCommandFixture(t *testing.T) doctorGitCommandFixture {
	t.Helper()
	fixture := doctorGitCommandFixture{binDir: t.TempDir(), home: t.TempDir(), decoyHome: t.TempDir()}
	fixture.writeExecutable(t, "getent", "#!/bin/sh\nprintf 'deploy:x:1000:1000:Deploy:%s:/bin/sh\\n' \"$DOCTOR_GIT_HOME\"\n")
	fixture.writeExecutable(t, "runuser", "#!/bin/sh\nset -eu\n[ \"$1\" = -u ]\nshift 2\n[ \"$1\" = -- ]\nshift\nexec \"$@\"\n")
	// Tests must never write Git configuration, so a fail-closed stub stands in
	// for git. It refuses any HOME except the resolved admin home, which proves
	// each generated command threads that home before any fixture file I/O.
	fixture.writeExecutable(t, "git", `#!/bin/sh
set -eu
reject() { printf 'unexpected fixture git call (HOME=%s): %s\n' "$HOME" "$*" >&2; exit 1; }
[ "$HOME" = "$DOCTOR_GIT_HOME" ] || reject "$@"
[ "$1" = config ] && [ "$2" = --global ] || reject "$@"
shift 2
operation=write
if [ "$1" = --get ]; then operation=read; shift; fi
case "$1" in user.name|user.email|gpg.format|user.signingkey|commit.gpgsign) ;; *) reject "$@" ;; esac
file="$HOME/$1"
shift
if [ "$operation" = read ]; then [ "$#" = 0 ] && cat "$file"; else [ "$#" = 1 ] && printf '%s\n' "$1" > "$file"; fi
`)
	return fixture
}

func (f doctorGitCommandFixture) writeExecutable(t *testing.T, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.binDir, name), []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
}

// run starts with a decoy HOME so a command that loses the admin home is
// rejected by the stub instead of touching the developer's real home.
func (f doctorGitCommandFixture) run(script string) error {
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = append(os.Environ(), "HOME="+f.decoyHome, "DOCTOR_GIT_HOME="+f.home, "PATH="+f.binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return cmd.Run()
}

// gitConfig seeds drift in the stub's per-key files, never in real Git config.
func (f doctorGitCommandFixture) gitConfig(t *testing.T, key, value string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.home, key), []byte(value+"\n"), 0o600); err != nil {
		t.Fatalf("set fixture value %s: %v", key, err)
	}
}

// writeSSHFile seeds a file beneath the fixture admin's .ssh directory.
func (f doctorGitCommandFixture) writeSSHFile(t *testing.T, rel, content string) {
	t.Helper()
	path := filepath.Join(f.home, ".ssh", rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write fixture ssh file %s: %v", rel, err)
	}
}
