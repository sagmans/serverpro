package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/config"
	"github.com/sagmans/serverpro/internal/state"
)

type gitInputRemote struct {
	gitRemote
	inputs []string
}

func (r *gitInputRemote) RunWithInput(_ context.Context, user, host, script, input string) (string, error) {
	r.inputs = append(r.inputs, input)
	return r.Run(context.Background(), user, host, script)
}

func gitIdentityFixture() (config.Config, state.State) {
	cfg := config.Example("prod")
	cfg.Git.Identity = config.GitIdentity{Name: "buzz", Email: "buzz@example.com"}
	return cfg, state.State{Tailscale: state.TailscaleState{Name: "prod-01"}}
}

func TestSetupGitAccountKeyGeneratesDefaultKeyAndAccountHostEntry(t *testing.T) {
	r := &gitRemote{out: "ecdsa-sha2-nistp384 AAAATEST serverpro account key\n"}
	cfg, st := gitIdentityFixture()
	pub, err := SetupGitAccountKey(context.Background(), r, cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pub, "ecdsa-sha2-nistp384 AAAATEST") {
		t.Fatalf("bad public key: %q", pub)
	}
	script := r.scripts[0]
	for _, want := range []string{
		"key_name='id_ecdsa'",
		"legacy_key_name='id_ed25519'",
		`if [ ! -f "${ssh_dir}/${key_name}" ] && [ -f "${ssh_dir}/${legacy_key_name}" ]; then`,
		`key_path="${ssh_dir}/${key_name}"`,
		"ssh-keygen -q -t ecdsa -b 384 -N ''",
		"chmod 0600 \"${key_path}\"",
		gitAccountSSHBlockMarker,
		"Host github.com",
		"HostName github.com",
		"IdentityFile ~/.ssh/${key_name}",
		"IdentitiesOnly yes",
		"github_ed25519_key='" + githubEd25519HostKey + "'",
		"github_rsa_key='" + githubRSAHostKey + "'",
		"SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
		"add_known_host 'github.com'",
		"cat \"${key_path}.pub\"",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "Port 443") {
		t.Fatalf("account key should use standard port 22:\n%s", script)
	}
	if strings.Contains(script, "cat \"${key_path}\"") {
		t.Fatalf("script prints private key:\n%s", script)
	}
}

func TestSetupGitAccountKeyRemovesManagedDeployRoutingDuringMigration(t *testing.T) {
	r := &gitRemote{out: "ssh-ed25519 AAAATEST serverpro account key\n"}
	cfg, st := gitIdentityFixture()
	cfg.Git.DeployRepository = "git@github.com:example/example-app.git"
	if _, err := SetupGitAccountKey(context.Background(), r, cfg, st); err != nil {
		t.Fatal(err)
	}
	script := r.scripts[0]
	for _, want := range []string{
		"deploy_marker='# serverpro git deploy access example/example-app'",
		"git config --global --unset-all 'url.git@serverpro-github-example-example-app:example/example-app.git.insteadOf'",
		`$0 == deploy_marker { dropping=1; next }`,
		`dropping && $0 == "  IdentitiesOnly yes" { dropping=0; next }`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("migration script missing %q:\n%s", want, script)
		}
	}
}

func TestGitDeployAccessCleanupRemovesOnlyManagedRoutingAndReruns(t *testing.T) {
	home := t.TempDir()
	configPath := filepath.Join(home, "ssh-config")
	repo, err := parseGitHubSSHRepoURL("git@github.com:example/example-app.git")
	if err != nil {
		t.Fatal(err)
	}
	contents := `Host unrelated.example.com
  User deploy

# serverpro git deploy access example/example-app
Host serverpro-github-example-example-app
  HostName ssh.github.com
  Port 443
  User git
  IdentityFile ~/.ssh/serverpro_deploy_key_example_example-app
  IdentitiesOnly yes
`
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	seedRewriteFixture(t, home, "url."+repo.aliasURL()+".insteadOf", repo.url)
	script := gitDeployAccessCleanupScript(repo)
	if err := runGitDeployCleanupFixture(home, configPath, script); err != nil {
		t.Fatalf("cleanup failed: %v", err)
	}
	if err := runGitDeployCleanupFixture(home, configPath, script); err != nil {
		t.Fatalf("cleanup rerun failed: %v", err)
	}
	updated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updated), "Host unrelated.example.com") {
		t.Fatalf("cleanup removed unrelated SSH config:\n%s", updated)
	}
	for _, removed := range []string{"serverpro git deploy access", repo.hostAlias(), repo.deployKeyName()} {
		if strings.Contains(string(updated), removed) {
			t.Fatalf("cleanup retained %q:\n%s", removed, updated)
		}
	}
	if out, err := readRewriteFixture(home, "url."+repo.aliasURL()+".insteadOf"); err == nil {
		t.Fatalf("cleanup retained Git rewrite: %s", out)
	}
}

func TestGitDeployAccessCleanupRejectsIncompleteBlockBeforeMutation(t *testing.T) {
	home := t.TempDir()
	configPath := filepath.Join(home, "ssh-config")
	repo, err := parseGitHubSSHRepoURL("git@github.com:example/example-app.git")
	if err != nil {
		t.Fatal(err)
	}
	contents := "# serverpro git deploy access example/example-app\nHost " + repo.hostAlias() + "\n"
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	rewriteKey := "url." + repo.aliasURL() + ".insteadOf"
	seedRewriteFixture(t, home, rewriteKey, repo.url)
	if err := runGitDeployCleanupFixture(home, configPath, gitDeployAccessCleanupScript(repo)); err == nil {
		t.Fatal("incomplete managed SSH block passed cleanup")
	}
	out, err := readRewriteFixture(home, rewriteKey)
	if err != nil || strings.TrimSpace(out) != repo.url {
		t.Fatalf("failed cleanup mutated rewrite: output=%q error=%v", out, err)
	}
}

// Tests must never write Git configuration. The cleanup script's only Git use
// is unsetting the deploy rewrite, so these files stand in for that one entry
// and a fail-closed stub stands in for git.
const (
	rewriteFixtureKeyFile   = "rewrite-key"
	rewriteFixtureValueFile = "rewrite-value"
	rewriteFixtureBinDir    = "bin"
	rewriteFixtureDecoyDir  = "decoy-home"
)

// rewriteFixtureGitStub refuses any call that is not the expected unset in the
// fixture home, so a cleanup that loses TARGET_HOME or grows a new Git call
// fails instead of reaching the developer's real home. It reports a missing
// key with the same status as git so the production tolerance stays exercised.
var rewriteFixtureGitStub = fmt.Sprintf(`#!/bin/sh
set -eu
reject() { printf 'unexpected fixture git call (HOME=%%s): %%s\n' "$HOME" "$*" >&2; exit 1; }
[ "$HOME" = "$FIXTURE_HOME" ] || reject "$@"
[ "$#" = 4 ] && [ "$1" = config ] && [ "$2" = --global ] && [ "$3" = --unset-all ] || reject "$@"
[ -f "$HOME/%[1]s" ] && [ "$(cat "$HOME/%[1]s")" = "$4" ] || exit %[3]d
rm "$HOME/%[1]s" "$HOME/%[2]s"
`, rewriteFixtureKeyFile, rewriteFixtureValueFile, gitConfigMissingKeyExitStatus)

func runGitDeployCleanupFixture(home, configPath, cleanupScript string) error {
	binDir := filepath.Join(home, rewriteFixtureBinDir)
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(binDir, "git"), []byte(rewriteFixtureGitStub), 0o700); err != nil {
		return err
	}
	const harness = `set -eu
TARGET_USER=fixture
TARGET_GID=fixture
TARGET_HOME="${FIXTURE_HOME}"
config_path="${FIXTURE_CONFIG}"
runuser() {
  shift
  shift
  if [ "${1:-}" = -- ]; then shift; fi
  "$@"
}
chown() { :; }
install() {
  while [ "$#" -gt 2 ]; do shift; done
  cp "$1" "$2"
  chmod 0600 "$2"
}
`
	// A decoy HOME makes the stub reject any Git call that skips TARGET_HOME.
	decoyHome := filepath.Join(home, rewriteFixtureDecoyDir)
	cmd := exec.Command("bash", "-s")
	cmd.Stdin = strings.NewReader(harness + cleanupScript)
	cmd.Env = append(os.Environ(), "HOME="+decoyHome, "FIXTURE_HOME="+home, "FIXTURE_CONFIG="+configPath, "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return cmd.Run()
}

// seedRewriteFixture records the one deploy rewrite the cleanup must remove.
func seedRewriteFixture(t *testing.T, home, key, value string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(home, rewriteFixtureKeyFile), []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, rewriteFixtureValueFile), []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
}

// readRewriteFixture returns the seeded rewrite value, or an error once the
// cleanup removed it or when a different key was seeded.
func readRewriteFixture(home, key string) (string, error) {
	seeded, err := os.ReadFile(filepath.Join(home, rewriteFixtureKeyFile))
	if err != nil {
		return "", err
	}
	if string(seeded) != key {
		return "", fmt.Errorf("rewrite fixture holds key %q, not %q", seeded, key)
	}
	value, err := os.ReadFile(filepath.Join(home, rewriteFixtureValueFile))
	return string(value), err
}

func TestSetupGitAccountKeyRejectsInvalidManagedDeployRepository(t *testing.T) {
	r := &gitRemote{out: "ssh-ed25519 AAAATEST serverpro account key\n"}
	cfg, st := gitIdentityFixture()
	cfg.Git.DeployRepository = "https://github.com/example/example-app"
	if _, err := SetupGitAccountKey(context.Background(), r, cfg, st); err == nil || !strings.Contains(err.Error(), "GitHub SSH") {
		t.Fatalf("invalid managed deploy repository error = %v", err)
	}
	if len(r.scripts) != 0 {
		t.Fatal("invalid managed deploy repository reached remote mutation")
	}
}

func TestSetupGitAccountKeyRequiresHost(t *testing.T) {
	cfg, _ := gitIdentityFixture()
	if _, err := SetupGitAccountKey(context.Background(), &gitRemote{}, cfg, state.State{}); err == nil {
		t.Fatal("missing tailscale host should fail")
	}
	if _, err := SetupGitAccountKey(context.Background(), nil, cfg, state.State{Tailscale: state.TailscaleState{Name: "prod-01"}}); err == nil {
		t.Fatal("nil runner should fail")
	}
}

func TestSetupGitAccountKeyRejectsUnexpectedOutput(t *testing.T) {
	cfg, st := gitIdentityFixture()
	for _, bad := range []string{
		"",
		"private-key-material",
		"ssh-ed25519 ",
		"ecdsa-sha2-nistp256 AAAATEST unsupported-curve\n",
		"ssh-ed25519 not!base64\n",
		"ssh-ed25519  AAAATEST extra-space\n",
		"ssh-ed25519 AAAATEST line1\nssh-ed25519 AAAATEST line2\n",
		"ecdsa-sha2-nistp384 AAAATEST \x1b[31mcomment\n",
	} {
		if _, err := SetupGitAccountKey(context.Background(), &gitRemote{out: bad}, cfg, st); err == nil {
			t.Fatalf("unexpected output %q should fail", bad)
		}
	}
}

func TestGitKeySetupAcceptsAllApprovedSSHKeyTypes(t *testing.T) {
	cfg, st := gitIdentityFixture()
	for _, raw := range []string{
		"ecdsa-sha2-nistp384 AAAATEST serverpro key\n",
		"ssh-rsa AAAATEST serverpro key\n",
		"ssh-ed25519 AAAATEST serverpro key\n",
		"ssh-mldsa44-ed25519 AAAATEST serverpro key\n",
		"ecdsa-sha2-nistp384 AAAATEST\n",
	} {
		want := strings.TrimSpace(raw)
		if got, err := SetupGitAccountKey(context.Background(), &gitRemote{out: raw}, cfg, st); err != nil || got != want {
			t.Fatalf("SetupGitAccountKey(%q) = %q, %v; want %q", raw, got, err, want)
		}
		if got, err := SetupGitSigningKey(context.Background(), &gitRemote{out: raw}, cfg, st); err != nil || got != want {
			t.Fatalf("SetupGitSigningKey(%q) = %q, %v; want %q", raw, got, err, want)
		}
		if got, err := GenerateGitDeployKey(context.Background(), &gitRemote{out: raw}, cfg, st, "git@github.com:example/app.git"); err != nil || got != want {
			t.Fatalf("GenerateGitDeployKey(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
}

func TestVerifyGitHubSSHUsesBatchModeAndAuthMarker(t *testing.T) {
	r := &gitRemote{}
	cfg, st := gitIdentityFixture()
	if err := VerifyGitHubSSH(context.Background(), r, cfg, st); err != nil {
		t.Fatal(err)
	}
	script := r.scripts[0]
	for _, want := range []string{"BatchMode=yes", "ssh -o", "-T git@github.com", "successfully authenticated"} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q:\n%s", want, script)
		}
	}
}

func TestVerifyGitHubSSHPropagatesFailure(t *testing.T) {
	cfg, st := gitIdentityFixture()
	if err := VerifyGitHubSSH(context.Background(), &gitRemote{err: errors.New("denied")}, cfg, st); err == nil {
		t.Fatal("runner failure should propagate")
	}
}

func TestConfigureGitIdentitySetsNameAndEmail(t *testing.T) {
	r := &gitRemote{}
	cfg, st := gitIdentityFixture()
	if err := ConfigureGitIdentity(context.Background(), r, cfg, st); err != nil {
		t.Fatal(err)
	}
	script := r.scripts[0]
	for _, want := range []string{"git config --global user.name 'buzz'", "git config --global user.email 'buzz@example.com'"} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q:\n%s", want, script)
		}
	}
}

func TestConfigureGitIdentityRequiresIdentity(t *testing.T) {
	cfg, st := gitIdentityFixture()
	cfg.Git.Identity = config.GitIdentity{}
	if err := ConfigureGitIdentity(context.Background(), &gitRemote{}, cfg, st); err == nil {
		t.Fatal("empty identity should fail")
	}
}

func TestManagedSigningKeyNamesOrderAndImmutability(t *testing.T) {
	names := ManagedSigningKeyNames()
	if len(names) != 2 || names[0] != managedSigningKeyName || names[1] != legacyManagedSigningKeyName {
		t.Fatalf("ManagedSigningKeyNames() = %v, want [%s %s]", names, managedSigningKeyName, legacyManagedSigningKeyName)
	}
	names[0] = "mutated"
	if fresh := ManagedSigningKeyNames(); fresh[0] != managedSigningKeyName {
		t.Fatalf("ManagedSigningKeyNames() shared backing slice: %v", fresh)
	}
}

func TestSetupGitSigningKeyConfiguresSSHSigning(t *testing.T) {
	r := &gitRemote{out: "ecdsa-sha2-nistp384 AAAASIGN serverpro signing key\n"}
	cfg, st := gitIdentityFixture()
	pub, err := SetupGitSigningKey(context.Background(), r, cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pub, "ecdsa-sha2-nistp384 AAAASIGN") {
		t.Fatalf("bad public key: %q", pub)
	}
	script := r.scripts[0]
	for _, want := range []string{
		"key_name='id_ecdsa_sign'",
		"legacy_key_name='id_ed25519_sign'",
		`if [ ! -f "${ssh_dir}/${key_name}" ] && [ -f "${ssh_dir}/${legacy_key_name}" ]; then`,
		`key_path="${ssh_dir}/${key_name}"`,
		"ssh-keygen -q -t ecdsa -b 384 -N ''",
		"git_config gpg.format ssh",
		"git_config user.signingkey \"${key_path}.pub\"",
		"git_config commit.gpgsign true",
		"chmod 0600 \"${key_path}\"",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q:\n%s", want, script)
		}
	}
}

func TestSetupGitHubCLIPassesTokenViaStdinOnly(t *testing.T) {
	r := &gitInputRemote{}
	cfg, st := gitIdentityFixture()
	if err := SetupGitHubCLI(context.Background(), r, cfg, st, "ghp_secret"); err != nil {
		t.Fatal(err)
	}
	if len(r.inputs) != 1 || r.inputs[0] != "ghp_secret\n" {
		t.Fatalf("token should reach script via stdin: %+v", r.inputs)
	}
	script := r.scripts[0]
	if strings.Contains(script, "ghp_secret") {
		t.Fatalf("token must not appear in script body:\n%s", script)
	}
	for _, want := range []string{
		"IFS= read -r GH_PAT",
		`printf 'header = "Authorization: Bearer %s"\n' "$1"`,
		`gh_authorization_header "${GH_PAT}" | curl -fsS -K -`,
		"oauth_token: ${GH_PAT}",
		"git_protocol: ssh",
		"chmod 0600 \"${hosts_yml}\"",
		"stored GitHub PAT verification failed",
		// double-escaped backslashes made the awk host match fail silently
		"/^github\\.com:/",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q:\n%s", want, script)
		}
	}
	// The header must reach curl through its stdin config: -H would publish the
	// token in the managed host's process list for the duration of the probe.
	if strings.Contains(script, `-H "Authorization`) {
		t.Fatalf("token must not reach curl argv:\n%s", script)
	}
	// Validation must stay independent of the gh CLI and its tool manager:
	// a stale hosts.yml token previously broke the very redeploy meant to
	// replace it.
	if strings.Contains(script, ".local/bin/mise") {
		t.Fatalf("script must not route validation through mise:\n%s", script)
	}
}

// TestGeneratedGitIdentityScriptsAreValidShell catches quoting mistakes in the
// generated snippets, which otherwise surface only as a remote-phase failure.
func TestGeneratedGitIdentityScriptsAreValidShell(t *testing.T) {
	cfg, st := gitIdentityFixture()
	patRemote := &gitInputRemote{gitRemote: gitRemote{out: "gh authenticated as buzz\n"}}
	if err := SetupGitHubCLI(context.Background(), patRemote, cfg, st, "ghp_secret"); err != nil {
		t.Fatal(err)
	}
	keyRemote := &gitRemote{out: "ssh-ed25519 AAAATEST serverpro key\n"}
	if _, err := SetupGitAccountKey(context.Background(), keyRemote, cfg, st); err != nil {
		t.Fatal(err)
	}
	if _, err := SetupGitSigningKey(context.Background(), keyRemote, cfg, st); err != nil {
		t.Fatal(err)
	}
	scripts := append(append([]string{}, patRemote.scripts...), keyRemote.scripts...)
	if len(scripts) < 3 {
		t.Fatalf("expected generated scripts, got %d", len(scripts))
	}
	for i, script := range scripts {
		path := filepath.Join(t.TempDir(), fmt.Sprintf("script-%d.sh", i))
		if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("sh", "-n", path).CombinedOutput(); err != nil {
			t.Fatalf("generated script fails sh -n: %v: %s\n%s", err, out, script)
		}
	}
}

func TestSetupGitHubCLIRequiresToken(t *testing.T) {
	cfg, st := gitIdentityFixture()
	if err := SetupGitHubCLI(context.Background(), &gitInputRemote{}, cfg, st, "  "); err == nil {
		t.Fatal("empty PAT should fail")
	}
}
