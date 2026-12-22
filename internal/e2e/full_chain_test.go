//go:build serverpro_full_chain_e2e

package e2e_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

const (
	testServer                    = "web"
	testProviderToken             = "e2e-provider-token"
	testTailscaleToken            = "e2e-tailscale-token"
	testSudoPassword              = "correct horse battery staple"
	testConfigLockSuffix          = ".lock"
	testStateLockSuffix           = ".lock"
	testServerOperationLockSuffix = ".operation.lock"
	testImportMarkerSuffix        = ".import.json"
	testCredentialFileName        = "credentials.json"
	// testCredentialKeyPath is where the binary keeps its data key under the
	// isolated HOME; the journey reads it to prove the stored file is sealed.
	testCredentialKeyPath = ".local/share/serverpro/credential-key.txt"
)

// decryptStoredCredentials opens a credential file the way an operator with
// the recovery key would: through the age format, not through serverpro. It
// also fails when the file is plaintext, so the journey proves encryption.
func decryptStoredCredentials(home, path string) ([]byte, error) {
	sealed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(sealed, []byte(armor.Header)) {
		return nil, fmt.Errorf("credentials file %s is not encrypted", path)
	}
	keyFile, err := os.Open(filepath.Join(home, testCredentialKeyPath))
	if err != nil {
		return nil, err
	}
	defer func() { _ = keyFile.Close() }()
	identities, err := age.ParseIdentities(keyFile)
	if err != nil {
		return nil, err
	}
	plaintext, err := age.Decrypt(armor.NewReader(bytes.NewReader(sealed)), identities...)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(plaintext)
}

type providerCase struct {
	name     string
	location string
	size     string
	image    string
}

type commandResult struct {
	stdout string
	stderr string
	err    error
}

func TestCompiledFullChainJourneys(t *testing.T) {
	fixture := newProviderFixture(t)
	binary := buildE2EBinary(t)
	fakeBin := writeFakeTailscale(t)

	for _, provider := range []providerCase{
		{name: "hetzner", location: "fsn1", size: "cx23", image: "ubuntu-24.04"},
		{name: "vultr", location: "ewr", size: "vc2-1c-1gb", image: "1743"},
		{name: "digitalocean", location: "nyc3", size: "s-1vcpu-1gb", image: "ubuntu-24-04-x64"},
	} {
		t.Run(provider.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			namespace := "e2e-" + provider.name
			orchestrationAuditPath := filepath.Join(home, "orchestration-audit.log")
			writeCredentials(t, home, namespace, provider.name)
			env := append(journeyEnv(home, fakeBin, fixture.URL(), namespace), "SERVERPRO_E2E_CLEANUP_AUDIT="+orchestrationAuditPath)
			artifacts := newArtifactLog(t, provider.name)

			create := runCommand(binary, env, "server", "create", testServer,
				"--namespace", namespace, "--provider", provider.name,
				"--location", provider.location, "--size", provider.size, "--image", provider.image,
				"--ingress", "none", "--non-interactive", "--yes")
			artifacts.record("create", create)
			requireDoctorSummary(t, create, home, namespace)

			status := runCommand(binary, env, "server", "status", testServer,
				"--namespace", namespace, "--provider", provider.name, "--non-interactive")
			artifacts.record("status", status)
			statusJSON := requireSuccessJSON(t, status)
			if statusJSON["provider"] != provider.name || statusJSON["server"] != testServer {
				t.Fatalf("unexpected status: %s", status.stdout)
			}

			doctor := runCommand(binary, env, "server", "doctor", testServer,
				"--namespace", namespace, "--provider", provider.name, "--non-interactive")
			artifacts.record("doctor", doctor)
			requireDoctorSummary(t, doctor, home, namespace)

			remove := runCommand(binary, env, "server", "delete", testServer,
				"--namespace", namespace, "--provider", provider.name, "--non-interactive", "--yes")
			artifacts.record("delete", remove)
			requireSuccessJSON(t, remove)

			if fixture.resourceCount(provider.name) != 0 {
				t.Fatalf("provider resources remain for %s: %d", provider.name, fixture.resourceCount(provider.name))
			}
			orchestrationAudit, err := os.ReadFile(orchestrationAuditPath)
			for _, want := range []string{"preflight-policy:checked", "provision-options:configured", "delete-device:e2e-device"} {
				if err != nil || !strings.Contains(string(orchestrationAudit), want) {
					t.Fatalf("production orchestration evidence %q missing: err=%v audit=%q", want, err, orchestrationAudit)
				}
			}
			requireServerArtifactsAbsent(t, home, namespace)
		})
	}
}

func TestCompiledProviderOnlyImportRecovery(t *testing.T) {
	fixture := newProviderFixture(t)
	binary := buildE2EBinary(t)
	fakeBin := writeFakeTailscale(t)
	namespace := "e2e-import"
	createHome := t.TempDir()
	writeCredentials(t, createHome, namespace, "vultr")
	createEnv := journeyEnv(createHome, fakeBin, fixture.URL(), namespace)
	artifacts := newArtifactLog(t, "import-recovery")

	create := runCommand(binary, createEnv, "server", "create", testServer,
		"--namespace", namespace, "--provider", "vultr",
		"--location", "ewr", "--size", "vc2-1c-1gb", "--image", "1743",
		"--ingress", "none", "--non-interactive", "--yes")
	artifacts.record("create", create)
	requireSuccessJSON(t, create)

	importHome := t.TempDir()
	importEnv := append(journeyEnv(importHome, fakeBin, fixture.URL(), namespace), "SERVERPRO_SERVER_PROVIDER_TOKEN="+testProviderToken)
	imported := runCommand(binary, importEnv, "server", "import", testServer,
		"--namespace", namespace, "--provider", "vultr", "--admin-user", "ops",
		"--non-interactive", "--yes")
	artifacts.record("import", imported)
	if imported.err != nil {
		t.Fatalf("provider-only import failed: %v\nstdout=%s\nstderr=%s", imported.err, imported.stdout, imported.stderr)
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(imported.stdout), &rows); err != nil || len(rows) != 1 || rows[0]["status"] != "imported" {
		t.Fatalf("invalid import result: err=%v stdout=%s", err, imported.stdout)
	}
	// Import is the recovery path for a stored token with no provider, so the
	// journey must leave a set that a later create can verify.
	credentialsBody, err := decryptStoredCredentials(importHome, filepath.Join(importHome, ".config", "serverpro", "namespaces", namespace, "servers", testServer, testCredentialFileName))
	if err != nil {
		t.Fatalf("read imported credentials: %v", err)
	}
	var importedCredentials struct {
		ServerProviderName string `json:"server_provider_name"`
	}
	if err := json.Unmarshal(credentialsBody, &importedCredentials); err != nil || importedCredentials.ServerProviderName != "vultr" {
		t.Fatalf("import did not record the token provider: err=%v name=%q", err, importedCredentials.ServerProviderName)
	}

	doctor := runCommand(binary, importEnv, "server", "doctor", testServer,
		"--namespace", namespace, "--provider", "vultr", "--dry-run", "--non-interactive")
	artifacts.record("doctor-dry-run", doctor)
	doctorJSON := requireSuccessJSON(t, doctor)
	if doctorJSON["status"] != "planned" || doctorJSON["action"] != "doctor" {
		t.Fatalf("unexpected doctor dry-run: %s", doctor.stdout)
	}

	ssh := runCommand(binary, importEnv, "server", "ssh", testServer,
		"--namespace", namespace, "--provider", "vultr", "--dry-run", "--non-interactive")
	artifacts.record("ssh-recovery", ssh)
	wantRecovery := "serverpro server import web -n e2e-import -p vultr --force --with-tailscale"
	if ssh.err == nil || !strings.Contains(ssh.stderr, wantRecovery) {
		t.Fatalf("SSH recovery command missing: err=%v stderr=%q", ssh.err, ssh.stderr)
	}

	remove := runCommand(binary, createEnv, "server", "delete", testServer,
		"--namespace", namespace, "--provider", "vultr", "--non-interactive", "--yes")
	artifacts.record("delete", remove)
	requireSuccessJSON(t, remove)
}

func TestCompiledDigitalOceanLegacyImportRecovery(t *testing.T) {
	fixture := newProviderFixture(t)
	binary := buildE2EBinary(t)
	fakeBin := writeFakeTailscale(t)
	namespace := "e2e-legacy-import"
	createHome := t.TempDir()
	writeCredentials(t, createHome, namespace, "digitalocean")
	createEnv := journeyEnv(createHome, fakeBin, fixture.URL(), namespace)
	artifacts := newArtifactLog(t, "digitalocean-legacy-import")

	create := runCommand(binary, createEnv, "server", "create", testServer,
		"--namespace", namespace, "--provider", "digitalocean",
		"--location", "nyc3", "--size", "s-1vcpu-1gb", "--image", "ubuntu-24-04-x64",
		"--ingress", "none", "--non-interactive", "--yes")
	artifacts.record("create", create)
	requireSuccessJSON(t, create)
	fixture.useLegacyDigitalOceanFirewall()

	importHome := t.TempDir()
	importEnv := append(journeyEnv(importHome, fakeBin, fixture.URL(), namespace), "SERVERPRO_SERVER_PROVIDER_TOKEN="+testProviderToken)
	imported := runCommand(binary, importEnv, "server", "import", testServer,
		"--namespace", namespace, "--provider", "digitalocean", "--admin-user", "ops",
		"--non-interactive", "--yes")
	artifacts.record("import", imported)
	if imported.err != nil {
		t.Fatalf("legacy DigitalOcean import failed: %v\nstdout=%s\nstderr=%s", imported.err, imported.stdout, imported.stderr)
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(imported.stdout), &rows); err != nil || len(rows) != 1 || rows[0]["status"] != "imported" {
		t.Fatalf("invalid import result: err=%v stdout=%s", err, imported.stdout)
	}

	remove := runCommand(binary, importEnv, "server", "delete", testServer,
		"--namespace", namespace, "--provider", "digitalocean", "--non-interactive", "--yes")
	artifacts.record("delete", remove)
	requireSuccessJSON(t, remove)
}

func TestE2EBinaryRejectsNonLoopbackProviderAPI(t *testing.T) {
	binary := buildE2EBinary(t)
	result := runCommand(binary, append(os.Environ(), "SERVERPRO_E2E_API_URL=https://api.example.invalid"), "--help")
	if result.err == nil || !strings.Contains(result.stderr, "loopback") {
		t.Fatalf("non-loopback fixture accepted: err=%v stderr=%q", result.err, result.stderr)
	}
}

func TestCompiledCheckpointFailureKeepsRecoveryEvidenceAndCleanup(t *testing.T) {
	fixture := newProviderFixture(t)
	binary := buildE2EBinary(t)
	fakeBin := writeFakeTailscale(t)
	home := t.TempDir()
	namespace := "e2e-checkpoint"
	writeCredentials(t, home, namespace, "hetzner")
	marker := filepath.Join(home, "checkpoint-failed")
	env := append(journeyEnv(home, fakeBin, fixture.URL(), namespace), "SERVERPRO_E2E_FAIL_COMPLETE_CHECKPOINT="+marker)
	artifacts := newArtifactLog(t, "checkpoint")

	create := runCommand(binary, env, "server", "create", testServer,
		"--namespace", namespace, "--provider", "hetzner",
		"--location", "fsn1", "--size", "cx23", "--image", "ubuntu-24.04",
		"--ingress", "none", "--non-interactive", "--yes")
	artifacts.record("create-failure", create)
	if create.err == nil || !strings.Contains(create.stderr, "provision complete failed") ||
		!strings.Contains(create.stderr, "compute=42") || !strings.Contains(create.stderr, "access_policy=9") {
		t.Fatalf("checkpoint failure lacks typed recovery evidence: err=%v stderr=%q", create.err, create.stderr)
	}

	status := runCommand(binary, env, "server", "status", testServer,
		"--namespace", namespace, "--provider", "hetzner", "--non-interactive")
	artifacts.record("recovery-status", status)
	requireSuccessJSON(t, status)

	remove := runCommand(binary, env, "server", "delete", testServer,
		"--namespace", namespace, "--provider", "hetzner", "--non-interactive", "--yes")
	artifacts.record("recovery-delete", remove)
	requireSuccessJSON(t, remove)
	if fixture.resourceCount("hetzner") != 0 {
		t.Fatalf("checkpoint recovery left resources: %d", fixture.resourceCount("hetzner"))
	}
}

func requireServerArtifactsAbsent(t *testing.T, home, namespace string) {
	t.Helper()
	for _, path := range serverArtifactPaths(home, namespace) {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("server artifact remains at %s: %v", path, err)
		}
	}
}

func requireServerArtifactsPresent(t *testing.T, home, namespace string) {
	t.Helper()
	for _, path := range serverPersistentArtifactPaths(home, namespace) {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("server artifact missing at %s: %v", path, err)
		}
	}
}

func serverArtifactPaths(home, namespace string) []string {
	paths := serverPersistentArtifactPaths(home, namespace)
	statePath := filepath.Join(home, ".local", "state", "serverpro", "namespaces", namespace, "servers", testServer+".json")
	return append(paths, statePath+testImportMarkerSuffix)
}

func serverPersistentArtifactPaths(home, namespace string) []string {
	configPath := filepath.Join(home, ".config", "serverpro", "namespaces", namespace, "servers", testServer+".yaml")
	credentialsDir := filepath.Join(home, ".config", "serverpro", "namespaces", namespace, "servers", testServer)
	credentialsPath := filepath.Join(credentialsDir, testCredentialFileName)
	statePath := filepath.Join(home, ".local", "state", "serverpro", "namespaces", namespace, "servers", testServer+".json")
	return []string{
		configPath,
		configPath + testConfigLockSuffix,
		credentialsPath,
		credentialsDir,
		statePath,
		statePath + testStateLockSuffix,
		statePath + testServerOperationLockSuffix,
	}
}
