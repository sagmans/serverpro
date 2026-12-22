//go:build serverpro_full_chain_e2e

package e2e_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func buildE2EBinary(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(t.TempDir(), "serverpro-e2e")
	cmd := exec.Command("go", "build", "-tags", "serverpro_e2e", "-o", binary, "./cmd/serverpro-e2e")
	cmd.Dir = root
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build e2e binary: %v\n%s", err, output)
	}
	return binary
}

func writeFakeTailscale(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "tailscale")
	body := "#!/bin/sh\ncat >/dev/null\nprintf 'ok\\n'\n"
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeCredentials(t *testing.T, home, namespace, provider string) {
	t.Helper()
	dir := filepath.Join(home, ".config", "serverpro", "namespaces", namespace, "servers", testServer)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{
		"namespace": namespace, "server": testServer,
		"server_provider_token": testProviderToken, "server_provider_name": provider,
		"tailscale_token": testTailscaleToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "credentials.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
}

func journeyEnv(home, fakeBin, apiURL, namespace string) []string {
	return append(os.Environ(),
		"HOME="+home,
		"TMPDIR="+home,
		"PATH="+fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"SERVERPRO_E2E_API_URL="+apiURL,
		strings.ToUpper(strings.ReplaceAll(namespace, "-", "_X2D_"))+"_WEB_SUDOPASS="+testSudoPassword,
	)
}

func runCommand(binary string, env []string, args ...string) commandResult {
	cmd := exec.Command(binary, args...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return commandResult{stdout: stdout.String(), stderr: stderr.String(), err: err}
}

func requireSuccessJSON(t *testing.T, result commandResult) map[string]any {
	t.Helper()
	if result.err != nil {
		t.Fatalf("command failed: %v\nstdout=%s\nstderr=%s", result.err, result.stdout, result.stderr)
	}
	var value map[string]any
	if err := json.Unmarshal([]byte(result.stdout), &value); err != nil {
		t.Fatalf("stdout is not one JSON object: %v\n%s", err, result.stdout)
	}
	return value
}

// requireDoctorSummary checks the compiled command's stdout and durable report together.
func requireDoctorSummary(t *testing.T, result commandResult, home, namespace string) {
	t.Helper()
	summary := requireSuccessJSON(t, result)
	if summary["namespace"] != namespace || summary["server"] != testServer || summary["status"] != "warn" {
		t.Fatalf("unexpected doctor summary: %s", result.stdout)
	}
	if _, ok := summary["inventory"]; ok {
		t.Fatal("summary exposes full inventory")
	}
	results, ok := summary["results"].([]any)
	if !ok {
		t.Fatalf("summary results must be an array: %s", result.stdout)
	}
	for _, raw := range results {
		check, ok := raw.(map[string]any)
		if !ok || check["status"] == "pass" {
			t.Fatalf("summary contains invalid or passing result: %+v", raw)
		}
	}
	path := requireSafeReportPath(t, summary, home, result.stdout)
	requireDoctorReportCounts(t, summary, path, result.stdout)
}

func requireSafeReportPath(t *testing.T, summary map[string]any, home, stdout string) string {
	t.Helper()
	path, ok := summary["report_path"].(string)
	if !ok || !filepath.IsAbs(path) {
		t.Fatalf("summary report path missing: %s", stdout)
	}
	canonicalHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(canonicalHome, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		t.Fatalf("report escaped fixture home: %q", path)
	}
	return path
}

func requireDoctorReportCounts(t *testing.T, summary map[string]any, path, stdout string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("persisted report is not JSON: %v", err)
	}
	requireDoctorChecks(t, report)
	counts, ok := summary["counts"].(map[string]any)
	if !ok {
		t.Fatalf("summary lacks counts: %s", stdout)
	}
	wantCounts := map[string]float64{"pass": 0, "warn": 0, "fail": 0, "skip": 0, "total": 0}
	for _, raw := range report["results"].([]any) {
		check := raw.(map[string]any)
		wantCounts[check["status"].(string)]++
		wantCounts["total"]++
	}
	for status, want := range wantCounts {
		if counts[status] != want {
			t.Errorf("summary %s count = %v, persisted report has %v", status, counts[status], want)
		}
	}
}

func requireDoctorChecks(t *testing.T, report map[string]any) {
	t.Helper()
	results, ok := report["results"].([]any)
	if !ok {
		t.Fatalf("doctor results missing: %+v", report)
	}
	want := map[string]bool{
		"compute server":         false,
		"public ssh":             false,
		"tailscale node":         false,
		"sudo password required": false,
		"cloud-init":             false,
	}
	for _, raw := range results {
		result, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("invalid doctor result: %+v", raw)
		}
		if name, ok := result["name"].(string); ok {
			if _, expected := want[name]; expected {
				want[name] = true
			}
		}
	}
	for name, found := range want {
		if !found {
			t.Fatalf("production doctor check %q missing: %+v", name, report)
		}
	}
}

type artifactLog struct {
	t       *testing.T
	name    string
	entries []string
}

func newArtifactLog(t *testing.T, name string) *artifactLog {
	t.Helper()
	log := &artifactLog{t: t, name: name}
	t.Cleanup(log.flushOnFailure)
	return log
}

func (l *artifactLog) record(step string, result commandResult) {
	l.entries = append(l.entries, fmt.Sprintf("[%s]\nstdout:\n%s\nstderr:\n%s\nerror: %v\n", step, result.stdout, result.stderr, result.err))
}

func (l *artifactLog) flushOnFailure() {
	if !l.t.Failed() {
		return
	}
	dir := l.t.TempDir()
	if configured := filepath.Clean(os.Getenv("SERVERPRO_E2E_ARTIFACT_DIR")); configured != "" && configured != "." {
		dir = configured
	}
	base := "."
	relDir := dir
	if filepath.IsAbs(dir) {
		base = string(filepath.Separator)
		relDir = strings.TrimPrefix(dir, base)
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		l.t.Logf("open artifact root: %v", err)
		return
	}
	defer func() { _ = root.Close() }()
	if err := root.MkdirAll(relDir, 0o700); err != nil {
		l.t.Logf("create artifact directory: %v", err)
		return
	}
	body := strings.Join(l.entries, "\n")
	for _, secret := range []string{testProviderToken, testTailscaleToken, testSudoPassword} {
		body = strings.ReplaceAll(body, secret, "[REDACTED]")
	}
	if err := root.WriteFile(filepath.Join(relDir, l.name+".log"), []byte(body), 0o600); err != nil {
		l.t.Logf("write artifacts: %v", err)
	}
}
