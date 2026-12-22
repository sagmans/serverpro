// Package releasecontract_test verifies the release workflow structure,
// action pins, caching policy, dependency graph, and publication invariants
// directly against parsed YAML so format-only edits never break checks while
// security or gate regressions fail closed.
package releasecontract_test

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	releaseWorkflowFile    = "release.yml"
	releaseTagGlob         = "v*"
	releaseUbuntuRunner    = "ubuntu-24.04"
	releaseMiseVersion     = "2026.10.23"
	releaseUVPython        = "3.14.10"
	releaseMiseTimeoutMin  = 5
	fullChainArtifactDir   = ".artifacts/full-chain-e2e"
	fullChainArtifactName  = "full-chain-e2e-failure"
	fullChainRetentionDays = "3"

	reviewedReleaseLdflags = `-ldflags "-s -w -buildid= -X github.com/sagmans/serverpro/internal/cli.Version=${GITHUB_REF_NAME}"`

	// reviewedReleaseBuildRun is the canonical build script. Comparing the whole
	// step text fail-closed is deliberate: parsing shell/Go flags proved
	// unbounded, so any build change must update this reviewed string.
	reviewedReleaseBuildRun = "set -eu\n" +
		"mkdir -p out\n" +
		"go build \\\n" +
		"  -trimpath \\\n" +
		"  -buildvcs=false \\\n" +
		"  " + reviewedReleaseLdflags + " \\\n" +
		"  -o out/serverpro \\\n" +
		"  ./cmd/serverpro\n"
)

var releaseTargets = []string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64"}

var reviewedActionPins = map[string]string{
	"actions/checkout":                "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
	"actions/setup-go":                "actions/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e",
	"jdx/mise-action":                 "jdx/mise-action@6be3c7ed4c21d4f76b208d351d95aac273ebb76d",
	"actions/upload-artifact":         "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
	"actions/download-artifact":       "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
	"anchore/sbom-action":             "anchore/sbom-action@66cbf4bc1f1c0d2edc94016e65bc221b6bb0ad6c",
	"actions/attest-build-provenance": "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8",
	"actions/attest":                  "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6",
}

var reviewedActionCounts = map[string]int{
	"actions/checkout":                6,
	"actions/setup-go":                3,
	"jdx/mise-action":                 1,
	"actions/upload-artifact":         3,
	"actions/download-artifact":       2,
	"anchore/sbom-action":             1,
	"actions/attest-build-provenance": 1,
	"actions/attest":                  1,
}

var reviewedJobNeeds = map[string][]string{
	"check":          nil,
	"full-chain-e2e": nil,
	"validate":       nil,
	"build":          {"check", "full-chain-e2e", "validate"},
	"package":        {"build"},
	"release":        {"check", "full-chain-e2e", "package", "validate"},
}

var reviewedJobPermissions = map[string]map[string]string{
	"check":          nil,
	"full-chain-e2e": nil,
	"validate":       nil,
	"build":          nil,
	"package": {
		"actions":      "read",
		"attestations": "write",
		"contents":     "read",
		"id-token":     "write",
	},
	"release": {
		"actions":  "read",
		"contents": "write",
	},
}

var reviewedJobStepNames = map[string][]string{
	"check": {
		"Check out tagged commit",
		"Set up Go",
		"Set up mise tools",
		"Run checks",
	},
	"full-chain-e2e": {
		"Check out tagged commit",
		"Set up Go",
		"Run hermetic full-chain journeys",
		"Upload failure artifacts",
	},
	"validate": {
		"Check out tagged commit",
		"Validate strict SemVer tag",
		"Verify tag provenance",
		"Refuse existing release",
	},
	"build": {
		"Check out tagged commit",
		"Set up Go",
		"Build native binary",
		"Smoke built binary",
		"Upload native binary",
	},
	"package": {
		"Check out tagged commit",
		"Download native binary",
		"Build deterministic archive",
		"Generate target SPDX SBOM",
		"Attest target build provenance",
		"Attach target provenance bundle",
		"Attest target SBOM",
		"Attach target SBOM bundle",
		"Upload target release assets",
	},
	"release": {
		"Check out tagged commit",
		"Download target release assets",
		"Generate release checksums",
		"Classify release tag",
		"Create immutable release",
	},
}

var releaseBuildMatrix = []map[string]string{
	{"target": "linux-amd64", "runner": "ubuntu-24.04", "goos": "linux", "goarch": "amd64"},
	{"target": "linux-arm64", "runner": "ubuntu-24.04-arm", "goos": "linux", "goarch": "arm64"},
	{"target": "darwin-amd64", "runner": "macos-15-intel", "goos": "darwin", "goarch": "amd64"},
	{"target": "darwin-arm64", "runner": "macos-15", "goos": "darwin", "goarch": "arm64"},
}

type workflow struct {
	// Typing On as a nested string-slice map rejects bare null triggers
	// (such as workflow_call:), scalar triggers, and extra event filters.
	On          map[string]map[string][]string `yaml:"on"`
	Permissions map[string]string              `yaml:"permissions"`
	Jobs        map[string]workflowJob         `yaml:"jobs"`
}

type workflowJob struct {
	Needs       stringList        `yaml:"needs"`
	RunsOn      string            `yaml:"runs-on"`
	If          string            `yaml:"if"`
	Permissions map[string]string `yaml:"permissions"`
	Env         map[string]string `yaml:"env"`
	Strategy    workflowStrategy  `yaml:"strategy"`
	Steps       []workflowStep    `yaml:"steps"`
}

type workflowStrategy struct {
	Matrix workflowMatrix `yaml:"matrix"`
}

type workflowMatrix struct {
	Include []map[string]string `yaml:"include"`
}

type workflowStep struct {
	Name           string            `yaml:"name"`
	ID             string            `yaml:"id"`
	If             string            `yaml:"if"`
	Uses           string            `yaml:"uses"`
	Run            string            `yaml:"run"`
	TimeoutMinutes int               `yaml:"timeout-minutes"`
	With           map[string]string `yaml:"with"`
	Env            map[string]string `yaml:"env"`
}

type stringList []string

func (values *stringList) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		*values = []string{node.Value}
		return nil
	}
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("needs must be a string or sequence")
	}
	return node.Decode((*[]string)(values))
}

func TestWorkflowDirectoryContainsOnlyReleaseWorkflow(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join("..", "..", ".github", "workflows"))
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if !reflect.DeepEqual(names, []string{releaseWorkflowFile}) {
		t.Fatalf(".github/workflows entries = %v, want [%s]", names, releaseWorkflowFile)
	}

	wf := loadReleaseWorkflow(t)
	wantOn := map[string]map[string][]string{
		"push": {"tags": {releaseTagGlob}},
	}
	if !reflect.DeepEqual(wf.On, wantOn) {
		t.Fatalf("release workflow triggers = %#v, want %#v", wf.On, wantOn)
	}
}

func TestReleaseWorkflowPermissionsAndConditions(t *testing.T) {
	wf := loadReleaseWorkflow(t)
	if !reflect.DeepEqual(wf.Permissions, map[string]string{"contents": "read"}) {
		t.Fatalf("top-level permissions = %#v, want read-only contents", wf.Permissions)
	}
	if len(wf.Jobs) != len(reviewedJobPermissions) {
		t.Fatalf("workflow defines %d jobs, want %d reviewed jobs", len(wf.Jobs), len(reviewedJobPermissions))
	}
	for jobName, wantPerms := range reviewedJobPermissions {
		job, ok := wf.Jobs[jobName]
		if !ok {
			t.Fatalf("reviewed job %q missing from workflow", jobName)
		}
		if !reflect.DeepEqual(job.Permissions, wantPerms) {
			t.Errorf("%s job permissions = %#v, want %#v", jobName, job.Permissions, wantPerms)
		}
		if job.If != "" {
			t.Errorf("%s job must not override default gate condition: if=%q", jobName, job.If)
		}
		assertStepConditions(t, jobName, job)
	}
}

func assertStepConditions(t *testing.T, jobName string, job workflowJob) {
	t.Helper()
	for _, step := range job.Steps {
		wantIf := ""
		if jobName == "full-chain-e2e" && step.Name == "Upload failure artifacts" {
			wantIf = "failure()"
		}
		if step.If != wantIf {
			t.Errorf("%s/%s if = %q, want %q", jobName, step.Name, step.If, wantIf)
		}
	}
}

func TestReleaseWorkflowDependencyGraph(t *testing.T) {
	wf := loadReleaseWorkflow(t)
	if len(wf.Jobs) != len(reviewedJobNeeds) {
		t.Fatalf("workflow defines %d jobs, want %d reviewed jobs", len(wf.Jobs), len(reviewedJobNeeds))
	}
	for jobName, wantNeeds := range reviewedJobNeeds {
		job, ok := wf.Jobs[jobName]
		if !ok {
			t.Fatalf("reviewed job %q missing from workflow", jobName)
		}
		gotNeeds := append([]string(nil), job.Needs...)
		sort.Strings(gotNeeds)
		if !reflect.DeepEqual(gotNeeds, wantNeeds) {
			t.Fatalf("%s job needs = %v, want %v", jobName, gotNeeds, wantNeeds)
		}
	}

	build := wf.Jobs["build"]
	if !reflect.DeepEqual(matrixTargets(build), releaseTargets) {
		t.Fatalf("build targets = %v, want %v", matrixTargets(build), releaseTargets)
	}
	if !reflect.DeepEqual(build.Strategy.Matrix.Include, releaseBuildMatrix) {
		t.Fatalf("build matrix = %#v, want %#v", build.Strategy.Matrix.Include, releaseBuildMatrix)
	}
	if build.RunsOn != "${{ matrix.runner }}" {
		t.Fatalf("build runner selector = %q", build.RunsOn)
	}
	buildStep := findNamedStep(t, build, "Build native binary")
	// GOFLAGS is pinned empty because inherited runner environment otherwise
	// injects arbitrary build options (e.g. -toolexec) into the release build.
	wantBuildEnv := map[string]string{
		"CGO_ENABLED": "0",
		"GOFLAGS":     "",
		"GOOS":        "${{ matrix.goos }}",
		"GOARCH":      "${{ matrix.goarch }}",
	}
	if !reflect.DeepEqual(buildStep.Env, wantBuildEnv) {
		t.Fatalf("native build env = %#v, want %#v", buildStep.Env, wantBuildEnv)
	}
	if buildStep.Run != reviewedReleaseBuildRun {
		t.Fatalf("native build script mismatch:\n--- got ---\n%s\n--- want ---\n%s", buildStep.Run, reviewedReleaseBuildRun)
	}
	smokeStep := findNamedStep(t, build, "Smoke built binary")
	if !strings.Contains(smokeStep.Run, "./serverpro --version") {
		t.Fatalf("smoke step does not verify built binary version: %q", smokeStep.Run)
	}
	if !reflect.DeepEqual(matrixTargets(wf.Jobs["package"]), releaseTargets) {
		t.Fatalf("package targets = %v, want %v", matrixTargets(wf.Jobs["package"]), releaseTargets)
	}
}

func TestReleaseWorkflowActionsArePinnedAndUncached(t *testing.T) {
	wf := loadReleaseWorkflow(t)
	goVersion := goModVersion(t)
	counts := map[string]int{}
	for jobName, job := range wf.Jobs {
		for _, step := range job.Steps {
			if step.Uses == "" {
				continue
			}
			repo := assertPinnedActionStep(t, jobName, step, goVersion)
			counts[repo]++
		}
	}
	if !reflect.DeepEqual(counts, reviewedActionCounts) {
		t.Errorf("workflow action counts = %#v, want %#v", counts, reviewedActionCounts)
	}
}

func assertPinnedActionStep(t *testing.T, jobName string, step workflowStep, goVersion string) string {
	t.Helper()
	repo, _, hasPin := strings.Cut(step.Uses, "@")
	wantUses, reviewed := reviewedActionPins[repo]
	if !hasPin || !reviewed || step.Uses != wantUses {
		t.Fatalf("%s/%s uses %q, want reviewed pin %q", jobName, step.Name, step.Uses, wantUses)
	}
	switch repo {
	case "actions/checkout":
		want := map[string]string{"persist-credentials": "false"}
		if !reflect.DeepEqual(step.With, want) {
			t.Errorf("%s/%s checkout with = %#v, want %#v", jobName, step.Name, step.With, want)
		}
	case "actions/setup-go":
		// setup-go caches by default when cache is omitted; requiring exact
		// keys fails closed against re-enabling cache or check-latest drift.
		want := map[string]string{"go-version": goVersion, "cache": "false"}
		if !reflect.DeepEqual(step.With, want) {
			t.Errorf("%s/%s setup-go with = %#v, want %#v", jobName, step.Name, step.With, want)
		}
	case "jdx/mise-action":
		// mise-action caches by default and accepts inline mise_toml; exact
		// keys reject both cache poisoning and drift away from mise.toml.
		want := map[string]string{"version": releaseMiseVersion, "cache": "false"}
		if !reflect.DeepEqual(step.With, want) {
			t.Errorf("%s/%s mise-action with = %#v, want %#v", jobName, step.Name, step.With, want)
		}
		if step.TimeoutMinutes != releaseMiseTimeoutMin {
			t.Errorf("%s/%s timeout-minutes = %d, want %d", jobName, step.Name, step.TimeoutMinutes, releaseMiseTimeoutMin)
		}
	}
	return repo
}

// goModVersion reads the Go version directive from go.mod so release.yml stays
// bound to the module toolchain pin rather than drifting to a separate copy.
func goModVersion(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "go" {
			return fields[1]
		}
	}
	t.Fatal("go.mod missing go version directive")
	return ""
}

func loadReleaseWorkflow(t *testing.T) workflow {
	t.Helper()
	path := filepath.Join("..", "..", ".github", "workflows", releaseWorkflowFile)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var wf workflow
	if err := yaml.Unmarshal(body, &wf); err != nil {
		t.Fatal(err)
	}
	return wf
}

func jobStepsAreCanonical(job workflowJob, want []string) bool {
	return reflect.DeepEqual(stepNames(job), want)
}

func stepNames(job workflowJob) []string {
	names := make([]string, 0, len(job.Steps))
	for _, step := range job.Steps {
		names = append(names, step.Name)
	}
	return names
}

func matrixTargets(job workflowJob) []string {
	targets := make([]string, 0, len(job.Strategy.Matrix.Include))
	for _, item := range job.Strategy.Matrix.Include {
		target := item["target"]
		if target == "" && item["goos"] != "" && item["goarch"] != "" {
			target = item["goos"] + "-" + item["goarch"]
		}
		targets = append(targets, target)
	}
	sort.Strings(targets)
	return targets
}

func findNamedStep(t *testing.T, job workflowJob, name string) workflowStep {
	t.Helper()
	for _, step := range job.Steps {
		if step.Name == name {
			return step
		}
	}
	t.Fatalf("step named %q missing", name)
	return workflowStep{}
}

func findStep(t *testing.T, job workflowJob, actionPrefix string) workflowStep {
	t.Helper()
	for _, step := range job.Steps {
		if strings.HasPrefix(step.Uses, actionPrefix) {
			return step
		}
	}
	t.Fatalf("step using %q missing", actionPrefix)
	return workflowStep{}
}
