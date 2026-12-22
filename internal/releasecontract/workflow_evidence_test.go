package releasecontract_test

import (
	"reflect"
	"strings"
	"testing"
)

func TestReleaseWorkflowPairsEachArchiveWithItsSBOM(t *testing.T) {
	job := loadReleaseWorkflow(t).Jobs["package"]
	sbom := findStep(t, job, "anchore/sbom-action@")
	if !strings.Contains(sbom.With["output-file"], "${{ matrix.target }}") {
		t.Fatalf("SBOM output is not target-scoped: %q", sbom.With["output-file"])
	}
	attest := findStep(t, job, "actions/attest@")
	if !strings.Contains(attest.With["subject-path"], "${{ matrix.target }}") || !strings.Contains(attest.With["sbom-path"], "${{ matrix.target }}") {
		t.Fatalf("SBOM attestation is not target-paired: %+v", attest.With)
	}
}

func assertArchiveStep(t *testing.T, job workflowJob) {
	t.Helper()
	archive := findNamedStep(t, job, "Build deterministic archive")
	if archive.Env["TARGET"] != "${{ matrix.target }}" {
		t.Fatalf("archive TARGET env mismatch: %#v", archive.Env)
	}
	for _, exact := range []string{
		`name="serverpro-${GITHUB_REF_NAME}-${TARGET}"`,
		`install -m 0755 binary/serverpro "dist/${name}/serverpro"`,
		`-czf "dist/${name}.tar.gz"`,
	} {
		if !strings.Contains(archive.Run, exact) {
			t.Errorf("archive command missing exact asset edge %q: %s", exact, archive.Run)
		}
	}
}

func assertAttestationSteps(t *testing.T, job workflowJob) {
	t.Helper()
	const (
		archivePath          = "dist/serverpro-${{ github.ref_name }}-${{ matrix.target }}.tar.gz"
		spdxPath             = "dist/serverpro-${{ github.ref_name }}-${{ matrix.target }}.spdx.json"
		provenanceBundlePath = `dist/serverpro-${GITHUB_REF_NAME}-${TARGET}.provenance.sigstore.json`
		sbomBundlePath       = `dist/serverpro-${GITHUB_REF_NAME}-${TARGET}.sbom.sigstore.json`
	)
	provenance := findNamedStep(t, job, "Attest target build provenance")
	attachProvenance := findNamedStep(t, job, "Attach target provenance bundle")
	sbom := findNamedStep(t, job, "Generate target SPDX SBOM")
	attestSBOM := findNamedStep(t, job, "Attest target SBOM")
	attachSBOM := findNamedStep(t, job, "Attach target SBOM bundle")
	if provenance.ID != "provenance" || provenance.With["subject-path"] != archivePath {
		t.Errorf("provenance subject mismatch: %+v", provenance)
	}
	if attachProvenance.Env["BUNDLE_PATH"] != "${{ steps.provenance.outputs.bundle-path }}" || attachProvenance.Env["TARGET"] != "${{ matrix.target }}" || !strings.Contains(attachProvenance.Run, `install -m 0644 "${BUNDLE_PATH}" "`+provenanceBundlePath+`"`) {
		t.Errorf("provenance bundle destination mismatch: %+v", attachProvenance)
	}
	if sbom.With["file"] != "binary/serverpro" || sbom.With["format"] != "spdx-json" || sbom.With["output-file"] != spdxPath {
		t.Errorf("SPDX production mismatch: %+v", sbom.With)
	}
	if attestSBOM.ID != "sbom-attestation" || attestSBOM.With["subject-path"] != archivePath || attestSBOM.With["sbom-path"] != spdxPath {
		t.Errorf("SBOM attestation mismatch: %+v", attestSBOM)
	}
	if attachSBOM.Env["BUNDLE_PATH"] != "${{ steps.sbom-attestation.outputs.bundle-path }}" || attachSBOM.Env["TARGET"] != "${{ matrix.target }}" || !strings.Contains(attachSBOM.Run, `install -m 0644 "${BUNDLE_PATH}" "`+sbomBundlePath+`"`) {
		t.Errorf("SBOM bundle destination mismatch: %+v", attachSBOM)
	}
}

func assertReleasePublicationSteps(t *testing.T, wf workflow) {
	t.Helper()
	job := wf.Jobs["package"]
	upload := findNamedStep(t, job, "Upload target release assets")
	if upload.With["name"] != "release-${{ matrix.target }}" || upload.With["path"] != "dist/*" || upload.With["if-no-files-found"] != "error" {
		t.Errorf("target evidence upload mismatch: %+v", upload.With)
	}
	releaseJob := wf.Jobs["release"]
	download := findNamedStep(t, releaseJob, "Download target release assets")
	checksums := findNamedStep(t, releaseJob, "Generate release checksums")
	publish := findNamedStep(t, releaseJob, "Create immutable release")
	if download.With["pattern"] != "release-*" || download.With["path"] != "dist" || download.With["merge-multiple"] != "true" {
		t.Errorf("release asset collection mismatch: %+v", download.With)
	}
	if !strings.Contains(checksums.Run, "LC_ALL=C shasum -a 256 -- *.tar.gz *.json > SHA256SUMS") {
		t.Errorf("checksum asset set mismatch: %s", checksums.Run)
	}
	if !strings.Contains(publish.Run, `gh release create "${GITHUB_REF_NAME}" ./dist/*`) {
		t.Errorf("publication asset set mismatch: %s", publish.Run)
	}
}

func TestReleaseWorkflowPublishesCompleteTargetEvidence(t *testing.T) {
	wf := loadReleaseWorkflow(t)
	job := wf.Jobs["package"]
	if !reflect.DeepEqual(matrixTargets(job), releaseTargets) {
		t.Fatalf("package targets = %v, want %v", matrixTargets(job), releaseTargets)
	}
	buildUpload := findNamedStep(t, wf.Jobs["build"], "Upload native binary")
	if buildUpload.With["name"] != "binary-${{ matrix.target }}" || buildUpload.With["path"] != "out/serverpro" || buildUpload.With["if-no-files-found"] != "error" {
		t.Errorf("native binary upload mismatch: %+v", buildUpload.With)
	}
	packageDownload := findNamedStep(t, job, "Download native binary")
	if packageDownload.With["name"] != "binary-${{ matrix.target }}" || packageDownload.With["path"] != "binary" {
		t.Errorf("native binary download mismatch: %+v", packageDownload.With)
	}
	assertArchiveStep(t, job)
	assertAttestationSteps(t, job)
	assertReleasePublicationSteps(t, wf)
}

func TestReleaseWorkflowNeverClobbersRelease(t *testing.T) {
	wf := loadReleaseWorkflow(t)
	for jobName, job := range wf.Jobs {
		for _, step := range job.Steps {
			for _, forbidden := range []string{"gh release edit", "--clobber"} {
				if strings.Contains(step.Run, forbidden) {
					t.Errorf("%s/%s contains forbidden release mutation %q", jobName, step.Name, forbidden)
				}
			}
		}
	}
}

func TestReleaseWorkflowClassifiesPrereleasesBeforePublication(t *testing.T) {
	job := loadReleaseWorkflow(t).Jobs["release"]
	var classify, publish workflowStep
	classifyCount, publishCount := 0, 0
	classifyIndex, publishIndex := -1, -1
	for index, step := range job.Steps {
		if step.ID == "classify-release" {
			classify = step
			classifyCount++
			classifyIndex = index
		}
		if strings.Contains(step.Run, "gh release create") {
			publish = step
			publishCount++
			publishIndex = index
		}
	}
	if classifyCount != 1 || publishCount != 1 || classifyIndex >= publishIndex {
		t.Fatalf("classification count/index=%d/%d publication count/index=%d/%d", classifyCount, classifyIndex, publishCount, publishIndex)
	}
	if !strings.Contains(classify.Run, "classify-release-tag.sh") {
		t.Fatalf("release classification step missing: %+v", classify)
	}
	if publish.Env["IS_PRERELEASE"] != "${{ steps.classify-release.outputs.prerelease }}" || !strings.Contains(publish.Run, "--prerelease") {
		t.Fatalf("publication does not consume prerelease classification: %+v", publish)
	}
}

func TestReleaseWorkflowValidatesTagProvenanceBeforeBuild(t *testing.T) {
	wf := loadReleaseWorkflow(t)
	validateJob := wf.Jobs["validate"]
	validateTag := findNamedStep(t, validateJob, "Validate strict SemVer tag")
	if validateTag.Run != `bash scripts/validate-release-tag.sh "${GITHUB_REF_NAME}"` {
		t.Fatalf("tag validation invocation = %q", validateTag.Run)
	}
	step := findNamedStep(t, validateJob, "Verify tag provenance")
	if step.Run != `bash scripts/validate-release-provenance.sh "${GITHUB_REF_NAME}"` {
		t.Fatalf("provenance validation invocation = %q", step.Run)
	}
	if step.Env["GH_TOKEN"] != "${{ github.token }}" || step.Env["RELEASE_SIGNER_ALLOWLIST"] != "${{ vars.RELEASE_SIGNER_ALLOWLIST }}" {
		t.Fatalf("provenance validation env = %#v", step.Env)
	}
	refuseExisting := findNamedStep(t, validateJob, "Refuse existing release")
	if refuseExisting.Env["GH_TOKEN"] != "${{ github.token }}" {
		t.Fatalf("existing release guard missing GH_TOKEN: %#v", refuseExisting.Env)
	}
	if !strings.Contains(refuseExisting.Run, `gh release view "${GITHUB_REF_NAME}"`) {
		t.Fatalf("existing release guard missing gh release view: %q", refuseExisting.Run)
	}
	for index, item := range validateJob.Steps {
		if item.Name == "Verify tag provenance" && index == 0 {
			t.Fatal("provenance validation runs before the tagged commit is checked out")
		}
	}
}

func TestReleaseWorkflowCheckAndFullChainE2EJobs(t *testing.T) {
	wf := loadReleaseWorkflow(t)

	checkJob := wf.Jobs["check"]
	if checkJob.RunsOn != releaseUbuntuRunner {
		t.Fatalf("check runs-on = %q, want %q", checkJob.RunsOn, releaseUbuntuRunner)
	}
	wantCheckEnv := map[string]string{"UV_PYTHON": releaseUVPython}
	if !reflect.DeepEqual(checkJob.Env, wantCheckEnv) {
		t.Fatalf("check env = %#v, want %#v", checkJob.Env, wantCheckEnv)
	}
	if runChecks := findNamedStep(t, checkJob, "Run checks"); runChecks.Run != "make check" {
		t.Fatalf("check Run checks command = %q, want %q", runChecks.Run, "make check")
	}

	e2eJob := wf.Jobs["full-chain-e2e"]
	if e2eJob.RunsOn != releaseUbuntuRunner {
		t.Fatalf("full-chain-e2e runs-on = %q, want %q", e2eJob.RunsOn, releaseUbuntuRunner)
	}
	runE2E := findNamedStep(t, e2eJob, "Run hermetic full-chain journeys")
	if runE2E.Run != "make test-full-chain-e2e" {
		t.Fatalf("full-chain-e2e run command = %q, want %q", runE2E.Run, "make test-full-chain-e2e")
	}
	if runE2E.Env["SERVERPRO_E2E_ARTIFACT_DIR"] != fullChainArtifactDir {
		t.Fatalf("full-chain-e2e artifact dir env = %q, want %q", runE2E.Env["SERVERPRO_E2E_ARTIFACT_DIR"], fullChainArtifactDir)
	}
	upload := findNamedStep(t, e2eJob, "Upload failure artifacts")
	if upload.If != "failure()" {
		t.Fatalf("full-chain-e2e artifact upload condition = %q, want failure()", upload.If)
	}
	if upload.Uses != reviewedActionPins["actions/upload-artifact"] {
		t.Fatalf("full-chain-e2e upload action = %q, want %q", upload.Uses, reviewedActionPins["actions/upload-artifact"])
	}
	wantUploadWith := map[string]string{
		"name":              fullChainArtifactName,
		"path":              fullChainArtifactDir,
		"if-no-files-found": "warn",
		"retention-days":    fullChainRetentionDays,
	}
	if !reflect.DeepEqual(upload.With, wantUploadWith) {
		t.Fatalf("full-chain-e2e upload with = %#v, want %#v", upload.With, wantUploadWith)
	}
}

func TestReleaseWorkflowJobStepsAreCanonical(t *testing.T) {
	wf := loadReleaseWorkflow(t)
	if len(wf.Jobs) != len(reviewedJobStepNames) {
		t.Fatalf("workflow defines %d jobs, want %d reviewed jobs", len(wf.Jobs), len(reviewedJobStepNames))
	}
	for jobName, want := range reviewedJobStepNames {
		t.Run(jobName, func(t *testing.T) {
			job := wf.Jobs[jobName]
			if !jobStepsAreCanonical(job, want) {
				t.Fatalf("%s job steps = %v, want %v", jobName, stepNames(job), want)
			}
		})
	}
}

func TestJobStepsAreCanonical(t *testing.T) {
	canonical := func(names ...string) workflowJob {
		job := workflowJob{}
		for _, name := range names {
			job.Steps = append(job.Steps, workflowStep{Name: name})
		}
		return job
	}
	want := reviewedJobStepNames["build"]
	for _, test := range []struct {
		name string
		job  workflowJob
		want bool
	}{
		{name: "exact", job: canonical(want...), want: true},
		{name: "inserted", job: canonical(append(append([]string{}, want[:4]...), "Overwrite binary", "Upload native binary")...), want: false},
		{name: "duplicate", job: canonical(append(append([]string{}, want...), "Build native binary")...), want: false},
		{name: "reordered", job: canonical("Set up Go", "Check out tagged commit", "Build native binary", "Smoke built binary", "Upload native binary"), want: false},
		{name: "missing", job: canonical(want[:4]...), want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := jobStepsAreCanonical(test.job, want); got != test.want {
				t.Fatalf("canonical step check = %t, want %t", got, test.want)
			}
		})
	}
}
