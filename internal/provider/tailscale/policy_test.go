package tailscale

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/testhttp"
)

// passingPolicyValidationBody is what the live /acl/validate endpoint sends
// for a passing policy; validation fails closed on any other body.
const passingPolicyValidationBody = `{}`

// writePassingPolicyValidation lets a fake tailnet accept the candidate policy
// the way the real API does, so tests reach the write step.
func writePassingPolicyValidation(w http.ResponseWriter) {
	_, _ = w.Write([]byte(passingPolicyValidationBody))
}

func newEnsurePolicyServer(t *testing.T, handlerErr *testhttp.HandlerErrorRecorder, etag, validateBody string, policyPosts *int) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /tailnet/-/acl":
			if etag != "" {
				w.Header().Set("ETag", etag)
			}
			_, _ = w.Write([]byte(`{"ssh":[]}`))
		case "POST /tailnet/-/acl/validate":
			_, _ = w.Write([]byte(validateBody))
		case "POST /tailnet/-/acl":
			*policyPosts++
		default:
			handlerErr.Record(w, "unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

func TestEnsureServerproPolicyAddsTagOwnerAndSSHRule(t *testing.T) {
	var validated, posted map[string]any
	requests := []string{}
	handlerErr := testhttp.NewHandlerErrorRecorder(t)
	defer handlerErr.Check()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		switch r.Method + " " + r.URL.Path {
		case "GET /tailnet/-/acl":
			if r.Header.Get("Accept") != policyMediaHuJSON {
				handlerErr.Record(w, "Accept = %q", r.Header.Get("Accept"))
				return
			}
			w.Header().Set("ETag", `"policy-v1"`)
			_, _ = w.Write([]byte(`{"ssh":[]}`))
		case "POST /tailnet/-/acl/validate":
			if r.Header.Get("Content-Type") != policyMediaHuJSON {
				handlerErr.Record(w, "validate Content-Type = %q", r.Header.Get("Content-Type"))
				return
			}
			if err := decodeHuJSONBody(r.Body, &validated); err != nil {
				handlerErr.Record(w, "decode validation payload: %v", err)
				return
			}
			writePassingPolicyValidation(w)
		case "POST /tailnet/-/acl":
			if r.Header.Get("If-Match") != `"policy-v1"` || r.Header.Get("Content-Type") != policyMediaHuJSON {
				handlerErr.Record(w, "If-Match = %q Content-Type = %q", r.Header.Get("If-Match"), r.Header.Get("Content-Type"))
				return
			}
			if err := decodeHuJSONBody(r.Body, &posted); err != nil {
				handlerErr.Record(w, "decode policy payload: %v", err)
				return
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			handlerErr.Record(w, "unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	change, err := NewWithHTTP("token", "-", ts.URL, ts.Client()).EnsureServerproPolicy(context.Background(), []string{"tag:serverpro-prod"}, []string{"tag:serverpro-prod"}, "deploy", "check-or-disabled", "", "check")
	if err != nil {
		t.Fatal(err)
	}
	if !change.SSHRule || strings.Join(change.TagOwners, ",") != "tag:serverpro-prod" {
		t.Fatalf("change = %+v", change)
	}
	for name, body := range map[string]map[string]any{"validated": validated, "posted": posted} {
		tagOwners := body["tagOwners"].(map[string]any)
		owners := tagOwners["tag:serverpro-prod"].([]any)
		if len(owners) != 1 || owners[0] != "autogroup:admin" {
			t.Fatalf("%s tagOwners = %#v", name, tagOwners)
		}
		ssh := body["ssh"].([]any)
		rule := ssh[0].(map[string]any)
		if rule["action"] != "check" || rule["src"].([]any)[0] != "autogroup:admin" || rule["dst"].([]any)[0] != "tag:serverpro-prod" || rule["users"].([]any)[0] != "deploy" {
			t.Fatalf("%s ssh rule = %#v", name, rule)
		}
	}
	if strings.Join(requests, ",") != "GET /tailnet/-/acl,POST /tailnet/-/acl/validate,POST /tailnet/-/acl" {
		t.Fatalf("requests = %v", requests)
	}
}

func TestEnsureServerproPolicyRejectsMutationWithoutETag(t *testing.T) {
	policyPosts := 0
	handlerErr := testhttp.NewHandlerErrorRecorder(t)
	defer handlerErr.Check()
	ts := newEnsurePolicyServer(t, handlerErr, "", passingPolicyValidationBody, &policyPosts)

	_, err := NewWithHTTP("token", "-", ts.URL, ts.Client()).EnsureServerproPolicy(context.Background(), []string{"tag:serverpro-prod"}, []string{"tag:serverpro-prod"}, "deploy", "check-or-disabled", "", "check")
	if !errors.Is(err, ErrPolicyETagMissing) || policyPosts != 0 {
		t.Fatalf("err=%v policyPosts=%d", err, policyPosts)
	}
}

func TestEnsureServerproPolicyNoopsWhenManagedEntriesExist(t *testing.T) {
	requests := []string{}
	handlerErr := testhttp.NewHandlerErrorRecorder(t)
	defer handlerErr.Check()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		if r.Method != http.MethodGet || r.URL.Path != "/tailnet/-/acl" {
			handlerErr.Record(w, "unexpected %s %s", r.Method, r.URL.Path)
			return
		}
		_, _ = w.Write([]byte(`{"tagOwners":{"tag:serverpro-prod":["autogroup:admin"]},"ssh":[{"action":"check","src":["autogroup:admin"],"dst":["tag:serverpro-prod"],"users":["deploy"]}]}`))
	}))
	defer ts.Close()

	change, err := NewWithHTTP("token", "-", ts.URL, ts.Client()).EnsureServerproPolicy(context.Background(), []string{"tag:serverpro-prod"}, []string{"tag:serverpro-prod"}, "deploy", "check-or-disabled", "", "check")
	if err != nil {
		t.Fatal(err)
	}
	if change.SSHRule || len(change.TagOwners) != 0 {
		t.Fatalf("change = %+v", change)
	}
	if strings.Join(requests, ",") != "GET /tailnet/-/acl" {
		t.Fatalf("requests = %v", requests)
	}
}
