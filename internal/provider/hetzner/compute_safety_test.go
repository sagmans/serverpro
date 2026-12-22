package hetzner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/testhttp"
	"github.com/sagmans/serverpro/internal/testutil"
)

func runHetznerDeleteTest(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder), serverID string) compute.Diagnostics {
	t.Helper()
	handlerErr := testhttp.NewHandlerErrorRecorder(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(w, r, handlerErr)
	}))
	defer srv.Close()
	diagnostics := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) }).Delete(context.Background(), compute.DeleteServerRequest{
		Account: compute.Account{Name: "prod", Provider: "hetzner", Token: "token"},
		Record:  compute.ServerRecord{Provider: "hetzner", Account: "prod", ID: serverID, Name: "prod-web", Namespace: "prod", Server: "web", ProviderState: map[string]string{"access_policy_id": "9"}},
	})
	handlerErr.Check()
	return diagnostics
}

func TestComputeProviderDeleteCleansAccessPolicyWithoutServerID(t *testing.T) {
	deletedFirewall := false
	diagnostics := runHetznerDeleteTest(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/9":
			_, _ = w.Write([]byte(`{"firewall":{"id":9,"name":"prod-web-deny-public","labels":{"managed-by":"serverpro","serverpro.namespace":"prod","serverpro.server":"web"}}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/firewalls/9":
			deletedFirewall = true
			w.WriteHeader(http.StatusNoContent)
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	}, "")
	if !diagnostics.Passed() || !deletedFirewall {
		t.Fatalf("diagnostics=%v deletedFirewall=%t", diagnostics.Err(), deletedFirewall)
	}
}

func TestComputeProviderDeleteRejectsMismatchedAccessPolicy(t *testing.T) {
	deleteCalled := false
	diagnostics := runHetznerDeleteTest(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/9":
			_, _ = w.Write([]byte(`{"firewall":{"id":9,"name":"other-deny-public","labels":{"managed-by":"serverpro","serverpro.namespace":"other","serverpro.server":"web"}}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/firewalls/9":
			deleteCalled = true
			w.WriteHeader(http.StatusNoContent)
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	}, "")
	testutil.AssertActionRejected(t, diagnostics, "ownership", deleteCalled)
}

func TestComputeProviderDeleteRejectsMissingLiveNamespaceLabel(t *testing.T) {
	deleteCalled := false
	diagnostics := runHetznerDeleteTest(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/servers/42":
			_, _ = w.Write([]byte(`{"server":{"id":42,"name":"prod-web","labels":{"managed-by":"serverpro","serverpro.server":"web"}}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/servers/42":
			deleteCalled = true
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	}, "42")
	testutil.AssertActionRejected(t, diagnostics, "serverpro.namespace", deleteCalled)
}

func TestComputeProviderDeleteRejectsInvalidLiveOwnership(t *testing.T) {
	for _, test := range []struct {
		name, serverJSON, wantError string
	}{
		{name: "unlabeled", serverJSON: `{"server":{"id":42,"name":"prod-web"}}`, wantError: "ownership"},
		{name: "mismatched", serverJSON: `{"server":{"id":42,"name":"other-web","labels":{"serverpro.namespace":"other","serverpro.server":"web"}}}`, wantError: "ownership mismatch"},
	} {
		t.Run(test.name, func(t *testing.T) {
			deleteCalled := false
			diagnostics := runHetznerDeleteTest(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/servers/42":
					_, _ = w.Write([]byte(test.serverJSON))
				case r.Method == http.MethodDelete && r.URL.Path == "/servers/42":
					deleteCalled = true
				default:
					handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
				}
			}, "42")
			testutil.AssertActionRejected(t, diagnostics, test.wantError, deleteCalled)
		})
	}
}

func TestComputeProviderPowerRejectsMissingLiveNamespaceLabel(t *testing.T) {
	actionCalled := false
	srv := testhttp.NewRecordedServer(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/servers/42":
			_, _ = w.Write([]byte(`{"server":{"id":42,"name":"prod-web","labels":{"managed-by":"serverpro","serverpro.server":"web"}}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/servers/42/actions/poweron":
			actionCalled = true
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	})
	_, diagnostics := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) }).Power(context.Background(), compute.PowerRequest{
		Account: compute.Account{Name: "prod", Provider: "hetzner", Token: "token"},
		Record:  compute.ServerRecord{Provider: "hetzner", Account: "prod", ID: "42", Name: "prod-web", Namespace: "prod", Server: "web"},
		Action:  compute.PowerStart,
	})
	testutil.AssertActionRejected(t, diagnostics, "serverpro.namespace", actionCalled)
}

func TestComputeProviderDeleteReportsAccessPolicyDeleteFailureAfterServerDelete(t *testing.T) {
	diagnostics := runHetznerDeleteTest(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/servers/42":
			_, _ = w.Write([]byte(`{"server":{"id":42,"name":"prod-web","labels":{"managed-by":"serverpro","serverpro.namespace":"prod","serverpro.server":"web"}}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/servers/42":
			_, _ = w.Write([]byte(`{"action":{"id":7,"status":"running"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/actions/7":
			_, _ = w.Write([]byte(`{"action":{"id":7,"status":"success"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/9":
			_, _ = w.Write([]byte(`{"firewall":{"id":9,"name":"prod-web-deny-public","labels":{"managed-by":"serverpro","serverpro.namespace":"prod","serverpro.server":"web"}}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/firewalls/9":
			http.Error(w, "firewall delete failed", http.StatusInternalServerError)
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	}, "42")
	testutil.AssertActionRejected(t, diagnostics, "access policy")
}

func runHetznerServerCreateFailure(t *testing.T, serverErrorBody, listServersBody, bootstrapData string) (compute.ServerRecord, compute.Diagnostics) {
	t.Helper()
	srv := testhttp.NewRecordedServer(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/firewalls":
			_, _ = w.Write([]byte(`{"firewall":{"id":9,"name":"prod-web-deny-public"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/servers":
			http.Error(w, serverErrorBody, http.StatusBadGateway)
		case r.Method == http.MethodGet && r.URL.Path == "/servers" && r.URL.Query().Get("name") == "prod-web":
			_, _ = w.Write([]byte(listServersBody))
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.String())
		}
	})
	return NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) }).Create(context.Background(), compute.CreateServerRequest{
		Account:       compute.Account{Name: "prod", Provider: "hetzner", Token: "token"},
		Intent:        compute.ServerIntent{Namespace: "prod", Server: "web", Name: "prod-web", Location: "fsn1", Size: "cpx22", Image: "ubuntu-24.04", Labels: map[string]string{"managed-by": "serverpro", "serverpro.namespace": "prod", "serverpro.server": "web"}},
		BootstrapData: bootstrapData,
	})
}

func TestComputeProviderCreateReconcilesServerByNameOnCreateError(t *testing.T) {
	record, diagnostics := runHetznerServerCreateFailure(t, "server create response lost", `{"servers":[{"id":42,"name":"prod-web","labels":{"managed-by":"serverpro","serverpro.namespace":"prod","serverpro.server":"web"},"public_net":{"ipv4":{"ip":"203.0.113.10"},"ipv6":{"ip":""}}}]}`, "")
	testutil.AssertCheckpointFailedCreate(t, record, diagnostics, "42", "9")
}

func TestComputeProviderCreateRedactsBootstrapDataFromServerErrors(t *testing.T) {
	const authKey = "tskey-auth-sensitive"
	const passwordHash = "$6$rounds=100000$abcdefghijklmnop$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	bootstrapData := "#cloud-config\n" + authKey + "\nhashed_passwd: " + passwordHash + "\n"
	_, diagnostics := runHetznerServerCreateFailure(t, "echoed user_data "+bootstrapData, `{"servers":[]}`, bootstrapData)
	testutil.AssertBootstrapRedaction(t, diagnostics, authKey, passwordHash, bootstrapData)
}
