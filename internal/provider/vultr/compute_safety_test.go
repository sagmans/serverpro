package vultr

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/testhttp"
	"github.com/sagmans/serverpro/internal/testutil"
)

func runVultrDeleteTest(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder), instanceID string) compute.Diagnostics {
	t.Helper()
	handlerErr := testhttp.NewHandlerErrorRecorder(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(w, r, handlerErr)
	}))
	defer srv.Close()
	diagnostics := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) }).Delete(context.Background(), compute.DeleteServerRequest{
		Account: compute.Account{Name: "prod", Provider: "vultr", Token: "token"},
		Record:  compute.ServerRecord{Provider: "vultr", Account: "prod", ID: instanceID, Name: "prod-web", Namespace: "prod", Server: "web", ProviderState: map[string]string{"firewall_group_id": "fw-9"}},
	})
	handlerErr.Check()
	return diagnostics
}

func TestComputeProviderDeleteCleansFirewallGroupWithoutInstanceID(t *testing.T) {
	deletedFirewall := false
	diagnostics := runVultrDeleteTest(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/fw-9":
			_, _ = w.Write([]byte(`{"firewall_group":{"id":"fw-9","description":"prod-web-deny-public"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/firewalls/fw-9":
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

func TestComputeProviderDeleteIgnoresMissingFirewallGroup(t *testing.T) {
	diagnostics := runVultrDeleteTest(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/instances/abc-123":
			_, _ = w.Write([]byte(`{"instance":{"id":"abc-123","label":"prod-web","main_ip":"203.0.113.10","status":"active","power_status":"running","tags":["managed-by:serverpro","serverpro.namespace:prod","serverpro.server:web"]}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/instances/abc-123":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/fw-9":
			http.NotFound(w, r)
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	}, "abc-123")
	if !diagnostics.Passed() {
		t.Fatalf("diagnostics=%v", diagnostics.Err())
	}
}

func TestComputeProviderDeleteContinuesAfterInstanceAlreadyDeleted(t *testing.T) {
	deletedFirewall := false
	diagnostics := runVultrDeleteTest(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/instances/abc-123":
			http.NotFound(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/fw-9":
			_, _ = w.Write([]byte(`{"firewall_group":{"id":"fw-9","description":"prod-web-deny-public"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/firewalls/fw-9":
			deletedFirewall = true
			w.WriteHeader(http.StatusNoContent)
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	}, "abc-123")
	if !diagnostics.Passed() || !deletedFirewall {
		t.Fatalf("diagnostics=%v deletedFirewall=%t", diagnostics.Err(), deletedFirewall)
	}
}

func TestComputeProviderDeleteRejectsOwnershipMismatch(t *testing.T) {
	deleteCalled := false
	diagnostics := runVultrDeleteTest(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/instances/abc-123":
			_, _ = w.Write([]byte(`{"instance":{"id":"abc-123","label":"other-web","tags":["managed-by:serverpro","serverpro.namespace:other","serverpro.server:web"]}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/instances/abc-123":
			deleteCalled = true
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	}, "abc-123")
	testutil.AssertActionRejected(t, diagnostics, "ownership mismatch", deleteCalled)
}

func TestComputeProviderDeleteRejectsMismatchedFirewallGroup(t *testing.T) {
	firewallDeleteCalled := false
	diagnostics := runVultrDeleteTest(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/instances/abc-123":
			_, _ = w.Write([]byte(`{"instance":{"id":"abc-123","label":"prod-web","tags":["managed-by:serverpro","serverpro.namespace:prod","serverpro.server:web"]}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/instances/abc-123":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/fw-9":
			_, _ = w.Write([]byte(`{"firewall_group":{"id":"fw-9","description":"other-deny-public"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/firewalls/fw-9":
			firewallDeleteCalled = true
			w.WriteHeader(http.StatusNoContent)
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	}, "abc-123")
	testutil.AssertActionRejected(t, diagnostics, "ownership", firewallDeleteCalled)
}

func TestComputeProviderPowerRejectsOwnershipMismatch(t *testing.T) {
	actionCalled := false
	srv := testhttp.NewRecordedServer(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/instances/abc-123":
			_, _ = w.Write([]byte(`{"instance":{"id":"abc-123","label":"prod-web","tags":["managed-by:serverpro","serverpro.namespace:prod","serverpro.server:api"]}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/instances/abc-123/start":
			actionCalled = true
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	})
	_, diagnostics := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) }).Power(context.Background(), compute.PowerRequest{
		Account: compute.Account{Name: "prod", Provider: "vultr", Token: "token"},
		Record:  compute.ServerRecord{Provider: "vultr", Account: "prod", ID: "abc-123", Name: "prod-web", Namespace: "prod", Server: "web"},
		Action:  compute.PowerStart,
	})
	testutil.AssertActionRejected(t, diagnostics, "ownership mismatch", actionCalled)
}

func TestComputeProviderPowerUsesNativeActions(t *testing.T) {
	for _, test := range testutil.StandardPowerActionCases("/instances/abc-123/start", "/instances/abc-123/halt", "/instances/abc-123/reboot") {
		t.Run(test.Name, func(t *testing.T) {
			srv := testhttp.NewRecordedServer(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == test.Path:
					w.WriteHeader(http.StatusNoContent)
				case r.Method == http.MethodGet && r.URL.Path == "/instances/abc-123":
					_, _ = w.Write([]byte(`{"instance":{"id":"abc-123","label":"prod-web","main_ip":"203.0.113.10","status":"active","power_status":"running","tags":["managed-by:serverpro","serverpro.namespace:prod","serverpro.server:web"]}}`))
				default:
					handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
				}
			})
			testutil.AssertPowerSuccess(t, NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) }), "prod", compute.ServerRecord{Provider: "vultr", Account: "prod", ID: "abc-123", Name: "prod-web", Namespace: "prod", Server: "web"}, test.Action, "running")
		})
	}
}

func TestComputeProviderCreateReconcilesInstanceByLabelOnCreateError(t *testing.T) {
	srv := newVultrInstanceFailureServer(t, `{"instances":[{"id":"abc-123","label":"prod-web","main_ip":"203.0.113.10","status":"active","power_status":"running","tags":["managed-by:serverpro","serverpro.namespace:prod","serverpro.server:web"]}],"meta":{"links":{"next":"","prev":""}}}`, "echoed error")
	record, diagnostics := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) }).Create(context.Background(), compute.CreateServerRequest{
		Account: compute.Account{Name: "prod", Provider: "vultr", Token: "token"},
		Intent:  compute.ServerIntent{Namespace: "prod", Server: "web", Name: "prod-web", Location: "ewr", Size: "vc2-1c-2gb", Image: "1743", Labels: map[string]string{"managed-by": "serverpro", "serverpro.namespace": "prod", "serverpro.server": "web"}},
	})
	testutil.AssertCheckpointFailedCreate(t, record, diagnostics, "abc-123", "fw-9")
}

func newVultrInstanceFailureServer(t *testing.T, labelResponse, serverErrorBody string) *httptest.Server {
	t.Helper()
	return testhttp.NewRecordedServer(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/firewalls":
			_, _ = w.Write([]byte(`{"firewall_group":{"id":"fw-9","description":"prod-web-deny-public"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/fw-9/rules":
			_, _ = w.Write([]byte(`{"firewall_rules":[],"meta":{"links":{"next":"","prev":""}}}`))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/firewalls/fw-9/rules"):
			_, _ = w.Write([]byte(`{"firewall_rule":{"id":1,"action":"accept","ip_type":"v4","protocol":"udp","port":"41641","subnet":"0.0.0.0","subnet_size":0}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/instances":
			http.Error(w, serverErrorBody, http.StatusBadGateway)
		case r.Method == http.MethodGet && r.URL.Path == "/instances" && r.URL.Query().Get("label") == "prod-web":
			_, _ = w.Write([]byte(labelResponse))
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.String())
		}
	})
}

func TestComputeProviderCreateRedactsBootstrapDataFromServerErrors(t *testing.T) {
	const authKey = "tskey-auth-sensitive"
	const passwordHash = "$6$rounds=100000$abcdefghijklmnop$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	bootstrapData := "#cloud-config\n" + authKey + "\nhashed_passwd: " + passwordHash + "\n"
	encodedBootstrapData := base64.StdEncoding.EncodeToString([]byte(bootstrapData))
	srv := newVultrInstanceFailureServer(t, `{"instances":[],"meta":{"links":{"next":"","prev":""}}}`, "echoed user_data "+bootstrapData)

	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	_, diagnostics := provider.Create(context.Background(), compute.CreateServerRequest{
		Account:       compute.Account{Name: "prod", Provider: "vultr", Token: "token"},
		Intent:        compute.ServerIntent{Namespace: "prod", Server: "web", Name: "prod-web", Location: "ewr", Size: "vc2-1c-2gb", Image: "1743"},
		BootstrapData: bootstrapData,
	})
	testutil.AssertBootstrapRedaction(t, diagnostics, authKey, passwordHash, bootstrapData, encodedBootstrapData)
}
