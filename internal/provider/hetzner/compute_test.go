package hetzner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/testhttp"
	"github.com/sagmans/serverpro/internal/testutil"
)

func TestComputeProviderMapsCatalogToGenericTerms(t *testing.T) {
	srv := fakeCatalogServer(t, http.StatusOK)
	defer srv.Close()

	provider := NewComputeProvider(func(token string) Client {
		return NewWithHTTP(token, srv.URL, srv.Client())
	})
	catalog, diagnostics := provider.Catalog(context.Background(), compute.CatalogQuery{Account: compute.Account{Name: "prod", Provider: "hetzner", Token: "token"}, Location: "fsn1"})
	testutil.AssertCatalogEntry(t, catalog, diagnostics, testutil.CatalogExpectation{
		Location:     "fsn1",
		City:         "Falkenstein",
		Size:         "cpx22",
		MemoryGB:     4,
		Image:        "ubuntu-24.04",
		Architecture: "x86",
	})
}

func TestMapCatalogFiltersUnavailableOptions(t *testing.T) {
	catalog := mapCatalog(Catalog{
		Locations: []Location{{Name: "fsn1"}},
		ServerTypes: []ServerType{
			{Name: "deprecated", Deprecated: true},
			{Name: "wrong-location", Locations: []ServerTypeLocation{{Name: "hel1"}}},
			{Name: "active", Locations: []ServerTypeLocation{{Name: "fsn1"}, {Name: "hel1", Deprecated: true}}},
		},
		Images: []Image{
			{Name: "unavailable", Status: "creating"},
			{Name: "deprecated", Status: "available", Deprecated: map[string]any{"at": "2026-01-01"}},
			{Name: "active", Status: "available"},
		},
	}, "fsn1")

	if len(catalog.Sizes) != 1 || catalog.Sizes[0].Name != "active" || len(catalog.Sizes[0].Locations) != 1 || catalog.Sizes[0].Locations[0] != "fsn1" {
		t.Fatalf("sizes = %+v", catalog.Sizes)
	}
	if len(catalog.Images) != 1 || catalog.Images[0].Name != "active" {
		t.Fatalf("images = %+v", catalog.Images)
	}
}

func TestComputeProviderDoctorReportsGenericDiagnostics(t *testing.T) {
	srv := fakeCatalogServer(t, http.StatusUnauthorized)
	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	testutil.AssertDoctorUnauthorized(t, srv, provider.Doctor, "hetzner")
}

func TestComputeProviderCreateUsesGenericIntentAndDenyPublicPolicy(t *testing.T) {
	var firewallPayload map[string]any
	var serverPayload map[string]any
	handlerErr := testhttp.NewHandlerErrorRecorder(t)
	defer handlerErr.Check()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/firewalls":
			if testhttp.DecodeJSONBody(w, r, handlerErr, &firewallPayload) {
				_, _ = w.Write([]byte(`{"firewall":{"id":9,"name":"prod-web-deny-public"}}`))
			}
		case r.Method == http.MethodPost && r.URL.Path == "/servers":
			if testhttp.DecodeJSONBody(w, r, handlerErr, &serverPayload) {
				_, _ = w.Write([]byte(`{"server":{"id":42,"name":"prod-web","public_net":{"ipv4":{"ip":"203.0.113.10"}}},"action":{"id":7,"status":"running"}}`))
			}
		case r.Method == http.MethodGet && r.URL.Path == "/actions/7":
			_, _ = w.Write([]byte(`{"action":{"id":7,"status":"success"}}`))
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	record, diagnostics := provider.Create(context.Background(), compute.CreateServerRequest{
		Account:       compute.Account{Name: "prod", Provider: "hetzner", Token: "token"},
		Intent:        compute.ServerIntent{Namespace: "prod", Server: "web", Name: "prod-web", Location: "fsn1", Size: "cpx22", Image: "ubuntu-24.04", Labels: map[string]string{"managed-by": "serverpro", "serverpro.namespace": "prod", "serverpro.server": "web"}},
		BootstrapData: "#cloud-config",
	})
	if !diagnostics.Passed() {
		t.Fatalf("diagnostics=%v", diagnostics.Err())
	}
	policyID, ok := compute.ManagedResourceID(record.ManagedResources, compute.ManagedResourceAccessPolicy)
	if record.ID != "42" || !ok || policyID != "9" || len(record.ProviderState) != 0 || record.PublicIPv4 != "203.0.113.10" {
		t.Fatalf("bad record: %+v", record)
	}
	if len(firewallPayload["rules"].([]any)) != 0 || !payloadLabelsMatch(firewallPayload, "prod", "web") {
		t.Fatalf("bad access policy payload: %+v", firewallPayload)
	}
	if serverPayload["server_type"] != "cpx22" || serverPayload["image"] != "ubuntu-24.04" || serverPayload["location"] != "fsn1" || serverPayload["user_data"] != "#cloud-config" || !payloadLabelsMatch(serverPayload, "prod", "web") {
		t.Fatalf("bad server payload: %+v", serverPayload)
	}
	firewall := serverPayload["firewalls"].([]any)[0].(map[string]any)
	if firewall["firewall"].(float64) != 9 {
		t.Fatalf("server missing access policy attachment: %+v", serverPayload)
	}
}

func TestComputeProviderCreateReturnsAccessPolicyCheckpointOnServerFailure(t *testing.T) {
	record, diagnostics := runHetznerServerCreateFailure(t, "server create failed", `{"servers":[]}`, "")
	testutil.AssertCheckpointFailedCreate(t, record, diagnostics, "", "9")
}

func runHetznerCheckpointTest(t *testing.T, firewallJSON string, serverPosts *int) compute.Diagnostics {
	t.Helper()
	handlerErr := testhttp.NewHandlerErrorRecorder(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/9":
			_, _ = w.Write([]byte(firewallJSON))
		case r.Method == http.MethodPost && r.URL.Path == "/servers":
			*serverPosts++
			_, _ = w.Write([]byte(`{"server":{"id":42,"name":"prod-web"},"action":{"id":7,"status":"running"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/actions/7":
			_, _ = w.Write([]byte(`{"action":{"id":7,"status":"success"}}`))
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	_, diagnostics := provider.Create(context.Background(), compute.CreateServerRequest{
		Account:          compute.Account{Name: "prod", Provider: "hetzner", Token: "token"},
		Intent:           compute.ServerIntent{Namespace: "prod", Server: "web", Name: "prod-web", Location: "fsn1", Size: "cpx22", Image: "ubuntu-24.04"},
		ManagedResources: []compute.ManagedResourceRef{{Kind: compute.ManagedResourceAccessPolicy, ID: "9"}},
	})
	handlerErr.Check()
	return diagnostics
}

func TestComputeProviderCreateRejectsUnsafeCheckpointAccessPolicy(t *testing.T) {
	tests := []struct {
		name         string
		firewallJSON string
		wantError    string
	}{
		{
			name:         "foreign ownership",
			firewallJSON: `{"firewall":{"id":9,"name":"prod-web-deny-public","labels":{"managed-by":"serverpro","serverpro.namespace":"prod","serverpro.server":"api"},"rules":[],"applied_to":[]}}`,
			wantError:    "ownership mismatch",
		},
		{
			name:         "broadened rules",
			firewallJSON: `{"firewall":{"id":9,"name":"prod-web-deny-public","labels":{"managed-by":"serverpro","serverpro.namespace":"prod","serverpro.server":"web"},"rules":[{}],"applied_to":[]}}`,
			wantError:    "unexpected rules",
		},
		{
			name:         "direct attachment",
			firewallJSON: `{"firewall":{"id":9,"name":"prod-web-deny-public","labels":{"managed-by":"serverpro","serverpro.namespace":"prod","serverpro.server":"web"},"rules":[],"applied_to":[{}]}}`,
			wantError:    "attachment",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			serverPosts := 0
			diagnostics := runHetznerCheckpointTest(t, test.firewallJSON, &serverPosts)
			if diagnostics.Passed() || diagnostics.Err() == nil || !strings.Contains(diagnostics.Err().Error(), test.wantError) || serverPosts != 0 {
				t.Fatalf("diagnostics=%v serverPosts=%d", diagnostics.Err(), serverPosts)
			}
		})
	}
}

func TestComputeProviderCreateAcceptsSafeCheckpointAccessPolicy(t *testing.T) {
	serverPosts := 0
	diagnostics := runHetznerCheckpointTest(t, `{"firewall":{"id":9,"name":"prod-web-deny-public","labels":{"managed-by":"serverpro","serverpro.namespace":"prod","serverpro.server":"web"},"rules":[],"applied_to":[]}}`, &serverPosts)
	if !diagnostics.Passed() || serverPosts != 1 {
		t.Fatalf("diagnostics=%v serverPosts=%d", diagnostics.Err(), serverPosts)
	}
}

func TestComputeProviderDeleteIgnoresMissingAndRecoversAfterServerDelete(t *testing.T) {
	for _, tc := range []struct {
		name           string
		serverNotFound bool
		firewallFound  bool
	}{
		{name: "missing access policy", firewallFound: false},
		{name: "server already deleted", serverNotFound: true, firewallFound: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deletedFirewall := false
			handlerErr := testhttp.NewHandlerErrorRecorder(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/servers/42":
					if tc.serverNotFound {
						http.NotFound(w, r)
						return
					}
					_, _ = w.Write([]byte(`{"server":{"id":42,"name":"prod-web","labels":{"managed-by":"serverpro","serverpro.namespace":"prod","serverpro.server":"web"}}}`))
				case r.Method == http.MethodDelete && r.URL.Path == "/servers/42":
					_, _ = w.Write([]byte(`{"action":{"id":7,"status":"running"}}`))
				case r.Method == http.MethodGet && r.URL.Path == "/actions/7":
					_, _ = w.Write([]byte(`{"action":{"id":7,"status":"success"}}`))
				case r.Method == http.MethodGet && r.URL.Path == "/firewalls/9":
					if !tc.firewallFound {
						http.NotFound(w, r)
						return
					}
					_, _ = w.Write([]byte(`{"firewall":{"id":9,"name":"prod-web-deny-public","labels":{"managed-by":"serverpro","serverpro.namespace":"prod","serverpro.server":"web"}}}`))
				case r.Method == http.MethodDelete && r.URL.Path == "/firewalls/9":
					deletedFirewall = true
					w.WriteHeader(http.StatusNoContent)
				default:
					handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
				}
			}))
			defer srv.Close()

			provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
			diagnostics := provider.Delete(context.Background(), compute.DeleteServerRequest{
				Account: compute.Account{Name: "prod", Provider: "hetzner", Token: "token"},
				Record:  compute.ServerRecord{Provider: "hetzner", Account: "prod", ID: "42", Name: "prod-web", Namespace: "prod", Server: "web", ProviderState: map[string]string{"access_policy_id": "9"}},
			})
			handlerErr.Check()
			if !diagnostics.Passed() || deletedFirewall != tc.firewallFound {
				t.Fatalf("diagnostics=%v deletedFirewall=%t want=%t", diagnostics.Err(), deletedFirewall, tc.firewallFound)
			}
		})
	}
}

func TestComputeProviderPowerRejectsOwnershipMismatch(t *testing.T) {
	actionCalled := false
	handlerErr := testhttp.NewHandlerErrorRecorder(t)
	defer handlerErr.Check()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/servers/42":
			_, _ = w.Write([]byte(`{"server":{"id":42,"name":"prod-web","labels":{"serverpro.namespace":"prod","serverpro.server":"api"}}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/servers/42/actions/poweron":
			actionCalled = true
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	_, diagnostics := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) }).Power(context.Background(), compute.PowerRequest{
		Account: compute.Account{Name: "prod", Provider: "hetzner", Token: "token"},
		Record:  compute.ServerRecord{Provider: "hetzner", Account: "prod", ID: "42", Name: "prod-web", Namespace: "prod", Server: "web"},
		Action:  compute.PowerStart,
	})
	testutil.AssertActionRejected(t, diagnostics, "ownership mismatch", actionCalled)
}

func TestComputeProviderPowerUsesNativeActions(t *testing.T) {
	for _, test := range testutil.StandardPowerActionCases("/servers/42/actions/poweron", "/servers/42/actions/shutdown", "/servers/42/actions/reboot") {
		t.Run(test.Name, func(t *testing.T) {
			actions := 0
			srv := testhttp.NewRecordedServer(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == test.Path:
					actions++
					_, _ = w.Write([]byte(`{"action":{"id":8,"status":"running"}}`))
				case r.Method == http.MethodGet && r.URL.Path == "/actions/8":
					_, _ = w.Write([]byte(`{"action":{"id":8,"status":"success"}}`))
				case r.Method == http.MethodGet && r.URL.Path == "/servers/42":
					_, _ = w.Write([]byte(`{"server":{"id":42,"name":"prod-web","status":"running","labels":{"managed-by":"serverpro","serverpro.namespace":"prod","serverpro.server":"web"},"public_net":{"ipv4":{"ip":"203.0.113.10"},"ipv6":{"ip":""}}}}`))
				default:
					handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
				}
			})
			testutil.AssertPowerSuccess(t, NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) }), "prod", compute.ServerRecord{Provider: "hetzner", Account: "prod", ID: "42", Name: "prod-web", Namespace: "prod", Server: "web"}, test.Action, "running")
			if actions != 1 {
				t.Fatalf("actions=%d", actions)
			}
		})
	}
}

func payloadLabelsMatch(payload map[string]any, namespace, server string) bool {
	labels, ok := payload["labels"].(map[string]any)
	return ok && labels["managed-by"] == "serverpro" && labels["serverpro-namespace"] == namespace && labels["serverpro-server"] == server
}

func fakeCatalogServer(t *testing.T, status int) *httptest.Server {
	t.Helper()
	return testhttp.NewAuthCatalogServer(t, status, map[string]string{
		"/locations":    `{"locations":[{"id":1,"name":"fsn1","description":"Falkenstein","country":"DE","city":"Falkenstein","network_zone":"eu-central"}],"meta":{"pagination":{"next_page":null}}}`,
		"/server_types": `{"server_types":[{"id":1,"name":"cpx22","description":"CPX 22","cores":2,"memory":4,"disk":80,"architecture":"x86","locations":[{"name":"fsn1"}]}],"meta":{"pagination":{"next_page":null}}}`,
		"/images":       `{"images":[{"id":1,"name":"ubuntu-24.04","description":"Ubuntu 24.04","architecture":"x86","status":"available","os_flavor":"ubuntu","os_version":"24.04"}],"meta":{"pagination":{"next_page":null}}}`,
	})
}
