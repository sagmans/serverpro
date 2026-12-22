package vultr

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

func TestComputeProviderNameAndCapabilities(t *testing.T) {
	testutil.AssertComputeCapabilities(t, NewComputeProvider(nil), "vultr", metadataUserDataPath, []string{imageDefaultUser}, nil)
}

func TestComputeProviderMapsCatalogToGenericTerms(t *testing.T) {
	srv := fakeCatalogServer(t, http.StatusOK)
	defer srv.Close()

	provider := NewComputeProvider(func(token string) Client {
		return NewWithHTTP(token, srv.URL, srv.Client())
	})
	catalog, diagnostics := provider.Catalog(context.Background(), compute.CatalogQuery{
		Account:  compute.Account{Name: "prod", Provider: "vultr", Token: "token"},
		Location: "ewr",
	})
	testutil.AssertCatalogEntry(t, catalog, diagnostics, testutil.CatalogExpectation{
		Location: "ewr",
		City:     "New York",
		Size:     "vc2-1c-2gb",
		MemoryGB: 2,
		Image:    "1743",
		OSFlavor: "ubuntu",
	})
}

func TestComputeProviderDoctorReportsGenericDiagnostics(t *testing.T) {
	srv := fakeCatalogServer(t, http.StatusUnauthorized)
	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	testutil.AssertDoctorUnauthorized(t, srv, provider.Doctor, "vultr")
}

func TestComputeProviderCreateUsesGenericIntentAndDenyPublicPolicy(t *testing.T) {
	var firewallPayload map[string]any
	var firewallRulePayloads []map[string]any
	var serverPayload map[string]any
	srv := newVultrCreateServer(t, &firewallPayload, &firewallRulePayloads, &serverPayload)

	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	record, diagnostics := provider.Create(context.Background(), compute.CreateServerRequest{
		Account:       compute.Account{Name: "prod", Provider: "vultr", Token: "token"},
		Intent:        compute.ServerIntent{Namespace: "prod", Server: "web", Name: "prod-web", Location: "ewr", Size: "vc2-1c-2gb", Image: "1743", Labels: map[string]string{"managed-by": "serverpro", "serverpro.namespace": "prod", "serverpro.server": "web"}},
		BootstrapData: "#cloud-config",
	})
	assertVultrCreateResult(t, record, diagnostics, firewallPayload, firewallRulePayloads, serverPayload)
}

func newVultrCreateServer(t *testing.T, firewallPayload *map[string]any, firewallRulePayloads *[]map[string]any, serverPayload *map[string]any) *httptest.Server {
	t.Helper()
	handlerErr := testhttp.NewHandlerErrorRecorder(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/firewalls":
			if testhttp.DecodeJSONBody(w, r, handlerErr, firewallPayload) {
				_, _ = w.Write([]byte(`{"firewall_group":{"id":"fw-9","description":"prod-web-deny-public"}}`))
			}
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/fw-9/rules":
			_, _ = w.Write([]byte(`{"firewall_rules":[],"meta":{"links":{"next":"","prev":""}}}`))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/firewalls/fw-9/rules"):
			var payload map[string]any
			if testhttp.DecodeJSONBody(w, r, handlerErr, &payload) {
				*firewallRulePayloads = append(*firewallRulePayloads, payload)
				_, _ = w.Write([]byte(`{"firewall_rule":{"id":1,"action":"accept","ip_type":"v4","protocol":"udp","port":"41641","subnet":"0.0.0.0","subnet_size":0}}`))
			}
		case r.Method == http.MethodPost && r.URL.Path == "/instances":
			if testhttp.DecodeJSONBody(w, r, handlerErr, serverPayload) {
				_, _ = w.Write([]byte(`{"instance":{"id":"abc-123","label":"prod-web","main_ip":"203.0.113.10","status":"active","power_status":"running","tags":["managed-by:serverpro","serverpro.namespace:prod","serverpro.server:web"]}}`))
			}
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(func() {
		srv.Close()
		handlerErr.Check()
	})
	return srv
}

func assertVultrCreateResult(t *testing.T, record compute.ServerRecord, diagnostics compute.Diagnostics, firewallPayload map[string]any, firewallRulePayloads []map[string]any, serverPayload map[string]any) {
	t.Helper()
	if !diagnostics.Passed() {
		t.Fatalf("diagnostics=%v", diagnostics.Err())
	}
	policyID, ok := compute.ManagedResourceID(record.ManagedResources, compute.ManagedResourceAccessPolicy)
	if record.ID != "abc-123" || !ok || policyID != "fw-9" || len(record.ProviderState) != 0 || record.PublicIPv4 != "203.0.113.10" {
		t.Fatalf("bad record: %+v", record)
	}
	assertVultrFirewallPayload(t, firewallPayload, firewallRulePayloads)
	assertVultrServerPayload(t, serverPayload)
}

func assertVultrFirewallPayload(t *testing.T, firewallPayload map[string]any, firewallRulePayloads []map[string]any) {
	t.Helper()
	if firewallPayload["description"] != "prod-web-deny-public" || len(firewallRulePayloads) != 4 {
		t.Fatalf("bad firewall payload=%+v rules=%+v", firewallPayload, firewallRulePayloads)
	}
	gotPorts := make(map[string]bool)
	for _, p := range firewallRulePayloads {
		gotPorts[p["port"].(string)+"/"+p["ip_type"].(string)] = true
	}
	for _, want := range []string{"41641/v4", "41641/v6", "3478/v4", "3478/v6"} {
		if !gotPorts[want] {
			t.Fatalf("missing firewall rule for %s", want)
		}
	}
}

func assertVultrServerPayload(t *testing.T, serverPayload map[string]any) {
	t.Helper()
	if serverPayload["region"] != "ewr" || serverPayload["plan"] != "vc2-1c-2gb" || serverPayload["os_id"] != float64(1743) || serverPayload["firewall_group_id"] != "fw-9" || serverPayload["enable_ipv6"] != false {
		t.Fatalf("bad server payload: %+v", serverPayload)
	}
	testutil.AssertPayloadHasTags(t, serverPayload, "managed-by:serverpro", "serverpro-namespace:prod", "serverpro-server:web")
}

func TestComputeProviderCreateReturnsFirewallCheckpointOnServerFailure(t *testing.T) {
	ruleRequestCount := 0
	handlerErr := testhttp.NewHandlerErrorRecorder(t)
	defer handlerErr.Check()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/firewalls":
			_, _ = w.Write([]byte(`{"firewall_group":{"id":"fw-9","description":"prod-web-deny-public"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/fw-9/rules":
			_, _ = w.Write([]byte(`{"firewall_rules":[],"meta":{"links":{"next":"","prev":""}}}`))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/firewalls/fw-9/rules"):
			ruleRequestCount++
			_, _ = w.Write([]byte(`{"firewall_rule":{"id":1,"action":"accept","ip_type":"v4","protocol":"udp","port":"41641","subnet":"0.0.0.0","subnet_size":0}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/instances":
			http.Error(w, "server create failed", http.StatusBadGateway)
		case r.Method == http.MethodGet && r.URL.Path == "/instances" && r.URL.Query().Get("label") == "prod-web":
			_, _ = w.Write([]byte(`{"instances":[],"meta":{"links":{"next":"","prev":""}}}`))
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	record, diagnostics := provider.Create(context.Background(), compute.CreateServerRequest{
		Account: compute.Account{Name: "prod", Provider: "vultr", Token: "token"},
		Intent:  compute.ServerIntent{Namespace: "prod", Server: "web", Name: "prod-web", Location: "ewr", Size: "vc2-1c-2gb", Image: "1743"},
	})
	if diagnostics.Passed() || diagnostics.Err() == nil {
		t.Fatal("expected server create failure")
	}
	policyID, ok := compute.ManagedResourceID(record.ManagedResources, compute.ManagedResourceAccessPolicy)
	if record.ID != "" || !ok || policyID != "fw-9" || len(record.ProviderState) != 0 {
		t.Fatalf("firewall checkpoint missing: %+v", record)
	}
	if ruleRequestCount != 4 {
		t.Fatalf("expected 4 firewall rule requests, got %d", ruleRequestCount)
	}
}

func TestComputeProviderCreateReturnsFirewallCheckpointOnRuleFailure(t *testing.T) {
	handlerErr := testhttp.NewHandlerErrorRecorder(t)
	defer handlerErr.Check()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/firewalls":
			_, _ = w.Write([]byte(`{"firewall_group":{"id":"fw-9","description":"prod-web-deny-public"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/fw-9/rules":
			_, _ = w.Write([]byte(`{"firewall_rules":[],"meta":{"links":{"next":"","prev":""}}}`))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/firewalls/fw-9/rules"):
			http.Error(w, "rule create failed", http.StatusBadGateway)
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	record, diagnostics := provider.Create(context.Background(), compute.CreateServerRequest{
		Account: compute.Account{Name: "prod", Provider: "vultr", Token: "token"},
		Intent:  compute.ServerIntent{Namespace: "prod", Server: "web", Name: "prod-web", Location: "ewr", Size: "vc2-1c-2gb", Image: "1743"},
	})
	testutil.AssertCheckpointFailedCreate(t, record, diagnostics, "", "fw-9")
}

func runVultrCheckpointCreateWithRules(t *testing.T, rulesJSON string, req compute.CreateServerRequest) (int, int, compute.Diagnostics) {
	t.Helper()
	rulePosts := 0
	ruleLists := 0
	srv := testhttp.NewRecordedServer(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/fw-9":
			_, _ = w.Write([]byte(`{"firewall_group":{"id":"fw-9","description":"prod-web-deny-public","instance_count":0}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/fw-9/rules":
			ruleLists++
			_, _ = w.Write([]byte(rulesJSON))
		case r.Method == http.MethodPost && r.URL.Path == "/firewalls/fw-9/rules":
			rulePosts++
			_, _ = w.Write([]byte(`{"firewall_rule":{"id":3,"action":"accept"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/instances":
			_, _ = w.Write([]byte(`{"instance":{"id":"abc-123","label":"prod-web","main_ip":"203.0.113.10"}}`))
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.String())
		}
	})
	_, diagnostics := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) }).Create(context.Background(), req)
	return ruleLists, rulePosts, diagnostics
}

func TestComputeProviderCreateReconcilesMissingCheckpointFirewallRules(t *testing.T) {
	_, rulePosts, diagnostics := runVultrCheckpointCreateWithRules(t,
		`{"firewall_rules":[{"id":1,"action":"accept","ip_type":"v4","protocol":"udp","port":"41641","subnet":"0.0.0.0","subnet_size":0},{"id":2,"action":"accept","ip_type":"v6","protocol":"udp","port":"41641","subnet":"::","subnet_size":0}],"meta":{"links":{"next":"","prev":""}}}`,
		compute.CreateServerRequest{
			Account:          compute.Account{Name: "prod", Provider: "vultr", Token: "token"},
			Intent:           compute.ServerIntent{Namespace: "prod", Server: "web", Name: "prod-web", Location: "ewr", Size: "vc2-1c-2gb", Image: "1743"},
			ManagedResources: []compute.ManagedResourceRef{{Kind: compute.ManagedResourceAccessPolicy, ID: "fw-9"}},
		},
	)
	if !diagnostics.Passed() || rulePosts != 2 {
		t.Fatalf("diagnostics=%v rulePosts=%d", diagnostics.Err(), rulePosts)
	}
}

func TestComputeProviderCreateDoesNotDuplicateCompleteCheckpointFirewallRules(t *testing.T) {
	ruleLists, rulePosts, diagnostics := runVultrCheckpointCreateWithRules(t,
		`{"firewall_rules":[{"id":1,"action":"accept","ip_type":"v4","protocol":"udp","port":"41641","subnet":"0.0.0.0","subnet_size":0},{"id":2,"action":"accept","ip_type":"v6","protocol":"udp","port":"41641","subnet":"::","subnet_size":0},{"id":3,"action":"accept","ip_type":"v4","protocol":"udp","port":"3478","subnet":"0.0.0.0","subnet_size":0},{"id":4,"action":"accept","ip_type":"v6","protocol":"udp","port":"3478","subnet":"::","subnet_size":0}],"meta":{"links":{"next":"","prev":""}}}`,
		compute.CreateServerRequest{
			Account:       compute.Account{Name: "prod", Provider: "vultr", Token: "token"},
			Intent:        compute.ServerIntent{Namespace: "prod", Server: "web", Name: "prod-web", Location: "ewr", Size: "vc2-1c-2gb", Image: "1743"},
			ProviderState: map[string]string{"firewall_group_id": "fw-9"},
		},
	)
	if !diagnostics.Passed() || ruleLists != 1 || rulePosts != 0 {
		t.Fatalf("diagnostics=%v ruleLists=%d rulePosts=%d", diagnostics.Err(), ruleLists, rulePosts)
	}
}

func runVultrCheckpointRejectCase(t *testing.T, groupJSON, rulesJSON, wantError string) {
	t.Helper()
	instancePosts := 0
	srv := testhttp.NewRecordedServer(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/fw-9":
			_, _ = w.Write([]byte(groupJSON))
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/fw-9/rules":
			_, _ = w.Write([]byte(rulesJSON))
		case r.Method == http.MethodPost && r.URL.Path == "/instances":
			instancePosts++
			_, _ = w.Write([]byte(`{"instance":{"id":"abc-123","label":"prod-web","main_ip":"203.0.113.10"}}`))
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.String())
		}
	})
	_, diagnostics := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) }).Create(context.Background(), compute.CreateServerRequest{
		Account:          compute.Account{Name: "prod", Provider: "vultr", Token: "token"},
		Intent:           compute.ServerIntent{Namespace: "prod", Server: "web", Name: "prod-web", Location: "ewr", Size: "vc2-1c-2gb", Image: "1743"},
		ManagedResources: []compute.ManagedResourceRef{{Kind: compute.ManagedResourceAccessPolicy, ID: "fw-9"}},
	})
	testutil.AssertActionRejected(t, diagnostics, wantError, instancePosts > 0)
}

func TestComputeProviderCreateRejectsUnsafeCheckpointFirewallGroup(t *testing.T) {
	const requiredRules = `{"firewall_rules":[{"id":1,"action":"accept","ip_type":"v4","protocol":"udp","port":"41641","subnet":"0.0.0.0","subnet_size":0},{"id":2,"action":"accept","ip_type":"v6","protocol":"udp","port":"41641","subnet":"::","subnet_size":0},{"id":3,"action":"accept","ip_type":"v4","protocol":"udp","port":"3478","subnet":"0.0.0.0","subnet_size":0},{"id":4,"action":"accept","ip_type":"v6","protocol":"udp","port":"3478","subnet":"::","subnet_size":0}],"meta":{"links":{"next":"","prev":""}}}`
	for _, test := range []struct {
		name, groupJSON, rulesJSON, wantError string
	}{
		{name: "foreign identity", groupJSON: `{"firewall_group":{"id":"fw-9","description":"staging-web-deny-public","instance_count":0}}`, rulesJSON: requiredRules, wantError: "ownership mismatch"},
		{name: "direct attachment", groupJSON: `{"firewall_group":{"id":"fw-9","description":"prod-web-deny-public","instance_count":1}}`, rulesJSON: requiredRules, wantError: "attachment"},
		{name: "broadened rule", groupJSON: `{"firewall_group":{"id":"fw-9","description":"prod-web-deny-public","instance_count":0}}`, rulesJSON: `{"firewall_rules":[{"id":1,"action":"accept","ip_type":"v4","protocol":"udp","port":"41641","subnet":"0.0.0.0","subnet_size":0},{"id":2,"action":"accept","ip_type":"v6","protocol":"udp","port":"41641","subnet":"::","subnet_size":0},{"id":3,"action":"accept","ip_type":"v4","protocol":"udp","port":"3478","subnet":"0.0.0.0","subnet_size":0},{"id":4,"action":"accept","ip_type":"v6","protocol":"udp","port":"3478","subnet":"::","subnet_size":0},{"id":5,"action":"accept","ip_type":"v4","protocol":"tcp","port":"22","subnet":"0.0.0.0","subnet_size":0}],"meta":{"links":{"next":"","prev":""}}}`, wantError: "unexpected rule"},
	} {
		t.Run(test.name, func(t *testing.T) {
			runVultrCheckpointRejectCase(t, test.groupJSON, test.rulesJSON, test.wantError)
		})
	}
}

func TestComputeProviderStatusReturnsLiveState(t *testing.T) {
	handlerErr := testhttp.NewHandlerErrorRecorder(t)
	defer handlerErr.Check()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/instances/abc-123" {
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
			return
		}
		_, _ = w.Write([]byte(`{"instance":{"id":"abc-123","label":"prod-web","main_ip":"203.0.113.10","status":"active","power_status":"running","tags":["managed-by:serverpro","serverpro.namespace:prod","serverpro.server:web"]}}`))
	}))
	defer srv.Close()

	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	status, diagnostics := provider.Status(context.Background(), compute.ServerRef{
		Account: compute.Account{Name: "prod", Provider: "vultr", Token: "token"},
		Record:  compute.ServerRecord{Provider: "vultr", ID: "abc-123", Name: "prod-web", Namespace: "prod", Server: "web"},
	})
	if !diagnostics.Passed() {
		t.Fatalf("diagnostics=%v", diagnostics.Err())
	}
	if status.Power != "running" || status.PublicIPv4 != "203.0.113.10" {
		t.Fatalf("bad status: %+v", status)
	}
}

func fakeCatalogServer(t *testing.T, status int) *httptest.Server {
	t.Helper()
	return testhttp.NewAuthCatalogServer(t, status, map[string]string{
		"/regions": `{"regions":[{"id":"ewr","city":"New York","country":"US","continent":"North America"}],"meta":{"links":{"next":"","prev":""}}}`,
		"/plans":   `{"plans":[{"id":"vc2-1c-2gb","vcpu_count":1,"ram":2048,"disk":55,"disk_count":1,"bandwidth":2048,"monthly_cost":5.0,"type":"vc2","locations":["ewr"]}],"meta":{"links":{"next":"","prev":""}}}`,
		"/os":      `{"os":[{"id":1743,"name":"Ubuntu 24.04 LTS x64","arch":"x64","family":"ubuntu"}],"meta":{"links":{"next":"","prev":""}}}`,
	})
}
