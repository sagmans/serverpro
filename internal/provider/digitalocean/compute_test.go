package digitalocean

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/testhttp"
	"github.com/sagmans/serverpro/internal/testutil"
)

func TestComputeProviderNameAndCapabilities(t *testing.T) {
	testutil.AssertComputeCapabilities(t, NewComputeProvider(nil), "digitalocean", metadataUserDataPath, nil, []string{sshConsoleAgentUnit})
}

func TestComputeProviderDoctorRedactsAndPreservesProviderError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "credential rejected", http.StatusUnauthorized)
	}))
	defer srv.Close()

	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	secret := strings.Repeat("x", 12)
	diagnostics := provider.Doctor(context.Background(), compute.Account{Name: "prod", Provider: "digitalocean", Token: secret})
	testutil.AssertDiagnosticStatusError(t, diagnostics, secret, "provider credential validation failed")
}

func TestComputeProviderCreateUsesTaggedFirewallAndIPv4OnlyDroplet(t *testing.T) {
	var firewallPayload map[string]any
	var dropletPayload map[string]any
	createdTags := map[string]bool{}
	srv := newTaggedDropletCreateServer(t, createdTags, &firewallPayload, &dropletPayload)

	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	intent := digitalOceanIntent()
	intent.Labels["environment"] = "production"
	intent.Labels["role"] = "frontend"
	intent.Labels["team"] = "platform"
	record, diagnostics := provider.Create(context.Background(), compute.CreateServerRequest{
		Account:       compute.Account{Name: "prod", Provider: "digitalocean", Token: "token"},
		Intent:        intent,
		BootstrapData: "#cloud-config",
	})
	assertCreatedDropletResult(t, record, diagnostics, createdTags, firewallPayload, dropletPayload)
}

func newTaggedDropletCreateServer(t *testing.T, createdTags map[string]bool, firewallPayload, dropletPayload *map[string]any) *httptest.Server {
	t.Helper()
	handlerErr := testhttp.NewHandlerErrorRecorder(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/tags":
			var tagPayload map[string]string
			if testhttp.DecodeJSONBody(w, r, handlerErr, &tagPayload) {
				createdTags[tagPayload["name"]] = true
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"tag":{"name":"` + tagPayload["name"] + `"}}`))
			}
		case r.Method == http.MethodPost && r.URL.Path == "/firewalls":
			if !createdTags[firewallTargetTag("prod", "web")] {
				handlerErr.Record(w, "firewall target tag was not created before firewall: %+v", createdTags)
				return
			}
			if testhttp.DecodeJSONBody(w, r, handlerErr, firewallPayload) {
				_, _ = w.Write([]byte(`{"firewall":{"id":"fw-9","name":"prod-web-deny-public","tags":["serverpro-firewall-target:prod%2Fweb"]}}`))
			}
		case r.Method == http.MethodPost && r.URL.Path == "/droplets":
			if testhttp.DecodeJSONBody(w, r, handlerErr, dropletPayload) {
				_, _ = w.Write([]byte(`{"droplet":{"id":3164444,"name":"prod-web","status":"active","networks":{"v4":[{"ip_address":"10.128.0.2","type":"private"},{"ip_address":"203.0.113.10","type":"public"}],"v6":[]},"tags":["managed-by:serverpro","serverpro-namespace:prod","serverpro-server:web"]}}`))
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

func assertCreatedDropletResult(t *testing.T, record compute.ServerRecord, diagnostics compute.Diagnostics, createdTags map[string]bool, firewallPayload, dropletPayload map[string]any) {
	t.Helper()
	if !diagnostics.Passed() {
		t.Fatalf("diagnostics=%v", diagnostics.Err())
	}
	policyID, ok := compute.ManagedResourceID(record.ManagedResources, compute.ManagedResourceAccessPolicy)
	if record.ID != "3164444" || record.Account != "prod" || !ok || policyID != "fw-9" || len(record.ProviderState) != 0 || record.PublicIPv4 != "203.0.113.10" {
		t.Fatalf("bad record: %+v", record)
	}
	targetTag := firewallTargetTag("prod", "web")
	expectedTags := append(digitalOceanOwnershipTags("prod", "web"), targetTag, "environment:production", "role:frontend", "team:platform")
	if len(createdTags) != len(expectedTags) {
		t.Fatalf("created tags=%+v want=%+v", createdTags, expectedTags)
	}
	for _, tag := range expectedTags {
		if !createdTags[tag] {
			t.Fatalf("droplet tag %q was not created: %+v", tag, createdTags)
		}
	}
	if firewallPayload["name"] != "prod-web-deny-public" || !payloadHasExactTags(firewallPayload, targetTag) {
		t.Fatalf("bad firewall payload: %+v", firewallPayload)
	}
	assertTailscaleInboundRules(t, firewallPayload)
	assertAllowAllOutboundRules(t, firewallPayload)
	assertCreatedDropletPayload(t, dropletPayload, expectedTags...)
}

func assertCreatedDropletPayload(t *testing.T, dropletPayload map[string]any, expectedTags ...string) {
	t.Helper()
	if dropletPayload["region"] != "nyc3" || dropletPayload["size"] != "s-1vcpu-1gb" || dropletPayload["image"] != "ubuntu-24-04-x64" {
		t.Fatalf("bad droplet payload: %+v", dropletPayload)
	}
	if dropletPayload["ipv6"] != false || dropletPayload["user_data"] != "#cloud-config" {
		t.Fatalf("droplet must be IPv4-only with raw user_data: %+v", dropletPayload)
	}
	testutil.AssertPayloadHasTags(t, dropletPayload, expectedTags...)
}

func TestLabelsToTagsUsesDigitalOceanSafeOwnershipTags(t *testing.T) {
	labels := map[string]string{"managed-by": "serverpro", "serverpro.namespace": "prod", "serverpro.server": "web"}
	tags := labelsToTags(labels)
	for _, tag := range tags {
		if strings.Contains(tag, ".") {
			t.Fatalf("DigitalOcean tag contains invalid dot: %q in %+v", tag, tags)
		}
	}
	if !hasString(tags, digitalOceanOwnershipTags("prod", "web")...) {
		t.Fatalf("ownership tags missing: %+v", tags)
	}
	decoded := tagsToLabels(tags)
	if decoded["managed-by"] != "serverpro" || decoded["serverpro.namespace"] != "prod" || decoded["serverpro.server"] != "web" {
		t.Fatalf("ownership tags did not decode: %+v", decoded)
	}
}

func TestFirewallTargetTagIsUniquePerManagedServer(t *testing.T) {
	first := firewallTargetTag("prod", "web")
	if first == firewallTargetTag("prod", "api") || first == firewallTargetTag("staging", "web") {
		t.Fatalf("firewall target tags must identify one namespace/server pair: %q", first)
	}
}

func TestComputeProviderStatusReturnsLiveState(t *testing.T) {
	handlerErr := testhttp.NewHandlerErrorRecorder(t)
	defer handlerErr.Check()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/droplets/3164444" {
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
			return
		}
		_, _ = w.Write([]byte(`{"droplet":{"id":3164444,"name":"prod-web","status":"active","networks":{"v4":[{"ip_address":"203.0.113.10","type":"public"}],"v6":[]},"tags":["managed-by:serverpro","serverpro.namespace:prod","serverpro.server:web"]}}`))
	}))
	defer srv.Close()

	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	status, diagnostics := provider.Status(context.Background(), compute.ServerRef{
		Account: compute.Account{Name: "prod", Provider: "digitalocean", Token: "token"},
		Record:  compute.ServerRecord{Provider: "digitalocean", ID: "3164444", Name: "prod-web", Namespace: "prod", Server: "web"},
	})
	if !diagnostics.Passed() {
		t.Fatalf("diagnostics=%v", diagnostics.Err())
	}
	if status.Power != "active" || status.PublicIPv4 != "203.0.113.10" {
		t.Fatalf("bad status: %+v", status)
	}
}

func digitalOceanIntent() compute.ServerIntent {
	return compute.ServerIntent{
		Namespace: "prod",
		Server:    "web",
		Name:      "prod-web",
		Location:  "nyc3",
		Size:      "s-1vcpu-1gb",
		Image:     "ubuntu-24-04-x64",
		Labels:    map[string]string{"managed-by": "serverpro", "serverpro.namespace": "prod", "serverpro.server": "web"},
	}
}

func handleCreateTag(handlerErr *testhttp.HandlerErrorRecorder, w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost || r.URL.Path != "/tags" {
		return false
	}
	var payload map[string]string
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		handlerErr.Record(w, "decode tag payload: %v", err)
		return true
	}
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte(`{"tag":{"name":"` + payload["name"] + `"}}`))
	return true
}

func digitalOceanOwnershipTags(namespace, server string) []string {
	return []string{"managed-by:serverpro", "serverpro-namespace:" + namespace, "serverpro-server:" + server}
}

func hasString(items []string, wants ...string) bool {
	got := map[string]bool{}
	for _, item := range items {
		got[item] = true
	}
	for _, want := range wants {
		if !got[want] {
			return false
		}
	}
	return true
}

func payloadHasExactTags(payload map[string]any, wants ...string) bool {
	tags, ok := payload["tags"].([]any)
	if !ok || len(tags) != len(wants) {
		return false
	}
	got := make([]string, 0, len(tags))
	for _, tag := range tags {
		value, ok := tag.(string)
		if !ok {
			return false
		}
		got = append(got, value)
	}
	return hasString(got, wants...)
}

func assertRulesContain(t *testing.T, payload map[string]any, key string, wants ...string) {
	t.Helper()
	rules := payload[key].([]any)
	if len(rules) != len(wants) {
		t.Fatalf("expected %d %s rules, got %+v", len(wants), key, rules)
	}
	got := map[string]bool{}
	for _, raw := range rules {
		rule := raw.(map[string]any)
		got[rule["protocol"].(string)+":"+rule["ports"].(string)] = true
	}
	for _, want := range wants {
		if !got[want] {
			t.Fatalf("missing %s %s in %+v", key, want, rules)
		}
	}
}

func assertTailscaleInboundRules(t *testing.T, payload map[string]any) {
	t.Helper()
	assertRulesContain(t, payload, "inbound_rules", "udp:41641", "udp:3478")
}

func assertAllowAllOutboundRules(t *testing.T, payload map[string]any) {
	t.Helper()
	assertRulesContain(t, payload, "outbound_rules", "tcp:0", "udp:0", "icmp:0")
}

func TestComputeProviderPowerUsesNativeActions(t *testing.T) {
	for _, test := range []struct {
		name       string
		action     compute.PowerAction
		wantAction string
	}{
		{name: "start", action: compute.PowerStart, wantAction: "power_on"},
		{name: "stop", action: compute.PowerStop, wantAction: "shutdown"},
		{name: "restart", action: compute.PowerRestart, wantAction: "reboot"},
	} {
		t.Run(test.name, func(t *testing.T) {
			postBody := map[string]any{}
			handlerErr := testhttp.NewHandlerErrorRecorder(t)
			defer handlerErr.Check()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/droplets/3164444":
					_, _ = w.Write([]byte(`{"droplet":{"id":3164444,"name":"prod-web","status":"active","networks":{"v4":[{"ip_address":"203.0.113.10","type":"public"}],"v6":[]},"tags":["managed-by:serverpro","serverpro.namespace:prod","serverpro.server:web"]}}`))
				case r.Method == http.MethodPost && r.URL.Path == "/droplets/3164444/actions":
					if err := json.NewDecoder(r.Body).Decode(&postBody); err != nil {
						handlerErr.Record(w, "decode action payload: %v", err)
						return
					}
					_, _ = w.Write([]byte(`{"action":{"id":99,"status":"in-progress"}}`))
				default:
					handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
				}
			}))
			defer srv.Close()

			testutil.AssertPowerSuccess(t, NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) }), "prod", compute.ServerRecord{Provider: "digitalocean", Account: "prod", ID: "3164444", Name: "prod-web", Namespace: "prod", Server: "web"}, test.action, "active")
			if postBody["type"] != test.wantAction {
				t.Fatalf("action=%+v want=%q", postBody, test.wantAction)
			}
		})
	}
}

func TestComputeProviderPowerRejectsOwnershipMismatch(t *testing.T) {
	actionCalled := false
	srv := testhttp.NewRecordedServer(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/droplets/3164444":
			_, _ = w.Write([]byte(`{"droplet":{"id":3164444,"name":"prod-web","tags":["managed-by:serverpro","serverpro.namespace:prod","serverpro.server:api"]}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/droplets/3164444/actions":
			actionCalled = true
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.Path)
		}
	})
	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	_, diagnostics := provider.Power(context.Background(), compute.PowerRequest{
		Account: compute.Account{Name: "prod", Provider: "digitalocean", Token: "token"},
		Record:  compute.ServerRecord{Provider: "digitalocean", Account: "prod", ID: "3164444", Name: "prod-web", Namespace: "prod", Server: "web"},
		Action:  compute.PowerStart,
	})
	testutil.AssertActionRejected(t, diagnostics, "ownership mismatch", actionCalled)
}
