package digitalocean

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

func runDropletFailureCreateServer(t *testing.T, findBody string) *httptest.Server {
	t.Helper()
	return testhttp.NewRecordedServer(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case handleCreateTag(handlerErr, w, r):
		case r.Method == http.MethodPost && r.URL.Path == "/firewalls":
			_, _ = w.Write([]byte(`{"firewall":{"id":"fw-9","name":"prod-web-deny-public","tags":["managed-by:serverpro","serverpro.namespace:prod","serverpro.server:web"]}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/droplets":
			http.Error(w, "droplet create failed", http.StatusBadGateway)
		case r.Method == http.MethodGet && r.URL.Path == "/droplets" && r.URL.Query().Get("name") == "prod-web":
			_, _ = w.Write([]byte(findBody))
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.String())
		}
	})
}

func TestComputeProviderCreateReturnsFirewallCheckpointOnDropletFailure(t *testing.T) {
	srv := runDropletFailureCreateServer(t, `{"droplets":[],"links":{"pages":{}},"meta":{"total":0}}`)
	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	record, diagnostics := provider.Create(context.Background(), compute.CreateServerRequest{
		Account: compute.Account{Name: "prod", Provider: "digitalocean", Token: "token"},
		Intent:  digitalOceanIntent(),
	})
	testutil.AssertCheckpointFailedCreate(t, record, diagnostics, "", "fw-9")
}

func runCheckpointFirewallCreate(t *testing.T, firewallJSON string) (int, int, compute.Diagnostics) {
	t.Helper()
	firewallGets := 0
	dropletPosts := 0
	srv := testhttp.NewRecordedServer(t, func(w http.ResponseWriter, r *http.Request, handlerErr *testhttp.HandlerErrorRecorder) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/fw-9":
			firewallGets++
			_, _ = w.Write([]byte(firewallJSON))
		case r.Method == http.MethodPost && r.URL.Path == "/droplets":
			dropletPosts++
			_, _ = w.Write([]byte(`{"droplet":{"id":3164444,"name":"prod-web"}}`))
		default:
			handlerErr.Record(w, "unexpected request %s %s", r.Method, r.URL.String())
		}
	})
	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	_, diagnostics := provider.Create(context.Background(), compute.CreateServerRequest{
		Account:          compute.Account{Name: "prod", Provider: "digitalocean", Token: "token"},
		Intent:           digitalOceanIntent(),
		ManagedResources: []compute.ManagedResourceRef{{Kind: compute.ManagedResourceAccessPolicy, ID: "fw-9"}},
	})
	return firewallGets, dropletPosts, diagnostics
}

func TestComputeProviderCreateRejectsUnsafeCheckpointFirewall(t *testing.T) {
	tests := []struct {
		name         string
		firewallJSON string
		wantError    string
	}{
		{
			name:         "foreign identity",
			firewallJSON: `{"firewall":{"id":"fw-9","name":"staging-web-deny-public","tags":["serverpro-firewall-target:b64:cHJvZC93ZWI"],"droplet_ids":[]}}`,
			wantError:    "ownership mismatch",
		},
		{
			name:         "direct attachment",
			firewallJSON: `{"firewall":{"id":"fw-9","name":"prod-web-deny-public","tags":["serverpro-firewall-target:b64:cHJvZC93ZWI"],"droplet_ids":[3164444]}}`,
			wantError:    "attachment",
		},
		{
			name:         "broadened selector",
			firewallJSON: `{"firewall":{"id":"fw-9","name":"prod-web-deny-public","tags":["serverpro-firewall-target:b64:cHJvZC93ZWI"],"droplet_ids":[],"inbound_rules":[{"protocol":"udp","ports":"41641","sources":{"addresses":["0.0.0.0/0","::/0"],"tags":["all-web"]}},{"protocol":"udp","ports":"3478","sources":{"addresses":["0.0.0.0/0","::/0"]}}],"outbound_rules":[{"protocol":"tcp","ports":"0","destinations":{"addresses":["0.0.0.0/0","::/0"]}},{"protocol":"udp","ports":"0","destinations":{"addresses":["0.0.0.0/0","::/0"]}},{"protocol":"icmp","ports":"0","destinations":{"addresses":["0.0.0.0/0","::/0"]}}]}}`,
			wantError:    "unexpected rules",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, dropletPosts, diagnostics := runCheckpointFirewallCreate(t, test.firewallJSON)
			if diagnostics.Passed() || diagnostics.Err() == nil || !strings.Contains(diagnostics.Err().Error(), test.wantError) || dropletPosts != 0 {
				t.Fatalf("diagnostics=%v dropletPosts=%d", diagnostics.Err(), dropletPosts)
			}
		})
	}
}

func TestComputeProviderCreateAcceptsSafeCheckpointFirewall(t *testing.T) {
	firewallGets, dropletPosts, diagnostics := runCheckpointFirewallCreate(t, `{"firewall":{"id":"fw-9","name":"prod-web-deny-public","tags":["serverpro-firewall-target:b64:cHJvZC93ZWI"],"droplet_ids":[],"inbound_rules":[{"protocol":"udp","ports":"41641","sources":{"addresses":["0.0.0.0/0","::/0"]}},{"protocol":"udp","ports":"3478","sources":{"addresses":["0.0.0.0/0","::/0"]}}],"outbound_rules":[{"protocol":"tcp","ports":"0","destinations":{"addresses":["0.0.0.0/0","::/0"]}},{"protocol":"udp","ports":"0","destinations":{"addresses":["0.0.0.0/0","::/0"]}},{"protocol":"icmp","ports":"0","destinations":{"addresses":["0.0.0.0/0","::/0"]}}]}}`)
	if !diagnostics.Passed() || firewallGets != 1 || dropletPosts != 1 {
		t.Fatalf("diagnostics=%v firewallGets=%d dropletPosts=%d", diagnostics.Err(), firewallGets, dropletPosts)
	}
}

func TestComputeProviderCreateReconcilesDropletByNameOnCreateError(t *testing.T) {
	srv := runDropletFailureCreateServer(t, `{"droplets":[{"id":3164444,"name":"prod-web","status":"active","networks":{"v4":[{"ip_address":"203.0.113.10","type":"public"}],"v6":[]},"tags":["managed-by:serverpro","serverpro.namespace:prod","serverpro.server:web"]}],"links":{"pages":{}},"meta":{"total":1}}`)
	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, srv.URL, srv.Client()) })
	record, diagnostics := provider.Create(context.Background(), compute.CreateServerRequest{
		Account: compute.Account{Name: "prod", Provider: "digitalocean", Token: "token"},
		Intent:  digitalOceanIntent(),
	})
	testutil.AssertCheckpointFailedCreate(t, record, diagnostics, "3164444", "fw-9")
}
