package digitalocean

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/ownership"
	"github.com/sagmans/serverpro/internal/testhttp"
	"github.com/sagmans/serverpro/internal/testutil"
)

func runListWithFirewalls(t *testing.T, dropletsJSON, firewallsJSON string) ([]compute.ServerRecord, compute.Diagnostics) {
	t.Helper()
	ts := testhttp.NewTwoRouteGetServer(t, "/droplets", dropletsJSON, "/firewalls", firewallsJSON)
	return NewComputeProvider(func(token string) Client { return NewWithHTTP(token, ts.URL, ts.Client()) }).List(context.Background(), compute.ListServersQuery{Account: compute.Account{Token: "token"}})
}

func TestListDropletsMapsTags(t *testing.T) {
	targetTag := firewallTargetTag("demo", "web")
	firewallPages := 0
	handlerErr := testhttp.NewHandlerErrorRecorder(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			handlerErr.Record(w, "unexpected %s %s", r.Method, r.URL.Path)
			return
		}
		switch r.URL.Path {
		case "/droplets":
			_, _ = w.Write([]byte(`{"droplets":[{"id":99,"name":"demo-web","status":"active","networks":{"v4":[{"ip_address":"203.0.113.30","type":"public"}]},"tags":["managed-by:serverpro","serverpro-namespace:demo","serverpro-server:web"]}],"links":{}}`))
		case "/firewalls":
			firewallPages++
			if firewallPages == 1 {
				_, _ = w.Write([]byte(`{"firewalls":[{"id":"fw-8","name":"other-deny-public","tags":[]}],"links":{"pages":{"next":"https://api.digitalocean.com/v2/firewalls?page=2"}}}`))
				return
			}
			_, _ = w.Write([]byte(`{"firewalls":[{"id":"fw-9","name":"demo-web-deny-public","tags":["` + targetTag + `"]}],"links":{}}`))
		default:
			handlerErr.Record(w, "unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	droplets, err := NewWithHTTP("token", ts.URL, ts.Client()).ListDroplets(context.Background())
	handlerErr.Check()
	if err != nil {
		t.Fatal(err)
	}
	if len(droplets) != 1 || droplets[0].ID != 99 {
		t.Fatalf("droplets=%+v", droplets)
	}

	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, ts.URL, ts.Client()) })
	records, diagnostics := provider.List(context.Background(), compute.ListServersQuery{Account: compute.Account{Token: "token"}})
	if err := diagnostics.Err(); err != nil {
		t.Fatal(err)
	}
	namespace, server, ok := ownership.OwnershipFromLabels(records[0].Labels)
	policyID, found := compute.ManagedResourceID(records[0].ManagedResources, compute.ManagedResourceAccessPolicy)
	if !ok || namespace != "demo" || server != "web" || records[0].PublicIPv4 != "203.0.113.30" || !found || policyID != "fw-9" || firewallPages != 2 {
		t.Fatalf("record=%+v ns=%s server=%s ok=%t firewallPages=%d", records[0], namespace, server, ok, firewallPages)
	}
}

func TestListLegacyAndIncompleteAccessPolicyRecovery(t *testing.T) {
	const targetDroplet = `{"id":99,"name":"demo-web","tags":["managed-by:serverpro","serverpro-namespace:demo","serverpro-server:web"]}`
	const unrelatedDroplet = `{"id":100,"name":"other-api","tags":["managed-by:serverpro","serverpro-namespace:other","serverpro-server:api"]}`
	const legacyFirewall = `{"id":"fw-9","name":"demo-web-deny-public","tags":["managed-by:serverpro","serverpro-namespace:demo","serverpro-server:web"]}`
	targetTag := firewallTargetTag("demo", "web")

	t.Run("recovers bounded legacy policy", func(t *testing.T) {
		records, diagnostics := runListWithFirewalls(t, `{"droplets":[`+targetDroplet+`],"links":{}}`, `{"firewalls":[`+legacyFirewall+`],"links":{}}`)
		if err := diagnostics.Err(); err != nil {
			t.Fatal(err)
		}
		policyID, found := compute.ManagedResourceID(records[0].ManagedResources, compute.ManagedResourceAccessPolicy)
		if !found || policyID != "fw-9" {
			t.Fatalf("legacy access policy not recovered: %+v", records[0])
		}
	})

	for _, tc := range []struct {
		name      string
		droplets  string
		firewalls string
		want      string
	}{
		{name: "unrelated match", droplets: `{"droplets":[` + targetDroplet + `,` + unrelatedDroplet + `],"links":{}}`, firewalls: `{"firewalls":[` + legacyFirewall + `],"links":{}}`, want: "unrelated live droplet"},
		{name: "missing", droplets: `{"droplets":[` + targetDroplet + `],"links":{}}`, firewalls: `{"firewalls":[],"links":{}}`, want: "not found"},
		{name: "ambiguous", droplets: `{"droplets":[` + targetDroplet + `],"links":{}}`, firewalls: `{"firewalls":[{"id":"fw-9","name":"demo-web-deny-public","tags":["` + targetTag + `"]},{"id":"fw-10","name":"demo-web-deny-public","tags":["` + targetTag + `"]}],"links":{}}`, want: "ambiguous"},
		{name: "missing id", droplets: `{"droplets":[` + targetDroplet + `],"links":{}}`, firewalls: `{"firewalls":[{"name":"demo-web-deny-public","tags":["` + targetTag + `"]}],"links":{}}`, want: "id missing"},
		{name: "foreign direct droplet", droplets: `{"droplets":[` + targetDroplet + `],"links":{}}`, firewalls: `{"firewalls":[{"id":"fw-9","name":"demo-web-deny-public","tags":["` + targetTag + `"],"droplet_ids":[987654]}],"links":{}}`, want: "not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, diagnostics := runListWithFirewalls(t, tc.droplets, tc.firewalls)
			if err := diagnostics.Err(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("diagnostics=%v, want %q", err, tc.want)
			}
		})
	}
}

func TestListSkipsAccessPolicyInventoryWithoutManagedServers(t *testing.T) {
	records, diagnostics := runListWithFirewalls(t, `{"droplets":[{"id":99,"name":"manual","tags":[]}],"links":{}}`, "")
	if err := diagnostics.Err(); err != nil || len(records) != 1 || len(records[0].ManagedResources) != 0 {
		t.Fatalf("records=%+v diagnostics=%v", records, err)
	}
}

func TestListRedactsAccessPolicyInventoryFailure(t *testing.T) {
	secret := "access-policy-list-secret"
	ts := testhttp.NewPathOrErrorServer(t, "/droplets", `{"droplets":[{"id":99,"name":"demo-web","tags":["managed-by:serverpro","serverpro-namespace:demo","serverpro-server:web"]}],"links":{}}`, http.StatusForbidden, secret)
	provider := NewComputeProvider(func(token string) Client { return NewWithHTTP(token, ts.URL, ts.Client()) })
	_, diagnostics := provider.List(context.Background(), compute.ListServersQuery{Account: compute.Account{Token: secret}})
	testutil.AssertRedactedErrorMessage(t, diagnostics, secret, "provider access policy list failed")
}
