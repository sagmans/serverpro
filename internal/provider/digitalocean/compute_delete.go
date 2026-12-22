package digitalocean

import (
	"context"
	"fmt"
	"net/http"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/ownership"
	"github.com/sagmans/serverpro/internal/provider/httpjson"
)

func verifyDropletForDelete(ctx context.Context, client Client, request compute.DeleteServerRequest) (int64, bool, *compute.Diagnostic) {
	id, idErr := dropletID(request.Record)
	if idErr != nil {
		return 0, false, nil
	}
	current, err := client.GetDroplet(ctx, id)
	if err != nil {
		if httpjson.IsStatus(err, http.StatusNotFound) {
			return id, false, nil
		}
		diag := failure(request.Account.Token, "provider ownership check failed", err)[0]
		return 0, false, &diag
	}
	if err := validateLiveDropletOwnership(request.Record, current); err != nil {
		return 0, false, &compute.Diagnostic{Status: compute.Fail, Message: err.Error()}
	}
	return id, true, nil
}

func verifyFirewallForDelete(ctx context.Context, client Client, request compute.DeleteServerRequest, accessPolicyID string, dropletExists bool) (bool, *compute.Diagnostic) {
	firewall, err := client.GetFirewall(ctx, accessPolicyID)
	if err != nil {
		if httpjson.IsStatus(err, http.StatusNotFound) {
			return false, nil
		}
		diag := failure(request.Account.Token, "provider access policy ownership check failed", err)[0]
		return false, &diag
	}
	if err := validateLiveFirewallOwnership(request.Record, firewall); err != nil {
		if !legacyFirewallTargetsServer(request.Record, firewall) {
			return false, &compute.Diagnostic{Status: compute.Fail, Message: err.Error()}
		}
		// Historical ownership tags attach a firewall to every matching
		// Droplet, so live inventory must bound their deletion impact.
		droplets, listErr := client.ListDroplets(ctx)
		if listErr != nil {
			diag := failure(request.Account.Token, "provider legacy access policy impact check failed", listErr)[0]
			return false, &diag
		}
		if impactErr := validateLegacyFirewallImpact(request.Record, firewall, dropletExists, droplets); impactErr != nil {
			return false, &compute.Diagnostic{Status: compute.Fail, Message: impactErr.Error()}
		}
	}
	return true, nil
}

func (p ComputeProvider) Delete(ctx context.Context, request compute.DeleteServerRequest) compute.Diagnostics {
	if request.Account.Token == "" {
		return compute.Diagnostics{{Status: compute.Fail, Message: "provider credential missing"}}
	}
	accessPolicyID, hasFirewall := firewallID(request.Record)
	if err := validateMutationRequest(request.Record, p.Name()); err != nil {
		return compute.Diagnostics{{Status: compute.Fail, Message: err.Error()}}
	}
	client := p.newClient(request.Account.Token)
	id, idErr := dropletID(request.Record)
	if idErr != nil && !hasFirewall {
		return compute.Diagnostics{{Status: compute.Fail, Message: idErr.Error()}}
	}

	verifiedID, dropletExists, diag := verifyDropletForDelete(ctx, client, request)
	if diag != nil {
		return compute.Diagnostics{*diag}
	}
	if idErr == nil {
		id = verifiedID
	}

	// Validate every tracked resource before the first DELETE so a rejected
	// access policy cannot leave a partially deleted provider graph.
	firewallExists := false
	if hasFirewall {
		var fwDiag *compute.Diagnostic
		firewallExists, fwDiag = verifyFirewallForDelete(ctx, client, request, accessPolicyID, dropletExists)
		if fwDiag != nil {
			return compute.Diagnostics{*fwDiag}
		}
	}

	if dropletExists {
		if err := client.DeleteDroplet(ctx, id); err != nil && !httpjson.IsStatus(err, http.StatusNotFound) {
			return failure(request.Account.Token, "provider droplet delete failed", err)
		}
	}
	if firewallExists {
		if err := client.DeleteFirewall(ctx, accessPolicyID); err != nil && !httpjson.IsStatus(err, http.StatusNotFound) {
			return failure(request.Account.Token, "provider access policy delete failed", err)
		}
	}
	return compute.Diagnostics{{Status: compute.Pass, Message: "provider droplet deleted"}}
}

func legacyFirewallTargetsServer(record compute.ServerRecord, firewall Firewall) bool {
	if record.Name == "" || firewall.Name != firewallName(record.Name) || len(firewall.DropletIDs) != 0 {
		return false
	}
	expected := labelsToTags(ownership.ProviderLabels(record.Namespace, record.Server, record.Labels))
	return multisetsMatch(firewall.Tags, expected)
}

func validateLegacyFirewallImpact(record compute.ServerRecord, firewall Firewall, dropletExists bool, droplets []Droplet) error {
	targetID, targetIDErr := dropletID(record)
	selectors := make(map[string]bool, len(firewall.Tags))
	for _, tag := range firewall.Tags {
		selectors[tag] = true
	}
	for _, droplet := range droplets {
		matched := false
		for _, tag := range droplet.Tags {
			if selectors[tag] {
				matched = true
				break
			}
		}
		if matched && (!dropletExists || targetIDErr != nil || droplet.ID != targetID) {
			return fmt.Errorf("provider ownership mismatch: legacy firewall selector matches unrelated live droplet")
		}
	}
	return nil
}
