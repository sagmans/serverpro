package digitalocean

import (
	"context"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/ownership"
	"github.com/sagmans/serverpro/internal/provider/providerutil"
)

// metadataUserDataPath is DigitalOcean's documented user-data path.
const metadataUserDataPath = "/metadata/v1/user-data"

// sshConsoleAgentUnit runs the Droplet Console, which logs in through sshd.
const sshConsoleAgentUnit = "droplet-agent"

type ClientFactory func(token string) Client

type ComputeProvider struct {
	providerutil.CatalogDoctor[Client, []Region, Catalog]
	newClient ClientFactory
}

func NewComputeProvider(factory ClientFactory) ComputeProvider {
	if factory == nil {
		factory = New
	}
	return ComputeProvider{CatalogDoctor: providerutil.NewCatalogDoctor(compute.ProviderName("digitalocean"), metadataUserDataPath, factory, (Client).Regions, (Client).Catalog, mapCatalog), newClient: factory}
}

// SSHConsoleAgents declares the agent behind the Droplet Console, which logs
// in through sshd; the Recovery Console does not need it.
func (p ComputeProvider) SSHConsoleAgents() []string { return []string{sshConsoleAgentUnit} }

func (p ComputeProvider) List(ctx context.Context, query compute.ListServersQuery) ([]compute.ServerRecord, compute.Diagnostics) {
	if query.Account.Token == "" {
		return nil, providerutil.MissingCredentialDiagnostics()
	}
	client := p.newClient(query.Account.Token)
	droplets, err := client.ListDroplets(ctx)
	if err != nil {
		return nil, failure(query.Account.Token, "provider droplet list failed", err)
	}
	out := make([]compute.ServerRecord, 0, len(droplets))
	managed := false
	for _, droplet := range droplets {
		record := serverRecordFromLive(droplet)
		if _, _, ok := ownership.OwnershipFromLabels(record.Labels); ok {
			managed = true
		}
		out = append(out, record)
	}
	if !managed {
		return out, compute.Diagnostics{{Status: compute.Pass, Message: "provider droplet list loaded"}}
	}
	firewalls, err := client.ListFirewalls(ctx)
	if err != nil {
		return nil, failure(query.Account.Token, "provider access policy list failed", err)
	}
	for index := range out {
		if _, _, ok := ownership.OwnershipFromLabels(out[index].Labels); !ok {
			continue
		}
		policyID, err := recoverFirewallID(out[index], firewalls, droplets)
		if err != nil {
			return nil, failure(query.Account.Token, "provider access policy recovery failed", err)
		}
		out[index].ManagedResources = []compute.ManagedResourceRef{{Kind: compute.ManagedResourceAccessPolicy, ID: policyID}}
	}
	return out, compute.Diagnostics{{Status: compute.Pass, Message: "provider droplet list loaded"}}
}
