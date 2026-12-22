package vultr

import (
	"context"
	"fmt"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/ownership"
	"github.com/sagmans/serverpro/internal/provider/providerutil"
)

// metadataUserDataPath is Vultr's documented user-data path; it keeps serving the launch
// user-data until the instance reboots after an update.
const metadataUserDataPath = "/latest/user-data"

// imageDefaultUser is the limited login account Vultr's Ubuntu images create
// next to root, with sudo rights and the deploy SSH keys.
const imageDefaultUser = "linuxuser"

type ClientFactory func(token string) Client

type ComputeProvider struct {
	providerutil.CatalogDoctor[Client, []Region, Catalog]
	newClient ClientFactory
}

func NewComputeProvider(factory ClientFactory) ComputeProvider {
	if factory == nil {
		factory = New
	}
	return ComputeProvider{CatalogDoctor: providerutil.NewCatalogDoctor(compute.ProviderName("vultr"), metadataUserDataPath, factory, (Client).Regions, (Client).Catalog, mapCatalog), newClient: factory}
}

// ImageDefaultUsers declares the account Vultr's Ubuntu images create next
// to root, so create and doctor --fix can remove it.
func (p ComputeProvider) ImageDefaultUsers() []string { return []string{imageDefaultUser} }

func (p ComputeProvider) List(ctx context.Context, query compute.ListServersQuery) ([]compute.ServerRecord, compute.Diagnostics) {
	return providerutil.ListRecords(query.Account.Token, "provider instance list failed", "provider instance list loaded", func() ([]Instance, error) {
		return p.newClient(query.Account.Token).ListInstances(ctx)
	}, serverRecordFromLive)
}

func (p ComputeProvider) Status(ctx context.Context, ref compute.ServerRef) (compute.ServerStatus, compute.Diagnostics) {
	id, diag := providerutil.PrepareRecordAction(ref.Account.Token, ref.Record, p.Name(), validateReadRequest, instanceID)
	if diag != nil {
		return compute.ServerStatus{}, diag
	}
	inst, err := p.newClient(ref.Account.Token).GetInstance(ctx, id)
	if err != nil {
		return compute.ServerStatus{}, failure(ref.Account.Token, "provider instance status failed", err)
	}
	return statusFromInstance(ref.Record, inst), compute.Diagnostics{{Status: compute.Pass, Message: "provider instance status loaded"}}
}

func statusFromInstance(record compute.ServerRecord, inst Instance) compute.ServerStatus {
	record.Name = inst.Label
	record.PublicIPv4 = inst.MainIP
	record.PublicIPv6 = ""
	if len(inst.Tags) > 0 {
		record.Labels = tagsToLabels(inst.Tags)
	}
	return compute.ServerStatus{Record: record, Power: inst.PowerStatus, PublicIPv4: inst.MainIP}
}

func serverRecordFromLive(inst Instance) compute.ServerRecord {
	labels := tagsToLabels(inst.Tags)
	namespace, server, _ := ownership.OwnershipFromLabels(labels)
	record := compute.ServerRecord{
		Provider:   compute.ProviderName("vultr"),
		Namespace:  namespace,
		Server:     server,
		ID:         inst.ID,
		Name:       inst.Label,
		Location:   inst.Region,
		Size:       inst.Plan,
		Image:      fmt.Sprintf("%d", inst.OSID),
		PublicIPv4: inst.MainIP,
		Labels:     labels,
	}
	if inst.FirewallGroupID != "" {
		record.ManagedResources = []compute.ManagedResourceRef{{Kind: compute.ManagedResourceAccessPolicy, ID: inst.FirewallGroupID}}
	}
	return record
}
