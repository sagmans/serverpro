# VPS provider evaluation for serverpro

Status: research, 2026-12-01. Prices and API facts are point-in-time list
values; verify them at order time and in the provider's own API reference.

## Summary

- **Hetzner's CX33 is still the price/performance benchmark when it is in
  stock.** In December 2026 it is not a reliable default: two 2026 price
  adjustments apply, and every displayed Cloud plan was marked unavailable on
  2026-12-01. The capacity incident ran from 2026-06-26 to 2026-11-27.
- **UpCloud is the best next adapter and the best available default for
  serverpro.** It has a clean bearer-token API, cloud-init, tags, firewalls,
  IPv4, 15 data centres, zero-cost egress, and a 99.99% Starter or 99.999%
  Premium SLA. A usable 2 vCPU / 4 GB plan starts at EUR 12 per month.
- **Akamai/Linode is the best global fallback after UpCloud.** Its API already
  has the exact shape serverpro needs: tags, firewall attachment at create,
  base64 cloud-config, and 33 regions. A 2 vCPU / 4 GB / 80 GB plan is USD 24
  per month.
- **OVHcloud is a good VPS business with a poor serverpro fit.** Its cheap VPS
  is ordered through a cart and has no create, tag, firewall, or user-data API;
  its Public Cloud has a create API but no tags, no firewall API in the OVH
  wrapper, and signed three-key authentication. Treat it as a separate design
  project, not a normal adapter.
- **Netcup should not get an adapter under the current architecture.** Its SCP
  REST API manages existing servers, but has no create or delete endpoint, no
  tags, and no cloud-init. Ordering is a manual CCP checkout.
- Existing Linear coverage is Civo (ASG-415), UpCloud (ASG-416), and Contabo
  (ASG-418). There is no issue for Linode, Scaleway, OVHcloud, or Netcup.

## Scope and method

This evaluation answers three questions:

1. Which VPS providers are credible for a small, API-managed Linux server in
   2026?
2. Which of them can implement the `compute.Provider` facade without changing
   serverpro's ownership, credential, firewall, or bootstrap model?
3. What should be built next, and what should explicitly not be built?

The ranking is weighted for serverpro's needs, not for a generic "best VPS"
list. A provider that is cheap but cannot be created programmatically ranks
below a slightly more expensive provider that fits the facade.

The comparison uses published list prices for a reference shape near
2 vCPU / 4 GB RAM, with disk and traffic shown where the provider publishes
them. Currencies are not converted, and VAT treatment differs by provider.
Treat the prices as order-of-magnitude comparisons, not quotes.

## What serverpro requires

The `compute.Provider` facade requires catalog, list, create, status, power,
and delete. Each adapter also has to preserve serverpro's ownership and
bootstrap rules:

- **Create and delete**: a server can be created from an image and removed
  later, with no manual order step.
- **Catalog**: locations, sizes, and images can be listed and mapped to the
  generic types.
- **Cloud-init/user-data**: the bootstrap payload is accepted at create time
  and runs on first boot.
- **Ownership labels**: provider tags or labels round-trip the managed-by,
  namespace, and server markers, so discovery and import can prove ownership.
- **Access policy**: a deny-by-default firewall or security group can be
  created, attached, and validated. Serverpro opens only Tailscale UDP 41641
  and 3478.
- **IPv4**: the created server has a public IPv4 address; IPv6-only SKUs are
  out of scope.
- **Credential fit**: the provider can authenticate with the single
  per-server token that serverpro stores today. Multi-key signing and OAuth
  refresh are core changes, not adapter details.
- **Cleanup semantics**: image-default login accounts, metadata user-data
  exposure, and console agents can be declared or handled.

The existing adapters are the effort baseline. Non-test adapter code is about
878 lines for Hetzner, 990 for Vultr, and 1,164 for DigitalOcean, with roughly
1,300 to 1,600 lines of adapter tests. A new provider also touches the registry,
CLI choices, config completion, docs, `WEB_SOURCES.md`, and e2e fixtures.

## Market landscape

| Provider | Why it matters | Reference 2 vCPU / 4 GB price | Footprint | API automation |
| --- | --- | --- | --- | --- |
| Hetzner Cloud | Price/performance benchmark when stock exists | CPX22, 80 GB: EUR 16.99/mo excl. VAT | EU, US, Singapore | Excellent |
| UpCloud | Premium EU/global alternative with SLA focus | Starter, 30 GB: EUR 12/mo; Premium, 50 GB: EUR 26/mo | 15 data centres | Excellent |
| Akamai/Linode | Global developer cloud with broad regions | Linode 4 GB, 80 GB: USD 24/mo | 33 regions | Excellent |
| DigitalOcean | Developer experience and global reach | Basic, 80 GB: USD 24/mo | 13 regions, 20 data centres | Excellent |
| Vultr | Broad global coverage at a low entry price | Cloud Compute, 80 GB: USD 20/mo | 33 regions | Excellent |
| Scaleway | EU-sovereign alternative | DEV1-M, 3 vCPU: EUR 14.74/mo; PLAY2-NANO: EUR 20.10/mo | EU (Paris, Amsterdam, Warsaw) | Good |
| OVHcloud | Large EU incumbent with cheap VPS | VPS-1, 40 GB: USD 4.54/mo; VPS-2, 75 GB: USD 8.50/mo | Global | Split and limited |
| Netcup | Aggressive EU budget pricing | VPS 500, 64 GB: EUR 7.03/mo incl. VAT on 24 months | 5 locations | Existing servers only |
| Contabo | Cheap high-RAM VPS | Cloud VPS 4, 4 vCPU / 8 GB / 100 GB: EUR 5.50/mo on 24 months | 9 regions, 11 locations | Good, with quirks |
| Civo | Smaller developer cloud | Medium, 50 GB: USD 21.73/mo | UK, EU, US | Good |

Price notes:

- Hetzner CPX22 was marked "currently unavailable" on 2026-12-01. The cheaper
  CX33 (4 vCPU / 8 GB / 80 GB, EUR 8.99) was also unavailable.
- UpCloud Starter prices exclude local taxes. Premium and Cloud Native plans
  carry the 99.999% SLA; Starter carries 99.99%.
- DigitalOcean's regional page says 20 data centres across 13 regions, with 16
  currently creatable.
- Netcup prices are the 24-month term including 19% VAT; the one-month term
  adds EUR 2.47 on VPS 500 and EUR 4.36 on VPS 1000.
- Contabo's EUR 5.50 is the effective 24-month rate including applicable
  taxes. The monthly term carries a setup fee on Cloud VPS 4.
- OVHcloud "from" prices vary by region and commitment.

## serverpro fit matrix

| Provider | Auth model | Create / delete | Cloud-init | Ownership tags | Firewall | IPv4 | Fit | Effort |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Hetzner | Bearer token | Yes | Yes | Labels | Yes | Yes | Excellent | Done |
| DigitalOcean | Bearer token | Yes | Yes | Tags | Yes | Yes | Excellent | Done |
| Vultr | Bearer token | Yes | Yes | Tags | Yes | Yes | Excellent | Done |
| UpCloud | Bearer token | Yes, two-step | Yes | Tags and labels | Yes | Yes | Excellent | Easy to medium |
| Akamai/Linode | Bearer token | Yes | Yes, base64 | Tags | Yes | Yes | Excellent | Easy |
| Scaleway | Static `X-Auth-Token` | Yes | Yes | Tags | Security groups | Yes | Good | Medium |
| Civo | Bearer token | Yes | Likely, verify | Tags | Yes | Yes | Good | Easy |
| Contabo | OAuth2 client credentials | Yes | Yes | Tags | Yes | Yes | Fair | Medium |
| OVHcloud Public Cloud | Signed AK/AS/CK | Yes | Yes | None | OpenStack only | Yes | Poor | Hard |
| OVHcloud VPS | Signed AK/AS/CK | Order cart only | No | None | No | Yes | Not feasible | n/a |
| Netcup | OAuth2 device flow | Existing servers only | No | None | Yes | Yes | Not feasible | n/a |

"Effort" is relative to the existing adapters: Easy is a normal adapter with
one or two documented quirks; medium includes credential or lifecycle changes;
hard includes core authentication, ownership, or firewall work.

## Provider analysis

### Hetzner Cloud

Hetzner is still the reference for cheap, fast, well-documented cloud servers.
Its API has servers, firewalls, images, locations, server types, labels, and
actions, and the adapter is already implemented.

The 2026 picture is materially worse than the usual recommendation:

- Prices rose on 2026-04-01 and again on 2026-06-15, so the old "EUR 4" entry
  plan is gone. The cost-optimized CX33 (4 vCPU / 8 GB / 80 GB) lists at
  EUR 8.99 per month excluding VAT and remains the value benchmark, but it was
  unavailable. The like-for-like CPX22 (2 vCPU / 4 GB / 80 GB) lists at
  EUR 16.99 per month excluding VAT.
- The cost-optimized CX23 and CX33 plans were unavailable, and the CPX range
  showed "This product is currently unavailable" for every size on 2026-12-01.
- Hetzner's status page records a capacity restriction from 2026-06-26 through
  2026-11-27: new cloud server creation was limited for new and some existing
  customers because of hardware supply.

**Fit:** excellent, already done. **Recommendation:** keep Hetzner as the
preferred provider when capacity is available, but stop treating it as the
always-available default. A create failure with `resource_unavailable` should
fall back to another provider rather than fail the workflow.

### UpCloud

UpCloud is the strongest candidate for the next adapter.

- **API**: REST over HTTPS with a static bearer API token. Servers, storages,
  firewall rules, tags, labels, and plans are documented.
- **Create**: a server is created together with a storage device from a
  template. That is one extra documented step compared with Vultr, not a
  blocker.
- **Bootstrap**: `user_data` accepts a shell script or URL and runs on first
  boot; cloud-init is documented for server initialisation.
- **Ownership**: both `tags` and key/value `labels` exist, so the ownership
  convention can use tags without inventing a new scheme.
- **Network**: public IPv4 is included; firewall state is a server property
  with separate rule management.
- **Price and SLA**: Starter 2 vCPU / 4 GB / 30 GB is EUR 12 per month with a
  99.99% SLA. Premium 2 vCPU / 4 GB / 50 GB is EUR 26 per month with a 99.999%
  SLA. Egress is zero-cost under the fair-transfer policy.
- **Footprint**: 15 data centres.

**Fit:** excellent. **Effort:** easy to medium because of the two-step create
and the larger plan catalogue. **Recommendation:** implement ASG-416 next.

### Akamai/Linode

Linode's API is a close match for the existing adapters:

- Static bearer token.
- `POST /linode/instances` creates from an image and type, with `tags` and
  `firewall_id` accepted at create time.
- `metadata.user_data` accepts base64-encoded cloud-config.
- Firewalls, tags, regions, types, and images all have dedicated endpoints.
- 33 regions across North America, Europe, Asia, South America, and Australia.
- Linode 4 GB (2 vCPU / 80 GB) is USD 24 per month.

The one adapter detail to handle is the required root password when deploying
from an image. Serverpro can generate a random root password and rely on the
admin user and Tailscale SSH, or use SSH keys plus cloud-init.

**Fit:** excellent. **Effort:** easy, comparable to Vultr. **Recommendation:**
open an issue and implement after UpCloud if a second new provider is wanted.

### DigitalOcean

Already supported and still a solid global default. The Basic Droplet at
2 vCPU / 4 GB / 80 GB is USD 24 per month. DigitalOcean operates 20 data
centres across 13 regions, with 16 currently creatable.

No change is needed. Keep it as the known-good global fallback.

### Vultr

Already supported and the cheapest of the three current adapters for the
reference shape: USD 20 per month for 2 vCPU / 4 GB / 80 GB, across 33 regions.
No change is needed.

### Scaleway

Scaleway is a credible EU-sovereign option with a documented Instance API,
tags, security groups, user data, and IPv4. The reference shapes are DEV1-M
(3 vCPU / 4 GB) at EUR 14.74 per month and PLAY2-NANO (2 vCPU / 4 GB) at
EUR 20.10 per month.

The adapter would need to map serverpro's access policy onto a Scaleway
security group, and the API is zone-scoped, so catalog and create need a zone
parameter. That is normal work, not a blocker.

**Fit:** good. **Effort:** medium. **Recommendation:** keep as a later option;
it does not beat UpCloud or Linode on API fit or price.

### OVHcloud

OVHcloud needs to be split into two products because the cheap VPS and the
automatable Public Cloud are not the same thing.

#### OVHcloud VPS

- The API has list, get, reboot, start, stop, reinstall, snapshot, and console
  operations for an existing VPS.
- There is no `POST /vps` create. New VPS instances are ordered through
  `/order/cart/{cartId}/vps` and the order workflow.
- The VPS model has no tags, no firewall API, and no user-data field.
- Authentication is the legacy OVH signature: application key, application
  secret, and consumer key, signed per request.

That combination cannot implement `Create` or the ownership model. A VPS
adapter would only be an "adopt an existing VPS" mode, which serverpro does not
have.

#### OVHcloud Public Cloud

- `POST /cloud/project/{serviceName}/instance` creates an instance with
  `region`, `flavorId`, `imageId`, `sshKeyId`, and `userData`.
- Start, stop, reboot, delete, resize, and rescue operations exist.
- The instance model has no tags or labels.
- The OVH API wrapper has no security-group endpoint; firewall rules live in
  OpenStack Neutron.
- Authentication is still the signed three-key model, with a project
  `serviceName` and region added.

**Fit:** poor for the current architecture. **Effort:** hard: a new credential
type, a new ownership fallback for providers without tags, and a second
OpenStack client for firewalls. **Recommendation:** do not build an OVHcloud
adapter now. If OVH reach or price becomes a hard requirement, write a design
issue for Public Cloud only and decide the ownership and firewall approach
first.

### Netcup

Netcup has the best headline price in this comparison:

- VPS 500 G12.5, 2 vCPU / 4 GB / 64 GB: EUR 7.03 per month including VAT on a
  24-month term. The one-month term adds EUR 2.47.
- VPS 1000 G12.5, 4 vCPU / 8 GB / 128 GB: EUR 12.32 per month including VAT on
  a 24-month term. The one-month term adds EUR 4.36.

The automation story does not fit serverpro:

- The SCP REST API is documented inside the control panel and is OAuth2 device
  flow with access and refresh tokens, not a static API token.
- The endpoint catalogue has list/get/patch server, start/stop, snapshots,
  image setup, firewall, SSH keys, and rescue system.
- There is no `POST /servers` create and no server delete endpoint. New servers
  are ordered through the CCP store.
- There is no ownership tag concept and no cloud-init field in the server
  schema.

**Fit:** not feasible for the current `compute.Provider`. **Recommendation:**
do not build a Netcup adapter. If the owner wants Netcup, the honest design is
a separate "manual order, then adopt and bootstrap" mode with a new OAuth
credential type and a different lifecycle contract.

### Contabo

Contabo is the value option for high-RAM servers:

- Cloud VPS 4 (4 vCPU / 8 GB / 100 GB) is EUR 5.50 per month on the 24-month
  term including applicable taxes; the monthly term carries a setup fee.
- The API supports cloud-init, tags, firewalls, and 9 regions / 11 locations.
- Provisioning is measured in minutes, not seconds.

The adapter work is medium rather than easy because Contabo uses OAuth2 client
credentials and the access token has to be refreshed. The existing ASG-418
scope already calls this out. The operational risk is oversubscription and
slower provisioning, not API capability.

**Fit:** fair. **Effort:** medium. **Recommendation:** keep ASG-418 as the
budget fallback evaluation, behind UpCloud and Linode.

### Civo

Civo has a clean API with instances, tags, firewalls, and a small regional
footprint. The Medium instance (2 vCPU / 4 GB / 50 GB) is USD 21.73 per month.
Cloud-init support should be verified against the current API before coding;
the existing ASG-415 scope already says to verify pricing, IPv4, API shape,
cloud-init, tags, and firewalls first.

**Fit:** good. **Effort:** easy if cloud-init is confirmed. **Recommendation:**
keep ASG-415 as low priority. It does not beat UpCloud or Linode on price,
regions, or SLA.

## Ranking and recommendation

Ranked for serverpro's needs:

1. **UpCloud**: best available balance of API fit, SLA, price, and footprint.
   Implement next.
2. **Hetzner**: best raw price/performance when capacity exists, and already
   supported. Keep as the preferred provider, not the only one.
3. **Akamai/Linode**: best global fallback and the easiest new adapter.
   Implement after UpCloud if a second provider is wanted.
4. **DigitalOcean and Vultr**: already supported; keep as global defaults.
5. **Scaleway**: good EU option; later.
6. **Contabo**: cheap high-RAM fallback; evaluate after the API-first options.
7. **Civo**: niche; low priority.
8. **OVHcloud**: good VPS business, poor automation fit; Public Cloud only
   after a design change.
9. **Netcup**: best headline price, not automatable; do not adapter.

If the question is simply "which VPS is best for one server outside
serverpro", the answer is still Hetzner when capacity is available, with
UpCloud as the reliable alternative and OVHcloud or Netcup as the budget
choices. For serverpro, availability and automation move UpCloud to the top.

## Implementation roadmap

| Step | Work | Outcome |
| --- | --- | --- |
| 1 | Implement UpCloud (ASG-416) | A reliable API-first provider with SLA and zero-cost egress |
| 2 | Add provider fallback order | Create can move to Vultr or DigitalOcean when Hetzner has no capacity |
| 3 | Implement Linode after UpCloud | A second global fallback with 33 regions |
| 4 | Re-check Hetzner capacity monthly | Restore Hetzner as the cost default when stock returns |
| 5 | Defer OVHcloud and Netcup | Avoid adapters that cannot satisfy create, tags, or cloud-init |

The first two steps deliver most of the availability benefit. Building a third
or fourth adapter before the fallback behavior exists would add code without
solving the failure mode that triggered this research.

## Existing Linear cross-check

| Issue | Provider | State | Fit with this research |
| --- | --- | --- | --- |
| ASG-415 | Civo | Backlog, Low | Keep low priority; verify cloud-init before coding |
| ASG-416 | UpCloud | Backlog, Low | Promote to next adapter; best available fit |
| ASG-418 | Contabo | Backlog, Low | Keep as budget fallback; OAuth refresh is real work |
| ASG-1514 | This research | Backlog | This document and the Linear summary |

No Linear issue exists for Linode, Scaleway, OVHcloud, or Netcup. Create one
only when the owner approves that provider; do not create duplicates for
Hetzner, DigitalOcean, or Vultr, which are already implemented.

## Sources

Official provider pages and API references, checked 2026-12-01:

- Hetzner Cloud pricing: <https://www.hetzner.com/cloud/> and
  <https://www.hetzner.com/cloud/regular-performance/>
- Hetzner capacity incident:
  <https://status.hetzner.com/incident/0a75c7ae-3377-41dc-aabe-601063724d24>
- Hetzner 2026 price adjustments:
  <https://www.hetzner.com/pressroom/statement-price-adjustment/> and
  <https://docs.hetzner.com/general/infrastructure-and-availability/price-adjustment/>
- Hetzner Cloud API: <https://docs.hetzner.cloud/>
- UpCloud pricing: <https://upcloud.com/pricing/>
- UpCloud API: <https://developers.upcloud.com/1.3/> and
  <https://developers.upcloud.com/1.3/8-servers/>
- UpCloud API tokens: <https://developers.upcloud.com/1.3/24-api-tokens/>
- Linode pricing: <https://www.linode.com/pricing/>
- Linode API: <https://techdocs.akamai.com/linode-api/reference/api> and the
  OpenAPI document at
  <https://raw.githubusercontent.com/linode/linode-api-docs/refs/heads/development/openapi.json>
- Linode types and prices: <https://api.linode.com/v4/linode/types>
- DigitalOcean Droplet pricing:
  <https://www.digitalocean.com/pricing/droplets>
- DigitalOcean regional availability:
  <https://docs.digitalocean.com/platform/regional-availability/>
- DigitalOcean API: <https://docs.digitalocean.com/reference/api/>
- Vultr pricing: <https://www.vultr.com/pricing/>
- Vultr API: <https://www.vultr.com/api/> and
  <https://api.vultr.com/v2/plans>
- Scaleway instance pricing:
  <https://www.scaleway.com/en/pricing/virtual-instances/>
- Scaleway Instance API:
  <https://www.scaleway.com/en/developers/api/instance/>
- OVHcloud VPS: <https://www.ovhcloud.com/en/vps/>
- OVHcloud VPS API schema: <https://api.ovh.com/1.0/vps.json>
- OVHcloud Public Cloud API schema: <https://api.ovh.com/1.0/cloud.json>
- OVHcloud order API schema: <https://api.ovh.com/1.0/order.json>
- OVHcloud API authentication:
  <https://docs.ovhcloud.com/en/guides/manage-and-operate/api/first-steps>
- Netcup VPS: <https://www.netcup.com/en/server/vps>
- Netcup SCP REST API:
  <https://helpcenter.netcup.com/en/wiki/server/rest-api>
- Netcup endpoint catalogue, community-maintained from the SCP OpenAPI
  version 2026.0624.115833:
  <https://github.com/fbnlrz/netcup-scp/blob/main/references/endpoints.md>
- Contabo VPS: <https://contabo.com/en/vps/>
- Contabo API: <https://api.contabo.com/>
- Civo pricing: <https://www.civo.com/pricing>
- Civo API: <https://www.civo.com/api> and
  <https://www.civo.com/api/instances>

## Limits of this research

- Prices were read from public pages, not from an authenticated order flow.
  Regional pricing, VAT, commitments, setup fees, and stock can change.
- The Hetzner "unavailable" state was observed on 2026-12-01 in the displayed
  EU catalogue. The status incident is marked resolved, but the catalogue still
  showed no stock; verify before planning a migration.
- Provider benchmark performance was not measured in this task. The ranking is
  based on published specifications, API capability, SLA, footprint, and
  price, not on independent CPU or network benchmarks.
- Civo cloud-init support was not confirmed in a live API call; the existing
  ASG-415 scope requires that check before implementation.
- OVHcloud Public Cloud firewall behavior was inferred from the OVH API schema
  and OpenStack's security-group model. A design issue should verify it against
  a live project before coding.
