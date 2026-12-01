# serverpro

Small, security-focused server provisioner.

serverpro creates hardened Ubuntu 24.04 LTS servers on Hetzner, Vultr, or
DigitalOcean; keeps provider-neutral local state; uses Tailscale SSH for
administration; and keeps public app ingress off by default. Cloudflare
tunnel lifecycle can create or adopt an account tunnel and records pending
local route metadata; it does not publish publicly routable routes yet.

serverpro also converges the host toolchain — git, Docker, per-user mise, Node,
Pi, and Herdr — through an integrity-verified bootstrap script over Tailscale
SSH (see `SECURITY.md`). Pi and Herdr install from their vendor installers, so
`pi update` and `herdr update` keep working; the operator owns those updates.
The Herdr Pi integration is installed for authoritative agent lifecycle
reporting.

serverpro prepares hosts and safe access paths. It does not deploy apps, manage
DNS records, run databases, or store application secrets.

## Supported runtime

The supported controller is macOS 27 on arm64. Managed hosts are Ubuntu 24.04
LTS (`noble`) on amd64 or arm64. Live create rejects unsupported provider
catalog images before provider mutation; remote installers reject unsupported
actual hosts before managed mutation. Go 1.27.4+
is required for source builds. See [Installation](INSTALLATION.md) for the
full tool and package baseline.

## Status

Early public release. Interfaces and state shape can change before `v1.0.0`.
Use dry-runs when you already know provider catalog values, read `SECURITY.md`
before live use, and use at your own risk; the MIT License provides this
software without warranty.

Bugs and feature work are tracked in GitHub Issues. Security reports must follow
`SECURITY.md`, not public issue comments.

## Install

Install latest:

```sh
go install github.com/sagmans/serverpro/cmd/serverpro@latest
export PATH="$(go env GOPATH)/bin:$PATH"
serverpro --help
```

Install a specific release (recommended):

```sh
go install github.com/sagmans/serverpro/cmd/serverpro@vX.Y.Z
```

If `GOBIN` is set, add that directory to `PATH` instead. Requires Go 1.27.4+.

## Provider setup

Create provider accounts and tokens before live use:

- [Hetzner setup](docs/hetzner-account-setup.md)
- [Vultr setup](docs/vultr-account-setup.md)
- [DigitalOcean setup](docs/digitalocean-account-setup.md)
- [VPS provider evaluation](docs/vps-provider-evaluation.md)
- [Tailscale setup](docs/tailscale-setup.md)
- [Cloudflare Tunnel setup](docs/cloudflare-tunnel-setup.md) optional

## Quick try

Create a namespace, then create a server inside it. The server command prompts
for provider catalog choices such as location, size, and image.

1. Create a namespace:

   ```sh
   serverpro namespace create mynamespace
   ```

2. Start interactive server creation:

   ```sh
   serverpro server create webapp -n mynamespace -p hetzner
   ```

3. Follow the prompts for compute shape, Tailscale access, optional Cloudflare
   Tunnel metadata, confirmation, and the remote admin sudo password.

## Defaults

- Tailscale SSH admin path required.
- Public SSH disabled.
- OpenSSH off by default; Tailscale SSH is the only admin path.
- Public app ingress defaults to `none`.
- Update reboots are gated: a nightly window (02:00 UTC) reboots only when
  every running workload is declared to come back, then checks that it did.
- Host tools install through a checksum- and GPG-verified bootstrap script, not
  `curl|sh`.
- Server credentials stored per server with private file permissions.
- Remote admin sudo password is runtime-only.
- Destructive operations require known state, provider ownership metadata, and
  confirmation.

## Project status

serverpro is early and experimental; its design can change a lot. Outside
pull requests are not accepted for now, and CI does not run on them. Bug
reports in GitHub Issues are welcome. See [Contributing](CONTRIBUTING.md).

## Docs

- [Installation](INSTALLATION.md)
- [Usage](USAGE.md)
- [Security](SECURITY.md)
- [Architecture](ARCHITECTURE.md)
- [Development](DEVELOPMENT.md)
- [Release procedure](RELEASE.md)
- [Testing Matrix](TESTING.md)
- [Contributing](CONTRIBUTING.md)
- [License](LICENSE)
