# Installation

serverpro is a Go CLI for provisioning hardened Ubuntu servers. Start with a
dry-run, then move to live provider calls only after credentials and recovery
paths are ready.

## Supported platforms and versions

Reviewed 2026-08-27. These are the tested support boundaries, not a claim that
other environments cannot run the binary.

| Role | Supported platform | Architectures | Notes |
| --- | --- | --- | --- |
| Controller CLI | macOS 27 | arm64 | Runs provider APIs, local state, Tailscale SSH, and remote orchestration. |
| Managed host | Ubuntu 24.04 LTS (`noble`) | amd64, arm64 | Cloud-init, bootstrap, Tailscale, Docker, and Cloudflare Tunnel target. |
| Source build toolchain | Go 1.27.5 or newer patched release | arm64 | Runs on the supported controller; Go 1.27.5 is the development, CI, and release baseline. Go 1.27.0 through 1.27.4 miss its security fixes. |

Live create refetches the selected provider location's catalog and rejects a
missing image or any image outside this OS/release/architecture matrix before
provider mutation. Remote bootstrap, Tailscale, and Cloudflare installers verify
the actual host before managed mutation; cloud-init repeats the check as defense
in depth. An explicit provider `--image` value does not widen support. Provider
image identifiers differ: use `ubuntu-24.04` on Hetzner, an Ubuntu 24.04 numeric
OS ID on Vultr, and an Ubuntu 24.04 slug such as `ubuntu-24-04-x64` or its arm64
counterpart on DigitalOcean. Confirm current catalog availability before create.

### Managed tool baseline

Reviewed 2026-11-20 (cutoff 2026-11-13), with Tailscale updated 2026-12-03 and
Node.js updated 2026-12-18 (cutoff 2026-12-11).
Every pinned stable release meets the seven-day age gate except Tailscale
`1.106.3`, which carries an owner-approved security exception for WireGuard
ML-KEM-768 hybrid key exchange; `WEB_SOURCES.md` records the release dates,
digests, and advisories. Node.js stays on the supported 24 LTS line with its
bundled npm.

Docker bootstrap prefers a signed apt Buildx package at or above its security
floor. If neither the installed package nor candidate meets that floor, it
uses the reviewed official `0.39.0` binary for amd64 or arm64. SHA-256 and
version checks run before Docker package scripts. Other package floors remain
mandatory; an unavailable or corrupt fallback stops installation.

The fallback lives in `/usr/local/lib/serverpro/docker-buildx`; a protected
symlink exposes it as `/usr/local/lib/docker/cli-plugins/docker-buildx`.
Bootstrap replaces only ServerPro-owned aliases. Once a safe apt package
becomes available, doctor requests repair and bootstrap removes that alias.
Run `serverpro server doctor --fix` to apply this migration. Manual fallback
binaries do not receive automatic apt security updates. ServerPro owns their
reviewed pins, integrity checks, and replacement lifecycle.

| Tool | Supported version | Enforcement |
| --- | --- | --- |
| Tailscale | 1.106.3 | Exact client/daemon release and architecture-specific archive digest. |
| Git | 1:2.43.0-1ubuntu7.4 | Minimum Ubuntu package version. |
| OpenSSH client | 1:9.6p1-3ubuntu13.20 | Minimum Ubuntu package version. |
| Docker Engine / CLI | 29.9.3 | Minimum vendor package version `5:29.9.3-1~ubuntu.24.04~noble`. |
| containerd | 2.4.2 | Minimum vendor package version `2.4.2-4~ubuntu.24.04~noble`. |
| Docker Buildx | 0.39.0 | Minimum vendor package `0.39.0-1~ubuntu.24.04~noble`, or exact checksum-verified official fallback. |
| Docker Compose | 5.7.1 | Minimum vendor package version `5.7.1-1~ubuntu.24.04~noble`. |
| htop | 3.3.0 | Minimum Ubuntu package version `3.3.0-4build1`. |
| mise | 2026.11.7 | Minimum release; newer compatible mise remains installed. |
| Node.js | 24.24.0 LTS | Exact mise-managed runtime. |
| npm | 11.21.3 | Exact npm bundled with the managed Node.js release. |
| Pi | Latest stable | Vendor installer; not pinned. Update with `pi update`. |
| uv | 0.13.8 | Exact mise-managed release. |
| Rust | 1.100.0 | Exact rustup toolchain with default profile. |
| tmux | 3.8 | Exact mise-managed release. |
| GitHub CLI (`gh`) | 2.104.0 | Exact mise-managed release. |
| ripgrep (`rg`) | 15.2.0 | Exact mise-managed release. |
| fd | 10.5.2 | Exact mise-managed release. |
| ast-grep | 0.51.2 | Exact release and architecture-specific asset digest. |
| sem | 0.30.1 | Exact release and architecture-specific asset digest. |
| inspect | 0.1.1 | Exact architecture-specific binary digest. |
| Herdr | Latest stable | Vendor installer; not pinned. Update with `herdr update`. |
| cloudflared | 2026.11.0 | Minimum Cloudflare apt package version when ingress is enabled. |

Pi and Herdr do not install through mise or an npm lockfile, because their
own `pi update` and `herdr update` commands do not work on those copies.
Bootstrap downloads the vendor installers (`https://pi.dev/install.sh`,
`https://herdr.dev/install.sh`) and runs them as the target user. Pi installs
under `~/.pi/agent/` with a launcher link at `~/.local/bin/pi`; Herdr installs
to `~/.local/bin/herdr`. Pi uses the mise-managed Node and npm. Bootstrap
installs only a missing or broken copy. The operator runs `pi update` and
`herdr update` later. Neither vendor publishes a checksum for its script, so
trust rests on HTTPS to the vendor origin; see `SECURITY.md`. Bootstrap removes
a Pi or mise-managed Herdr from older serverpro versions. Doctor checks that
each CLI resolves to its `~/.local/bin` entrypoint and prints a semver version.

### Managed apt package floors

Every package installed directly by serverpro has a reviewed minimum version.
After repository refresh, serverpro verifies that each needed signed candidate
meets its floor before package scripts run, then verifies the installed result.
A fixed C locale keeps apt candidate parsing independent of host language. Only
dpkg state `installed` satisfies a floor; stale version metadata from a
removed package in `config-files` state triggers candidate validation instead.
Existing newer packages remain valid and are never downgraded; Ubuntu and vendor
security updates therefore continue normally. The exception is a cloudflared
connector serverpro did not install from `pkg.cloudflare.com`: install and
`doctor --fix` replace it with the Cloudflare build, even when it is newer.

| Package | Minimum version |
| --- | --- |
| `ca-certificates` | `20260816ubuntu0.24.04.2` |
| `curl` | `8.5.0-2ubuntu10.16` |
| `gnupg` | `2.4.4-2ubuntu17.6` |
| `ufw` | `0.36.2-6` |
| `apparmor` | `4.0.1really4.0.1-0ubuntu0.24.04.9` |
| `unattended-upgrades` | `2.9.1+nmu4ubuntu1` |
| `jq` | `1.7.1-3ubuntu0.24.04.2` |
| `libbrotli1` | `1.1.0-2ubuntu0.1` |
| `git` | `1:2.43.0-1ubuntu7.4` |
| `openssh-client` | `1:9.6p1-3ubuntu13.20` |
| `docker-ce` | `5:29.9.3-1~ubuntu.24.04~noble` |
| `docker-ce-cli` | `5:29.9.3-1~ubuntu.24.04~noble` |
| `containerd.io` | `2.4.2-4~ubuntu.24.04~noble` |
| `docker-buildx-plugin` | `0.39.0-1~ubuntu.24.04~noble` |
| `docker-compose-plugin` | `5.7.1-1~ubuntu.24.04~noble` |
| `htop` | `3.3.0-4build1` |
| `cloudflared` | `2026.11.0` |

## Requirements

- A supported controller from the matrix above
- Go 1.27.5+
- Git
- `ssh`
- `tailscale` CLI for local SSH checks and `serverpro server ssh`
- Provider API token for Hetzner, Vultr, or DigitalOcean
- Tailscale API token for target tailnet policy, auth keys, and devices
- Optional Cloudflare API token/account for Cloudflare Tunnel connector metadata
- Optional `fzf` for interactive selections
- GitHub CLI (`gh`) when verifying downloaded release attestations

## Install

Latest release:

```sh
go install github.com/sagmans/serverpro/cmd/serverpro@latest
export PATH="$(go env GOPATH)/bin:$PATH"
serverpro --help
```

Specific release:

```sh
go install github.com/sagmans/serverpro/cmd/serverpro@vX.Y.Z
```

If `GOBIN` is set, add that directory to `PATH` instead.

From source:

```sh
git clone https://github.com/sagmans/serverpro.git
cd serverpro
go build -o serverpro ./cmd/serverpro
./serverpro --help
```

## Verify release downloads

Each published target archive has a matching SPDX SBOM, provenance bundle, and
SBOM bundle. Publication does not widen the tested runtime matrix above; the
supported controller target is `darwin-arm64`. Select one of `linux-amd64`,
`linux-arm64`, `darwin-amd64`, or `darwin-arm64`, then download only that
target's files:

```sh
version=vX.Y.Z
target=linux-amd64
archive="serverpro-${version}-${target}.tar.gz"
sbom="serverpro-${version}-${target}.spdx.json"
provenance_bundle="serverpro-${version}-${target}.provenance.sigstore.json"
sbom_bundle="serverpro-${version}-${target}.sbom.sigstore.json"

gh release download "${version}" \
  --repo sagmans/serverpro \
  --pattern SHA256SUMS \
  --pattern "${archive}" \
  --pattern "${sbom}" \
  --pattern "${provenance_bundle}" \
  --pattern "${sbom_bundle}"
```

Verify every downloaded asset against its exact checksum entry before using
it. The checksum file detects transfer errors; publisher identity comes from
the attestations verified next.

```sh
grep -F "  ${archive}" SHA256SUMS | shasum -a 256 -c -
grep -F "  ${sbom}" SHA256SUMS | shasum -a 256 -c -
grep -F "  ${provenance_bundle}" SHA256SUMS | shasum -a 256 -c -
grep -F "  ${sbom_bundle}" SHA256SUMS | shasum -a 256 -c -

gh attestation verify "${archive}" \
  --repo sagmans/serverpro \
  --bundle "${provenance_bundle}"
gh attestation verify "${archive}" \
  --repo sagmans/serverpro \
  --bundle "${sbom_bundle}" \
  --predicate-type https://spdx.dev/Document/v2.3
```

The second attestation binds that target archive to its SPDX predicate. A
repeated publication is rejected; existing release assets are never silently
replaced.

## First dry-run

Preview before any live infrastructure work:

```sh
serverpro server create webapp -n mynamespace -p hetzner \
  --location fsn1 --size cx23 --image ubuntu-24.04 --dry-run
```

`server create --dry-run` prints a provisioning plan without provider calls or
local state writes.

## First live create

Run live create only after reading `SECURITY.md` and confirming provider,
Tailscale, and recovery access:

```sh
serverpro namespace create mynamespace
serverpro server create webapp -n mynamespace -p hetzner \
  --location fsn1 --size cx23 --image ubuntu-24.04
```

Create prompts for missing server-scoped credentials and stores them under:

```text
~/.config/serverpro/namespaces/<namespace>/servers/<server>/credentials.json
```

Credential directories are `0700`; files are `0600`. Files are encrypted with
one per-install data key, created on the first write. On macOS it goes in the
login Keychain; on Linux in the Secret Service (GNOME Keyring, KWallet) when
one answers on D-Bus. Headless hosts without a keyring use
`~/.local/share/serverpro/credential-key.txt`. Run `serverpro auth init` once
and save the printed recovery key in a password manager; without the key,
stored credentials cannot be read. Upgrading from a release that stored
plaintext: run `serverpro auth migrate`, then rotate those tokens. See
"Credential key" in `USAGE.md`.

## Managed server tools

Create installs the exact Tailscale release, then `serverpro server bootstrap
NAME all` converges the complete tool and package baseline above. Run
`serverpro server bootstrap --help` for the code-owned target list. Focused
targets are `git`, `docker`, `mise`, `node`, and `pi`; `git` includes
Git/OpenSSH, target-user mise, and gh before interactive GitHub setup.

Checksum-pinned GitHub artifacts support only managed-host amd64 and arm64. The
vendor installers for Pi and Herdr decide their own architecture support.
Existing hosts with the deprecated active `sg` mise key migrate to `ast-grep`.
Herdr includes its target-user Pi integration, but serverpro never starts,
stops, or restarts Herdr sessions. Update Pi and Herdr with `pi update` and
`herdr update`; rerunning bootstrap does not upgrade a working copy. Pi and
optional inspect authentication remain operator tasks; full GitHub development
access requires a masked PAT stored only on the managed host.

`serverpro server doctor` reports exact-pin drift, packages below their reviewed
floors, newer apt candidates, Tailscale client/daemon drift, and cloudflared
floor drift when ingress is enabled. Its first remote check validates the actual
supported platform; failure disables every `--fix` mutation. On supported hosts,
`--fix` refreshes and upgrades the general managed package/tool paths; Tailscale
repair delays its daemon restart until the
updating Tailscale SSH command returns. Cloudflared remains ingress-owned and is
diagnosed but not upgraded by generic bootstrap repair. See `USAGE.md` for the
operator flow.

## Automation

Use `--non-interactive` only for fully scripted runs where every required
value is already provided by flags, files, or env vars. Local operator flows can
omit it so serverpro prompts for missing values. Use `--yes` to approve live or
destructive operations without a confirmation prompt.

Non-interactive create requires existing server credentials and the target sudo
password env var:

```sh
MYNAMESPACE_WEBAPP_SUDOPASS='use-a-long-remote-admin-password' \
  serverpro server create webapp -n mynamespace -p hetzner \
  --location fsn1 --size cx23 --image ubuntu-24.04 \
  --non-interactive --yes
```

Unattended runs against existing servers need SSH with no browser login.
Set up the automation node in `docs/tailscale-setup.md`, Automation node,
and read the tradeoff in SECURITY.md first.

Catalog and provider checks can use an ephemeral provider token:

```sh
SERVERPRO_SERVER_PROVIDER_TOKEN='provider-token' \
  serverpro location list -p hetzner --non-interactive
```

## Upgrade

```sh
go install github.com/sagmans/serverpro/cmd/serverpro@latest
serverpro --version
```

## Uninstall

Remove the binary. Delete managed servers first when you no longer need the
provider resources:

```sh
serverpro server delete webapp -n mynamespace -p hetzner --dry-run
serverpro server delete webapp -n mynamespace -p hetzner --yes
```
