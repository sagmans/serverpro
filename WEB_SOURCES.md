# Web Sources for serverpro

Date: 2026-12-18 (VPS provider evaluation 2026-12-01; PQC 2026-12-03;
Node.js 2026-12-18)
Scope: provider-agnostic serverpro references

Prefer official provider/API docs. If guides conflict with API references, trust
API references.

## Managed-tool review: 2026-10-03, refreshed through 2026-12-18

The normal cutoff is 2026-09-26 09:13:29 UTC: stable releases must be at least
seven days old. Preserve Ubuntu 24.04 packages and Node.js 24 LTS. Keep npm
11.19.0 bundled with Node 24.21.0 instead of independently upgrading npm to 12.
Unchanged pins remain when no eligible compatible update exists.
The 2026-10-03 refresh changes only uv and the security-fixed mise minimum.
Newer Tailscale `1.102.5`, Compose `5.6.0`, Rust `1.99.0`, Herdr `0.9.3`,
sem `0.26.0`, and Pi `1.0.0` remain younger than seven days.
containerd `2.4.1` is old enough upstream but absent from Docker’s Noble packages;
retain vendor-compatible `2.3.6`. Do not downgrade approved security floors.
Mise `2026.10.0` fixes medium-severity `GHSA-wcqh-j26q-g44x`, published 2026-10-02.
Reviewed 2026-10-22: the mise floor moves to `2026.10.17`, published 2026-10-21.
Its built-in npm backend no longer trusts eight eMudhra intermediate CA
certificates whose private keys were compromised. It is younger than seven
days; the owner approved this security exception. It keeps the
`GHSA-wcqh-j26q-g44x` fix.
Both mise GNU/Linux archives were downloaded independently and matched
published checksums.

Reviewed 2026-10-22 (cutoff 2026-10-15 18:21 UTC): the mise-managed tool set
moves to Node.js `24.22.1` with bundled npm `11.19.1`, uv `0.13.5`, gh `2.102.1`,
ast-grep `0.51.0`, Rust `1.99.0`, sem `0.27.0`, and Herdr `0.9.5`. Node.js, uv,
and gh are younger than seven days; the owner approved them as security
exceptions. uv `0.13.0` changes how constraint and override options split paths;
serverpro does not call them. Every new GitHub asset was downloaded independently
and matched both its published checksum and its GitHub asset digest.
Pi stays on `0.87.1`: Pi `1.0.1` and later ship no `npm-shrinkwrap.json`, so its
first-party dependencies float to the newest matching release. tmux stays on
`3.7c`: mise installs it from `tmux/tmux-builds`, which has no `3.8` build.
Rust `1.99.1`, sem `0.28.x`, Pi `1.3.0`, and gh `2.103.0` are younger than seven
days and fix no disclosed vulnerability. ripgrep, fd, and inspect have no
newer release.

Reviewed 2026-10-30 (cutoff 2026-10-23): mise moves to `2026.10.24`,
gh to `2.103.3`, sem to `0.29.0`, and Rust to `1.99.1`. mise, gh, and sem are
younger than seven days; the owner approved them as security exceptions. mise
`2026.10.19` makes pinned-checksum, Node-signature, SLSA, and attestation checks
fail closed and sends the GitHub token only to GitHub API hosts; `2026.10.22`
rejects git refs that inject options; `2026.10.23` stops projects from granting
themselves personal fnox secrets. gh `2.103.1` updates `digitorus/pkcs7` for
`GHSA-3xqc-rpq8-wgp9`. sem `0.28.2` updates `webpki-roots` to `1.0.10`, which
drops the compromised eMudhra CAs. Rust `1.99.1` passes the age gate and fixes
a miscompilation. Every new mise, gh, and sem archive matched its published
checksum file. Since mise `2026.10.19`, `lockfile_mode = "generate"` is the
default, Node installs need `SHASUMS256.txt.sig`, and `mise set`/`unset` ask
for trust. Bootstrap writes no lockfile, installs Node from `nodejs.org`, which
publishes the signature, and edits only global config with `mise config set`.
Node.js, npm, uv, tmux, ripgrep, fd, ast-grep, inspect, Herdr, and Pi keep
their pins.

Reviewed 2026-11-02 (cutoff 2026-10-26): only the cloudflared floor changes,
to `2026.10.6`, as an owner-approved security exception. mise `2026.10.25`,
uv `0.13.6`, Node.js `24.22.2`, and ast-grep `0.51.1` are younger than seven
days and fix no disclosed vulnerability. Node.js `24.22.2` is not a security
release. Pi stays on `0.87.1`: Pi `1.4.0` still ships no `npm-shrinkwrap.json`.
With both repairs applied, the npm bulk advisory endpoint reports one advisory
for the 138 runtime packages: `minimatch` `10.2.6`, `GHSA-g3hv-75wg-m249`
(medium, denial of service). The flaw needs `optimizationLevel >= 2`, and Pi
never sets that option, so the default level 1 never reaches it. The fix
exists only in the `11.x` major line, which adds a dependency, so serverpro
does not repair it. The mise advisory `GHSA-43hx-4j66-v486` is fixed in
`2026.10.14`, below the current floor. Every other managed tool is at its
newest stable release.

Later on 2026-11-02 the owner approved Pi `1.5.0` (published 11:05 UTC) as an
exception to the age gate. Pi 1.x ships no `npm-shrinkwrap.json`, and
`npm install -g` ignores a shrinkwrap packed into a tarball, so serverpro now
owns the Pi lockfile (`internal/bootstraptools/pi/`). `scripts/update-pi-lock.sh`
generates it with npm `--min-release-age=7` and these exclusions:

| Exempt package | Version | Published (UTC) | Reason |
| --- | --- | --- | --- |
| `@earendil-works/*` | Pi `1.5.0` | 2026-11-02 11:05 | Owner approval of Pi `1.5.0` |
| `minimatch` | 11.0.3 | 2026-10-28 20:00 | Fixes `GHSA-g3hv-75wg-m249`; every `11.x` release is younger than seven days |
| `@isaacs/nonrecursive-glob-match` | 1.0.3 | 2026-10-28 19:50 | New dependency of `minimatch` `11.x` |
| `@smithy/core` | 3.38.1 | 2026-10-30 23:11 | Redacts nested sensitive data before custom loggers (aws/aws-sdk-js-v3#8393); `3.36.2` is deprecated |

The lockfile pins 121 packages, all from `registry.npmjs.org` with SHA-512
integrity. `npm audit --omit=dev` found zero vulnerabilities. The only
deprecated package is `node-domexception`, which Node.js replaces with its
built-in `DOMException`. The `brace-expansion` and `undici` repairs are gone:
the lockfile resolves both to fixed releases.

Reviewed 2026-11-18: Pi and Herdr leave mise and the serverpro-owned lockfile.
Their own `pi update` and `herdr update` commands do not work on mise- or
npm-managed copies. Bootstrap now downloads each vendor installer
(`https://pi.dev/install.sh`, `https://herdr.dev/install.sh`) with curl over
HTTPS, checks the `/bin/sh` shebang, and runs it as the target user. Neither
vendor publishes a checksum or signature for its script, so HTTPS to the vendor
origin is the trust root. The Herdr installer checks the binary SHA-256 against
`https://herdr.dev/latest.json` (stable channel). The Pi installer fetches the
vendor `package.json` and `package-lock.json` and runs `npm ci --ignore-scripts`.
Both install the latest stable release: no version pin, no Herdr digest pin, and
no seven-day age gate, so updates belong to the operator. Serverpro no longer
generates or audits a Pi lock; the Pi lock, its exemption table above, and
`scripts/update-pi-lock.sh` are retired. Bootstrap removes a legacy Pi tree and
the mise `herdr` tool. Past entries above describe the old model and stay as
history.

- <https://pi.dev/install.sh>
- <https://pi.dev/docs/latest/quickstart>
- <https://herdr.dev/install.sh>
- <https://herdr.dev/latest.json>
- <https://herdr.dev/docs/install/>

- <https://docs.npmjs.com/cli/v11/using-npm/config#min-release-age>
- <https://docs.npmjs.com/cli/v11/using-npm/config#min-release-age-exclude>
- <https://github.com/advisories/GHSA-g3hv-75wg-m249>
- <https://github.com/aws/aws-sdk-js-v3/issues/8393>
- <https://registry.npmjs.org/@earendil-works/pi-coding-agent/-/pi-coding-agent-1.5.0.tgz>

Reviewed 2026-11-20 (cutoff 2026-11-13): every pinned release passes the
seven-day age gate. Tailscale moves to `1.104.7` (fixes `TS-2026-018` k8s-proxy
header impersonation and rebuilds with Go `1.27.4` for `GO-2026-6859`),
`ca-certificates` moves to `20260816ubuntu0.24.04.2`, Docker Engine/CLI move to
`29.9.3`, containerd moves to `2.4.2-4`, Buildx moves to `0.39.0`, Compose moves
to `5.7.1`, cloudflared moves to `2026.11.0`, mise moves to `2026.11.7`, uv
moves to `0.13.8`, Rust moves to `1.100.0`, tmux moves to `3.8`
(`tmux/tmux-builds` now publishes `3.8` Linux archives), gh moves to `2.104.0`,
fd moves to `10.5.2`, ast-grep moves to `0.51.2`, and sem moves to `0.30.1`.
Docker `29.10.0`, Buildx `0.39.1`, Compose `5.7.2` / `5.8.0`, and cloudflared
`2026.11.1` are younger than seven days with no urgent override required, so
reviewed floors stop at `29.9.3`, `0.39.0`, `5.7.1`, and `2026.11.0` while
accepting newer signed apt packages (the Noble index already serves cloudflared
`2026.11.1`).

Reviewed 2026-12-03: Tailscale moves to `1.106.3` (published 2026-12-02) under
an owner-approved security exception to the seven-day release age gate. Release
`1.106.3` adds post-quantum hybrid WireGuard handshakes using ML-KEM-768 (Noise
IKhfs) while retaining the `TS-2026-013` through `TS-2026-018` and Go `1.27.4`
(`GO-2026-6859`) fixes. Both official `pkgs.tailscale.com` Linux tarballs were
independently downloaded and matched their published SHA-256 digests.

Reviewed 2026-12-18 (cutoff 2026-12-11): Node.js moves from `24.22.3` (the
prior 2026-11-11 LTS pin) to `24.24.0` LTS (published 2026-12-09) with bundled
npm `11.21.3`, passing the normal seven-day age gate and carrying 16 security
fixes (including `CVE-2026-143941`, `CVE-2026-143942`, `CVE-2026-143943`, and
`CVE-2026-143948`). Both official Linux `.tar.xz` SHA-256 digests were verified
against `SHASUMS256.txt`.

| Updated tool | Selected release | Published (UTC) | Selection |
| --- | --- | --- | --- |
| Tailscale | 1.106.3 | 2026-12-02 | Owner-approved security exception to 7-day age gate (2026-12-03); WireGuard ML-KEM-768 hybrid KEX |
| ca-certificates | 20260816ubuntu0.24.04.2 | 2026-11-02 | Normal age gate; synchronous hooks and stale temp bundle cleanup |
| Docker Engine / CLI | 29.9.3 | 2026-11-03 | Normal age gate; keeps Go `CVE-2026-111943` rebuild |
| containerd | 2.4.2-4 | 2026-11-12 | Normal age gate; Docker Noble `2.4` package revision |
| Buildx | 0.39.0 | 2026-11-11 | Normal age gate; reviewed official binary fallback |
| Compose | 5.7.1 | 2026-11-11 | Normal age gate; Docker Noble package floor |
| mise | 2026.11.7 | 2026-11-12 | Normal age gate; keeps fail-closed verification and token-scoping fixes |
| Node.js / npm | 24.24.0 LTS / 11.21.3 | 2026-12-09 | Normal age gate (2026-12-18 refresh); 16 CVEs incl. `CVE-2026-143941`, `CVE-2026-143942`, `CVE-2026-143943`, `CVE-2026-143948` |
| libbrotli1 | 1.1.0-2ubuntu0.1 | 2026-10-21 | Ubuntu `USN-8956-1` security floor for `CVE-2026-111497` |
| Pi | Latest stable (not pinned) | n/a | Vendor installer; `pi update` owns updates (2026-11-18). Past pin: 1.5.0 |
| uv | 0.13.8 | 2026-11-12 | Normal age gate; owner-only Unix credential file permissions + `CVE-2026-115557` denylist |
| Rust | 1.100.0 | 2026-11-12 | Normal age gate |
| tmux | 3.8 | 2026-11-07 | Normal age gate; `tmux/tmux-builds` v3.8 archives verified |
| gh | 2.104.0 | 2026-11-12 | Normal age gate; keeps `GHSA-3xqc-rpq8-wgp9` fix |
| fd | 10.5.2 | 2026-11-07 | Normal age gate |
| ast-grep | 0.51.2 | 2026-11-11 | Normal age gate; keeps `GHSA-xx6h-xcfw-vf5j` and `GHSA-cmvf-x8f7-rvp6` fixes |
| sem | 0.30.1 | 2026-11-10 | Normal age gate; keeps eMudhra CA removal |
| Herdr | Latest stable (not pinned) | n/a | Vendor installer; `herdr update` owns updates (2026-11-18). Past pin: 0.9.5 |
| cloudflared | 2026.11.0 | 2026-11-12 | Normal age gate; semicolon path-parameter normalization for Cloudflare Access |

Primary selection and security evidence:

- <https://nodejs.org/dist/index.json>
- <https://registry.npmjs.org/@earendil-works%2Fpi-coding-agent>
- <https://api.launchpad.net/1.0/ubuntu/+archive/primary>
- <https://download.docker.com/linux/ubuntu/dists/noble/stable/binary-amd64/Packages.gz>
- <https://download.docker.com/linux/ubuntu/dists/noble/stable/binary-arm64/Packages.gz>
- <https://github.com/moby/moby/releases/tag/docker-v29.9.3>
- <https://github.com/containerd/containerd/releases/tag/v2.4.2>
- <https://github.com/docker/compose/releases/tag/v5.7.1>
- <https://go.dev/issue/82345>
- <https://github.com/containerd/containerd/security/advisories/GHSA-vwhp-8p66-mq4f>
- <https://github.com/containerd/containerd/security/advisories/GHSA-8647-2jxj-p2rc>
- <https://github.com/containerd/containerd/security/advisories/GHSA-hc94-p972-ch66>
- <https://github.com/containerd/containerd/security/advisories/GHSA-pg57-6jwg-q645>
- <https://github.com/docker/buildx/releases/tag/v0.39.0>
- <https://github.com/docker/buildx/security/advisories/GHSA-gwr2-q96m-6682>
- <https://github.com/docker/buildx/security/advisories/GHSA-p54p-jq4x-rc28>
- <https://github.com/jdx/mise/security/advisories/GHSA-333c-h2jr-xv83>
- <https://github.com/jdx/mise/security/advisories/GHSA-wcqh-j26q-g44x>
- <https://github.com/astral-sh/uv/releases/tag/0.13.8>
- <https://github.com/astral-sh/uv/security/advisories/GHSA-hq85-5cpj-mr62>
- <https://github.com/cli/cli/releases/tag/v2.104.0>
- <https://github.com/cli/cli/pull/14791>
- <https://github.com/ast-grep/ast-grep/releases/tag/0.51.2>
- <https://github.com/ast-grep/ast-grep/security/advisories/GHSA-xx6h-xcfw-vf5j>
- <https://github.com/ast-grep/ast-grep/security/advisories/GHSA-cmvf-x8f7-rvp6>
- <https://github.com/astral-sh/uv/security/advisories/GHSA-2cv4-cqwr-gwf7>
- <https://github.com/jdx/mise/releases/tag/v2026.11.7>
- <https://github.com/jdx/mise/releases/tag/v2026.10.19>
- <https://github.com/jdx/mise/pull/14781>
- <https://github.com/jdx/mise/releases/download/v2026.11.7/SHASUMS256.txt>
- <https://github.com/Ataraxy-Labs/sem/releases/download/v0.30.1/checksums.txt>
- <https://github.com/cli/cli/releases/download/v2.104.0/gh_2.104.0_checksums.txt>
- <https://github.com/advisories/GHSA-g3hv-75wg-m249>
- <https://github.com/jdx/mise/security/advisories/GHSA-43hx-4j66-v486>
- <https://github.com/cloudflare/cloudflared/releases/tag/2026.11.0>
- <https://github.com/tmux/tmux-builds/releases/tag/v3.8>
- <https://github.com/sharkdp/fd/releases/tag/v10.5.2>
- <https://github.com/tailscale/tailscale/releases/tag/v1.106.3>
- <https://nodejs.org/en/blog/release/v24.24.0>
- <https://nodejs.org/dist/v24.24.0/SHASUMS256.txt>
- <https://nodejs.org/en/blog/vulnerability/december-2026-security-releases>

On 2026-11-20 the Docker repository contains Engine 29.9.3, containerd 2.4.2-4,
Buildx 0.39.0, and Compose 5.7.1 on both architectures. Keep the reviewed
official binary for hosts whose apt candidate cannot satisfy the Buildx floor.
Both Linux binaries were independently
downloaded and matched `checksums.txt` and GitHub release asset digests.

- amd64 SHA-256: `5fb31a097304fbf6dd4038649a0decf32c2b9510e4047acd7d68b9d700c46194`
- arm64 SHA-256: `722cdcdfdd6f3fb943fa1ba75102d057feb18ba72aab93b1b0a8cf2b2b48a25f`
- <https://github.com/docker/buildx/releases/tag/v0.39.0>
- <https://github.com/docker/buildx/releases/download/v0.39.0/checksums.txt>
- <https://github.com/docker/buildx#manual-download>
- <https://github.com/docker/cli/blob/master/cli-plugins/manager/manager.go>

Docker documents system-wide manual plugin installation but discourages
unmanaged production downloads because automatic security updates are absent.
ServerPro therefore owns fallback integrity, replacement, and return to apt.
The disposable Ubuntu arm64 installation verified every managed user-tool
version and the Herdr Pi integration. Pi `0.87.1` then failed npm audit: its
`npm-shrinkwrap.json` pins `brace-expansion@5.0.9`. Pi `1.0.0` contains the
same vulnerable dependency. Version `5.0.12` was published 2026-09-14 and fixes
the reported issues. Its registry SHA-512 and npm signatures were verified.
Serverpro now repairs its local Pi installation to that exact dependency
version and verifies the reviewed shrinkwrap integrity before use. A disposable
Ubuntu arm64 run passed real Pi help, idempotence, vulnerability rejection,
repair after drift, and the runtime dependency audit with zero vulnerabilities.

- <https://github.com/advisories/GHSA-qhr7-859c-m2p7>
- <https://github.com/advisories/GHSA-6j4f-fj2g-mc7p>
- <https://github.com/advisories/GHSA-q2hr-2g5m-vwhr>
- <https://registry.npmjs.org/brace-expansion>

The 2026-10-30 review found that Pi `0.87.1` and `1.0.0` also pin
`undici@8.10.2` exactly. Pi requires it directly, and the shrinkwrap holds one
hoisted copy. Eight advisories affect `>=8.0.0 <8.12.2`, including a TLS
certificate validation bypass and cross-origin cache poisoning. Version
`8.12.3` was published 2026-10-19 14:02 UTC and passes the normal seven-day
age gate. It has no dependencies, requires Node.js `>=22.19.0`, and its
registry SHA-512 matches the pinned integrity. With both repairs applied, the
npm bulk advisory endpoint reported no advisories for the 138 runtime
packages in the Pi `0.87.1` shrinkwrap. No real Pi install was run for this review.

- <https://github.com/advisories/GHSA-2m5v-pch6-74hx>
- <https://github.com/advisories/GHSA-4w7w-5xrc-9h26>
- <https://github.com/advisories/GHSA-xjj6-f33q-929c>
- <https://github.com/advisories/GHSA-qrxm-fqhp-jwvm>
- <https://github.com/advisories/GHSA-4qv8-2p9j-2685>
- <https://github.com/advisories/GHSA-f72v-6w45-q472>
- <https://github.com/advisories/GHSA-9fm3-97px-rjf6>
- <https://github.com/advisories/GHSA-55wc-3pg8-jfw6>
- <https://registry.npmjs.org/undici>
- <https://registry.npmjs.org/@earendil-works/pi-coding-agent/-/pi-coding-agent-0.87.1.tgz>
- <https://registry.npmjs.org/@earendil-works/pi-coding-agent/-/pi-coding-agent-1.0.0.tgz>

These findings are a point-in-time review, not proof that all dependencies or
artifacts are safe. The local Pi repair passed its runtime dependency audit.
A safe Buildx apt package or the reviewed official binary is required.
Revalidate signed repository metadata before deployment.

## Core references

### Credential encryption: age

```text
https://age-encryption.org/v1
https://github.com/FiloSottile/age
https://pkg.go.dev/filippo.io/age@v1.3.2
https://proxy.golang.org/filippo.io/age/@v/v1.3.2.info
https://github.com/advisories/GHSA-32gq-x56h-299c
https://osv.dev/GO-2026-5932
https://osv.dev/GO-2026-6354
https://osv.dev/GO-2026-6355
```

Use: format and library for encrypted credential files. Reviewed 2026-11-18:
pin `filippo.io/age v1.3.2` (tagged 2026-08-29, commit `b74dce4`), older than
the seven-day release-age floor. The only known advisory, GHSA-32gq-x56h-299c
(plugin name path traversal), was fixed in 1.2.1 and does not apply: serverpro
uses only native hybrid identities, never plugins. Upstream recommends the
hybrid X25519 + ML-KEM-768 identity for new systems; its keys need age v1.3.0
or later to decrypt by hand. age pulls `golang.org/x/crypto`; it is pinned at
`v0.59.0` (2026-11-11), the first tag past GO-2026-5932, GO-2026-6354, and
GO-2026-6355, with `x/sys v0.50.0` and `x/term v0.48.0` lifted alongside.

### Credential key store: go-keyring

```text
https://github.com/zalando/go-keyring
https://pkg.go.dev/github.com/zalando/go-keyring@v0.2.8
https://proxy.golang.org/github.com/zalando/go-keyring/@v/v0.2.8.info
https://pkg.go.dev/github.com/godbus/dbus/v5@v5.2.2
https://pkg.go.dev/github.com/danieljoos/wincred@v1.2.3
https://osv.dev/list?ecosystem=Go&q=go-keyring
https://specifications.freedesktop.org/secret-service-spec/latest/
```

Use: OS keyring backend for the credential data key. Reviewed 2026-11-18: pin
`github.com/zalando/go-keyring v0.2.8` (2026-03-23), with
`github.com/godbus/dbus/v5 v5.2.2` (2025-12-29, Linux Secret Service) and
`github.com/danieljoos/wincred v1.2.3` (Windows, unused by serverpro), all
older than the seven-day release-age floor and with no OSV advisories. On macOS
it runs `/usr/bin/security` and passes the secret on stdin, so it works with
`CGO_ENABLED=0` release builds and never puts the key in argv.

### Go toolchain and security floor

```text
https://go.dev/doc/devel/release
https://go.dev/doc/toolchain
https://go.dev/ref/mod
https://pkg.go.dev/vuln/GO-2026-5856
https://pkg.go.dev/vuln/GO-2026-4970
https://groups.google.com/g/golang-announce/c/94pEornpRlI
https://www.openwall.com/lists/oss-security/2026/08/13/13
https://pkg.go.dev/vuln/GO-2026-6218
https://pkg.go.dev/vuln/GO-2026-6090
https://pkg.go.dev/vuln/GO-2026-5972
https://pkg.go.dev/vuln/GO-2026-5026
https://pkg.go.dev/vuln/GO-2026-6611
https://pkg.go.dev/vuln/GO-2026-6612
https://pkg.go.dev/vuln/GO-2026-6613
https://pkg.go.dev/vuln/GO-2026-6617
https://pkg.go.dev/vuln/GO-2026-6603
https://pkg.go.dev/vuln/GO-2026-6605
https://pkg.go.dev/vuln/GO-2026-6607
https://pkg.go.dev/vuln/GO-2026-6608
https://pkg.go.dev/vuln/GO-2026-6610
https://vuln.go.dev/ID/GO-2026-6603.json
https://pkg.go.dev/vuln/GO-2026-6809
```

Use: minimum supported Go version and official vulnerability evidence. Reviewed
2026-08-11: Go 1.26.5 fixes `crypto/tls` and `os` security issues affecting Go
1.26.0 through 1.26.4. Reviewed 2026-08-26: Go 1.26.6 (released 2026-08-13,
announced on golang-announce and oss-security) fixes ten security issues,
including the four standard-library advisories govulncheck reported reachable
from serverpro under Go 1.26.5 (`net/url`, `crypto/tls`, `encoding/asn1`, and
the vendored `x/net/idna` path). Reviewed 2026-10-11: Go 1.26.9 (released
2026-10-08) includes security fixes to `net/http` and other packages, clearing
the four `net/http` advisories govulncheck reported reachable from serverpro
under Go 1.26.6 (GO-2026-6611, GO-2026-6612, GO-2026-6613, GO-2026-6617). The
`go` directive is the mandatory minimum toolchain version, so source builds
require Go 1.26.9 or newer. Reviewed 2026-10-11 (second pass): govulncheck
under a local Go 1.27.1 reported eight reachable advisories (GO-2026-6603,
GO-2026-6605, GO-2026-6607, GO-2026-6608, GO-2026-6610, GO-2026-6611,
GO-2026-6613, GO-2026-6617). The official vulnerability database records
each as fixed in Go 1.26.9 and Go 1.27.2, both released 2026-10-08 with the
same security fix set; none is withdrawn. The 1.26.9 floor stays. Go 1.27.0
and 1.27.1 are newer than the floor but unpatched, and `GOTOOLCHAIN=auto`
never switches down, so a local 1.27.0 or 1.27.1 must not run project gates.
Reviewed 2026-10-21: govulncheck reported GO-2026-6809 (`crypto/x509`
denylist for distrusted intermediate certificates) reachable under Go 1.27.2.
The official vulnerability database records it as fixed in Go 1.26.10 and Go
1.27.3 (released 2026-10-19). Go 1.27.3 is newer than the usual release-age
window, and the owner approved this security exception, so the pin moves to
Go 1.27.3 and a local 1.27.2 must not run project gates.
Reviewed 2026-11-12: govulncheck reported GO-2026-6859 (CVE-2026-97054,
`net/http` HTTP/1 server crash from a MaxBytesReader header race) reachable
under Go 1.27.3. The official vulnerability database records it as fixed in Go
1.27.4 (released 2026-11-10). Go 1.27.4 is newer than the usual release-age
window, and the owner approved this security exception, so the pin moves to
Go 1.27.4 and a local 1.27.3 must not run project gates.
Reviewed 2026-12-16: govulncheck reported GO-2026-7038 (CVE-2026-97050),
GO-2026-7049 (CVE-2026-97053), GO-2026-7051 (CVE-2026-97044), and
GO-2026-7052 (CVE-2026-97047) reachable under Go 1.27.4. The official
vulnerability database records all four as fixed in Go 1.27.5 (released
2026-12-08), which passes the seven-day release-age gate, so the pin moves to
Go 1.27.5 and a local 1.27.4 must not run project gates.

### Go quality tools

```text
https://github.com/golangci/golangci-lint/releases/tag/v2.15.0
https://api.github.com/repos/golangci/golangci-lint/releases/tags/v2.15.0
https://golangci-lint.run/docs/product/migration-guide/
https://github.com/golang/vuln/tree/v1.9.0
https://api.github.com/repos/golang/vuln/git/ref/tags/v1.9.0
```

Use: project-local lint and vulnerability scanner pins. Reviewed 2026-08-11:
golangci-lint `v2.14.0` (bumped 2026-10-13 for Go 1.27 export data). Reviewed
2026-11-02: golangci-lint moves to `v2.15.0` (published 2026-10-16) and
govulncheck to `v1.9.0` (published 2026-10-11); both pass the seven-day age
gate. golangci-lint `v2.15.0` is an immutable stable release; govulncheck
`v1.9.0` is an exact official repository tag. Both require Go 1.25 or newer
and support
the Go 1.27.5 project toolchain.

### Local security scanner: Trivy

```text
https://github.com/aquasecurity/trivy/releases/tag/v0.76.2
https://github.com/aquasecurity/trivy/releases/tag/v0.77.0
https://trivy.dev/
```

Use: fail-closed pre-push filesystem scanning (`vuln`, `secret`, `misconfig`)
via `scripts/trivy-scan.sh`. Reviewed 2026-12-23: minimum floor `0.76.2`
(published 2026-11-05; fixes `golang.org/x/net` CVE-2026-78661 and
CVE-2026-97045, `go-jose`, and eMudhra intermediate CA distrust); local
verified release `0.77.0` (published 2026-12-01, passing the seven-day age
gate).

### Hetzner Cloud API

```text
https://docs.hetzner.cloud/
https://docs.hetzner.cloud/reference/cloud
https://docs.hetzner.cloud/reference/cloud#servers
https://docs.hetzner.cloud/reference/cloud#firewalls
https://docs.hetzner.cloud/reference/cloud#images
https://docs.hetzner.cloud/reference/cloud#locations
https://docs.hetzner.cloud/reference/cloud#server-types
```

Use: first compute adapter; servers, firewalls, images, locations, server types,
and actions. Hetzner server and firewall labels use the shared provider
ownership convention: `managed-by=serverpro`,
`serverpro-namespace=<namespace>`, and `serverpro-server=<server>`.

### Hetzner DNS

```text
https://www.hetzner.com/dns/
```

Use: provider DNS reference; DNS remains app/operator-owned.

### Vultr API

```text
https://www.vultr.com/api/
https://www.vultr.com/api/#tag/instances
https://www.vultr.com/api/#tag/plans
https://www.vultr.com/api/#tag/region
https://www.vultr.com/api/#tag/os
```

Use: compute adapter for instances, firewall groups, regions, plans, and OS.
Specific endpoints used:

- Instances: `POST /v2/instances`, `GET /v2/instances/{instance-id}`,
  `DELETE /v2/instances/{instance-id}`, `POST /v2/instances/{instance-id}/start`,
  `POST /v2/instances/{instance-id}/halt`, `POST /v2/instances/{instance-id}/reboot`.
- Firewall groups and rules: `POST /v2/firewalls`,
  `GET /v2/firewalls/{firewall-group-id}`,
  `DELETE /v2/firewalls/{firewall-group-id}`,
  `GET /v2/firewalls/{firewall-group-id}/rules`, and
  `POST /v2/firewalls/{firewall-group-id}/rules`.
- Catalog: `GET /v2/regions`, `GET /v2/plans`, `GET /v2/os`.

Vultr `user_data` is base64-encoded before submission. `enable_ipv6` is set to
`false` so instances receive IPv4 only. Vultr instance tags use the shared
provider ownership convention: `managed-by:serverpro`,
`serverpro-namespace:<namespace>`, and `serverpro-server:<server>`. Values with
provider-invalid tag characters are encoded reversibly.

### DigitalOcean API

```text
https://docs.digitalocean.com/reference/api/
https://docs.digitalocean.com/reference/api/reference/droplets/
https://docs.digitalocean.com/reference/api/reference/firewalls/
https://docs.digitalocean.com/reference/api/reference/tags/
https://docs.digitalocean.com/reference/api/reference/regions/
https://docs.digitalocean.com/reference/api/reference/sizes/
https://docs.digitalocean.com/reference/api/reference/images/
https://docs.digitalocean.com/reference/api/reference/domain-records/
```

Use: compute adapter for droplets, firewalls, regions, sizes, images, and
droplet actions. Specific endpoints used:

- Droplets: `POST /v2/droplets`, `GET /v2/droplets/{droplet_id}`,
  `GET /v2/droplets?name=<name>`, `DELETE /v2/droplets/{droplet_id}`.
- Droplet actions: `POST /v2/droplets/{droplet_id}/actions` with
  `power_on`, `shutdown`, and `reboot`.
- Firewalls: `POST /v2/firewalls`, `GET /v2/firewalls/{firewall_id}`,
  `DELETE /v2/firewalls/{firewall_id}`.
- Tags: `POST /v2/tags`, `GET /v2/tags/{tag_name}`.
- Catalog: `GET /v2/regions`, `GET /v2/sizes`,
  `GET /v2/images?type=distribution`.

DigitalOcean `user_data` is sent as raw cloud-init data. `ipv6` is set to
`false` so droplets receive IPv4 only. Droplets use the same shared provider
ownership convention as Vultr because DigitalOcean tag names allow letters,
numbers, colons, dashes, and underscores, not dots. Values with
provider-invalid tag characters are encoded reversibly. Each firewall uses
exactly one derived namespace/server target tag; the droplet keeps shared
ownership/custom tags plus that target tag. Recovery and deletion reject
additional tags and direct droplet-ID attachments. The firewall is created
before the droplet, keeps SSH closed, and allows Tailscale UDP ports `41641`
and `3478` inbound.

### VPS provider evaluation (2026-12-01)

```text
https://www.hetzner.com/cloud/regular-performance/
https://www.hetzner.com/pressroom/statement-price-adjustment/
https://docs.hetzner.com/general/infrastructure-and-availability/price-adjustment/
https://status.hetzner.com/incident/0a75c7ae-3377-41dc-aabe-601063724d24
https://upcloud.com/pricing/
https://developers.upcloud.com/1.3/
https://developers.upcloud.com/1.3/8-servers/
https://developers.upcloud.com/1.3/24-api-tokens/
https://www.linode.com/pricing/
https://techdocs.akamai.com/linode-api/reference/api
https://api.linode.com/v4/linode/types
https://www.digitalocean.com/pricing/droplets
https://docs.digitalocean.com/platform/regional-availability/
https://www.vultr.com/pricing/
https://api.vultr.com/v2/plans
https://www.scaleway.com/en/pricing/virtual-instances/
https://www.scaleway.com/en/developers/api/instance/
https://www.ovhcloud.com/en/vps/
https://api.ovh.com/1.0/vps.json
https://api.ovh.com/1.0/cloud.json
https://api.ovh.com/1.0/order.json
https://www.netcup.com/en/server/vps
https://helpcenter.netcup.com/en/wiki/server/rest-api
https://github.com/fbnlrz/netcup-scp/blob/main/references/endpoints.md
https://contabo.com/en/vps/
https://api.contabo.com/
https://www.civo.com/pricing
https://www.civo.com/api/instances
```

Use: compare compute providers for adapter feasibility, price, footprint, and
capacity. The evaluation and ranking live in
`docs/vps-provider-evaluation.md`; this section keeps the external references
it relies on. Hetzner capacity and prices changed twice in 2026, so recheck
stock and list prices before ordering. OVHcloud VPS uses a cart order flow and
Netcup's SCP API cannot create servers; neither is a routine adapter candidate.

### Tailscale API and first-boot artifacts

```text
https://tailscale.com/docs/reference/tailscale-api
https://tailscale.com/docs/reference/dns-in-tailscale
https://tailscale.com/docs/features/magicdns
https://tailscale.com/docs/reference/linux-dns
https://tailscale.com/docs/reference/faq/dns-resolv-conf
https://tailscale.com/kb/1337/acl-syntax
https://pkgs.tailscale.com/stable/
https://github.com/tailscale/tailscale/releases/tag/v1.106.3
https://tailscale.com/security-bulletins
https://pkgs.tailscale.com/stable/tailscale_1.106.3_amd64.tgz.sha256
https://pkgs.tailscale.com/stable/tailscale_1.106.3_arm64.tgz.sha256
https://github.com/tailscale/tailscale/issues/20067
```

Use: devices, keys, policy read, policy validate, policy update, and pinned
first-boot/live-repair binaries. Reviewed 2026-12-03: stable release `1.106.3`,
published 2026-12-02, approved by the owner as a security exception to the
seven-day age gate for post-quantum hybrid WireGuard handshakes (ML-KEM-768 via
Noise IKhfs), while keeping the `TS-2026-013` through `TS-2026-018` and Go
`1.27.4` (`GO-2026-6859`) fixes. Both tarballs were downloaded independently
and matched their published checksums:
amd64 tarball SHA-256
`ac5448a454988d2463aca4676ba90a930d4c810169c1fd691c20c046692435e2`;
arm64 tarball SHA-256
`d02e91069fcb8cb6031cfc00d406db240905adc2f89d5937bd6a5d402ef4f2cb`.
Serverpro supplies `GODEBUG=tlsmlkem=1` to the systemd service independently
from the artifact build default. Recheck the stable release, checksums,
advisory state, and binary build setting together when rotating this pin.

### Tailscale SSH

```text
https://tailscale.com/kb/1193/tailscale-ssh
```

Use: mandatory admin path and SSH policy behavior.

### Tailscale policy file and grants

```text
https://tailscale.com/docs/reference/syntax/policy-file
https://tailscale.com/docs/reference/syntax/grants
https://tailscale.com/docs/features/access-control/acls
https://tailscale.com/docs/reference/examples/acls
https://tailscale.com/docs/concepts/ip-and-dns-addresses
https://tailscale.com/docs/reference/targets-and-selectors
https://tailscale.com/docs/features/tailnet-policy-file/ip-sets
```

Use: doctor `tailnet policy` allow-all detection and the recommended grants
example in `docs/tailscale-setup.md`. Reviewed 2026-10-30: a file with no
`acls` section gets the default allow-all policy; `"acls": []` denies all;
a grant `ip` of `tcp:22` limits it to TCP 22, while a bare port also opens UDP
and ICMP; Tailscale SSH needs a network rule to port 22 and an `ssh` rule.
The pages do not say whether the default allow-all still applies to a file
with `grants` and no `acls`. `tests` cover grants and ACLs, take a user,
group, or tag as `src` and `tag:name:port` destinations, and a failing test
makes Tailscale reject the policy change; `autogroup:self` applies to a
member's own untagged devices only. A grant `ip` entry is `*`, a port or
range, `<proto>:*`, or `<proto>:<port>`, where the protocol is a name or an
IANA number; `autogroup:tagged` selects every tagged device in `dst`; `src`
and `dst` take CIDRs and `hosts` aliases, and a `hosts` value is an address
or a CIDR. Tailscale gives devices IPv4 addresses from `100.64.0.0/10` and
IPv6 addresses from `fd7a:115c:a1e0::/48`. `autogroup:danger-all` selects
every device, even ones outside the tailnet; Tailscale keeps it only for
backward compatibility and allows it only as an access-control `src`. An IP
set (`ipset:<name>`) is allowed in access-control `src` and `dst`; its
`add` and `remove` operations run in order, and a target is a CIDR, an
address, a host, an autogroup, or another IP set.

### Tailscale auth keys

```text
https://tailscale.com/kb/1085/auth-keys
```

Use: one-off tagged keys.

### Tailscale tags

```text
https://tailscale.com/kb/1068/tags
```

Use: server identity and tag ownership.

### Cloudflare API

```text
https://developers.cloudflare.com/api/
https://developers.cloudflare.com/api/resources/dns/subresources/records/
```

Use: account, DNS, and tunnel endpoints.

### Remote tunnel API

```text
https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/get-started/create-remote-tunnel-api/
```

Use: Cloudflare Tunnel adapter behavior.

### Tunnel tokens

```text
https://developers.cloudflare.com/tunnel/advanced/tunnel-tokens/
```

Use: connector token handling.

### Cloudflare Tunnel routing

```text
https://developers.cloudflare.com/tunnel/routing/
https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/tunnel-with-firewall/
```

Use: optional ingress route model and outbound firewall guidance.

### Cloudflare Tunnel remote configuration

```text
https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/subresources/configurations/methods/get/
https://developers.cloudflare.com/tunnel/reference/origin-parameters/
```

Use: the remotely managed configuration the OpenSSH-off preflight reads
(`result.tunnel_id`, `result.config.ingress[]` with `service` and
`originRequest`, and the configuration-wide `originRequest`), and the origin
parameters (`bastionMode`,
`proxyType`) that let a rule reach any destination. cloudflared applies the
configuration-wide `originRequest` to every rule as defaults (upstream
`ingress/config.go`, `setConfig`).

```text
https://developers.cloudflare.com/api/resources/zero_trust/subresources/networks/subresources/routes/methods/list/
https://developers.cloudflare.com/api/resources/zero_trust/subresources/networks/subresources/hostname_routes/methods/list/
https://github.com/cloudflare/cloudflared/blob/2026.10.2/CHANGES.md
https://github.com/cloudflare/cloudflared/blob/2026.10.2/config/configuration.go
```

Use: the private route lists the OpenSSH-off preflight reads. Reviewed
2026-10-30: `GET /accounts/{account_id}/teamnet/routes` (private IP ranges)
and `GET /accounts/{account_id}/zerotrust/routes/hostname` (private
hostnames) both take `tunnel_id`, `is_deleted`, and `per_page` (1 to 1000)
and accept `Cloudflare Tunnel Read`, `Cloudflare Tunnel Write`, or the
`Cloudflare One Networks` read and write permissions. `result_info.total_count`
counts results without any filter, so it cannot size a filtered list.
cloudflared 2023.9.0 dropped the `warp-routing` `enabled` flag (TUN-7776):
WARP traffic reaches cloudflared whenever routes to the tunnel exist, and
`WarpRoutingConfig` at 2026.10.2 has no `enabled` field. The 2026-07-09
Cloudflare changelog retires the CIDR-path route endpoints on 2026-10-05;
the list endpoint stays.

```text
https://github.com/cloudflare/cloudflared/blob/2026.10.2/ingress/ingress.go
https://github.com/cloudflare/cloudflared/blob/2026.10.2/ingress/origin_service.go
```

Use: how cloudflared reads an ingress service (`validateIngress`): the
`unix:`, `unix+tls:`, and `http_status:` prefixes, the `hello_world` and
`hello-world` built-ins, the `socks-proxy` and `bastion` services that let a
client pick the destination, and every other scheme read as a raw TCP origin
(`newTCPOverWSService`, which adds port 22 to an `ssh` origin). The
OpenSSH-off preflight allowlist follows this order.

```text
https://github.com/cloudflare/cloudflared/blob/2026.10.2/config/configuration.go
https://github.com/cloudflare/cloudflared/blob/2026.10.2/cmd/cloudflared/tunnel/cmd.go
```

Use: where cloudflared finds a config without `--config`
(`DefaultConfigSearchDirectories`: `~/.cloudflared`, `~/.cloudflare-warp`,
`~/cloudflare-warp`, then `/etc/cloudflared` and
`/usr/local/etc/cloudflared`; `DefaultConfigFiles`: `config.yml` and
`config.yaml`), and that `--config` reads no environment variable while
`--url` reads `TUNNEL_URL`, `--bastion` reads `TUNNEL_BASTION`, and
`--socks5` reads `TUNNEL_SOCKS`. These flags are `altsrc` flags, so a config
file key of the same name sets them too, and `config.BastionFlag` comes
before `--url` when cloudflared picks a single origin
(`parseSingleOriginService` in `ingress/ingress.go`). cloudflared expands
`~` in the search with `github.com/mitchellh/go-homedir`, which reads
`HOME` first. The OpenSSH-off host scan searches the same places, judges
the same flags and keys, and adds every `HOME` a unit sets.

### Cloudflare Tunnel configuration file

```text
https://developers.cloudflare.com/tunnel/advanced/local-management/configuration-file/
```

Use: ingress rule shape and service targets.

### cloudflared downloads and package signing

```text
https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/
https://pkg.cloudflare.com/index.html
https://pkg.cloudflare.com/cloudflare-main.gpg
https://pkg.cloudflare.com/cloudflared/dists/noble/main/binary-amd64/Packages
https://pkg.cloudflare.com/cloudflared/dists/noble/main/binary-arm64/Packages
https://github.com/cloudflare/cloudflared/releases/tag/2026.11.0
https://raw.githubusercontent.com/cloudflare/cloudflared/master/RELEASE_NOTES
https://blog.cloudflare.com/emudhra-certificate-compromise/
https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/configure-tunnels/tunnel-run-parameters/#post-quantum
```

Use: connector install source, Ubuntu 24.04 package floor `2026.11.0`, strict
post-quantum mode (`TUNNEL_POST_QUANTUM=true` via systemd drop-in
`/etc/systemd/system/cloudflared.service.d/10-post-quantum.conf`, reviewed
2026-12-03), and apt trust root. Package indexes and release reviewed
2026-11-20 (floor raised from `2026.10.6` to `2026.11.0`, published
2026-11-12; noble index serves `2026.11.1`).
Earlier builds still trust eight eMudhra intermediate CAs whose private keys
were compromised (`2026.10.2`), expose metrics debug endpoints (`2026.10.4`,
VULN-176088), ship vulnerable go-chi (`2026.10.5`, VULN-183456) and go-jose
(`2026.10.6`, VULN-184686), or omit semicolon path-parameter normalization for
Cloudflare Access (`2026.11.0`). Primary
package-signing key fingerprint retrieved 2026-07-23 and re-verified 2026-10-30:
`CC94B39C77AE7342A68B89628A682D308D4E5E73`. Cloudflare announced a 2025 key
rollover and removal of deprecated keys after 2026-04-30. On future rollover,
verify the replacement primary fingerprint from the official endpoint before
updating code; never trust a newly downloaded key merely because the package
endpoint serves it.

### Ubuntu 24.04 support and package floors

```text
https://documentation.ubuntu.com/server/how-to/security/
https://manpages.debian.org/bookworm/dpkg/dpkg-query.1.en.html
https://packages.ubuntu.com/noble-updates/ca-certificates
https://packages.ubuntu.com/noble-updates/curl
https://packages.ubuntu.com/noble-updates/gnupg
https://packages.ubuntu.com/noble/ufw
https://packages.ubuntu.com/noble-updates/apparmor
https://packages.ubuntu.com/noble/unattended-upgrades
https://packages.ubuntu.com/noble-updates/jq
https://packages.ubuntu.com/noble-updates/git
https://packages.ubuntu.com/noble-updates/openssh-client
https://packages.ubuntu.com/noble/htop
https://ubuntu.com/security/notices/USN-8932-1
https://ubuntu.com/security/notices/USN-8928-1
https://ubuntu.com/security/notices/USN-8944-1
https://bugs.launchpad.net/bugs/2171054
```

Use: Ubuntu 24.04 LTS (`noble`) managed-host support, host hardening, and direct
package minimums. Reviewed 2026-11-20 for amd64 and arm64: `ca-certificates`
`20260816ubuntu0.24.04.2` (synchronous `update-ca-certificates` hooks and stale
temporary bundle cleanup, keeping `USN-8944-1`), `curl` `8.5.0-2ubuntu10.16`,
`gnupg` `2.4.4-2ubuntu17.6`, `ufw` `0.36.2-6`, `apparmor`
`4.0.1really4.0.1-0ubuntu0.24.04.9`, `unattended-upgrades`
`2.9.1+nmu4ubuntu1`, `jq` `1.7.1-3ubuntu0.24.04.2`, `libbrotli1`
`1.1.0-2ubuntu0.1` (`USN-8956-1`), `git` `1:2.43.0-1ubuntu7.4`,
`openssh-client` `1:9.6p1-3ubuntu13.20`, and `htop` `3.3.0-4build1`. These are
reviewed floors; signed newer candidates remain valid and must not be
downgraded.
The 2026-10-30 review raises four floors to security releases that already
pass the seven-day age gate. curl `8.5.0-2ubuntu10.16` (USN-8932-1) and
openssh-client `1:9.6p1-3ubuntu13.20` (USN-8928-1) were published
2026-10-14. git `1:2.43.0-1ubuntu7.4`, published 2026-10-19, fixes the
regression that curl update causes (LP#2171054), so both floors move together.
ca-certificates `20260816ubuntu0.24.04.1` (USN-8944-1, 2026-10-20) removes
emSign ECC Root CA - G3 (Mozilla 2.90). Its version format changed, but dpkg
ordering still sorts it above `20260601~24.04.1`: the leading date
`20260816` is greater than `20260601`. apparmor
`4.0.1really4.0.1-0ubuntu0.24.04.9` exists only in `noble-updates` with no
security fix, so its floor stays. `dpkg-query -W` can retain version data for a
removed package in `config-files` state, so package-floor checks require
`${db:Status-Status}` to be exactly `installed` before trusting `${Version}`.

### UFW

```text
https://documentation.ubuntu.com/server/how-to/security/firewalls/
https://tailscale.com/docs/reference/faq/firewall-ports
```

Use: host firewall checks and the restricted egress lockdown. Tailscale's
firewall FAQ states that the coordination server and DERP relays use HTTPS on
443, so the lockdown proves `controlplane.tailscale.com:443` still connects.

### OpenSSH

```text
https://documentation.ubuntu.com/server/how-to/security/openssh-server/
```

Use: public, root, and password SSH hardening.

### sshd and sshd_config

```text
https://manpages.ubuntu.com/manpages/noble/en/man8/sshd.8.html
https://manpages.ubuntu.com/manpages/noble/en/man5/sshd_config.5.html
```

Use: `sshd -t` test mode and `-f` for validating a candidate config before the
doctor repair commits it, and `Include` glob semantics (files are read in
lexical order and the first value obtained wins). Checked against OpenSSH
9.6p1 (Ubuntu 24.04) on 2026-10-11.

### apt preferences and lock waiting

```text
https://manpages.ubuntu.com/manpages/noble/en/man5/apt_preferences.5.html
https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=864681
https://bugs.launchpad.net/cloud-init/+bug/1693361
https://salsa.debian.org/apt-team/apt/-/blob/2.8.3/apt-pkg/deb/debsystem.cc
https://salsa.debian.org/apt-team/apt/-/blob/2.8.3/apt-pkg/acquire.cc
```

Use: `Pin: origin "pkg.cloudflare.com"` for the cloudflared pin (priorities
above 500 win over default repositories), and `-o DPkg::Lock::Timeout`, which
apt-get honours since apt 1.9.11 (Debian bug 864681) to wait for the dpkg lock
instead of failing while unattended-upgrades runs. In apt 2.8.3 (noble),
`debSystem::Lock` applies that timeout only to `/var/lib/dpkg/lock-frontend`
and `/var/lib/dpkg/lock`; `pkgAcquire::GetLock` takes
`/var/lib/apt/lists/lock` with a single attempt. apt-daily holds that lists
lock while it refreshes indexes (Launchpad bug 1693361), so `apt-get update`
fails at once with "Could not get lock /var/lib/apt/lists/lock" and the host
scripts retry only that C-locale error within the same budget. Checked against
apt 2.8.3 on Ubuntu 24.04 on 2026-10-11, including a container run where
`apt-get update` succeeded while another process held the dpkg frontend lock.

### sudo

```text
https://www.sudo.ws/docs/man/sudo.man/
```

Use: password-aware sudo execution.

### sudoers

```text
https://www.sudo.ws/docs/man/sudoers.man/
```

Use: `NOPASSWD` and `PASSWD` semantics, and `verifypw=any` for the first-boot
grant (with the default `verifypw=all`, the admin's `%sudo` entry makes
`sudo -v` demand the not-yet-set password). Also the `Defaults` options and
their meaning behind doctor's allowlist for `privileged accounts`.

### sudo source: option table and environment tables

```text
https://github.com/sudo-project/sudo/blob/SUDO_1_9_15p5/plugins/sudoers/def_data.in
https://github.com/sudo-project/sudo/blob/SUDO_1_9_15p5/plugins/sudoers/env.c
```

Use: `def_data.in` is sudo's table of every `Defaults` option and its type
(flag, number, string, path, list, tuple). Doctor's `privileged accounts`
allowlist (`sudoersSafeDefaults`) uses these names and grades each value by
its type. `env.c` holds `initial_keepenv_table` and `initial_checkenv_table`,
the names sudo keeps or checks after `env_reset`; doctor lets `env_keep` and
`env_check` add only those names, less `PATH`. The tag matches Ubuntu 24.04's
sudo 1.9.15p5.

### sudo source: sudo.conf and nsswitch.conf readers

```text
https://www.sudo.ws/docs/man/sudo.conf.man/
https://github.com/sudo-project/sudo/blob/SUDO_1_9_15p5/lib/util/sudo_conf.c
https://github.com/sudo-project/sudo/blob/SUDO_1_9_15p5/lib/util/parseln.c
https://github.com/sudo-project/sudo/blob/SUDO_1_9_15p5/plugins/sudoers/policy.c
https://github.com/sudo-project/sudo/blob/SUDO_1_9_15p5/plugins/sudoers/sudo_nss.c
https://packages.ubuntu.com/noble/amd64/sudo/filelist
https://packages.ubuntu.com/noble/arm64/sudo/filelist
```

Use: where sudo takes its rules from before any sudoers file, and which
helpers it loads or runs as root, behind
`lifecycle.SudoersSourceGapsFunction`. `sudo.conf(5)` and `sudo_conf.c`
define the `Plugin` and `Path` lines (keywords and `Path` names matched
without case, a blank after each). The `Path` names are `askpass`, `sesh`,
`intercept`, `noexec`, `plugin_dir`, and `devsearch`; `askpass` runs as the
invoking user, while `sesh` runs as root and `noexec` and `intercept` are
preloaded into the commands sudo runs. The noble file lists, for amd64 and
arm64, ship `/usr/libexec/sudo/sesh`, `/usr/libexec/sudo/sudo_noexec.so`,
`/usr/libexec/sudo/sudo_intercept.so`, and `sudoers.so` in
`/usr/libexec/sudo`, and the same paths are the compiled defaults in the
package's `libsudo_util.so` (sudo 1.9.15p5-3ubuntu5.24.04.4), so serverpro
lets each `Path` entry hold only that value. `parseln.c` is the line
reader both files share (a
`#` anywhere starts a comment, a trailing backslash continues a line only
without one, blanks trimmed); `policy.c` lists the `sudoers.so` options
(`error_recovery`, `ignore_perms`, `sudoers_file`, `sudoers_uid`,
`sudoers_gid`, `sudoers_mode`, `ldap_conf`, `ldap_secret`), also described
in `sudoers(5)`; `sudo_nss.c` reads only the first `sudoers:` line of
`/etc/nsswitch.conf` and falls back to `files`. Ubuntu 24.04's `sudo -V`
shows `--with-sssd`, so an `sss` source there is live. Checked on
2026-10-31.

### cvtsudoers

```text
https://www.sudo.ws/docs/man/cvtsudoers.man/
https://packages.ubuntu.com/noble/amd64/sudo/filelist
```

Use: doctor's `privileged accounts` probe and the image account removal read
the sudoers rules through sudo's own parser. `-f json` prints typed rules,
`-e` expands aliases, `-c /dev/null` replaces the default
`/etc/cvtsudoers.conf` so a filter there cannot hide rules, and include files
are output inline. The file list shows `/usr/bin/cvtsudoers` in Ubuntu
24.04's `sudo` package, so the parser is there wherever sudo is.

### GTFOBins

```text
https://gtfobins.org/
```

Use: the sudo entries behind doctor's root-equivalent command list for
`privileged accounts`: shells, interpreters, editors, pagers, file writers,
and package, service, or container managers that reach root through a
sudoers rule even when it names them by absolute path. The list adds the
Debian alternatives (`editor`, `sensible-editor`, `pager`) that point at one
of them. It also has the GTFOBins sudo entries for `sort`, `uniq`, `shuf`,
`setcap`, `ssh-keygen`, `nc`, `ltrace`, `valgrind`, `at`, `logrotate`, and
`vimdiff`. GTFOBins has no entry for the rest of the list, which reaches root
the same way: `rview` is vim, `mksh` is a shell, `ncat` is `nc`, `gpg
--output` writes any file, `insmod`, `modprobe`, and `kmod` load kernel
code, `systemd-tmpfiles` creates and changes the mode of any path its
command line names, and the dynamic loader (`ld.so`, `ld-linux*`) runs any
program.

### chpasswd

```text
https://manpages.ubuntu.com/manpages/noble/man8/chpasswd.8.html
```

Use: without `--encrypted`, chpasswd hashes the stdin password through PAM;
Ubuntu 24.04's `common-password` uses `pam_unix.so obscure yescrypt`, so the
admin password is stored as `$y$`.

### cloud-init

```text
https://docs.cloud-init.io/en/latest/reference/index.html
```

Use: first-boot bootstrap data.

### cloud-init users/groups

```text
https://docs.cloud-init.io/en/24.4/reference/yaml_examples/user_groups.html
```

Use: admin user and hashed password config.

### DigitalOcean droplet user data

```text
https://docs.digitalocean.com/products/droplets/how-to/provide-user-data/
```

Use: cloud-init/user-data behavior for DigitalOcean droplets.

### DigitalOcean recovery console

```text
https://docs.digitalocean.com/products/droplets/how-to/recovery/recovery-console/
```

Use: emergency recovery guidance.

### Vultr cloud-init

```text
https://docs.vultr.com/products/compute/instances/cloud-compute/features/cloud-init
```

Use: cloud-init/user-data behavior for Vultr instances.

### Provider metadata user-data

```text
https://docs.digitalocean.com/reference/api/metadata/droplet-properties/
https://www.vultr.com/docs/manage-instance-user-data-with-the-vultr-metadata-api
https://github.com/coreos/ignition/commit/ef142f33
```

Use: the metadata user-data path each compute adapter declares for the doctor
`metadata user-data` check: DigitalOcean `/metadata/v1/user-data`, Vultr
`/latest/user-data`, Hetzner `/hetzner/v1/userdata`, all on
`http://169.254.169.254`. Vultr serves the previous user-data until the
instance reboots after an update. Reviewed 2026-10-30; the DigitalOcean and
Vultr paths were also read live on managed hosts. No Hetzner host was
available, so its path rests on the Ignition provider source.

### OpenSSH off and provider consoles

```text
https://tailscale.com/docs/features/tailscale-ssh
https://docs.digitalocean.com/products/droplets/how-to/connect-with-console
https://docs.digitalocean.com/products/droplets/how-to/recovery/recovery-console/
https://docs.vultr.com/products/compute/cloud-compute/connection/vultr-console
```

Use: the OpenSSH-off default and its recovery notes. Tailscale SSH serves
SSH, including SFTP, from `tailscaled` without sshd. The DigitalOcean Droplet
Console needs the droplet agent and a running sshd; the Recovery Console does
not. The Vultr View Console logs in on the server console with the user's
password. The `sshd_not_to_be_run` condition comes from the `ssh.socket` and
`ssh.service` units in `openssh-server` `1:9.6p1-3ubuntu13.20` (noble),
checked in a container. Reviewed 2026-10-30.

### Unattended-upgrades options

```text
https://documentation.ubuntu.com/server/how-to/software/automatic-updates/
https://github.com/mvo5/unattended-upgrades/blob/master/README.md
https://docs.vultr.com/products/compute/cloud-compute/management/restart-instance
```

Use: the serverpro unattended-upgrades drop-in and the reboot advice. APT
reads apt.conf.d in lexical order, and the upstream README asks for a file
that sorts after `50unattended-upgrades` instead of edits to it. In
`2.9.1+nmu4ubuntu1` (noble), `Remove-Unused-Kernel-Packages` defaults to true
in code but is commented out in the shipped file, and `Automatic-Reboot`
defaults to false. Vultr documents an instance restart as a hard reboot, so
doctor recommends a graceful host reboot. Reviewed 2026-10-30.

### Gated reboot

```text
https://docs.docker.com/engine/containers/start-containers-automatically/
https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html
https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html
https://www.freedesktop.org/software/systemd/man/latest/loginctl.html
https://manpages.ubuntu.com/manpages/noble/man1/dbus-daemon.1.html
```

Use: the gated reboot's rules and units. Docker restarts `always` and
`unless-stopped` containers when the daemon starts, and documents that
`on-failure` does not restart a container when the daemon restarts. With
Docker 29.1.3 an `on-failure` container killed at shutdown came back and one
that exited 0 did not, so the gate accepts only `always` and
`unless-stopped`. `Persistent=false` keeps a timer from running a missed
window at boot. `Type=exec` lets boot finish while the verify unit waits,
and `RuntimeMaxSec=` stops it if its own deadlines fail. A lingering user's
manager starts at boot; without linger it stops at the last logout.
On Ubuntu 24.04 (dbus 1.14.10) `<standard_system_servicedirs/>` is
`/usr/local/share`, then `/usr/share`, then `/lib` `dbus-1/system-services`,
and the first directory listed has the highest precedence; later dbus
releases add `/etc` and `/run` directories ahead of them. Reviewed
2026-10-30, and checked in a systemd 255 container.

### Provider image accounts

```text
https://docs.vultr.com/support/platform/ssh-keys/how-do-i-use-an-ssh-key-with-a-non-root-user-on-a-vultr-instance
https://docs.digitalocean.com/products/droplets/getting-started/recommended-droplet-setup/
https://community.hetzner.com/tutorials/basic-cloud-config
```

Use: the image accounts each compute adapter declares for removal. Vultr's
limited login account is `linuxuser` with sudo; managed Vultr hosts also had
it. DigitalOcean and Hetzner Ubuntu images log in as root only, so their
adapters declare none. Reviewed 2026-10-30.

### Vultr firewall groups

```text
https://docs.vultr.com/products/network/firewall-groups/
```

Use: provider firewall behavior.

### Vultr DNS

```text
https://docs.vultr.com/products/network/dns/
```

Use: provider DNS reference; DNS remains app/operator-owned.

### Docker Engine Ubuntu

```text
https://docs.docker.com/engine/install/ubuntu/
https://download.docker.com/linux/ubuntu/gpg
https://download.docker.com/linux/ubuntu/dists/noble/pool/stable/amd64/
https://download.docker.com/linux/ubuntu/dists/noble/pool/stable/arm64/
```

Use: managed Docker bootstrap. Docker's apt signing key is pinned to fingerprint
`9DC858229FC7DD38854AE2D88D81803C0EBFCD88`. Reviewed 2026-11-20 floors for
Ubuntu 24.04 amd64/arm64: Docker Engine and CLI
`5:29.9.3-1~ubuntu.24.04~noble`, containerd.io
`2.4.2-4~ubuntu.24.04~noble`, Buildx
`0.39.0-1~ubuntu.24.04~noble`, and Compose
`5.7.1-1~ubuntu.24.04~noble`.

### Docker Linux postinstall

```text
https://docs.docker.com/engine/install/linux-postinstall/
```

Use: Docker socket access caveats.

### mise install

```text
https://mise.jdx.dev/installing-mise.html
https://mise.jdx.dev/cli/install.html
https://mise.jdx.dev/cli/unuse.html
https://mise.jdx.dev/dev-tools/backends/github.html
https://github.com/jdx/mise/releases/tag/v2026.11.7
https://api.github.com/repos/jdx/mise/releases/tags/v2026.11.7
https://github.com/jdx/mise/releases/download/v2026.11.7/SHASUMS256.txt
https://github.com/jdx/mise/releases/tag/v2026.10.19
https://github.com/jdx/mise/releases/tag/v2026.10.22
https://github.com/jdx/mise/releases/tag/v2026.10.23
```

Use: mise prerequisite, scoped managed-tool installation, legacy managed-tool
removal, and reviewed minimum version `2026.11.7`. Pinned release artifact
SHA-256 values, matched against the release `SHASUMS256.txt` on 2026-11-20:

- Linux x64: `3198a5ed5716ca8c17ecfc54521e2769d6cacbf2d13f24f0c2f9706620ec0024`
- Linux arm64: `b8de6c8e7aa85752a6a2368df32393552a2d8947b6f4072ecd29a1ad972e5c40`

The `2026.11.7` floor passes the seven-day age gate and keeps the `2026.10.17`
eMudhra distrust and `2026.10.24` fail-closed verification, GitHub-host-only
token use, git ref option-injection rejection, and fnox personal-secret fixes.

### mise bootstrap

```text
https://mise.jdx.dev/bootstrap.html
https://mise.jdx.dev/cli/bootstrap.html
```

Use: managed package convergence through `mise bootstrap packages apply` and
scoped managed-tool installs through `mise install`.

### Node.js

```text
https://nodejs.org/en/blog/release/v24.24.0
https://nodejs.org/dist/v24.24.0/SHASUMS256.txt
https://nodejs.org/en/about/previous-releases
https://nodejs.org/en/blog/vulnerability/december-2026-security-releases
```

Use: pinned Node `24.24.0` LTS security release and bundled npm `11.21.3`;
reviewed 2026-12-18 on the supported Node 24 LTS line (fixes 16 CVEs including
`CVE-2026-143941`, `CVE-2026-143942`, `CVE-2026-143943`, and `CVE-2026-143948`,
while retaining earlier fixes). Published GNU/Linux SHA-256 values: x64
`e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17`; arm64
`1d72b6c0f94bed300f455af7a57c373b1b899cf6768c51176b336a200db5de31` (`.tar.xz`).

### uv

```text
https://github.com/astral-sh/uv/releases/tag/0.13.8
https://github.com/astral-sh/uv/security/advisories/GHSA-hq85-5cpj-mr62
https://docs.astral.sh/uv/getting-started/installation/
```

Use: pinned uv `0.13.8` through mise's explicit `aqua:astral-sh/uv` backend;
reviewed 2026-11-20. Published SHA-256 files:
x86_64 `5acfd9177cfecf0bf87578f059728215ccc884388988f55f7a65041b57387d91`;
aarch64 `74f2f5c6024d397481db228db8fc25eed420db192243f88438c118e7e013e585`.

### Rust and rustup

```text
https://github.com/rust-lang/rust/releases/tag/1.100.0
https://doc.rust-lang.org/stable/releases.html
https://mise.jdx.dev/lang/rust.html
https://rust-lang.github.io/rustup/security.html
```

Use: pinned Rust `1.100.0` through mise's `core:rust` backend and rustup default
profile. Reviewed 2026-11-20. rustup uses HTTPS for downloads but does not yet
enforce download signatures.

### mise npm backend

```text
https://mise.jdx.dev/dev-tools/backends/npm.html
```

Use: reference for npm-backed mise tools. serverpro does NOT use the `npm:`
backend. Pi installs through its vendor installer, which runs `npm ci
--ignore-scripts` with the mise-managed Node (see Pi quickstart).

### Pi quickstart

```text
https://pi.dev/install.sh
https://pi.dev/docs/latest/quickstart
```

Use: optional Pi bootstrap through the vendor installer, latest stable release,
not pinned; reviewed 2026-11-18. The vendor owns updates (`pi update`).
Authentication remains operator-owned.

### tmux

```text
https://github.com/tmux/tmux/releases/tag/3.8
https://github.com/tmux/tmux-builds/releases/tag/v3.8
https://github.com/tmux/tmux/wiki/Installing
```

Use: pinned tmux `3.8` build/install reference; reviewed 2026-11-20.

### Herdr

```text
https://herdr.dev/install.sh
https://herdr.dev/latest.json
https://herdr.dev/docs/install/
https://herdr.dev/docs/integrations/
```

Use: Herdr installation through the vendor installer into `~/.local/bin`,
latest stable release, not pinned; the installer verifies the binary SHA-256
against `latest.json`. The vendor owns updates (`herdr update`). Target-user Pi
integration status. Reviewed 2026-11-18.

### GitHub CLI

```text
https://cli.github.com/manual/
https://github.com/cli/cli/releases/tag/v2.104.0
https://github.com/cli/cli/pull/14791
```

Use: pinned `gh` `2.104.0` install reference; reviewed 2026-11-20.
Published GNU/Linux SHA-256 values: amd64
`98cb101ad87dbbd3f6b2f2bfcbd43197ccd07643140121d8a9cfaa91eadbc24e`; arm64
`cb34cefc6f4e77b90731374a2b737516bb8f3033c6ca46aa949e5344f68069e3` (`.tar.gz`).
Authentication remains operator-owned.

### GitHub SSH host keys

```text
https://api.github.com/meta
https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints
```

Use: pinned GitHub SSH host keys written into managed-host `known_hosts`
without live `ssh-keyscan`. Verified from `api.github.com/meta` on 2026-12-03:
Ed25519 `SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU` and RSA 3072
`SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s`.

### ripgrep

```text
https://github.com/BurntSushi/ripgrep/releases
```

Use: pinned `rg` `15.2.0` tool reference.

### fd

```text
https://github.com/sharkdp/fd/releases/tag/v10.5.2
```

Use: pinned `fd` `10.5.2` tool reference; reviewed 2026-11-20.

### ast-grep

```text
https://ast-grep.github.io/
https://github.com/ast-grep/ast-grep/releases/tag/0.51.2
https://api.github.com/repos/ast-grep/ast-grep/releases/tags/0.51.2
https://github.com/ast-grep/ast-grep/security/advisories/GHSA-xx6h-xcfw-vf5j
https://github.com/ast-grep/ast-grep/security/advisories/GHSA-cmvf-x8f7-rvp6
```

Use: pinned ast-grep `0.51.2` through mise's GitHub backend; reviewed
2026-11-20. Pinned release SHA-256 values:

- Linux x64: `40604c21c38d4c7581c56bdddeef277c56bf3c0113620aa96e78ae87e82366df`
- Linux arm64: `c3ab2bd43959db28621dc1551c13ea5fe5db4c1fc7b18086dade6b65042c78d0`

### sem

```text
https://github.com/Ataraxy-Labs/sem
https://github.com/Ataraxy-Labs/sem/releases/tag/v0.30.1
https://api.github.com/repos/Ataraxy-Labs/sem/releases/tags/v0.30.1
https://github.com/Ataraxy-Labs/sem/pull/526
```

Use: pinned Ataraxy Labs sem `0.30.1` through mise's GitHub backend; reviewed
2026-11-20. Pinned release archive (`sem-linux-*.tar.gz`) SHA-256 values:

- Linux x64: `a673a8448d24294ea63c2a366dbc425beeb63b7653322094f6b4d4345406ffb9`
- Linux arm64: `336193dfe156d05eaa9b06c41f69d8798221e29351bc9373f5279c914a9af36e`

### inspect

```text
https://github.com/Ataraxy-Labs/inspect
https://github.com/Ataraxy-Labs/inspect/releases/tag/v0.1.1
https://api.github.com/repos/Ataraxy-Labs/inspect/releases/tags/v0.1.1
```

Use: pinned Ataraxy Labs inspect `0.1.1` through mise's GitHub backend. Upstream
has no version flag, so serverpro hashes the bare binary before execution.
Pinned binary SHA-256 values:

- Linux x64: `99cf4ea2a2a1048d8e9369a6a5a11e5f84ee3f3c706e0bde072f9b2bd44e96ba`
- Linux arm64: `2327c1de10ecf40e5199c15fdc4c4b3c173735640294e779c635f4c15771e4f6`

### htop

```text
https://htop.dev/
https://packages.ubuntu.com/noble/htop
```

Use: htop `3.3.0-4build1` Ubuntu 24.04 package floor; reviewed 2026-10-01.

### Twelve-Factor config

```text
https://12factor.net/config
```

Use: app-owned config and environment separation.

### Twelve-Factor build/release/run

```text
https://12factor.net/build-release-run
```

Use: app-owned deployment boundary.

### OWASP Secrets Management

```text
https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html
https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
```

Use: future credential storage hardening.

### CIS Ubuntu Linux Benchmark

```text
https://www.cisecurity.org/benchmark/ubuntu_linux
```

Use: reputable host hardening reference.

### NIST SP 800-123

```text
https://csrc.nist.gov/pubs/sp/800/123/final
```

Use: general server security guidance.

### GitHub security policy

```text
https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/adding-a-security-policy-to-your-repository
https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-a-vulnerability/privately-reporting-a-security-vulnerability
```

Use: vulnerability reporting policy.

### GitHub releases and attestations

```text
https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases
https://docs.github.com/en/actions/use-cases-and-examples/building-and-testing/building-and-testing-go
https://docs.github.com/en/actions/reference/runners/github-hosted-runners
https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations
https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline
https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/verify-release-integrity
https://cli.github.com/manual/gh_attestation_verify
https://github.com/actions/checkout/releases/tag/v7.0.1
https://github.com/actions/setup-go/releases/tag/v7.0.0
https://github.blog/changelog/2025-09-19-deprecation-of-node-20-on-github-actions-runners/
https://github.com/actions/upload-artifact/releases/tag/v7.0.2
https://github.com/actions/download-artifact/releases/tag/v8.0.2
https://github.com/actions/attest-build-provenance/releases/tag/v4.2.2
https://github.com/actions/attest/releases/tag/v4.2.2
https://github.com/anchore/sbom-action/releases/tag/v0.24.3
https://github.com/anchore/syft/releases/tag/v1.48.0
https://github.com/jdx/mise-action/releases/tag/v5.2.4
https://docs.zizmor.sh/audits/#cache-poisoning
```

Use: release workflow, native runner architecture, artifact transport, SPDX
SBOM, signed provenance, attached-bundle verification, and release-integrity
guidance. Reviewed 2026-08-11: checkout is pinned to `v7.0.1` and setup-go to
`v7.0.0`; both declare the supported Node 24 JavaScript action runtime, and the
release runner uses Go `1.27.5`. Upload/download/attestation actions are pinned
to the tags listed above, with commit SHAs recorded in workflow comments; Syft
is pinned to `v1.48.0`.
`macos-15-intel` supplies amd64 and `macos-15` supplies arm64 for native smoke
execution. Recheck action release notes, runtime requirements, and Syft security
advisories before rotating any pin.
Reviewed 2026-11-21: `check` and `full-chain-e2e` live directly in
`release.yml` (`.github/workflows/ci.yml` is removed), and every job disables
Actions caching (`cache: false`) to prevent cross-ref cache poisoning.
`jdx/mise-action` is pinned to `v5.2.4` and allowed explicitly in repository
Actions permissions.

### Hetzner VNC

```text
https://docs.hetzner.com/cloud/servers/getting-started/vnc-console
```

Use: emergency recovery guidance.

### Hetzner Rescue

```text
https://docs.hetzner.com/cloud/servers/getting-started/rescue-system/
```

Use: emergency recovery guidance.

### Vultr Console

```text
https://docs.vultr.com/products/compute/cloud-compute/connection/vultr-console
```

Use: emergency recovery guidance.

## Implementation notes

- Provider APIs are accessed through adapters behind the generic compute facade.
- Shared HTTP behavior belongs in `internal/provider/httpjson`.
- Hetzner-specific references apply only to `internal/provider/hetzner`.
- Tailscale SSH remains the default admin path.
- Public app ingress is opt-in. Default ingress is `none`.
- Cloudflare Tunnel is an ingress adapter, not a compute provider feature.
- Cloudflare Tunnel ingress must not require inbound compute firewall openings.
- Keep provider tokens, tunnel tokens, auth keys, sudo passwords, password
  hashes, and bootstrap data secret.
- Use best-effort egress language only.
- Do not claim domain-precise UFW or provider firewalling.
- App deployment, environment files, DNS content, and public routes remain
  app-owned unless a future threat model changes scope.
