# Architecture

Date: 2026-09-01
Status: provider-agnostic implementation overview

## System overview

serverpro is a single-binary Go CLI for secure server provisioning and
operations. The core is provider-neutral: CLI and lifecycle code speak to
generic compute, credential, ingress, HTTP, state, and doctor abstractions.
Hetzner, Vultr, and DigitalOcean are the current compute provider adapters.
Cloudflare Tunnel is the first ingress adapter.

serverpro does not deploy applications, databases, process managers,
Kubernetes, Terraform, or app secrets. It prepares hardened hosts and safe
access paths for app-owned deployment flows.

## Canonical terminology

- Namespace: sole writable top-level serverpro identity for local config,
  credentials, state, registry, tags, names, and ownership metadata. Legacy
  `project` keys in config, credentials, state, and registry files are load-only
  migration input; canonical writes contain only `namespace`/`namespaces`. It is
  independent from VPS, tunnel, and other providers.
- Server: logical server name inside a namespace.
- Provider: compute backend type, such as `hetzner`, `vultr`, or
  `digitalocean`.
- Server credential: private per-server token file containing compute-provider,
  Tailscale, and optional Cloudflare tokens for one server.
- Compute Provider facade: complete registry-facing interface for doctor,
  catalog, inventory, create, status, power, and delete operations.
- Consumer compute contracts: import discovery owns a read-only `Name`/`List`
  boundary; lifecycle provisioning owns a `Name`/`Create` boundary. Registered
  provider adapters satisfy both without exposing unrelated operations.
- Ingress: optional public exposure layer. Default is `none`.
- Adapter: provider-specific implementation behind a generic facade.
- Supported runtime: macOS 27 arm64 for the controller and Ubuntu 24.04 LTS
  (`noble`) amd64/arm64 for managed hosts. Live create validates the selected
  provider catalog image before provider mutation; remote installers validate
  the actual host before managed mutation.
- Managed host tools: the host toolset serverpro converges on a target host
  (Tailscale, Git/OpenSSH, Docker/Compose, htop, per-user mise, Node/npm,
  Pi and Herdr (vendor installers), uv, Rust, tmux, gh, rg, fd, ast-grep, sem,
  inspect, and optional cloudflared), installed through checksum- or
  repository-verified update paths (Pi and Herdr use their vendor installers
  instead).
  Artifact tools use exact versions or reviewed minimums; directly installed apt
  packages use reviewed floors that accept newer security updates. Rust uses the
  default profile; Herdr includes its target-user Pi lifecycle integration.
- Bootstrap target: named subset of managed host tools (`all`, `git`,
  `docker`, `mise`, `node`, `pi`) selected for a bootstrap run. The `git`
  target includes Git/OpenSSH plus target-user mise and gh because interactive
  full-development setup requires all three before account mutation begins.
- GitHub development profile: the singular account-key model managed for one
  server: one global author identity, one account SSH key, one optional signing
  key, and one stored `gh` token. Fine-grained PATs cover one resource owner;
  serverpro does not route multiple GitHub usernames or PAT owner profiles.

## Component map

- CLI: `internal/cli`
  - Resource-first Cobra commands, prompts, disambiguation, and output.
- Compute facade: `internal/compute`
  - Generic provider interface, registry, catalog, server, typed managed-resource
    references, and in-memory token carrier types.
  - Optional `InstanceMetadataProvider`: an adapter declares the metadata
    user-data path its provider serves. The CLI passes it to doctor, because
    doctor and other generic packages must not name providers.
  - Optional `ImageDefaultUsersProvider`: an adapter declares the login
    accounts its stock image creates next to root (Vultr: `linuxuser`).
    Create removes them, and doctor `--fix` removes only these accounts.
- Import recovery: `internal/importsync`
  - Discover labeled provider inventory and rebuild local config/state/registry.
- Credentials: `internal/credentials`
  - Private server-scoped credential files and validation.
- HTTP JSON helper: `internal/provider/httpjson`
  - Shared API client for auth, JSON, bounded response bodies, and typed status
    and body-limit errors. Status and transport error text masks opaque IDs,
    drops the query, and shortens the response, while the status error's
    fields keep the full path and body for callers that classify a failure.
- Hetzner adapter: `internal/provider/hetzner`
  - Hetzner Cloud API mapping into generic compute operations.
- Vultr adapter: `internal/provider/vultr`
  - Vultr API mapping into generic compute operations.
- DigitalOcean adapter: `internal/provider/digitalocean`
  - DigitalOcean API mapping into generic compute operations.
- Ingress facade: `internal/ingress`
  - Generic route model, adapter interface, and Cloudflare Tunnel route adapter.
- Tunnel installer: `internal/tunnel`
  - Ubuntu 24.04-gated cloudflared apt install script emitted for the Cloudflare
    Tunnel adapter. The downloaded repository key is fingerprint-verified before
    trust, the noble repository is explicit, and the installed package must meet
    the reviewed minimum.
  - Doctor check and repair scripts render from the same shell helpers. The
    check prints one reason on failure: not installed, a non-installed package
    status, the installed version below the floor, a missing or mismatched
    receipt, the systemctl state, pending daemon reload, or missing
    `TUNNEL_POST_QUANTUM=true` in `cloudflared.service`'s loaded systemd
    `Environment` or running process `/proc/<MainPID>/environ`.
    The repair never fetches a key and never writes the token or base unit. It
    requires the provisioned unit and token, re-verifies the installed keyring
    fingerprint and the exact apt source line (migrating only the legacy
    suite-`any` line to the codename suite), upgrades from that repository
    to at least the floor, writes the managed drop-in
    `/etc/systemd/system/cloudflared.service.d/10-post-quantum.conf` atomically,
    runs `systemctl daemon-reload`, enables and restarts the service, and
    verifies strict PQ is active in the restarted process.
  - Read-only drift reads: the connector host state through the shared
    `cloudflared_host_state` helper, which the doctor `cloudflared ingress`
    check uses with ingress `none`, and an exact apt pin check for managed
    ingress. The pin repair writes only the pin.
- State: `internal/state`
  - Provider-neutral registry, per-server JSON state, and context-cancellable
    workflow lock ordering.
- Lifecycle: `internal/lifecycle`
  - Provision flow using generic compute and optional ingress, plus on-demand
    Ubuntu OS upgrades (`upgrade.go`) and gated OS reboots (`reboot.go`) over
    Tailscale SSH.
- Gated reboot: `internal/rebootgate`
  - Embedded `serverpro-reboot` script and the timer, window, and verify
    units, rendered from the `reboot` config section. Provisioning installs
    them through `rebootgate.InstallScript`, and doctor `--fix` runs the same
    script. Doctor runs `rebootgate.PreflightProbe`, the same script body in
    `preflight` mode, so the host gate and the doctor check apply one set of
    rules. The script reads systemd, Docker, `ss`, `/proc/PID/cgroup`, and
    Docker's container scopes, fails closed when it cannot read them, and
    never starts a workload that was not running before the reboot. It
    covers system and user services, Docker containers, and processes with
    a listening socket; Podman containers and tmux, screen, `nohup`, or cron
    processes without a listener are outside its view (USAGE.md, Gated
    reboot). The
    snapshot records the boot ID and write time, so the boot check acts only
    on a snapshot from the boot just before and at most one hour old.
- Host platform baseline: `internal/hostplatform`
  - Single authority for controller support, managed-host support, direct apt
    package floors, architecture sets, and shell manifests shared by cloud-init,
    bootstrap, Tailscale repair, ingress installation, doctor, and CLI choices.
- Cloud-init: `internal/cloudinit`
  - First-boot hardening user data with a defense-in-depth Ubuntu
    24.04/codename/architecture check, pre-install base-package candidate floors,
    post-install verification, an unattended-upgrades drop-in that turns on
    unused-kernel removal and keeps automatic reboots off, and
    architecture-scoped checksum-verified
    Tailscale static binaries. Live provider image validation remains the
    authoritative pre-mutation host gate because cloud-init module failures do
    not globally cancel later modules.
- Tailscale tools: `internal/tailscaletools`
  - Shared Tailscale release manifest, exact client/daemon check, and
    checksum-verified live updater with delayed daemon restart.
- Bootstrap tools: `internal/bootstraptools`
  - Embedded per-target convergence script for the managed host tools. The
    shared host-platform manifest rejects unsupported hosts and renders every
    directly installed apt package with a reviewed minimum; apply preflights signed
    current candidates before package scripts can run, preserves newer packages,
    and verifies floors. The `all` target converges the complete base package set
    as well as the named tools. One
    Go-owned mise-tool specification renders version, backend, profile, and
    release-checksum settings, shell configuration/install rows, and doctor
    checks; readiness and final verification reuse one shell probe builder.
    Node/npm drift forces same-version Node replacement; Pi is not
    affected, because it no longer lives in the Node tree.
    Pi and Herdr install through their vendor installers
    (`internal/bootstraptools/native_agents.go` owns the URLs and probes).
    Bootstrap downloads `https://pi.dev/install.sh` or
    `https://herdr.dev/install.sh` to a private temporary directory, checks
    the `/bin/sh` shebang, and runs it as the target user under `timeout 900`
    with stdin closed. Pi runs through `mise exec --` so the mise Node and
    npm are on `PATH`; Herdr gets `HERDR_INSTALL_DIR=$HOME/.local/bin`. The
    installers create `~/.local/bin/pi` (with Pi's managed marker under
    `~/.pi/agent/install/`) and `~/.local/bin/herdr`. Bootstrap installs
    only a missing or broken copy; later updates belong to `pi update` and
    `herdr update`. A shared probe checks the entrypoint path, the marker,
    and a semver `--version` for bootstrap and doctor. On old hosts, bootstrap
    removes the legacy Pi tree (`<node>/lib/serverpro-pi`, the global
    `@earendil-works/pi-coding-agent` package, and a `<node>/bin/pi` link into
    them), runs `mise reshim`, and retires the mise `herdr` tool and its
    `github:herdrdev/herdr` alias.
    Existing active `sg` config migrates through mise's config-aware removal
    before the canonical `ast-grep` identity is configured. Inspect's bare
    release binary is hashed before execution because upstream
    exposes no version flag. The focused `git` path converges target-user mise
    and gh as account-access prerequisites. Pi and Herdr retain
    purpose-built vendor-installer flows. mise downloads are checksum-verified
    and the Docker repository key is GPG-pinned. Docker package preflight
    remains mandatory.
    Buildx alone can use a Go-pinned official binary when apt cannot meet its
    security floor. Root-owned versioned artifacts and an atomic namespace-bound
    alias prevent operator-plugin replacement. A shared pre-execution probe
    enforces Docker plugin selection, ownership, SHA-256, and loaded version.
    The managed-package check recognizes this source and requests migration
    once a safe apt candidate appears. Fallback apt installation disables
    recommendations so the rejected old plugin cannot return.
- Remote: `internal/remote`
  - Tailscale SSH execution with password-aware sudo. Operation wrappers pass
    context deadlines to every runner; Tailscale adds its fallback only when
    the caller supplied no deadline. Read-only diagnostics use an explicit
    command plan and one framed, ordered batch with independent command status.
    Per-command, decoded-aggregate, and transport-output ceilings prevent remote
    output from growing local memory without bound.
- Doctor: `internal/doctor`
  - Validation and diagnostics; public-network probes are injected at the
    orchestration boundary and default to bounded TCP dialing in production.
    Each run reuses one compute, mesh, and explicit Cloudflare tunnel
    snapshot; a sudo prompt refreshes only remote inventory/checks instead of
    repeating providers.
    Batched diagnostics declare conditional reads before evaluation, replay
    baseline evidence strictly, and delegate only planned fixes and rechecks.
    The ungated `gh token parity` check runs before the managed tool apply
    because github-backed tool installs cannot converge while remote `gh`
    auth is dead. It asks GitHub about the remote token instead of the remote
    toolchain, so a missing or unrepaired tool never reads as a dead
    credential; only a rejected remote token is redeployed under `--fix`, and
    rotation is recommended once the stored PAT is proven stale too.
    Managed-package diagnostics verify package floors and use cached apt
    candidates without mutating; ingress-enabled diagnostics also verify the
    cloudflared floor, its install receipt, and service. With ingress `none`,
    the same `cloudflared` check audits any connector another tool left on the
    host: the read and repair scripts each classify the host as absent,
    active, or dormant themselves, so the repair never acts on a stale read.
    A first, blocking platform check disables every requested fix when the
    actual OS, codename, or architecture is outside support. `--fix`
    refreshes repositories, upgrades the
    general managed package set, repairs exact tool pins, and stages Tailscale
    before restarting its daemon after the SSH update command returns. With
    ingress enabled, `--fix` also runs the cloudflared repair from
    `internal/tunnel` under a longer per-command deadline. With ingress
    `none`, it runs the unmanaged repair under the same deadline: an active
    connector gets the managed repair, and a dormant one is only reinstalled
    from the trusted origin and stays stopped.
    Every sshd hardening check shares one fix. That fix builds the candidate
    main config and serverpro drop-in in a private temp directory, validates
    them with `sshd -t -f` against a copy of the drop-in directory, and only
    then replaces the live files (same-directory temp file and `mv`). It
    writes the drop-in before the main config, so until the main config
    includes the drop-in directory the new drop-in is inert and an
    interrupted repair leaves either the old or the validated config. It
    re-runs `sshd -t` on the live config and restores the previous files if
    that fails, then validates the restored files too. A failed or invalid
    restore exits with a distinct status and names the files to fix. Signal
    traps run the cleanup that dash otherwise skips on a dropped session. The
    drop-in directory counts as included only before the first `Match`
    block, in absolute or `/etc/ssh`-relative form. It writes only when the
    managed config differs. It then reloads `ssh.service` only while it runs,
    with `try-reload-or-restart`, and queues no job for an inactive unit: a
    socket-activated sshd reads the new config when it starts, and the
    masked unit OpenSSH off leaves takes no job but stop. A unit masked while
    its sshd still runs gets SIGHUP through `systemctl kill`, because systemd
    drops a reload job for it and reports success. A running daemon is also
    reloaded when nothing changed, in case an earlier reload failed. Last, it
    confirms every managed value through
    `sshd -T` and fails, naming the values, when a lower-numbered drop-in or
    a `Match`-scoped `Include` hides them. Checks the repair can change (the
    later sshd settings, `sshd units`, and `listening ports`) declare it in
    `refreshAfterLive`: once it ran in a doctor run they skip their batch
    baseline and read the host live, so a unit the repair broke is not hidden
    by a stale baseline. No repair script runs twice in one doctor run: a
    check that still fails after its shared repair already ran fails and
    points at the first failure, whose output explains why. Remote checks
    already run in a root shell and never call sudo again.
    A separate `sshd units` check fails while `ssh.socket` or `ssh.service`
    is failed, or enabled but not running; its fix resets them and starts
    the enabled unit unless it already runs.
    Package/tool and generic fixable-check failures (including cloudflared)
    retain the check's own captured output without duplicating output already
    present in SSH errors. The batch error itself still carries only the
    command index and exit status, so scripts and credentials stay out of it.
    The CLI redacts complete failure evidence
    before report serialization bounds it to 4 KiB with a head/tail excerpt.
    Server doctor and create share an output boundary that saves this complete
    report in a private temporary directory. Default JSON output contains
    non-pass results, counts, status, and the report path; `--full` retains
    the complete stdout report without disabling persistence. Retention keeps
    the newest 5 reports per server when cleanup succeeds. Storage failure
    falls back to the complete stdout report and a stderr warning.
    Drift checks compare the live host with what config and provisioning
    promised: restricted egress, OpenSSH off, pending reboot, reboot
    survivability, unattended-upgrades
    options, privileged accounts, metadata user-data password hash, Tailscale
    operator, Serve and Funnel,
    runtime sysctl, and a live cloudflared connector while ingress is `none`.
    Each probe prints `fail:` or `warn:` lines and exits 0 when it could read
    the host, so a probe that never ran (non-zero exit) fails instead of
    passing. The privileged accounts probe is the one graded in Go: the host
    prints sudo's own parse of the rules (`lifecycle.SudoersPolicyCommand`),
    a path-walk verdict for each listed command and for each path a
    `Defaults` path option names, and the account findings, among them each
    `sudo.conf` or `nsswitch.conf` setting that lets sudo read rules the
    parse does not hold or load a swapped helper as root
    (`lifecycle.SudoersSourceGapsFunction`), and
    `gradePrivilegedAccounts` grades the rules and every `Defaults` option
    against its allowlist (`sudoersSafeDefaults`, `sudoersKeptEnvNames`)
    into the same fail and warn lines. Output it cannot read is a probe
    failure, so it can never pass and it blocks the repair.
    Five have a repair: restricted egress re-runs the provisioning lockdown,
    OpenSSH off re-runs the create step (`lifecycle.OpenSSHDisableScript`,
    safety checks included, and a repair's warnings stay in the result)
    after the same remote ingress read (`lifecycle.CheckTunnelSSHIngress`,
    run as a guard right before the repair with the live Cloudflare client),
    reboot survivability re-runs `rebootgate.InstallScript` for `install:`
    findings only, the unattended-upgrades drop-in is rewritten from the
    function that
    renders it for cloud-init, and privileged accounts removes the accounts
    the compute adapter declares as image accounts. Every other finding needs
    an operator decision; a pending reboot names the gated reboot window or
    the operator's commands, a workload that a reboot would drop names the
    operator's command, and doctor never reboots. The
    provider `tailnet policy` check reads the policy file through the mesh
    snapshot and warns on allow-all packet rules. The provider
    `tailnet ssh policy` check compares the live SSH rules with config and
    the state record of the automation source. It scans every rule that
    reaches the server through any device tag, but counts as its own only
    the rules for `ssh_tags` (default: all tags), so a rule of another
    server that reaches it through the shared namespace tag shows up.
    `--fix` rewrites only the serverpro rules, and the CLI stores the
    change in state.
- Polling: `internal/poll`
  - Shared context-aware wait policy used by provider and lifecycle polling.
- Mesh facade: `internal/mesh`
  - Provider-neutral device/auth-key/policy types, canonical identity matching,
    and the shared fail-closed device selector used by create, doctor, and import.
  - `PacketPolicy` models the tailnet `acls` and `grants` sections as
    pointers, because an absent section (default allow-all) differs from an
    empty one (deny all). It does not model the `ipsets` section: allow-all
    detection counts an IP set reference as every address, so an unread set
    fails closed.
- Tailscale adapter: `internal/provider/tailscale`
  - Mesh API operations and explicit tailnet-global policy reconciliation.
- Provider utilities: `internal/provider/providerutil`
  - Shared mutation-provider validation and secret-safe diagnostic construction.
- Hermetic composition: `cmd/serverpro-e2e`, `internal/e2e`
  - Build-tagged CLI wiring injects only loopback provider and low-level
    mesh/remote/probe clients. Production doctor and cleanup orchestration
    remain intact while deterministic time/checkpoint fakes and a fake
    Tailscale executable keep concurrent provider journeys hermetic. Production
    builds exclude this composition root.

## Dependency rules

- `cmd/serverpro` depends only on `internal/cli`.
- Generic packages must not import compute, Tailscale, or Cloudflare adapters.
  Only `internal/cli/provider_registry.go`, build-tagged
  `internal/cli/e2e_provider_registry.go`, and `internal/cli/services.go` may
  import them as explicit composition roots.
- Provider adapters may import generic facades, shared HTTP helpers, and their
  own API types.
- CLI wires provider and ingress registries.
- Lifecycle accepts its consumer-owned `ComputeCreator` contract, not a full
  provider facade or provider-specific client. Import recovery similarly owns
  its read-only discovery contract.
- Ingress adapters are independent from compute providers.

## Runtime support contract

`internal/hostplatform` owns the runtime matrix, package floors, and apt lock
wait policy used by code.
Documentation mirrors that source; it does not independently define executable
values. The controller support target is macOS 27 arm64. Managed-host support is
Ubuntu 24.04 LTS (`noble`) on amd64 or arm64. Provider image IDs remain explicit
operator input because catalogs use incompatible identifiers. Live create
refetches the selected location's catalog and rejects a missing or unsupported
image before any provider mutation; explicit input does not widen support.

Artifact releases are exact except mise, which is a minimum compatible release.
Direct apt packages are minimums rather than exact locks: installs use the
current signed candidate, reject candidates below the reviewed floor, retain
newer installed versions, and permit future security upgrades. Doctor reports
both below-floor state and cached newer candidates. Tailscale remains an exact
client/daemon release; cloudflared is a minimum ingress package and is diagnosed
and repaired separately from generic bootstrap repair. Provisioning runs it with
`--no-autoupdate`, and stock unattended upgrades skip `pkg.cloudflare.com`, so a
raised floor reaches existing hosts only through `doctor --fix`. Both the
install and the repair write `/etc/apt/preferences.d/serverpro-cloudflared`,
which pins the `cloudflared` package to origin `pkg.cloudflare.com` at
priority 990, then install the newest version that only
`https://pkg.cloudflare.com/cloudflared` offers. That repository's index lists
only the latest release, so after each install they record the version and
binary SHA-256 in `/var/lib/serverpro/cloudflared.receipt`. The doctor check
compares the installed connector with that receipt, and the repair reinstalls
the Cloudflare build when they differ, even over a newer foreign build.

Every managed-host apt call shares one lock wait budget,
`hostplatform.APTLockTimeoutSeconds` (300 seconds), so a concurrent
apt-daily, unattended-upgrades, or operator apt run delays provisioning and
repair instead of failing them. apt guards two different locks.
`DPkg::Lock::Timeout` waits only for the dpkg frontend and admin locks, which
install, upgrade, and remove take. `apt-get update` takes only the package
lists lock (`/var/lib/apt/lists/lock`), which apt-daily holds while it
refreshes indexes and which apt never waits for. Cloud-init, the cloudflared
install and repair, the bootstrap script, the managed-package refresh, and the
Tailscale updater therefore refresh lists through an `apt_update` helper. The
helper runs `apt-get update` under `LC_ALL=C`, retries only on apt's
"Could not get lock /var/lib/apt/lists/lock" error every
`hostplatform.APTListsLockRetrySeconds` (5 seconds) within the same budget,
and returns apt's status and error output at once for any other failure.
Go-rendered POSIX scripts embed `hostplatform.APTUpdateShellFunction`; the
standalone bash bootstrap and Tailscale scripts carry an equivalent bash
helper fed by manifest values. Their install, upgrade, and remove calls pass
`-o DPkg::Lock::Timeout` with the same budget. Provisioning's cloudflared
install and the doctor cloudflared repair share one SSH deadline
(`tunnel.ScriptTimeout`) instead of the 2-minute transport default. It covers
one full wait on each lock plus the script's own apt transfer time, because
first-boot apt-daily runs often hold both locks.

## Runtime flow

```mermaid
flowchart LR
  user[Operator] --> cli[CLI]
  cli --> credentials[server credentials]
  cli --> state[provider-neutral state]
  cli --> lifecycle[lifecycle]
  lifecycle --> compute[consumer-owned compute contract]
  compute --> hetzner[Hetzner adapter]
  compute --> vultr[Vultr adapter]
  compute --> digitalocean[DigitalOcean adapter]
  lifecycle --> tailscale[Tailscale]
  cli --> ingress[ingress adapter]
  ingress --> cloudflare[Cloudflare Tunnel]
```

### Create

1. Resolve namespace, server, and provider.
2. Require explicit provider catalog choices: location, size, and image.
3. Prompt for ingress; default `none`.
4. Validate the compute provider token, refetch the selected location's catalog,
   reject a missing or unsupported image before provider mutation, and validate
   Tailscale access. Long create stages emit fixed-vocabulary phase,
   elapsed-time, and attempt events
   to stderr while stdout remains the final JSON report.
5. Ensure the shared Tailscale policy and checkpoint its tracked changes.
6. Before creating a Cloudflare tunnel, adopt the one exact account-wide name
   match; reject duplicate-name ambiguity. Checkpoint tunnel identity with
   `created` or `adopted` provenance, and compensate only a fresh tunnel when
   publication fails.
7. Create and checkpoint the one-off Tailscale auth key, then render cloud-init
   with the shared pinned, checksum-verified Tailscale-first bootstrap. User
   data carries no admin password or password hash, because the provider
   metadata service exposes it to the host. Cloud-init creates the admin
   account locked, in the `sudo` group, with a first-boot grant in
   `/etc/sudoers.d/90-serverpro-bootstrap` (`NOPASSWD:ALL` plus
   `verifypw=any`) so the password-aware SSH path can reach root once.
8. Create compute through the lifecycle-owned `ComputeCreator.Create` boundary,
   then wait for and checkpoint its Tailscale device. The first bind accepts
   only one device that matches the name and tags and enrolled at or after the
   auth key's control-plane creation time (or the local clock minus a 5-minute
   skew margin when that time is absent); reruns re-check the recorded device
   ID and never search by name again. More than one candidate, or a missing or
   changed recorded device, fails before any remote step. Doctor builds its
   query with the same rule (`mesh.ManagedDeviceQuery`): the recorded device,
   or the open enrolment window of a create that has not bound yet. It skips
   every remote command when the check fails. Every mutation failure
   returns a typed lifecycle phase plus non-secret resource IDs, including IDs
   whose checkpoint failed.
9. Wait for Tailscale SSH, then set the admin password before any other remote
   step (`remote_admin_password` phase). `lifecycle.AdminPasswordScript` reads
   the password from protected stdin, pipes it to plain `chpasswd` so the host
   hashes it with its PAM default (yescrypt on Ubuntu 24.04), removes the
   first-boot grant and any cloud-init `NOPASSWD:ALL` rule, and validates
   password sudo, restoring the sudoers files on failure. `doctor --fix` runs
   the same script. Then remove the compute provider's image accounts
   (`remote_image_users` phase), because the admin user now works through
   sudo: `lifecycle.ImageUsersRemovalScript` first stops with nothing changed
   when `sudo.conf` or `nsswitch.conf` lets sudo read rules from outside the
   sudoers files or load a swapped helper as root
   (`lifecycle.SudoersSourceGapsFunction`, shared with doctor), when a
   file sudo reads that is not directly in sudoers.d (the list
   `visudo -c` prints) names the account, or a rule names its uid, then
   locks each account, archives its
   home, crontab, and single-account sudoers.d files under
   `/root/serverpro-removed-accounts`, removes only that account's rules from
   a shared sudoers.d file (archiving the original), checks `visudo -c`, and
   then runs `userdel -r`. It stops on running processes after the lock,
   before userdel when a shared file still names the account outside its own
   rules, and before userdel when sudo's own parser
   (`lifecycle.SudoersPolicyCommand`, `cvtsudoers` JSON) still finds the
   name or uid in any rule or Defaults entry, or prints an account key the
   check cannot read whole (it requires the `"User_Specs": [` line and
   reads every `username` and `userid` value), and it never touches root, the
   admin user, or uid 0. Then converge the managed host tools through the
   embedded bootstrap script and apply the egress lockdown. With
   `reboot.enabled: true`, install the gated reboot (`remote_reboot_gate`
   phase); a create with no reachable host fails rather than skip it. Last, unless
   `access.openssh: enabled`, turn OpenSSH off (`remote_openssh` phase):
   `lifecycle.CheckTunnelSSHIngress` first reads the tunnel's remote
   ingress and its private network and hostname routes through the
   Cloudflare client, and stops on a route to SSH, any private route, or a
   failed read, because a remotely managed tunnel's routes never reach the
   host. Then `lifecycle.OpenSSHDisableScript` stops before any change when
   Tailscale SSH is not proven, OpenSSH is in use, or a cloudflared file or
   unit on the host may reach SSH under the same allowlist as the remote
   ingress (an awk program on the host, backed by a grep for `ssh://` and
   port 22), records the original unit states
   in `/var/lib/serverpro/openssh-disabled.state`, masks `ssh.socket` and
   `ssh.service`, and creates `/etc/ssh/sshd_not_to_be_run`. The compute
   adapter can declare an sshd console agent (`compute.SSHConsoleAgents`)
   that the step warns about. A create with no reachable host fails rather
   than skip it.
10. During interactive GitHub setup, persist the selected non-secret access
    intent before remote mutation. Full development requires a PAT; deploy-key
    intent includes its normalized repository scope. Switching from deploy-key
    to account-key removes the managed repository rewrite and SSH block before
    clearing that transitional scope.
11. Run doctor with the reloaded intent, including exact configured Git identity
    and signing checks for account-key access. Provisioning and doctor use
    independent bounded contexts. Interactive GitHub prompts do not consume the
    doctor timeout.

### Delete and tailnet policy

After approval and locked authority revalidation, server deletion reads and
checks each tracked external resource before compute mutation. An API or
ownership error stops before compute deletion. External cleanup repeats the
same ownership checks immediately before each DELETE.

Independent providers do not supply one atomic transaction. If the compute
provider reports successful deletion but external cleanup fails, the CLI returns
a typed partial failure. It writes structured recovery evidence and exits
nonzero. It retains local state and registry authority. A retry rechecks current
resources and treats absent compute
resources as completed cleanup.

Server deletion owns only server-scoped compute, Tailscale device/auth-key, and
Cloudflare tunnels proven `created` by serverpro. After remote cleanup, it
removes canonical config, credentials, state, import marker, adjacent server
locks, and the empty credential directory, then removes registry authority last.
Custom config and state paths remain operator-owned and are preserved. Adopted,
imported, and legacy
unknown-provenance tunnels remain external. DigitalOcean validates the tracked
Droplet and firewall before its first provider mutation. Historical firewalls
using broad ownership-tag selectors are deletion-compatible only when their
name and complete selector set match state, they have no direct attachments,
and live inventory proves no unrelated Droplet matches any selector. It never
edits tailnet-global ACL policy. The explicit `tailnet reconcile` operation
requires a stable tailnet identity, serializes with create/import for that
tailnet, and combines matching
readable registered state with live device tags. Token-relative (`-`) or missing
state identity fails closed when policy evidence exists. Reconciliation removes
only exact serverpro tag-owner shapes and stale destinations from recognized SSH
rules. Tags referenced as owners by retained definitions remain policy
dependencies and cannot be removed. Destination rewrites preserve unmodeled
SSH-rule fields so future API fields survive reconciliation. Apply refetches
policy and devices, aborts unless
the removal plan still exactly matches the approved preview, validates the
edited document, and posts with its ETag. A missing ETag aborts every policy
mutation before publication. Validation passes only on an empty `{}` body,
because the validate endpoint returns HTTP 200 for failed tests too.

Every policy write reads the file as HuJSON (`Accept: application/hujson`).
The tag-owner and SSH-rule helpers edit its standard JSON view. The writer
then computes an RFC 6902 patch from the old view to the new view and applies
it to the HuJSON source with `hujson.Patch`, so comments and key order outside
the changed entries stay. The patched file is formatted like the admin
console formats it. The writer decodes the result again and aborts unless it
equals the computed document. Validation and the conditional post send the
same HuJSON bytes (`Content-Type: application/hujson`); the validation answer
is read as JSON. A live tailnet write on 2026-11-04 confirmed that both
endpoints accept that media type.
Interactive previews go to stderr so stdout contains one final JSON document.

### Ingress

Ingress is optional and separate from compute. `internal/ingress` defines the
route model and adapter interface; the `internal/cli` composition root owns the
adapter registry. Cloudflare Tunnel routes do not require opening inbound
compute firewall ports.

## State architecture

Server state is local JSON under:

```text
~/.local/state/serverpro/namespaces/<namespace>/servers/<server>.json
```

Important fields:

- `compute`: provider, namespace, server, provider ID, location, size,
  image, public IP, and adapter state.
- `tailscale`: stable tailnet identity, Tailscale node identity, and policy markers.
- `ingress`: generic ingress routes.
- `cloudflare`: Cloudflare tunnel metadata plus `created`, `adopted`, or
  `imported` provenance when present. Missing legacy provenance fails closed
  for deletion.

Registry internals group entries by `namespaces`; legacy registry `projects`
objects are decoded only at the file boundary and normalized from their outer
namespace key. Mixed canonical and legacy registries union distinct servers but
fail closed when both schemas claim the same server with different authority.
Managed access policies have one typed provider-neutral authority. Legacy
adapter-map keys migrate only at read boundaries, matching typed/legacy values
coalesce, conflicts fail closed, and canonical writes remove every legacy key.
Unrelated provider-specific data stays inside opaque provider state fields.
Per-server state mutations use adjacent advisory locks
and read-modify-write updates so concurrent status, ingress, and cleanup
checkpoints preserve one another. Config, credential, state, and
server-operation writers hold a shared
local-artifact guard. Existing-server workflows that can publish those artifacts
also hold the namespace lock shared. Successful delete holds that namespace lock
exclusively, releases its server-operation lock, acquires the artifact guard
exclusively, and removes canonical artifacts without a stale managed writer
recreating them. Longer operations use
context-cancellable, nonblocking advisory-lock retries.
`internal/state.LockServerWorkflow` owns the canonical shared-namespace then
exclusive-server acquisition order and reverse release for create and import.
Single-server delete holds the namespace lock exclusively across remote and local
cleanup. Namespace create/delete
acquire the namespace lock exclusively; recursive delete then acquires only
server locks because it already owns the namespace. Namespace delete inventories
canonical config, credentials, state,
and import-marker paths before approval, rejects any unregistered local authority,
then reloads registry plus parsed state or missing-state status under the
exclusive lock before provider or local cleanup.
Create parses the exact snapshotted source bytes, then conditionally publishes
under a config-file lock so managed-target normalization and competing managed
writers cannot replace approved input. Other config read-modify-write operations
read and publish under that same lock. Delete requires the current registry entry
to route the supplied state path before locking, then revalidates locked state,
registry routing, cleanup configuration, and credential authority before
provider mutation; cleanup keeps the validated state path instead of
re-resolving it. Create and import additionally coordinate registry publication
with tailnet reconciliation through a per-tailnet advisory lock. Stable identities
share a global read guard plus their own lock; token-relative identity takes the
global guard exclusively because it may resolve to any tailnet.
Config, state, registry, and credential publication
syncs file contents and the parent directory
before reporting success. Provision failures preserve their original wrapped
cause and snapshot known Cloudflare, Tailscale, compute, and provider access-policy
IDs so retries and deletion can reconcile partial creates. Before resumed compute
creation, every adapter refetches checkpointed access policy and validates provider
identity, ownership, effective rules or selectors, and attachment scope. Vultr may
add missing required rules, but foreign or broadened rules and attachments fail
closed; Hetzner and DigitalOcean require their exact approved policy shape.

When local trees are missing, `server discover` / `server import` rebuild state
from live compute ownership labels (`managed-by`, `serverpro-namespace`,
`serverpro-server`) after the operator supplies API tokens. Provider inventory
also recovers the typed managed access-policy identity: Vultr uses the attached
firewall-group ID, while Hetzner requires one exact owned
`<server-name>-deny-public` firewall match. DigitalOcean requires that exact name,
one namespace/server-derived target tag, and no direct droplet-ID attachments.
Historical firewalls using the complete legacy ownership-tag selector set are
recoverable only when full live Droplet inventory proves no unrelated match.
Missing, ambiguous, or otherwise broadened policy matches fail closed rather
than publishing deletion-incomplete state. Import writes a
non-secret transaction marker before config, credentials, state, and registry;
it removes the marker only after registry publication. A matching retry resumes
without `--force`, and discovery reports state without registry as `partial`.
Optional enrichers reattach Tailscale devices and Cloudflare tunnels by resource
name. Provider-only recovery retains mandatory mesh intent and may publish a
private incomplete credential set for later interactive completion. Forced
import repairs the disabled-Tailscale config emitted by earlier releases and
merges omitted service tokens from existing credentials instead of erasing
them. Forced import of an existing entry uses valid local config/state as its
baseline: live compute and explicit enrichment fields replace recoverable
identity, while operator config, Tailscale policy evidence, ingress checkpoints,
and creation time survive. Same-tunnel stronger Cloudflare provenance survives;
provenance never transfers to a different tunnel. Config publication compares
the exact loaded source and rejects concurrent appearance or edits. Matching
transaction retries reload that preserved baseline instead of rebuilding
defaults. Only an explicit not-found result counts as missing state; permission,
invalid-path, malformed, and other
filesystem errors abort provision/import instead of bypassing or replacing
existing authority. SSH admin-user recovery likewise creates a minimal config
only when the config file is absent; malformed or unreadable operator config is
never replaced.

## Security invariants

- Tailscale SSH is mandatory.
- Public SSH is disabled.
- OpenSSH is off by default (`access.openssh: disabled`); `enabled` is the
  explicit opt-back-in, and a config without the key gets the default.
- Public app ingress defaults to `none`.
- Omitted post-bootstrap egress-lockdown configuration defaults to enabled;
  disabling it requires an explicit `false`. Restricted egress permits
  outbound SSH (22/tcp) so git-over-SSH keeps working. Create runs the
  lockdown after the tools (only the OpenSSH-off step follows), `server
  bootstrap` runs it again after the tools, and doctor
  `--fix` runs the same script for `egress restricted` and `ufw ssh egress`.
  The script verifies the UFW default, a blocked connect, and an allowed
  connect, and fails closed; a create with no reachable host fails rather than
  skip it.
- GitHub access levels are explicit operator choices: `none`, read-only
  `deploy-key`, or full-development `account-key`. Full development requires a
  PAT. Secrets (PAT, private keys) never persist in config or state, though the
  PAT does persist as stored operator auth in the server-scoped credential file;
  the
  non-secret `git` section records exact identity, signing, access, and deploy
  repository scope needed for diagnosis and safe access-mode reconciliation.
- Compute provider, location, size, and image are explicit operator choices.
- Provider ownership metadata uses `managed-by`, `serverpro-namespace`, and
  `serverpro-server` across Hetzner, Vultr, and DigitalOcean; flat tag values
  are reversibly encoded when provider character rules require it. A
  DigitalOcean firewall targets only its droplet through one derived
  namespace/server tag and rejects direct droplet-ID attachments. Deletion
  preflights the complete tracked provider graph; exact historical broad
  selectors require a zero-unrelated-match live inventory before cleanup.
- Provider firewalls restrict inbound access; public SSH remains closed.
- Remote root actions require the admin sudo password.
- Provider and service tokens are stored in private server-scoped credential
  files, age-encrypted with one per-install data key. `internal/credentials` is
  the only seam: `loadJSON` decrypts (or reads legacy plaintext) and
  `writeCredentialSet` encrypts before the atomic write. The key comes from a
  `KeyStore` picked per process (`keystore_select.go`): an injected
  environment key, a key command, a pinned backend, or automatic selection
  between the OS keyring (`github.com/zalando/go-keyring`: macOS Keychain via
  `/usr/bin/security`, Linux Secret Service over D-Bus) and a `0600` key file
  under `~/.local/share/serverpro`, outside the config tree. A HOME under the
  temp directory always uses the key file, so tests never touch the login
  keyring. Readers never create a key; writers create it on first use unless
  sealed files already exist. `lifecycle.go` owns init, restore, and
  crash-resumable rotation through a pending key; `inventory.go` owns
  migration and the name-only file reports behind `serverpro auth` and the
  doctor `credential storage` check.
- Provider authentication tokens are excluded from JSON serialization even
  when request DTOs are marshaled; account names/scopes remain serializable.
- Redacted error messages preserve their wrapped cause so cancellation,
  sentinel, and typed error handling remain reliable without exposing secrets.
- Sudo passwords and bootstrap data are secrets: bootstrap data is never
  persisted, and the admin sudo password reaches disk only while
  `admin.store_console_password` is enabled (default on).
- Lifecycle progress uses fixed phase names only; tokens, passwords, hashes,
  bootstrap data, and target identifiers never enter progress events.
- Delete and power operations use state-known IDs and identity checks.
- Per-server delete never mutates tailnet-global ACL policy; explicit
  reconciliation requires stable matching-tailnet state, live-device absence,
  and an unchanged approved removal plan.

## Extension points

### Add a compute provider

1. Create `internal/provider/<name>`.
2. Implement `compute.Provider`.
3. Use `internal/provider/httpjson` for HTTP concerns.
4. Register the provider in CLI wiring.
5. Add adapter tests for catalog, create, status, power, delete, diagnostics,
   and redaction.

### Add ingress

1. Implement `ingress.Adapter`.
2. Register the adapter in CLI and lifecycle wiring.
3. Store generic `state.IngressState` entries.
4. Keep compute-provider firewall behavior separate.

## Architectural decisions

- Resource-first CLI with namespace root
  - Makes automation explicit while keeping a clear top-level grouping separate
    from provider resources and credentials.
- Server-scoped credentials
  - Avoids global secrets and ties every token file to the granular managed resource.
- Generic compute facade
  - Keeps CLI and lifecycle provider-agnostic and makes new providers small.
- Shared HTTP abstraction
  - Centralizes auth, JSON encode/decode, bounded response bodies, request
    deadlines, and typed status/body-limit errors. Retries, pagination, and
    redaction are adapter-owned until shared support is implemented.
- Tailscale-first access
  - Avoids public SSH and gives a private admin path.
- Optional ingress
  - Public app exposure is explicit, auditable, and adapter-owned.
- Provider-neutral state
  - Enables future providers without leaking provider terms into core state.

## Quality requirements

- Unit tests use fake providers and adapters, not live APIs.
- Polling tests inject wait policies instead of sleeping or mutating package
  timeouts; HTTP fixture handlers record failures for assertion by the owning
  test goroutine.
- Every new provider operation must include diagnostics and redaction tests.
- CLI stdout remains deterministic and JSON-stable; create/bootstrap progress
  is fixed-vocabulary, secret-safe, and stderr-only.
- Concurrent full-chain provider journeys run production doctor and cleanup
  orchestration in a distinct non-live release-workflow job; failure artifacts
  redact test credentials and contain no provider secrets.
- `TESTING.md` must list command, package, use-case, and dogfood coverage for
  each new or changed capability.
- Docs and `WEB_SOURCES.md` must be updated when provider, ingress, or
  bootstrap tool behavior or versions change.
