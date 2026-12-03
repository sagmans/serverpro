package tailscaletools

import (
	_ "embed"
	"strconv"
	"strings"
	"time"

	"github.com/sagmans/serverpro/internal/hostplatform"
	"github.com/sagmans/serverpro/internal/shell"
)

const (
	// Tailscale 1.106.3 adds post-quantum hybrid WireGuard handshakes
	// (ML-KEM-768 via Noise IKhfs, owner-approved security exception to the
	// seven-day release age gate on 2026-12-03) while retaining all earlier
	// fixes: root-only unix socket forwarding (TS-2026-014), SSH memory DoS
	// (TS-2026-015), Serve flaws (TS-2026-016/017), k8s-proxy header
	// impersonation (TS-2026-018), eMudhra distrust (TS-2026-013), and Go
	// 1.27.4+ (GO-2026-6859). Hosts already on 1.106.x must never be pinned
	// backward.
	Version      = "1.106.3"
	AMD64SHA256  = "ac5448a454988d2463aca4676ba90a930d4c810169c1fd691c20c046692435e2"
	ARM64SHA256  = "d02e91069fcb8cb6031cfc00d406db240905adc2f89d5937bd6a5d402ef4f2cb"
	CheckName    = "tailscale " + Version
	RestartGrace = 5 * time.Second
	restartDelay = "2s"
)

//go:embed update.sh
var updateScript string

func CheckCommand() string {
	return `client=$(tailscale version --json | jq -r '.short // empty'); daemon=$(tailscale status --json | jq -r '.Version // empty'); test "$client" = "` + Version + `" || { printf 'expected Tailscale client ` + Version + `, got %s\n' "$client" >&2; exit 1; }; case "$daemon" in "` + Version + `"|"` + Version + `"-*) ;; *) printf 'expected Tailscale daemon ` + Version + `, got %s\n' "$daemon" >&2; exit 1 ;; esac; systemctl is-active tailscaled; printf 'client=%s daemon=%s\n' "$client" "$daemon"`
}

func UpdateScript() string {
	values := [][2]string{
		{"SERVERPRO_TAILSCALE_HOST_OS", hostplatform.ManagedHostOS},
		{"SERVERPRO_TAILSCALE_HOST_VERSION", hostplatform.ManagedHostVersion},
		{"SERVERPRO_TAILSCALE_HOST_CODENAME", hostplatform.ManagedHostCodename},
		{"SERVERPRO_TAILSCALE_HOST_ARCHITECTURES", strings.Join(hostplatform.ManagedHostKernelArchitectures(), " ")},
		{"SERVERPRO_TAILSCALE_PACKAGE_BASELINES", hostplatform.PackageBaselineManifest(hostplatform.TailscalePrerequisitePackageBaselines())},
		{"SERVERPRO_TAILSCALE_PACKAGES", strings.Join(hostplatform.PackageNames(hostplatform.TailscalePrerequisitePackageBaselines()), " ")},
		{"SERVERPRO_TAILSCALE_APT_LOCK_TIMEOUT", strconv.Itoa(hostplatform.APTLockTimeoutSeconds)},
		{"SERVERPRO_TAILSCALE_APT_LISTS_LOCK_RETRY_SECONDS", strconv.Itoa(hostplatform.APTListsLockRetrySeconds)},
		{"SERVERPRO_TAILSCALE_APT_LISTS_LOCK_ERROR", hostplatform.APTListsLockError},
		{"SERVERPRO_TAILSCALE_VERSION", Version},
		{"SERVERPRO_TAILSCALE_SHA256_AMD64", AMD64SHA256},
		{"SERVERPRO_TAILSCALE_SHA256_ARM64", ARM64SHA256},
		{"SERVERPRO_TAILSCALE_RESTART_DELAY", restartDelay},
	}
	var b strings.Builder
	for _, value := range values {
		b.WriteString(value[0])
		b.WriteByte('=')
		b.WriteString(shell.Quote(value[1]))
		b.WriteByte('\n')
	}
	exports := make([]string, len(values))
	for i, value := range values {
		exports[i] = value[0]
	}
	b.WriteString("export ")
	b.WriteString(strings.Join(exports, " "))
	b.WriteByte('\n')
	b.WriteString(updateScript)
	return b.String()
}
