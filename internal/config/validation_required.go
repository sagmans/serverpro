package config

import (
	"fmt"
	"strings"
)

func (c Config) validateRequired() error {
	fields := []struct {
		missing bool
		name    string
	}{
		{c.Namespace == "", "namespace"},
		{c.Server == "", "server"},
		{c.Credentials.JSONPath == "", "credentials.json_path"},
		{c.Compute.Name == "", "compute.name"},
		{c.Compute.Location == "", "compute.location"},
		{c.Compute.Size == "", "compute.size"},
		{c.Compute.Image == "", "compute.image"},
		{c.Admin.Username == "", "admin.username"},
		{c.Access.Tailscale.Enabled && c.Access.Tailscale.Tailnet == "", "access.tailscale.tailnet"},
		{c.Access.Tailscale.Enabled && len(c.Access.Tailscale.Tags) == 0, "access.tailscale.tags"},
		{c.Cloudflare.Tunnel.Enabled && c.Cloudflare.AccountID == "", "cloudflare.account_id"},
		{c.Cloudflare.Tunnel.Enabled && c.Cloudflare.Tunnel.Name == "", "cloudflare.tunnel.name"},
	}
	var missing []string
	for _, field := range fields {
		if field.missing {
			missing = append(missing, field.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required config: %s", strings.Join(missing, ", "))
	}
	return nil
}
