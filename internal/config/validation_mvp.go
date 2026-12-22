package config

import "errors"

func (c Config) validateMVPConstraints() error {
	rules := []struct {
		invalid bool
		msg     string
	}{
		{!c.Access.Tailscale.Enabled || !c.Access.Tailscale.SSH, "access.tailscale.enabled and ssh must stay true for MVP"},
		{c.Cloudflare.Tunnel.Enabled && !c.Cloudflare.Tunnel.CreateConnectorOnly, "cloudflare.tunnel must be connector-only when enabled"},
		{c.Access.PublicSSH, "access.public_ssh must stay false for MVP"},
		{c.Access.OpenSSH != OpenSSHDisabled && c.Access.OpenSSH != OpenSSHEnabled, "access.openssh must be disabled or enabled"},
		{c.Network.Ingress != "none" && c.Network.Ingress != "cloudflare-tunnel", "network.ingress must be none or cloudflare-tunnel"},
		{c.Network.Egress.Mode != EgressModeRestricted && c.Network.Egress.Mode != EgressModeOpen, "network.egress.mode must be restricted or open"},
		{c.Hardening.Profile != "strict" || !c.Hardening.UnattendedUpgrades || !c.Hardening.AppArmor || !c.Hardening.UFW || !c.Hardening.JournaldPersistent, "hardening strict profile controls must stay enabled for MVP"},
		{c.Access.Tailscale.RootPolicy != "check-or-disabled", "access.tailscale.root_policy must be check-or-disabled"},
	}
	for _, rule := range rules {
		if rule.invalid {
			return errors.New(rule.msg)
		}
	}
	return nil
}
