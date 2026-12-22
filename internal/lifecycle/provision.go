package lifecycle

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/provider/httpjson"
	"github.com/sagmans/serverpro/internal/state"
)

// authKeyCleanupTimeout bounds best-effort deletion of the one-off bootstrap
// auth key so cleanup cannot hang the caller.
const authKeyCleanupTimeout = 10 * time.Second

// defaultComputeAccountName labels a compute account the caller left unnamed,
// matching the single-account layout older state files assume.
const defaultComputeAccountName = "default"

// cleanupProvisionAuthKey deletes the one-off bootstrap auth key on a fresh,
// bounded context so it still runs when the provisioning context is already at
// or past its deadline (the key is created with a 30m expiry that can elapse
// during a slow bootstrap). A not-found result is treated as success because the
// one-off key may have expired or been garbage-collected; failing on it would
// wrongly report a completed provision as failed.
func cleanupProvisionAuthKey(st *state.State, stPath string, c TailscaleClient, keyID string, save provisionStateSaver) error {
	if keyID == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), authKeyCleanupTimeout)
	defer cancel()
	if err := c.DeleteAuthKey(ctx, keyID); err != nil && !httpjson.IsStatus(err, http.StatusNotFound) {
		return err
	}
	st.Tailscale.AuthKeyID = ""
	return save(stPath, *st)
}

func mintProvisionTailscaleKey(ctx context.Context, st *state.State, opt Options, save func(string, state.State) error) (string, string, error) {
	if err := cleanupProvisionAuthKey(st, opt.StatePath, opt.Clients.Tailscale, st.Tailscale.AuthKeyID, save); err != nil {
		return "", "", newProvisionError(ProvisionPhaseTailscaleAuthKey, *st, err)
	}
	minted, err := tailscaleAuthKey(ctx, opt.Clients.Tailscale, opt.Creds, opt.Config)
	if err != nil {
		return "", "", newProvisionError(ProvisionPhaseTailscaleAuthKey, *st, err)
	}
	// Recorded before the key ID checkpoint so the enrolment window is open
	// even if the control plane returned no key ID.
	st.Tailscale.AuthKeyCreatedAt = authKeyCreatedAt(minted, opt.now())
	if minted.ID != "" {
		st.Tailscale.AuthKeyID = minted.ID
		if err := save(opt.StatePath, *st); err != nil {
			return "", minted.ID, newProvisionError(ProvisionPhaseTailscaleAuthKey, *st, err)
		}
	}
	return minted.Key, minted.ID, nil
}

func runProvisionRemoteLifecycle(ctx context.Context, st *state.State, opt Options, account compute.Account, userData string, save func(string, state.State) error) error {
	steps := []struct {
		phase ProvisionPhase
		run   func() error
	}{
		{ProvisionPhaseCompute, func() error {
			return ensureComputeServer(ctx, st, opt.StatePath, opt.Config, account, opt.Clients.Compute, userData, save)
		}},
		{ProvisionPhaseTailscaleDevice, func() error {
			return waitTailscaleDevice(ctx, st, opt.StatePath, opt.Creds, opt.Config, opt.Clients.Tailscale, save)
		}},
		{ProvisionPhaseRemoteReady, func() error {
			return waitRemoteReady(ctx, opt.Clients.Remote, opt.Config, *st)
		}},
		{ProvisionPhaseRemoteAdminPassword, func() error {
			return setRemoteAdminPassword(ctx, opt.Clients.Remote, opt.Config, *st, opt.AdminPassword)
		}},
		{ProvisionPhaseRemoteImageUsers, func() error {
			return removeImageUsers(ctx, opt.Clients.Remote, opt.Clients.Compute, opt.Config, *st)
		}},
		{ProvisionPhaseRemoteBootstrap, func() error {
			return bootstrapRemoteNetwork(ctx, opt.Clients.Remote, opt.Clients.Cloudflare, opt.Config, *st)
		}},
		{ProvisionPhaseRemoteRebootGate, func() error {
			return installRebootGate(ctx, opt.Clients.Remote, opt.Config, *st)
		}},
		{ProvisionPhaseRemoteOpenSSH, func() error {
			return disableOpenSSH(ctx, opt.Clients.Remote, opt.Clients.Compute, opt.Clients.Cloudflare, opt.Config, *st)
		}},
	}
	for _, step := range steps {
		if err := step.run(); err != nil {
			return newProvisionError(step.phase, *st, err)
		}
	}
	return nil
}

func Run(ctx context.Context, opt Options) (state.State, error) {
	cfg := opt.Config
	// Resolved before any mutation so a missing compute client fails without
	// touching tailnet policy, and the provider written to state is never empty.
	if opt.Clients.Compute == nil {
		return state.State{}, newProvisionError(ProvisionPhaseCompute, state.State{}, errors.New("compute provider required"))
	}
	account := resolveComputeAccount(opt.ComputeAccount, opt.Clients.Compute)
	st, err := initializeProvisionState(opt.StatePath, cfg, account.Provider)
	if err != nil {
		return st, newProvisionError(ProvisionPhaseInitialize, st, err)
	}
	save := opt.stateSaver()
	if err := ensureTailscalePolicy(ctx, &st, opt.StatePath, opt.Clients.Tailscale, opt.Creds, cfg, save); err != nil {
		return st, newProvisionError(ProvisionPhaseTailscalePolicy, st, err)
	}
	if err := ensureCloudflareTunnel(ctx, &st, opt.StatePath, cfg, opt.Clients.Cloudflare, save); err != nil {
		return st, newProvisionError(ProvisionPhaseCloudflareTunnel, st, err)
	}
	keyID := st.Tailscale.AuthKeyID
	key := ""
	needsCompute := st.Compute.ID == ""
	if needsCompute {
		key, keyID, err = mintProvisionTailscaleKey(ctx, &st, opt, save)
		if keyID != "" {
			// Fresh bootstrap keys are compensated on every early return. A key for
			// checkpointed compute remains until that server reaches device readiness.
			defer func() { _ = cleanupProvisionAuthKey(&st, opt.StatePath, opt.Clients.Tailscale, keyID, save) }()
		}
		if err != nil {
			return st, err
		}
	}
	if err := validateTailscaleSSHPolicy(ctx, opt.Clients.Tailscale, opt.Creds, cfg); err != nil {
		return st, newProvisionError(ProvisionPhaseTailscalePolicyValidation, st, err)
	}
	if err := ValidateAdminPassword(opt.AdminPassword); err != nil {
		return st, newProvisionError(ProvisionPhaseBootstrapRender, st, err)
	}
	userData := ""
	if needsCompute {
		userData, err = renderProvisionUserData(cfg, key)
		if err != nil {
			return st, newProvisionError(ProvisionPhaseBootstrapRender, st, err)
		}
	}
	if err := runProvisionRemoteLifecycle(ctx, &st, opt, account, userData, save); err != nil {
		return st, err
	}
	// Auth-key cleanup is best-effort: the server is created and bootstrapped, so
	// a cleanup failure must not report the whole provision as failed. On success
	// keyID is cleared so the deferred fallback is a no-op; on failure the key id
	// stays in state for later retry and the one-off key expires on its own.
	if err := cleanupProvisionAuthKey(&st, opt.StatePath, opt.Clients.Tailscale, keyID, save); err == nil {
		keyID = ""
	}
	if err := completeProvision(opt.StatePath, &st, save, opt.now()); err != nil {
		return st, newProvisionError(ProvisionPhaseComplete, st, err)
	}
	return st, nil
}

// resolveComputeAccount fills the account defaults once, so state init and the
// compute call record the same provider and account name.
func resolveComputeAccount(account compute.Account, provider ComputeCreator) compute.Account {
	if account.Name == "" {
		account.Name = defaultComputeAccountName
	}
	if account.Provider == "" {
		account.Provider = provider.Name()
	}
	return account
}
