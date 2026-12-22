package providerutil

import (
	"context"
	"fmt"
	"regexp"

	"github.com/sagmans/serverpro/internal/compute"
	"github.com/sagmans/serverpro/internal/redact"
)

var bootstrapSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`tskey-[A-Za-z0-9_-]+`),
	regexp.MustCompile(`\$6\$[^\s"']+`),
}

// ValidateRecordProvider stops an adapter before it sends its account token for
// another provider's record. Reads need this as much as mutations, because the
// request itself carries the token.
func ValidateRecordProvider(actual, expected compute.ProviderName) error {
	if actual != expected {
		return fmt.Errorf("provider ownership mismatch: state provider %q provider %q", actual, expected)
	}
	return nil
}

// Failure returns one secret-safe provider diagnostic.
func Failure(secret, prefix string, err error, extraSecrets ...string) compute.Diagnostics {
	secrets := append([]string{secret}, extraSecrets...)
	message := redact.New(secrets...).String(fmt.Sprintf("%s: %v", prefix, err))
	return compute.Diagnostics{compute.FailureDiagnostic(message, err)}
}

// BootstrapSecrets returns full and embedded bootstrap secret forms for redaction.
func BootstrapSecrets(data string, encoded ...string) []string {
	secrets := []string{data}
	seen := map[string]bool{data: true}
	for _, value := range encoded {
		if value != "" && !seen[value] {
			secrets = append(secrets, value)
			seen[value] = true
		}
	}
	for _, pattern := range bootstrapSecretPatterns {
		for _, match := range pattern.FindAllString(data, -1) {
			if !seen[match] {
				secrets = append(secrets, match)
				seen[match] = true
			}
		}
	}
	return secrets
}

// FullCapabilities provides the Capabilities method for compute adapters supporting all server operations.
type FullCapabilities struct{}

// Capabilities reports that all compute operations are supported by the adapter.
func (FullCapabilities) Capabilities(context.Context) compute.Capabilities {
	return compute.Capabilities{CreateServer: true, DeleteServer: true, PowerServer: true, Catalog: true, ListServers: true}
}

// CatalogDoctor implements Name, MetadataUserDataPath, Capabilities, Doctor, and Catalog via typed provider callbacks.
type CatalogDoctor[C, Resp, Raw any] struct {
	FullCapabilities
	ProviderName compute.ProviderName
	MetadataPath string
	NewClient    func(string) C
	Probe        func(C, context.Context) (Resp, error)
	Fetch        func(C, context.Context) (Raw, error)
	Map          func(Raw, string) compute.Catalog
}

// NewCatalogDoctor builds a CatalogDoctor from a provider identity, factory, and catalog/probe callbacks.
func NewCatalogDoctor[F ~func(string) C, C, Resp, Raw any](name compute.ProviderName, metadataPath string, factory F, probe func(C, context.Context) (Resp, error), fetch func(C, context.Context) (Raw, error), mapCatalog func(Raw, string) compute.Catalog) CatalogDoctor[C, Resp, Raw] {
	return CatalogDoctor[C, Resp, Raw]{ProviderName: name, MetadataPath: metadataPath, NewClient: factory, Probe: probe, Fetch: fetch, Map: mapCatalog}
}

// Name returns the adapter's canonical compute provider identifier.
func (a CatalogDoctor[C, Resp, Raw]) Name() compute.ProviderName { return a.ProviderName }

// MetadataUserDataPath returns the provider metadata URL path hosting cloud-init user data.
func (a CatalogDoctor[C, Resp, Raw]) MetadataUserDataPath() string { return a.MetadataPath }

// Doctor checks provider account connectivity using Probe.
func (a CatalogDoctor[C, Resp, Raw]) Doctor(ctx context.Context, account compute.Account) compute.Diagnostics {
	return CheckCredential(ctx, account.Token, a.NewClient, a.Probe)
}

// Catalog loads and translates the provider catalog using Fetch and Map.
func (a CatalogDoctor[C, Resp, Raw]) Catalog(ctx context.Context, query compute.CatalogQuery) (compute.Catalog, compute.Diagnostics) {
	return LoadCatalog(ctx, query, a.NewClient, a.Fetch, a.Map)
}

// MissingCredentialDiagnostics returns a standardized failure diagnostic when an account token is absent.
func MissingCredentialDiagnostics() compute.Diagnostics {
	return compute.Diagnostics{{Status: compute.Fail, Message: "provider credential missing"}}
}

// CheckCredential validates that an account token is present and invokes probe to verify provider access.
func CheckCredential[F ~func(string) C, C, Resp any](ctx context.Context, token string, newClient F, probe func(C, context.Context) (Resp, error)) compute.Diagnostics {
	if token == "" {
		return MissingCredentialDiagnostics()
	}
	if _, err := probe(newClient(token), ctx); err != nil {
		return Failure(token, "provider credential validation failed", err)
	}
	return compute.Diagnostics{{Status: compute.Pass, Message: "provider credential valid"}}
}

// LoadCatalog fetches and translates a provider catalog after checking that a token is present.
func LoadCatalog[F ~func(string) C, C, Raw any](ctx context.Context, query compute.CatalogQuery, newClient F, fetch func(C, context.Context) (Raw, error), mapCatalog func(Raw, string) compute.Catalog) (compute.Catalog, compute.Diagnostics) {
	if query.Account.Token == "" {
		return compute.Catalog{}, MissingCredentialDiagnostics()
	}
	catalog, err := fetch(newClient(query.Account.Token), ctx)
	if err != nil {
		return compute.Catalog{}, Failure(query.Account.Token, "provider catalog failed", err)
	}
	return mapCatalog(catalog, query.Location), compute.Diagnostics{{Status: compute.Pass, Message: "provider catalog loaded"}}
}

// ListRecords fetches and maps provider server entries when a credential is present.
func ListRecords[Raw any](token, errPrefix, okMessage string, fetch func() ([]Raw, error), mapRecord func(Raw) compute.ServerRecord) ([]compute.ServerRecord, compute.Diagnostics) {
	if token == "" {
		return nil, MissingCredentialDiagnostics()
	}
	items, err := fetch()
	if err != nil {
		return nil, Failure(token, errPrefix, err)
	}
	out := make([]compute.ServerRecord, 0, len(items))
	for _, item := range items {
		out = append(out, mapRecord(item))
	}
	return out, compute.Diagnostics{{Status: compute.Pass, Message: okMessage}}
}

// PrepareRecordAction validates credential presence, provider ownership, and record ID extraction.
func PrepareRecordAction[ID any](token string, record compute.ServerRecord, expected compute.ProviderName, validate func(compute.ServerRecord, compute.ProviderName) error, parseID func(compute.ServerRecord) (ID, error)) (ID, compute.Diagnostics) {
	var zero ID
	if token == "" {
		return zero, MissingCredentialDiagnostics()
	}
	if err := validate(record, expected); err != nil {
		return zero, compute.Diagnostics{{Status: compute.Fail, Message: err.Error()}}
	}
	id, err := parseID(record)
	if err != nil {
		return zero, compute.Diagnostics{{Status: compute.Fail, Message: err.Error()}}
	}
	return id, nil
}
