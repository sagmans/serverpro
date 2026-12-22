package providerutil

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/sagmans/serverpro/internal/compute"
)

type testProviderError struct {
	message string
}

func (e *testProviderError) Error() string { return e.message }

func TestValidateRecordProviderRejectsMismatch(t *testing.T) {
	if err := ValidateRecordProvider("vultr", "vultr"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRecordProvider("hetzner", "vultr"); err == nil {
		t.Fatal("expected ownership mismatch")
	}
}

func TestFailureRedactsSecretsAndPreservesCauseIdentity(t *testing.T) {
	cause := &testProviderError{message: "secret-token exposed"}
	diagnostics := Failure("secret-token", "provider failed", cause)
	err := diagnostics.Err()
	var typed *testProviderError
	if diagnostics.Passed() || strings.Contains(err.Error(), "secret-token") || strings.Contains(fmt.Sprintf("%+v", diagnostics), "secret-token") || !errors.Is(err, cause) || !errors.As(err, &typed) || typed != cause {
		t.Fatalf("diagnostics=%+v err=%v typed=%v", diagnostics, err, typed)
	}
}

func TestBootstrapSecretsExtractsKnownSecretShapes(t *testing.T) {
	got := BootstrapSecrets("tskey-auth-abc $6$salt$hash", "encoded")
	for _, want := range []string{"tskey-auth-abc", "$6$salt$hash", "encoded"} {
		found := false
		for _, value := range got {
			found = found || value == want
		}
		if !found {
			t.Fatalf("missing %q in %v", want, got)
		}
	}
}

func TestCatalogDoctorAndCredentialHelpers(t *testing.T) {
	ctx := context.Background()
	probeErr := errors.New("probe rejected")
	const hetzner compute.ProviderName = "hetzner"
	doctor := NewCatalogDoctor(
		hetzner,
		"/hetzner",
		func(tok string) string { return tok },
		func(tok string, _ context.Context) (string, error) {
			if tok == "bad" {
				return "", probeErr
			}
			return "ok", nil
		},
		func(tok string, _ context.Context) ([]string, error) {
			if tok == "bad" {
				return nil, probeErr
			}
			return []string{"fsn1"}, nil
		},
		func(raw []string, loc string) compute.Catalog {
			return compute.Catalog{Locations: []compute.Location{{Name: raw[0], City: loc}}}
		},
	)
	if doctor.Name() != hetzner || doctor.MetadataUserDataPath() != "/hetzner" || !doctor.Capabilities(ctx).ListServers {
		t.Fatalf("unexpected catalog doctor metadata: %+v", doctor)
	}
	if diags := doctor.Doctor(ctx, compute.Account{}); diags.Passed() {
		t.Fatal("expected missing token doctor failure")
	}
	if diags := doctor.Doctor(ctx, compute.Account{Token: "bad"}); !errors.Is(diags.Err(), probeErr) {
		t.Fatalf("unexpected doctor error: %v", diags.Err())
	}
	if diags := doctor.Doctor(ctx, compute.Account{Token: "good"}); !diags.Passed() {
		t.Fatalf("unexpected valid doctor failure: %v", diags.Err())
	}
	if _, diags := doctor.Catalog(ctx, compute.CatalogQuery{}); diags.Passed() {
		t.Fatal("expected missing token catalog failure")
	}
	if _, diags := doctor.Catalog(ctx, compute.CatalogQuery{Account: compute.Account{Token: "bad"}}); !errors.Is(diags.Err(), probeErr) {
		t.Fatalf("unexpected catalog error: %v", diags.Err())
	}
	cat, diags := doctor.Catalog(ctx, compute.CatalogQuery{Account: compute.Account{Token: "good"}, Location: "Falkenstein"})
	if !diags.Passed() || len(cat.Locations) != 1 || cat.Locations[0].City != "Falkenstein" {
		t.Fatalf("unexpected catalog: %+v diags=%v", cat, diags.Err())
	}
}

func TestListRecordsAndPrepareAction(t *testing.T) {
	probeErr := errors.New("list rejected")
	const (
		hetzner compute.ProviderName = "hetzner"
		vultr   compute.ProviderName = "vultr"
	)
	if _, diags := ListRecords[string]("", "list", "ok", nil, nil); diags.Passed() {
		t.Fatal("expected missing token list failure")
	}
	if _, diags := ListRecords("tok", "list", "ok", func() ([]string, error) { return nil, probeErr }, nil); !errors.Is(diags.Err(), probeErr) {
		t.Fatalf("unexpected list error: %v", diags.Err())
	}
	recs, diags := ListRecords("tok", "list", "ok", func() ([]string, error) { return []string{"42"}, nil }, func(id string) compute.ServerRecord {
		return compute.ServerRecord{ID: id}
	})
	if !diags.Passed() || len(recs) != 1 || recs[0].ID != "42" {
		t.Fatalf("unexpected list result: %+v diags=%v", recs, diags.Err())
	}
	parseID := func(r compute.ServerRecord) (int, error) {
		if r.ID == "" {
			return 0, errors.New("missing id")
		}
		return 42, nil
	}
	validate := func(r compute.ServerRecord, expected compute.ProviderName) error {
		return ValidateRecordProvider(r.Provider, expected)
	}
	if _, diags := PrepareRecordAction("", compute.ServerRecord{}, hetzner, validate, parseID); diags.Passed() {
		t.Fatal("expected missing token action failure")
	}
	if _, diags := PrepareRecordAction("tok", compute.ServerRecord{Provider: vultr}, hetzner, validate, parseID); diags.Passed() {
		t.Fatal("expected mismatched provider action failure")
	}
	if _, diags := PrepareRecordAction("tok", compute.ServerRecord{Provider: hetzner}, hetzner, validate, parseID); diags.Passed() {
		t.Fatal("expected missing id action failure")
	}
	if id, diags := PrepareRecordAction("tok", compute.ServerRecord{Provider: hetzner, ID: "42"}, hetzner, validate, parseID); !diags.Passed() || id != 42 {
		t.Fatalf("unexpected action preparation result: id=%d diags=%v", id, diags.Err())
	}
}
