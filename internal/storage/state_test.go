package storage

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"luch/internal/domain"
)

func TestCheckCatalogReadDeadlineWhileWriterHoldsLock(t *testing.T) {
	store, _ := testStore(t)
	unlock, err := store.lock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, err := store.ReadContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error=%v", err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("catalog lock ignored deadline")
	}
}

func TestStateCompatibilityBoundaryKeepsVersionOneAndRejectsUnknown(t *testing.T) {
	baseline := stateDTO{Version: 1, Sources: []sourceDTO{{Name: domain.ManualSource, Kind: string(domain.SourceManual), Endpoints: []endpointDTO{}}}}
	migrated, err := migrateState(baseline)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(baseline)
	after, _ := json.Marshal(migrated)
	if string(before) != string(after) {
		t.Fatalf("version 1 migration changed state: before=%s after=%s", before, after)
	}
	if _, err := migrateState(stateDTO{Version: 2}); err == nil {
		t.Fatal("unknown future state version was accepted")
	}
}

func testStore(t *testing.T) (*Store, Paths) {
	t.Helper()
	root := t.TempDir()
	paths := Paths{
		DataDir:   filepath.Join(root, "data"),
		StateFile: filepath.Join(root, "data", "state.json"),
	}
	return NewStore(paths), paths
}

func storedEndpoint() domain.Endpoint {
	return domain.Endpoint{
		ID: "stable-id", Name: "home", Protocol: domain.ProtocolVLESS,
		Address: "example.test:443", Link: "vless://private-link",
	}
}

func TestStoreRoundTripUsesPrivatePermissions(t *testing.T) {
	store, paths := testStore(t)
	if err := store.Update(func(catalog *domain.Catalog) error {
		if err := catalog.AddManual(storedEndpoint()); err != nil {
			return err
		}
		_, err := catalog.Select(domain.ManualSource, 1)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	catalog, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	_, endpoint, ok := catalog.SelectedEndpoint()
	if !ok || endpoint.Link != "vless://private-link" {
		t.Fatalf("round trip selection = %+v ok=%v", endpoint, ok)
	}
	dataInfo, err := os.Stat(paths.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	stateInfo, err := os.Stat(paths.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if dataInfo.Mode().Perm() != 0o700 {
		t.Fatalf("data directory mode = %o", dataInfo.Mode().Perm())
	}
	if stateInfo.Mode().Perm() != 0o600 {
		t.Fatalf("state mode = %o", stateInfo.Mode().Perm())
	}
}

func TestFailedUpdateDoesNotReplaceState(t *testing.T) {
	store, _ := testStore(t)
	if err := store.Update(func(catalog *domain.Catalog) error {
		return catalog.AddManual(storedEndpoint())
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(catalog *domain.Catalog) error {
		catalog.Sources = nil
		return os.ErrInvalid
	}); err == nil {
		t.Fatal("failed update returned nil")
	}
	catalog, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	manual, ok := catalog.Source(domain.ManualSource)
	if !ok || len(manual.Endpoints) != 1 {
		t.Fatalf("state was replaced after failed update: %+v", catalog)
	}
}

func TestStoreRoundTripKeepsSubscriptionURLPrivate(t *testing.T) {
	store, paths := testStore(t)
	const subscriptionURL = "https://example.test/private-token"
	if err := store.Update(func(catalog *domain.Catalog) error {
		return catalog.AddSource(domain.Source{
			Name: "main", Kind: domain.SourceSubscription, SubscriptionURL: subscriptionURL,
			Endpoints: []domain.Endpoint{storedEndpoint()},
		})
	}); err != nil {
		t.Fatal(err)
	}
	catalog, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	source, ok := catalog.Source("main")
	if !ok || source.SubscriptionURL != subscriptionURL {
		t.Fatalf("subscription round trip = %+v ok=%v", source, ok)
	}
	info, err := os.Stat(paths.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state mode = %o", info.Mode().Perm())
	}
}
