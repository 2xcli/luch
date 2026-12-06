package application_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/protocol/vless"
	"luch/internal/storage"
	"luch/internal/subscription"
)

type subscriptionRoundTripFunc func(*http.Request) (*http.Response, error)

func (f subscriptionRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func subscriptionResponse(request *http.Request, status int, headers http.Header, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     headers,
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    request,
	}
}

func subscriptionPaths(t *testing.T) storage.Paths {
	t.Helper()
	root := t.TempDir()
	for key, path := range map[string]string{
		"HOME":            filepath.Join(root, "home"),
		"XDG_CONFIG_HOME": filepath.Join(root, "config"),
		"XDG_DATA_HOME":   filepath.Join(root, "data"),
		"XDG_STATE_HOME":  filepath.Join(root, "state"),
		"XDG_RUNTIME_DIR": filepath.Join(root, "runtime"),
	} {
		t.Setenv(key, path)
	}
	paths, err := storage.DefaultPaths()
	if err != nil {
		t.Fatal(err)
	}
	return paths
}

func subscriptionLoader(t *testing.T, paths storage.Paths, transport http.RoundTripper) *subscription.Loader {
	t.Helper()
	// These tests are deliberately non-parallel (and use t.Setenv). NewLoader
	// captures the transport here; restore the process default before any Load.
	previous := http.DefaultTransport
	http.DefaultTransport = transport
	defer func() { http.DefaultTransport = previous }()
	return subscription.NewLoader(storage.NewSubscriptionIdentityStore(paths.SubscriptionIdentityFile))
}

func subscriptionService(t *testing.T, paths storage.Paths, transport http.RoundTripper, store application.CatalogStore) *application.Service {
	t.Helper()
	if store == nil {
		store = storage.NewStore(paths)
	}
	return application.NewService(
		store, application.EndpointParserFunc(vless.Parse), subscriptionLoader(t, paths, transport),
		nil, nil, storage.NewConfigStore(paths.ConfigFile),
	)
}

func readSubscriptionFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func readSubscriptionCatalog(t *testing.T, store *storage.Store) domain.Catalog {
	t.Helper()
	catalog, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

func assertSubscriptionHWID(t *testing.T, value string) {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 || value != strings.ToLower(value) {
		t.Fatal("subscription request did not carry a full lowercase hexadecimal HWID")
	}
}

func TestSubscriptionHWIDPersistsAcrossAddUpdateAndSourceTokens(t *testing.T) {
	paths := subscriptionPaths(t)
	var hwids []string
	transport := subscriptionRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		hwid := request.Header.Get("X-HWID")
		assertSubscriptionHWID(t, hwid)
		hwids = append(hwids, hwid)
		if request.UserAgent() != "v2rayN" || request.Header.Get("Accept") == "" {
			t.Fatal("compatibility request headers were lost")
		}
		if _, err := os.Stat(paths.SubscriptionIdentityFile); err != nil {
			t.Fatal("subscription was requested before identity persistence")
		}
		headers := http.Header{}
		if request.URL.Path == "/protected/token-a" {
			headers.Set("X-Hwid-Active", "true")
			headers.Set("X-Hwid-Limit", "true")
		}
		return subscriptionResponse(request, http.StatusOK, headers, applicationTestLink), nil
	})
	service := subscriptionService(t, paths, transport, nil)
	if _, err := service.AddSubscription(context.Background(), "first", "https://provider.test/protected/token-a?token=first"); err != nil {
		t.Fatal(err)
	}
	identity := readSubscriptionFile(t, paths.SubscriptionIdentityFile)
	secret, err := storage.NewSubscriptionIdentityStore(paths.SubscriptionIdentityFile).LoadOrCreate(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// New stores and loaders represent a fresh application composition. Neither
	// the source name nor the path/query token participates in the wire identity.
	service = subscriptionService(t, paths, transport, nil)
	if _, err := service.AddSubscription(context.Background(), "second", "https://PROVIDER.test.:443/ordinary/token-b?token=second"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.UpdateSubscription(context.Background(), "first"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.UpdateSubscription(context.Background(), "second"); err != nil {
		t.Fatal(err)
	}
	beforeDuplicate := readSubscriptionFile(t, paths.StateFile)
	if _, err := service.AddSubscription(context.Background(), "first", "https://provider.test/another-token"); err == nil {
		t.Fatal("duplicate source add succeeded")
	}
	if !bytes.Equal(beforeDuplicate, readSubscriptionFile(t, paths.StateFile)) {
		t.Fatal("duplicate source add changed the catalog")
	}
	if !bytes.Equal(identity, readSubscriptionFile(t, paths.SubscriptionIdentityFile)) {
		t.Fatal("add/update rewrote the installation identity")
	}
	for _, hwid := range hwids {
		if hwid != hwids[0] {
			t.Fatal("source name, URL token, retry or new loader changed the origin identity")
		}
		if hwid == hex.EncodeToString(secret[:]) {
			t.Fatal("the installation secret was sent instead of its derived identity")
		}
	}
	if len(hwids) != 5 {
		t.Fatalf("HTTP requests = %d, want 5", len(hwids))
	}

	if _, err := service.AddSubscription(context.Background(), "other-origin", "https://other.provider.test/token"); err != nil {
		t.Fatal(err)
	}
	if hwids[len(hwids)-1] == hwids[0] {
		t.Fatal("distinct subscription origins shared an identity")
	}
	otherPaths := subscriptionPaths(t)
	otherService := subscriptionService(t, otherPaths, subscriptionRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		hwid := request.Header.Get("X-HWID")
		assertSubscriptionHWID(t, hwid)
		if hwid == hwids[0] {
			t.Fatal("independent installations shared an identity")
		}
		return subscriptionResponse(request, http.StatusOK, nil, applicationTestLink), nil
	}), nil)
	if _, err := otherService.AddSubscription(context.Background(), "first", "https://provider.test/token"); err != nil {
		t.Fatal(err)
	}
}

// subscriptionCommitFailure injects an actual atomic-rename failure after the
// real store has read the snapshot and applied its in-memory transaction. The
// fixture restores the unchanged on-disk snapshot after the attempted save.
type subscriptionCommitFailure struct {
	*storage.Store
	paths storage.Paths
	fail  bool
}

func (s *subscriptionCommitFailure) Update(change func(*domain.Catalog) error) error {
	if !s.fail {
		return s.Store.Update(change)
	}
	s.fail = false
	backup := s.paths.StateFile + ".fixture-backup"
	blocked := false
	err := s.Store.Update(func(catalog *domain.Catalog) error {
		if err := change(catalog); err != nil {
			return err
		}
		if err := os.Rename(s.paths.StateFile, backup); err != nil {
			return err
		}
		if err := os.Mkdir(s.paths.StateFile, 0o700); err != nil {
			return errors.Join(err, os.Rename(backup, s.paths.StateFile))
		}
		blocked = true
		return nil
	})
	if blocked {
		err = errors.Join(err, os.Remove(s.paths.StateFile), os.Rename(backup, s.paths.StateFile))
	}
	return err
}

func seedSubscriptionSnapshot(t *testing.T, store *storage.Store) {
	t.Helper()
	old, err := vless.Parse("Before", strings.Replace(applicationTestLink, "#Secret", "#Before", 1))
	if err != nil {
		t.Fatal(err)
	}
	neighbor, err := vless.Parse("Neighbor", strings.Replace(applicationTestLink, "example.com", "neighbor.example", 1))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(catalog *domain.Catalog) error {
		if err := catalog.AddSource(domain.Source{
			Name: "main", Kind: domain.SourceSubscription, SubscriptionURL: "https://provider.test/main?token=original",
			Endpoints: []domain.Endpoint{old},
		}); err != nil {
			return err
		}
		if err := catalog.AddSource(domain.Source{
			Name: "neighbor", Kind: domain.SourceSubscription, SubscriptionURL: "https://neighbor.test/private-token",
			Endpoints: []domain.Endpoint{neighbor},
		}); err != nil {
			return err
		}
		_, err := catalog.Select("main", 1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSubscriptionHWIDFailureRetainsSnapshotAndSuccessfulRetryRefreshes(t *testing.T) {
	for _, operation := range []string{"add", "update"} {
		for _, failure := range []string{"download", "parse", "catalog-write"} {
			t.Run(operation+"/"+failure, func(t *testing.T) {
				paths := subscriptionPaths(t)
				store := storage.NewStore(paths)
				seedSubscriptionSnapshot(t, store)
				before := readSubscriptionCatalog(t, store)
				beforeBytes := readSubscriptionFile(t, paths.StateFile)
				failingStore := &subscriptionCommitFailure{Store: store, paths: paths, fail: failure == "catalog-write"}
				failed := true
				var hwids []string
				afterLink := strings.Replace(applicationTestLink, "#Secret", "#After", 1)
				newLink := strings.Replace(applicationTestLink, "example.com", "new.example", 1)
				newLink = strings.Replace(newLink, "#Secret", "#New", 1)
				transport := subscriptionRoundTripFunc(func(request *http.Request) (*http.Response, error) {
					assertSubscriptionHWID(t, request.Header.Get("X-HWID"))
					hwids = append(hwids, request.Header.Get("X-HWID"))
					if failed {
						switch failure {
						case "download":
							return nil, errors.New("fixture-private-network-detail " + request.URL.String())
						case "parse":
							return subscriptionResponse(request, http.StatusOK, nil, "vless://fixture-private-invalid-body"), nil
						}
					}
					return subscriptionResponse(request, http.StatusOK, nil, afterLink+"\n"+newLink), nil
				})
				service := subscriptionService(t, paths, transport, failingStore)
				target := "main"
				perform := func(service *application.Service) error {
					if operation == "update" {
						_, err := service.UpdateSubscription(context.Background(), target)
						return err
					}
					_, err := service.AddSubscription(context.Background(), target, "https://provider.test/pending?token=new")
					return err
				}
				if operation == "add" {
					target = "pending"
				}
				err := perform(service)
				if err == nil {
					t.Fatal("failed subscription operation succeeded")
				}
				if failure == "catalog-write" && !strings.Contains(err.Error(), "save state: replace state:") {
					t.Fatalf("fixture did not exercise the catalog write failure: %v", err)
				}
				for _, private := range []string{"fixture-private", "provider.test", "token="} {
					if strings.Contains(err.Error(), private) {
						t.Fatal("subscription failure leaked private request or response data")
					}
				}
				if !reflect.DeepEqual(before, readSubscriptionCatalog(t, store)) ||
					!bytes.Equal(beforeBytes, readSubscriptionFile(t, paths.StateFile)) {
					t.Fatal("failed operation changed the snapshot, neighboring sources or selection")
				}
				identity := readSubscriptionFile(t, paths.SubscriptionIdentityFile)

				// Retry from a new composition, using only the actual durable stores.
				failed = false
				service = subscriptionService(t, paths, transport, nil)
				if err := perform(service); err != nil {
					t.Fatal(err)
				}
				after := readSubscriptionCatalog(t, storage.NewStore(paths))
				source, ok := after.Source(target)
				if !ok || len(source.Endpoints) != 2 || source.Endpoints[0].Name != "After" || source.Endpoints[1].Name != "New" {
					t.Fatal("successful retry did not persist the new snapshot")
				}
				neighborBefore, _ := before.Source("neighbor")
				neighborAfter, _ := after.Source("neighbor")
				manualBefore, _ := before.Source(domain.ManualSource)
				manualAfter, _ := after.Source(domain.ManualSource)
				if !reflect.DeepEqual(neighborBefore, neighborAfter) || !reflect.DeepEqual(manualBefore, manualAfter) ||
					!reflect.DeepEqual(before.Selected, after.Selected) {
					t.Fatal("successful retry changed a neighbor or the stable selection")
				}
				_, selected, ok := after.SelectedEndpoint()
				wantSelectedName := "Before"
				if operation == "update" {
					wantSelectedName = "After"
				}
				if !ok || selected.Name != wantSelectedName {
					t.Fatal("selection did not resolve to the expected committed snapshot")
				}
				if _, err := service.UpdateSubscription(context.Background(), target); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(identity, readSubscriptionFile(t, paths.SubscriptionIdentityFile)) {
					t.Fatal("retry or subsequent update replaced the installation identity")
				}
				if len(hwids) != 3 || hwids[0] != hwids[1] || hwids[1] != hwids[2] {
					t.Fatal("failed operation, retry and update did not retain the same HWID")
				}
			})
		}
	}
}

func TestSubscriptionIdentityFailurePreventsHTTPAndCatalogChanges(t *testing.T) {
	for _, failure := range []string{"corrupt", "unsafe-permissions", "unwritable-path"} {
		for _, operation := range []string{"add", "update"} {
			t.Run(failure+"/"+operation, func(t *testing.T) {
				paths := subscriptionPaths(t)
				store := storage.NewStore(paths)
				seedSubscriptionSnapshot(t, store)
				before := readSubscriptionFile(t, paths.StateFile)
				identityPath := paths.SubscriptionIdentityFile
				var identityBefore []byte
				switch failure {
				case "corrupt":
					identityBefore = []byte(`{"version":1,"secret":"fixture-private-corrupt-identity"}`)
					if err := os.WriteFile(identityPath, identityBefore, 0o600); err != nil {
						t.Fatal(err)
					}
				case "unsafe-permissions":
					if _, err := storage.NewSubscriptionIdentityStore(identityPath).LoadOrCreate(context.Background()); err != nil {
						t.Fatal(err)
					}
					identityBefore = readSubscriptionFile(t, identityPath)
					if err := os.Chmod(identityPath, 0o644); err != nil {
						t.Fatal(err)
					}
				case "unwritable-path":
					blocker := filepath.Join(paths.DataDir, "not-a-directory")
					if err := os.WriteFile(blocker, []byte("fixture"), 0o600); err != nil {
						t.Fatal(err)
					}
					paths.SubscriptionIdentityFile = filepath.Join(blocker, "subscription-identity.json")
				}
				requests := 0
				service := subscriptionService(t, paths, subscriptionRoundTripFunc(func(request *http.Request) (*http.Response, error) {
					requests++
					return subscriptionResponse(request, http.StatusOK, nil, applicationTestLink), nil
				}), nil)
				var err error
				if operation == "add" {
					_, err = service.AddSubscription(context.Background(), "pending", "https://provider.test/private-token")
				} else {
					_, err = service.UpdateSubscription(context.Background(), "main")
				}
				if err == nil || requests != 0 {
					t.Fatalf("identity failure: error=%v HTTP requests=%d", err, requests)
				}
				if strings.Contains(err.Error(), "fixture-private") || strings.Contains(err.Error(), "provider.test") {
					t.Fatal("identity failure leaked secret or subscription data")
				}
				if !strings.Contains(err.Error(), "subscription-identity") {
					t.Fatalf("identity error does not identify the local recovery file: %v", err)
				}
				if !bytes.Equal(before, readSubscriptionFile(t, paths.StateFile)) {
					t.Fatal("identity failure changed the catalog")
				}
				if identityBefore != nil && !bytes.Equal(identityBefore, readSubscriptionFile(t, identityPath)) {
					t.Fatal("identity failure regenerated or repaired the rejected file")
				}
			})
		}
	}
}
