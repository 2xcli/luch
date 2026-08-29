package application_test

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/protocol/vless"
	"luch/internal/storage"
)

const applicationTestLink = "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?encryption=none&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&fp=chrome&type=grpc#Secret"

type recordingRuntime struct {
	checked domain.Endpoint
	run     domain.Endpoint
	events  *[]string
}

func (r *recordingRuntime) Run(endpoint domain.Endpoint, _ int, _ string) error {
	r.run = endpoint
	if r.events != nil {
		*r.events = append(*r.events, "runtime")
	}
	return nil
}

func (r *recordingRuntime) Check(endpoint domain.Endpoint, _ int, _ string) error {
	r.checked = endpoint
	return nil
}

func newService(t *testing.T, runtime application.Runtime) (*application.Service, *storage.Store) {
	t.Helper()
	root := t.TempDir()
	store := storage.NewStore(storage.Paths{
		DataDir:   filepath.Join(root, "data"),
		StateFile: filepath.Join(root, "data", "state.json"),
	})
	settings := storage.NewConfigStore(filepath.Join(root, "config", "config.json"))
	service := application.NewService(
		store, application.EndpointParserFunc(vless.Parse), nil, runtime, settings,
	)
	return service, store
}

func TestCheckEndpointDoesNotChangeSelection(t *testing.T) {
	runtime := &recordingRuntime{}
	service, store := newService(t, runtime)
	if _, err := service.AddManual("home", applicationTestLink); err != nil {
		t.Fatal(err)
	}
	otherLink := strings.Replace(applicationTestLink, "example.com", "other.example", 1)
	if _, err := service.AddManual("other", otherLink); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Use(domain.ManualSource, 1); err != nil {
		t.Fatal(err)
	}

	result, err := service.CheckEndpoint(domain.ManualSource, 2)
	if err != nil {
		t.Fatal(err)
	}
	if result.Selection.Name != "other" || runtime.checked.Name != "other" {
		t.Fatalf("checked endpoint = %+v runtime=%+v", result.Selection, runtime.checked)
	}
	catalog, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	_, selected, ok := catalog.SelectedEndpoint()
	if !ok || selected.Name != "home" {
		t.Fatalf("selection changed: %+v ok=%v", selected, ok)
	}
}

func TestRuntimeTargetExpectedRejectsConcurrentSelectionChange(t *testing.T) {
	service, _ := newService(t, nil)
	oneLink := strings.Replace(applicationTestLink, "#Secret", "#one", 1)
	if _, err := service.AddManual("one", oneLink); err != nil {
		t.Fatal(err)
	}
	twoLink := strings.Replace(applicationTestLink, "example.com", "two.example", 1)
	twoLink = strings.Replace(twoLink, "#Secret", "#two", 1)
	if _, err := service.AddManual("two", twoLink); err != nil {
		t.Fatal(err)
	}
	first, err := service.Use("manual", 1)
	if err != nil {
		t.Fatal(err)
	}
	second, err := service.Use("manual", 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.RuntimeTargetExpected(first.EndpointID); err == nil {
		t.Fatal("stale expected endpoint identity was accepted")
	}
	target, err := service.RuntimeTargetExpected(second.EndpointID)
	if err != nil {
		t.Fatal(err)
	}
	if target.Selection.EndpointID != second.EndpointID || target.Selection.Name != "two" {
		t.Fatalf("expected runtime target = %+v", target.Selection)
	}
}

func TestRunNotifiesBeforeStartingRuntime(t *testing.T) {
	events := []string{}
	runtime := &recordingRuntime{events: &events}
	service, _ := newService(t, runtime)
	if _, err := service.AddManual("home", applicationTestLink); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Use(domain.ManualSource, 1); err != nil {
		t.Fatal(err)
	}
	if err := service.Run(func(selected application.Selection) error {
		if selected.Name != "home" {
			return errors.New("unexpected selected endpoint")
		}
		events = append(events, "notify")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(events, ",") != "notify,runtime" || runtime.run.Name != "home" {
		t.Fatalf("events=%v runtime=%+v", events, runtime.run)
	}
}
