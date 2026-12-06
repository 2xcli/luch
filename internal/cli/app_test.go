package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/protocol/vless"
	"luch/internal/storage"
	"luch/internal/subscription"
)

const cliTestLink = "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?encryption=none&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&fp=chrome&type=grpc#Secret"

func newTestApp(t *testing.T, input string, link string) (*App, *storage.Store, *bytes.Buffer, *bytes.Buffer) {
	return newTestAppWith(t, input, link, nil, nil)
}

func newTestAppWith(
	t *testing.T,
	input string,
	link string,
	runtime interface {
		application.Runtime
		application.EndpointProber
	},
	subscriptions application.SubscriptionLoader,
) (*App, *storage.Store, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	root := t.TempDir()
	store := storage.NewStore(storage.Paths{DataDir: filepath.Join(root, "data"), StateFile: filepath.Join(root, "data", "state.json")})
	out := &bytes.Buffer{}
	errOut := &bytes.Buffer{}
	settings := storage.NewConfigStore(filepath.Join(root, "config", "config.json"))
	service := application.NewService(store, application.EndpointParserFunc(vless.Parse), subscriptions, runtime, runtime, settings)
	app := New(service, strings.NewReader(input), out, errOut, "test", func(string) (string, error) {
		return link, nil
	})
	return app, store, out, errOut
}

type fakeRunner struct {
	mu       sync.Mutex
	endpoint domain.Endpoint
	port     int
	path     string
	err      error
	runCalls int
	checks   int
	guards   int
	guardErr error
}

type fakeCheckGuard struct{}

type fakeCheckBatch struct {
	runner   *fakeRunner
	requests []application.ProbeRequest
}

func (b *fakeCheckBatch) Probe(ctx context.Context, index int) (application.ProbeMeasurement, error) {
	return b.runner.Probe(ctx, b.requests[index])
}

func (*fakeCheckBatch) Close() error { return nil }

func (r *fakeRunner) PrepareCheck(_ context.Context, requests []application.ProbeRequest) (application.CheckBatch, error) {
	return &fakeCheckBatch{runner: r, requests: requests}, nil
}

func (fakeCheckGuard) Close() error { return nil }

type fakeControl struct {
	active        *application.ActiveRuntime
	startResult   application.ActiveRuntime
	reloadResult  application.ActiveRuntime
	logs          string
	foregroundRun bool
	stopped       bool
	startMode     application.RuntimeMode
	applyExpected string
	applyResult   *application.ActiveRuntime
	applyErr      error
	stoppedTUN    application.StoppedTUNStatus
}

func (c *fakeControl) RunForeground() error {
	c.foregroundRun = true
	return nil
}

func (c *fakeControl) Start(mode application.RuntimeMode) (application.ActiveRuntime, error) {
	c.startMode = mode
	return c.startResult, nil
}

func (c *fakeControl) Stop() error {
	c.stopped = true
	return nil
}

func (c *fakeControl) Reload() (application.ActiveRuntime, error) {
	return c.reloadResult, nil
}

func (c *fakeControl) ApplySelection(expectedEndpointID string) (*application.ActiveRuntime, error) {
	c.applyExpected = expectedEndpointID
	if c.applyResult != nil || c.applyErr != nil {
		return c.applyResult, c.applyErr
	}
	return c.active, nil
}

func (c *fakeControl) Active() (*application.ActiveRuntime, error) {
	return c.active, nil
}

func (c *fakeControl) StoppedTUNStatus() (application.StoppedTUNStatus, error) {
	return c.stoppedTUN, nil
}

func (c *fakeControl) Logs() (string, error) {
	return c.logs, nil
}

type fakeSubscriptionLoader struct {
	results []subscription.Result
	errors  []error
	urls    []string
}

func (loader *fakeSubscriptionLoader) Load(_ context.Context, rawURL string) (subscription.Result, error) {
	loader.urls = append(loader.urls, rawURL)
	index := len(loader.urls) - 1
	if index < len(loader.errors) && loader.errors[index] != nil {
		return subscription.Result{}, loader.errors[index]
	}
	if index >= len(loader.results) {
		return subscription.Result{}, errors.New("unexpected subscription load")
	}
	return loader.results[index], nil
}

func (r *fakeRunner) Run(endpoint domain.Endpoint, port int, path string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.runCalls++
	r.endpoint = endpoint
	r.port = port
	r.path = path
	return r.err
}

func (r *fakeRunner) Probe(_ context.Context, request application.ProbeRequest) (application.ProbeMeasurement, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks++
	r.endpoint = request.Endpoint
	r.path = request.XrayPath
	return application.ProbeMeasurement{Latency: 25 * time.Millisecond}, r.err
}

func (r *fakeRunner) AcquireCheckGuard() (application.CheckGuard, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.guards++
	return fakeCheckGuard{}, r.guardErr
}

func TestCheckExplicitEndpointDoesNotChangeSelection(t *testing.T) {
	runner := &fakeRunner{}
	app, store, out, _ := newTestAppWith(t, "", cliTestLink, runner, nil)
	if err := app.Run([]string{"add", "home"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Run([]string{"use", "manual", "1"}); err != nil {
		t.Fatal(err)
	}
	other := domain.Endpoint{
		ID: "other", Name: "other", Protocol: domain.ProtocolVLESS,
		Address: "other.example:443", Link: "vless://private",
	}
	if err := store.Update(func(catalog *domain.Catalog) error { return catalog.AddManual(other) }); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	if err := app.Run([]string{"check", "manual", "2"}); err != nil {
		t.Fatal(err)
	}
	if runner.checks != 1 || runner.guards != 1 || runner.runCalls != 0 || runner.endpoint.Name != "other" {
		t.Fatalf("runtime calls: %+v", runner)
	}
	if !strings.Contains(out.String(), "Target: www.gstatic.com") ||
		!strings.Contains(out.String(), "[manual] other") || !strings.Contains(out.String(), "ready") {
		t.Fatalf("check output = %q", out.String())
	}
	catalog, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	_, selected, ok := catalog.SelectedEndpoint()
	if !ok || selected.Name != "home" {
		t.Fatalf("selection changed after check: %+v ok=%v", selected, ok)
	}
}

func TestCheckSourceChecksEveryEndpointAndPrintsTable(t *testing.T) {
	runner := &fakeRunner{}
	app, store, out, _ := newTestAppWith(t, "", cliTestLink, runner, nil)
	for number := 1; number <= 3; number++ {
		endpoint := domain.Endpoint{
			ID: fmt.Sprintf("server-%d", number), Name: fmt.Sprintf("server%d", number), Protocol: domain.ProtocolVLESS,
			Address: fmt.Sprintf("server%d.example:443", number), Link: "vless://private",
		}
		if err := store.Update(func(catalog *domain.Catalog) error { return catalog.AddManual(endpoint) }); err != nil {
			t.Fatal(err)
		}
	}
	if err := app.Run([]string{"check", "manual"}); err != nil {
		t.Fatal(err)
	}
	if runner.checks != 3 || runner.guards != 1 {
		t.Fatalf("probe calls = %d guards = %d", runner.checks, runner.guards)
	}
	for number := 1; number <= 3; number++ {
		if !strings.Contains(out.String(), fmt.Sprintf("[manual] server%d", number)) {
			t.Fatalf("missing server %d in output: %q", number, out.String())
		}
	}
}

func TestCheckRejectsActiveTUNBeforeStartingProbe(t *testing.T) {
	runner := &fakeRunner{}
	app, _, _, _ := newTestAppWith(t, "", cliTestLink, runner, nil)
	if err := app.Run([]string{"add", "home"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Run([]string{"use", "manual", "1"}); err != nil {
		t.Fatal(err)
	}
	app.control = &fakeControl{active: &application.ActiveRuntime{Mode: application.RuntimeModeTUN}}
	if err := app.Run([]string{"check"}); err == nil || !strings.Contains(err.Error(), "TUN mode is active") {
		t.Fatalf("active TUN check error = %v", err)
	}
	if runner.checks != 0 || runner.guards != 0 {
		t.Fatalf("probe ran %d times with %d guards during active TUN", runner.checks, runner.guards)
	}
}

func TestCheckAllowsActiveNormalRuntime(t *testing.T) {
	runner := &fakeRunner{}
	app, _, out, _ := newTestAppWith(t, "", cliTestLink, runner, nil)
	if err := app.Run([]string{"add", "home"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Run([]string{"use", "manual", "1"}); err != nil {
		t.Fatal(err)
	}
	app.control = &fakeControl{active: &application.ActiveRuntime{Mode: application.RuntimeModeNormal}}
	out.Reset()
	if err := app.Run([]string{"check"}); err != nil {
		t.Fatal(err)
	}
	if runner.checks != 1 || runner.guards != 1 || !strings.Contains(out.String(), "ready") {
		t.Fatalf("checks=%d guards=%d output=%q", runner.checks, runner.guards, out.String())
	}
}

func TestCheckRejectsConcurrentStartWhenIdleGuardIsUnavailable(t *testing.T) {
	runner := &fakeRunner{guardErr: errors.New("luch run is already active")}
	app, _, _, _ := newTestAppWith(t, "", cliTestLink, runner, nil)
	if err := app.Run([]string{"add", "home"}); err != nil {
		t.Fatal(err)
	}
	err := app.Run([]string{"check", "manual", "1"})
	if err == nil || !strings.Contains(err.Error(), "guard check against TUN mode") {
		t.Fatalf("guard error = %v", err)
	}
	if runner.checks != 0 || runner.guards != 1 {
		t.Fatalf("checks=%d guards=%d", runner.checks, runner.guards)
	}
}

func TestCheckPrintsFailedRowsBeforeReturningExitOne(t *testing.T) {
	runner := &fakeRunner{err: errors.New("synthetic probe failure")}
	app, _, out, _ := newTestAppWith(t, "", cliTestLink, runner, nil)
	if err := app.Run([]string{"add", "home"}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	err := app.Run([]string{"check", "manual", "1"})
	if ExitCode(err) != 1 || !strings.Contains(out.String(), "failed") || !strings.Contains(out.String(), "xray") {
		t.Fatalf("exit=%d error=%v output=%q", ExitCode(err), err, out.String())
	}
}

func TestCheckRejectsExtraArgumentsAsUsage(t *testing.T) {
	app, _, _, _ := newTestAppWith(t, "", cliTestLink, &fakeRunner{}, nil)
	err := app.Run([]string{"check", "manual", "1", "extra"})
	if ExitCode(err) != 2 {
		t.Fatalf("exit=%d error=%v", ExitCode(err), err)
	}
}

func TestRunUsesSelectedEndpointAndConfiguredRuntime(t *testing.T) {
	runner := &fakeRunner{}
	app, _, out, _ := newTestAppWith(t, "", cliTestLink, runner, nil)
	if err := app.Run([]string{"add", "home"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Run([]string{"use", "manual", "1"}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := app.Run([]string{"run"}); err != nil {
		t.Fatal(err)
	}
	if runner.endpoint.Name != "home" || runner.port != 10808 || runner.path != "xray" {
		t.Fatalf("runner call = %+v", runner)
	}
	if !strings.Contains(out.String(), "Selected [manual] home") {
		t.Fatalf("run output = %q", out.String())
	}
}

func TestRunRequiresSelection(t *testing.T) {
	app, _, _, _ := newTestAppWith(t, "", cliTestLink, &fakeRunner{}, nil)
	if err := app.Run([]string{"run"}); err == nil || !strings.Contains(err.Error(), "no endpoint selected") {
		t.Fatalf("run error = %v", err)
	}
}

func TestExitCodePreservesRunnerStatus(t *testing.T) {
	err := &testExitError{error: errors.New("child failed"), code: 17}
	if code := ExitCode(err); code != 17 {
		t.Fatalf("exit code = %d", code)
	}
}

type testExitError struct {
	error
	code int
}

func (e *testExitError) ExitCode() int { return e.code }

func TestStandaloneWorkflowDoesNotPrintSecret(t *testing.T) {
	app, _, out, _ := newTestApp(t, "", cliTestLink)
	if err := app.Run([]string{"add", "home"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "vless://") || strings.Contains(out.String(), "123e4567") {
		t.Fatalf("secret appeared in output: %q", out.String())
	}
	if out.Len() != 0 {
		t.Fatalf("add acknowledgement = %q", out.String())
	}

	out.Reset()
	if err := app.Run([]string{"list"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "manual") || strings.Contains(out.String(), "links") {
		t.Fatalf("source summary = %q", out.String())
	}

	out.Reset()
	if err := app.Run([]string{"list", "manual"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "home") || !strings.Contains(out.String(), "example.com:443") {
		t.Fatalf("endpoint list = %q", out.String())
	}

	out.Reset()
	if err := app.Run([]string{"use", "manual", "1"}); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("selection output = %q", out.String())
	}

	out.Reset()
	if err := app.Run([]string{"status"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "127.0.0.1:10808") || !strings.Contains(out.String(), "[manual] home") {
		t.Fatalf("status output = %q", out.String())
	}
}

func TestRemoveRequiresConfirmationAndClearsSelection(t *testing.T) {
	app, store, out, errOut := newTestApp(t, "yes\n", cliTestLink)
	if err := app.Run([]string{"add", "home"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Run([]string{"use", "manual", "1"}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := app.Run([]string{"remove", "home"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errOut.String(), "Remove home?") || out.Len() != 0 {
		t.Fatalf("remove output: stdout=%q stderr=%q", out.String(), errOut.String())
	}
	catalog, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	if catalog.Selected != nil {
		t.Fatalf("selection remained: %+v", catalog.Selected)
	}
}

func TestSourceSummaryDoesNotDumpAllSubscriptionEndpoints(t *testing.T) {
	app, store, out, _ := newTestApp(t, "", cliTestLink)
	if err := store.Update(func(catalog *domain.Catalog) error {
		for sourceNumber := 1; sourceNumber <= 4; sourceNumber++ {
			source := domain.Source{
				Name: fmt.Sprintf("sub%d", sourceNumber), Kind: domain.SourceSubscription,
				SubscriptionURL: fmt.Sprintf("https://example.test/sub%d", sourceNumber),
			}
			for endpointNumber := 1; endpointNumber <= 25; endpointNumber++ {
				source.Endpoints = append(source.Endpoints, domain.Endpoint{
					ID: fmt.Sprintf("%d-%d", sourceNumber, endpointNumber), Name: fmt.Sprintf("server-%d-%d", sourceNumber, endpointNumber),
					Protocol: domain.ProtocolVLESS, Address: "example.test:443", Link: "vless://private",
				})
			}
			if err := catalog.AddSource(source); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := app.Run([]string{"list"}); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(strings.TrimSpace(out.String()), "\n") + 1; lines != 6 {
		t.Fatalf("root list has %d lines, want 6:\n%s", lines, out.String())
	}
	if strings.Contains(out.String(), "server-1-1") {
		t.Fatalf("root list dumped endpoints:\n%s", out.String())
	}

	out.Reset()
	if err := app.Run([]string{"list", "sub2"}); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(strings.TrimSpace(out.String()), "\n") + 1; lines != 26 {
		t.Fatalf("source list has %d lines, want 26", lines)
	}
	if strings.Contains(out.String(), "server-1-1") || !strings.Contains(out.String(), "server-2-25") {
		t.Fatalf("source list mixed sources:\n%s", out.String())
	}
}

func TestSubscriptionWorkflowDoesNotPrintSecrets(t *testing.T) {
	const privateURL = "https://example.test/private-subscription-token"
	first := domain.Endpoint{
		ID: "stable", Name: "Нидерланды", Protocol: domain.ProtocolVLESS,
		Address: "one.example:443", Link: cliTestLink,
	}
	second := domain.Endpoint{
		ID: "other", Name: "Germany", Protocol: domain.ProtocolVLESS,
		Address: "two.example:443", Link: strings.Replace(cliTestLink, "example.com", "two.example", 1),
	}
	loader := &fakeSubscriptionLoader{results: []subscription.Result{
		{Endpoints: []domain.Endpoint{first, second}, Skipped: 2},
		{Endpoints: []domain.Endpoint{second, {ID: "stable", Name: "Renamed", Protocol: domain.ProtocolVLESS, Address: "one.example:443", Link: cliTestLink}}},
	}}
	app, store, out, errOut := newTestAppWith(t, "yes\n", cliTestLink, nil, loader)
	app.readSecret = func(prompt string) (string, error) {
		if prompt != "Subscription URL: " {
			t.Fatalf("prompt = %q", prompt)
		}
		return privateURL, nil
	}

	if err := app.Run([]string{"sub", "add", "main"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), privateURL) || strings.Contains(out.String(), "vless://") || strings.Contains(out.String(), "123e4567") {
		t.Fatalf("secret appeared in add output: %q", out.String())
	}
	if out.String() != "Subscription main: skipped 2 unsupported or invalid entries.\n" {
		t.Fatalf("add output = %q", out.String())
	}

	out.Reset()
	if err := app.Run([]string{"list"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "main") || !strings.Contains(out.String(), "subscription") || strings.Contains(out.String(), privateURL) {
		t.Fatalf("source list = %q", out.String())
	}
	out.Reset()
	if err := app.Run([]string{"list", "main"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Нидерланды") || !strings.Contains(out.String(), "Germany") {
		t.Fatalf("endpoint list = %q", out.String())
	}

	out.Reset()
	if err := app.Run([]string{"use", "main", "1"}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := app.Run([]string{"sub", "update", "main"}); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("subscription update acknowledgement = %q", out.String())
	}
	catalog, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	_, selected, ok := catalog.SelectedEndpoint()
	if !ok || selected.ID != "stable" || selected.Name != "Renamed" {
		t.Fatalf("selection after refresh = %+v ok=%v", selected, ok)
	}
	if len(loader.urls) != 2 || loader.urls[0] != privateURL || loader.urls[1] != privateURL {
		t.Fatalf("loader URLs = %#v", loader.urls)
	}

	out.Reset()
	if err := app.Run([]string{"sub", "remove", "main"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errOut.String(), "Remove subscription main?") || out.Len() != 0 {
		t.Fatalf("remove output: stdout=%q stderr=%q", out.String(), errOut.String())
	}
	catalog, err = store.Read()
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := catalog.Source("main"); exists || catalog.Selected != nil {
		t.Fatalf("subscription remained after remove: %+v", catalog)
	}
}

func TestFailedSubscriptionUpdateKeepsPreviousSnapshot(t *testing.T) {
	const privateURL = "https://example.test/private-token"
	loader := &fakeSubscriptionLoader{results: []subscription.Result{{}}, errors: []error{errors.New("subscription request failed")}}
	app, store, _, _ := newTestAppWith(t, "", cliTestLink, nil, loader)
	original := domain.Endpoint{ID: "original", Name: "Original", Protocol: domain.ProtocolVLESS, Address: "one.example:443", Link: cliTestLink}
	if err := store.Update(func(catalog *domain.Catalog) error {
		return catalog.AddSource(domain.Source{
			Name: "main", Kind: domain.SourceSubscription, SubscriptionURL: privateURL, Endpoints: []domain.Endpoint{original},
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := app.Run([]string{"sub", "update", "main"}); err == nil {
		t.Fatal("failed update returned nil")
	}
	catalog, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	source, ok := catalog.Source("main")
	if !ok || len(source.Endpoints) != 1 || source.Endpoints[0].ID != "original" {
		t.Fatalf("snapshot changed after failed update: %+v", source)
	}
}

type cliSubscriptionTransport func(*http.Request) (*http.Response, error)

func (f cliSubscriptionTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func newHWIDTestApp(t *testing.T, rawURL string, transport http.RoundTripper) (*App, *storage.Store, storage.Paths, *bytes.Buffer, *bytes.Buffer) {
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
	store := storage.NewStore(paths)
	// No test in this package runs in parallel. Capture the fixture transport
	// only during construction and restore the default before HTTP can begin.
	loader := func() *subscription.Loader {
		previous := http.DefaultTransport
		http.DefaultTransport = transport
		defer func() { http.DefaultTransport = previous }()
		return subscription.NewLoader(storage.NewSubscriptionIdentityStore(paths.SubscriptionIdentityFile))
	}()
	service := application.NewService(
		store, application.EndpointParserFunc(vless.Parse), loader,
		nil, nil, storage.NewConfigStore(paths.ConfigFile),
	)
	out, errOut := &bytes.Buffer{}, &bytes.Buffer{}
	app := New(service, strings.NewReader(""), out, errOut, "test", func(prompt string) (string, error) {
		if prompt != "Subscription URL: " {
			t.Fatalf("unexpected secret prompt = %q", prompt)
		}
		return rawURL, nil
	})
	return app, store, paths, out, errOut
}

func TestSubscriptionHWIDCLIOutputAndExitClasses(t *testing.T) {
	for _, scenario := range []struct {
		name        string
		status      int
		headers     http.Header
		body        string
		wantOut     string
		wantFailure string
	}{
		{name: "ordinary", status: 200, body: cliTestLink},
		{name: "protected at limit", status: 200, body: cliTestLink, headers: http.Header{
			"X-Hwid-Active": {"true"}, "X-Hwid-Limit": {"true"},
		}},
		{name: "skipped entries", status: 200, body: cliTestLink + "\nvmess://fixture-private-unsupported\nvless://fixture-private-invalid", wantOut: "Subscription main: skipped 2 unsupported or invalid entries.\n"},
		{name: "not supported", status: 404, headers: http.Header{
			"X-Hwid-Active": {"true"}, "X-Hwid-Not-Supported": {"true"},
		}, wantFailure: "HWID is required or was not accepted"},
		{name: "blocked", status: 404, headers: http.Header{
			"X-Hwid-Active": {"true"}, "X-Hwid-Blocked": {"true"},
		}, wantFailure: "HWID is blocked"},
		{name: "device limit", status: 404, headers: http.Header{
			"X-Hwid-Active": {"true"}, "X-Hwid-Max-Devices-Reached": {"true"},
		}, wantFailure: "HWID device limit reached"},
		{name: "ordinary 404", status: 404, wantFailure: "subscription server returned HTTP 404"},
		{name: "active alone is not rejection", status: 404, headers: http.Header{
			"X-Hwid-Active": {"true"}, "X-Hwid-Limit": {"true"},
		}, wantFailure: "subscription server returned HTTP 404"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			const rawURL = "https://provider.test/fixture-private-token?token=fixture-private-query"
			body := scenario.body
			if body == "" {
				body = "fixture-private-response " + rawURL
			}
			var hwid string
			requests := 0
			transport := cliSubscriptionTransport(func(request *http.Request) (*http.Response, error) {
				requests++
				hwid = request.Header.Get("X-HWID")
				return &http.Response{
					StatusCode: scenario.status, Header: scenario.headers,
					Body: io.NopCloser(strings.NewReader(body)), Request: request,
				}, nil
			})
			app, store, paths, out, errOut := newHWIDTestApp(t, rawURL, transport)
			err := app.Run([]string{"sub", "add", "main"})
			if requests != 1 || len(hwid) != 64 {
				t.Fatal("subscription command did not send exactly one HWID-bearing request")
			}
			if out.String() != scenario.wantOut || errOut.Len() != 0 {
				t.Fatalf("command streams: stdout=%q stderr=%q", out.String(), errOut.String())
			}
			if scenario.wantFailure == "" {
				if err != nil {
					t.Fatal(err)
				}
				if err := app.Run([]string{"sub", "add", "main"}); err == nil || ExitCode(err) != 1 || requests != 1 {
					t.Fatal("repeated CLI add did not reject the existing source before HTTP")
				}
			} else {
				if err == nil || ExitCode(err) != 1 || !strings.Contains(err.Error(), "HTTP 404") || !strings.Contains(err.Error(), scenario.wantFailure) {
					t.Fatalf("error=%v, want operational failure %q", err, scenario.wantFailure)
				}
				if scenario.wantFailure == "subscription server returned HTTP 404" && err.Error() != scenario.wantFailure {
					t.Fatalf("ordinary HTTP error was reclassified: %v", err)
				}
			}
			catalog, readErr := store.Read()
			if readErr != nil {
				t.Fatal(readErr)
			}
			_, exists := catalog.Source("main")
			if exists != (scenario.wantFailure == "") {
				t.Fatal("catalog persistence disagrees with command success")
			}
			secret, secretErr := storage.NewSubscriptionIdentityStore(paths.SubscriptionIdentityFile).LoadOrCreate(context.Background())
			if secretErr != nil {
				t.Fatal(secretErr)
			}
			diagnostic := out.String() + errOut.String()
			if err != nil {
				diagnostic += err.Error()
			}
			for _, private := range []string{
				rawURL, "fixture-private", "provider.test", hwid, fmt.Sprintf("%x", secret), "123e4567", "vless://",
			} {
				if strings.Contains(diagnostic, private) {
					t.Fatal("CLI disclosed subscription, response or identity data")
				}
			}
		})
	}
}

func TestSubscriptionHWIDCLIInvalidUsageAndURLStayLazy(t *testing.T) {
	requests := 0
	app, _, paths, out, errOut := newHWIDTestApp(t, "http://provider.test/fixture-private-token", cliSubscriptionTransport(func(*http.Request) (*http.Response, error) {
		requests++
		return nil, errors.New("HTTP must not be reached")
	}))
	for _, args := range [][]string{
		{"sub", "add", "manual"},
		{"sub", "update", "manual"},
		{"sub", "add", "main", "extra"},
	} {
		if err := app.Run(args); err == nil || ExitCode(err) != 2 {
			t.Fatalf("invalid subscription usage %v: %v", args, err)
		}
	}
	if err := app.Run([]string{"sub", "add", "main"}); err == nil || ExitCode(err) != 1 {
		t.Fatalf("invalid subscription URL: %v", err)
	}
	if _, err := os.Lstat(paths.SubscriptionIdentityFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid command or URL initialized identity: %v", err)
	}
	if requests != 0 || out.Len() != 0 || errOut.Len() != 0 {
		t.Fatal("invalid subscription command produced HTTP or success output")
	}
}

func TestUsageErrorsUseExitCodeTwo(t *testing.T) {
	app, _, _, _ := newTestApp(t, "", cliTestLink)
	err := app.Run([]string{"use", "manual", "zero"})
	if err == nil || ExitCode(err) != 2 {
		t.Fatalf("error=%v exit=%d", err, ExitCode(err))
	}
}

func TestControlledRuntimeAndConfigCommands(t *testing.T) {
	root := t.TempDir()
	store := storage.NewStore(storage.Paths{
		DataDir:   filepath.Join(root, "data"),
		StateFile: filepath.Join(root, "data", "state.json"),
	})
	settings := storage.NewConfigStore(filepath.Join(root, "config", "config.json"))
	service := application.NewService(
		store, application.EndpointParserFunc(vless.Parse), nil, &fakeRunner{}, &fakeRunner{}, settings,
	)
	control := &fakeControl{logs: "event=\"manager_started\"\n"}
	out := &bytes.Buffer{}
	app := NewControlled(service, control, strings.NewReader(""), out, io.Discard, "test", func(string) (string, error) {
		return cliTestLink, nil
	})
	if err := app.Run([]string{"add", "home"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Run([]string{"use", "manual", "1"}); err != nil {
		t.Fatal(err)
	}
	status, err := service.Status()
	if err != nil {
		t.Fatal(err)
	}
	control.active = &application.ActiveRuntime{
		Source: "manual", Server: "home", EndpointID: status.Selected.EndpointID,
		Mode: application.RuntimeModeNormal,
		Port: 10808, XrayPath: "xray", Route: status.Route, Profile: status.Profile,
		RuleCount: len(status.Policy.Rules), DefaultRoute: status.Policy.Default,
		PolicyFingerprint: status.Policy.Fingerprint(),
	}
	control.startResult = *control.active
	control.reloadResult = *control.active

	out.Reset()
	if err := app.Run([]string{"status"}); err != nil {
		t.Fatal(err)
	}
	wantStatus := "Luch: running\nRoute: proxy\nProfile: default (0 rules, default: proxy)\nServer: [manual] home\nListen: 127.0.0.1:10808\n"
	if out.String() != wantStatus {
		t.Fatalf("status output = %q; want %q", out.String(), wantStatus)
	}

	out.Reset()
	if err := app.Run([]string{"config", "show"}); err != nil {
		t.Fatal(err)
	}
	if out.String() != "Port: 10808\nXray: xray\nCheck target: https://www.gstatic.com/generate_204\n" {
		t.Fatalf("config show output = %q", out.String())
	}
	out.Reset()
	if err := app.Run([]string{"config", "set", "port", "10900"}); err != nil {
		t.Fatal(err)
	}
	config, err := settings.Read()
	if err != nil {
		t.Fatal(err)
	}
	if config.Port != 10900 || !strings.Contains(out.String(), "Run luch reload") {
		t.Fatalf("config=%+v output=%q", config, out.String())
	}

	out.Reset()
	if err := app.Run([]string{"status"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Route: proxy") ||
		!strings.Contains(out.String(), "Profile: default (0 rules, default: proxy)") ||
		!strings.Contains(out.String(), "Server: [manual] home") ||
		!strings.Contains(out.String(), "Listen: 127.0.0.1:10808") ||
		!strings.Contains(out.String(), "Pending listen: 127.0.0.1:10900 (reload required)") ||
		strings.Contains(out.String(), "Configured mode:") ||
		strings.Contains(out.String(), "Active mode:") ||
		strings.Contains(out.String(), "Xray: xray") {
		t.Fatalf("controlled status output = %q", out.String())
	}

	for _, command := range [][]string{{"start"}, {"reload"}, {"stop"}, {"logs"}, {"run"}} {
		out.Reset()
		if err := app.Run(command); err != nil {
			t.Fatalf("%v: %v", command, err)
		}
		if command[0] != "logs" && out.Len() != 0 {
			t.Fatalf("%v acknowledgement = %q", command, out.String())
		}
	}
	if !control.stopped || !control.foregroundRun {
		t.Fatalf("control calls: stopped=%v foreground=%v", control.stopped, control.foregroundRun)
	}
	if control.startMode != application.RuntimeModeNormal {
		t.Fatalf("start mode = %q", control.startMode)
	}
}

func TestLogsArePrintedExactlyOnce(t *testing.T) {
	control := &fakeControl{logs: "event=\"manager_started\"\n"}
	out := &bytes.Buffer{}
	app := NewControlled(nil, control, strings.NewReader(""), out, io.Discard, "test", nil)
	if err := app.Run([]string{"logs"}); err != nil {
		t.Fatal(err)
	}
	if out.String() != control.logs {
		t.Fatalf("logs output = %q", out.String())
	}
}

func TestUseStoresOnlyWhenStoppedAndAppliesExpectedSelectionWhenRunning(t *testing.T) {
	root := t.TempDir()
	store := storage.NewStore(storage.Paths{
		DataDir: filepath.Join(root, "data"), StateFile: filepath.Join(root, "data", "state.json"),
	})
	service := application.NewService(
		store, application.EndpointParserFunc(vless.Parse), nil, nil, nil,
		storage.NewConfigStore(filepath.Join(root, "config", "config.json")),
	)
	if _, err := service.AddManual("one", cliTestLink); err != nil {
		t.Fatal(err)
	}
	secondLink := strings.Replace(cliTestLink, "example.com", "two.example", 1)
	if _, err := service.AddManual("two", secondLink); err != nil {
		t.Fatal(err)
	}
	first, err := service.Use("manual", 1)
	if err != nil {
		t.Fatal(err)
	}

	out := &bytes.Buffer{}
	stopped := &fakeControl{}
	app := NewControlled(service, stopped, strings.NewReader(""), out, io.Discard, "test", nil)
	if err := app.Run([]string{"use", "manual", "2"}); err != nil {
		t.Fatal(err)
	}
	if stopped.applyExpected != "" || out.Len() != 0 {
		t.Fatalf("stopped use output=%q expected=%q", out.String(), stopped.applyExpected)
	}

	second, err := service.Use("manual", 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Use("manual", 1); err != nil {
		t.Fatal(err)
	}
	running := &fakeControl{active: &application.ActiveRuntime{
		Source: "manual", Server: "one", EndpointID: first.EndpointID, Mode: application.RuntimeModeNormal,
	}}
	running.applyResult = &application.ActiveRuntime{
		Source: "manual", Server: "two", EndpointID: second.EndpointID, Mode: application.RuntimeModeNormal,
	}
	out.Reset()
	app = NewControlled(service, running, strings.NewReader(""), out, io.Discard, "test", nil)
	if err := app.Run([]string{"use", "manual", "2"}); err != nil {
		t.Fatal(err)
	}
	if running.applyExpected != second.EndpointID || out.Len() != 0 {
		t.Fatalf("running use output=%q expected=%q", out.String(), running.applyExpected)
	}
}

func TestUseApplyFailureKeepsDesiredSelectionAndReportsActiveServer(t *testing.T) {
	root := t.TempDir()
	store := storage.NewStore(storage.Paths{
		DataDir: filepath.Join(root, "data"), StateFile: filepath.Join(root, "data", "state.json"),
	})
	service := application.NewService(
		store, application.EndpointParserFunc(vless.Parse), nil, nil, nil,
		storage.NewConfigStore(filepath.Join(root, "config", "config.json")),
	)
	if _, err := service.AddManual("one", cliTestLink); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AddManual("two", strings.Replace(cliTestLink, "example.com", "two.example", 1)); err != nil {
		t.Fatal(err)
	}
	first, err := service.Use("manual", 1)
	if err != nil {
		t.Fatal(err)
	}
	oldActive := &application.ActiveRuntime{Source: "manual", Server: "one", EndpointID: first.EndpointID}
	control := &fakeControl{active: oldActive, applyResult: oldActive, applyErr: errors.New("candidate failed; previous runtime restored")}
	out := &bytes.Buffer{}
	app := NewControlled(service, control, strings.NewReader(""), out, io.Discard, "test", nil)
	err = app.Run([]string{"use", "manual", "2"})
	if err == nil || !strings.Contains(out.String(), "could not be applied to the running runtime") ||
		!strings.Contains(out.String(), "Active server remains [manual] one") {
		t.Fatalf("failed use output=%q error=%v", out.String(), err)
	}
	status, err := service.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status.Selected == nil || status.Selected.Name != "two" {
		t.Fatalf("desired selection after failed apply = %+v", status.Selected)
	}
}

func TestStartTUNPassesExplicitModeWithoutAcknowledgement(t *testing.T) {
	control := &fakeControl{startResult: application.ActiveRuntime{
		Source: "manual", Server: "home", Port: 10808,
		Mode: application.RuntimeModeTUN, Health: application.RuntimeHealthReady,
		TUNInterface: "luch0", IPv4Routing: application.RoutingReady,
		IPv6Routing: application.RoutingUnavailable,
		DNSPolicy:   application.DNSPolicyUnchangedSystem,
	}}
	out := &bytes.Buffer{}
	app := NewControlled(nil, control, strings.NewReader(""), out, io.Discard, "test", nil)
	if err := app.Run([]string{"start", "--tun"}); err != nil {
		t.Fatal(err)
	}
	if control.startMode != application.RuntimeModeTUN {
		t.Fatalf("start mode = %q", control.startMode)
	}
	if out.Len() != 0 {
		t.Fatalf("TUN start acknowledgement = %q", out.String())
	}
	if err := app.Run([]string{"start", "--unknown"}); err == nil || ExitCode(err) != 2 {
		t.Fatalf("invalid start flag error = %v", err)
	}
}

func TestTUNOutputRejectsUnknownTypedDNSState(t *testing.T) {
	control := &fakeControl{startResult: application.ActiveRuntime{
		Source: "manual", Server: "home", Port: 10808, Mode: application.RuntimeModeTUN,
		TUNInterface: "luch0", IPv4Routing: application.RoutingReady,
	}}
	app := NewControlled(nil, control, strings.NewReader(""), io.Discard, io.Discard, "test", nil)
	if err := app.Run([]string{"start", "--tun"}); err == nil || !strings.Contains(err.Error(), "unknown runtime DNS policy") {
		t.Fatalf("unknown DNS policy error = %v", err)
	}
}

func TestStoppedStatusReportsSuspiciousTUNStateWithoutCleanup(t *testing.T) {
	root := t.TempDir()
	service := application.NewService(
		storage.NewStore(storage.Paths{DataDir: filepath.Join(root, "data"), StateFile: filepath.Join(root, "data", "state.json")}),
		application.EndpointParserFunc(vless.Parse), nil, nil, nil,
		storage.NewConfigStore(filepath.Join(root, "config", "config.json")),
	)
	control := &fakeControl{stoppedTUN: application.StoppedTUNStatus{
		Kind: application.TUNResidueSuspicious, InterfacePresent: true, IPv4Routes: 1,
	}}
	out := &bytes.Buffer{}
	app := NewControlled(service, control, strings.NewReader(""), out, io.Discard, "test", nil)
	if err := app.Run([]string{"status"}); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"Luch: stopped", "suspicious unknown state", "no cleanup attempted",
		"TUN interface: luch0 present", "IPv4 TUN routes (main table): 1 present",
	} {
		if !strings.Contains(out.String(), expected) {
			t.Fatalf("stopped status missing %q: %q", expected, out.String())
		}
	}
}

func TestControlledStatusShowsConfiguredSelectionAndXrayDifferences(t *testing.T) {
	root := t.TempDir()
	store := storage.NewStore(storage.Paths{
		DataDir:   filepath.Join(root, "data"),
		StateFile: filepath.Join(root, "data", "state.json"),
	})
	settings := storage.NewConfigStore(filepath.Join(root, "config", "config.json"))
	service := application.NewService(store, application.EndpointParserFunc(vless.Parse), nil, nil, nil, settings)
	if _, err := service.AddManual("new", cliTestLink); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Use("manual", 1); err != nil {
		t.Fatal(err)
	}
	control := &fakeControl{active: &application.ActiveRuntime{
		Source: "manual", Server: "old", EndpointID: "old-id", Port: 10808, XrayPath: "/old/xray",
	}}
	out := &bytes.Buffer{}
	app := NewControlled(service, control, strings.NewReader(""), out, io.Discard, "test", nil)
	if err := app.Run([]string{"status"}); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"Server: [manual] new\n",
		"Active server: [manual] old (reload required)",
		"Active Xray: /old/xray",
		"Pending Xray: xray (reload required)",
	} {
		if !strings.Contains(out.String(), expected) {
			t.Fatalf("status missing %q: %q", expected, out.String())
		}
	}

	// A saved choice remains visible across capture modes and dormant policies;
	// only a real different active proxy endpoint calls for a reload warning.
	control.stoppedTUN.Kind = application.TUNResidueNone
	for _, scenario := range []struct {
		name       string
		active     *application.ActiveRuntime
		wantActive bool
	}{
		{name: "stopped"},
		{name: "direct", active: &application.ActiveRuntime{Route: domain.RouteDirect}},
		{name: "profile without proxy", active: &application.ActiveRuntime{Route: domain.RouteProxy}},
		{name: "TUN rollback", wantActive: true, active: &application.ActiveRuntime{
			Mode: application.RuntimeModeTUN, Route: domain.RouteProxy,
			Source: "manual", Server: "old", EndpointID: "old-id",
			Health: application.RuntimeHealthReady, TUNInterface: "luch0",
			IPv4Routing: application.RoutingReady, IPv6Routing: application.RoutingUnavailable,
			DNSPolicy: application.DNSPolicyUnchangedSystem,
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			control.active = scenario.active
			if control.active != nil {
				control.active.Port, control.active.XrayPath = 10808, "xray"
			}
			out.Reset()
			if err := app.Run([]string{"status"}); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "Server: [manual] new\n") ||
				strings.Contains(out.String(), "Selected:") || strings.Contains(out.String(), "not in use") ||
				strings.Contains(out.String(), "Pending server:") {
				t.Fatalf("unstable server selection: %q", out.String())
			}
			if strings.Contains(out.String(), "Active server:") != scenario.wantActive {
				t.Fatalf("incorrect active difference: %q", out.String())
			}
		})
	}

	// Removing a saved selection must not conceal the manager's old endpoint.
	if err := store.Update(func(catalog *domain.Catalog) error {
		catalog.Selected = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, active := range []*application.ActiveRuntime{
		{Route: domain.RouteProxy, Source: "manual", Server: "old", EndpointID: "old-id", Port: 10808, XrayPath: "xray"},
		{Route: domain.RouteDirect, Port: 10808, XrayPath: "xray"},
		nil,
	} {
		control.active = active
		out.Reset()
		if err := app.Run([]string{"status"}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "Server: none\n") {
			t.Fatalf("missing selection not shown: %q", out.String())
		}
		wantActive := active != nil && active.EndpointID != ""
		if strings.Contains(out.String(), "Active server: [manual] old (reload required)") != wantActive {
			t.Fatalf("removed selection hid active endpoint: %q", out.String())
		}
	}
}

func (r *fakeRunner) RunTarget(target application.RuntimeTarget) error {
	return r.Run(target.Endpoint, target.Settings.Port, target.Settings.XrayPath)
}
