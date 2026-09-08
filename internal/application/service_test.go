package application_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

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

type testRuntime interface {
	application.Runtime
	application.EndpointProber
}

type noopCheckGuard struct{}

func (noopCheckGuard) Close() error { return nil }

func (r *recordingRuntime) AcquireCheckGuard() (application.CheckGuard, error) {
	return noopCheckGuard{}, nil
}

func (r *recordingRuntime) Run(endpoint domain.Endpoint, _ int, _ string) error {
	r.run = endpoint
	if r.events != nil {
		*r.events = append(*r.events, "runtime")
	}
	return nil
}

func (r *recordingRuntime) Probe(_ context.Context, request application.ProbeRequest) (application.ProbeMeasurement, error) {
	r.checked = request.Endpoint
	return application.ProbeMeasurement{}, nil
}

type testCheckBatch struct {
	requests []application.ProbeRequest
	probe    func(context.Context, application.ProbeRequest) (application.ProbeMeasurement, error)
	close    func() error
}

func (b *testCheckBatch) Probe(ctx context.Context, index int) (application.ProbeMeasurement, error) {
	return b.probe(ctx, b.requests[index])
}

func (b *testCheckBatch) Close() error {
	if b.close != nil {
		return b.close()
	}
	return nil
}

func (r *recordingRuntime) PrepareCheck(_ context.Context, requests []application.ProbeRequest) (application.CheckBatch, error) {
	return &testCheckBatch{requests: requests, probe: r.Probe}, nil
}

func newService(t *testing.T, runtime testRuntime) (*application.Service, *storage.Store) {
	t.Helper()
	root := t.TempDir()
	store := storage.NewStore(storage.Paths{
		DataDir:   filepath.Join(root, "data"),
		StateFile: filepath.Join(root, "data", "state.json"),
	})
	settings := storage.NewConfigStore(filepath.Join(root, "config", "config.json"))
	service := application.NewService(
		store, application.EndpointParserFunc(vless.Parse), nil, runtime, runtime, settings,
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

	result, err := service.CheckEndpoint(context.Background(), domain.ManualSource, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Results) != 1 || result.Results[0].Name != "other" || runtime.checked.Name != "other" {
		t.Fatalf("checked endpoint = %+v runtime=%+v", result.Results, runtime.checked)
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

type scriptedProber struct {
	mu           sync.Mutex
	current      int
	maxCurrent   int
	calls        []string
	latencies    map[string]time.Duration
	errors       map[string]error
	release      <-chan struct{}
	prepared     int
	closed       int
	deadlines    []time.Time
	prepareErr   error
	closeErr     error
	hangNames    map[string]bool
	prepareDelay time.Duration
}

func (p *scriptedProber) PrepareCheck(ctx context.Context, requests []application.ProbeRequest) (application.CheckBatch, error) {
	p.prepared++
	if p.prepareDelay > 0 {
		select {
		case <-time.After(p.prepareDelay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if p.prepareErr != nil {
		return nil, p.prepareErr
	}
	return &testCheckBatch{requests: requests, probe: p.Probe, close: func() error {
		p.closed++
		return p.closeErr
	}}, nil
}

func (p *scriptedProber) AcquireCheckGuard() (application.CheckGuard, error) {
	return noopCheckGuard{}, nil
}

func (p *scriptedProber) Probe(ctx context.Context, request application.ProbeRequest) (application.ProbeMeasurement, error) {
	p.mu.Lock()
	p.current++
	if p.current > p.maxCurrent {
		p.maxCurrent = p.current
	}
	p.calls = append(p.calls, request.Endpoint.Name)
	deadline, _ := ctx.Deadline()
	p.deadlines = append(p.deadlines, deadline)
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.current--
		p.mu.Unlock()
	}()
	if p.release != nil && (p.hangNames == nil || p.hangNames[request.Endpoint.Name]) {
		select {
		case <-p.release:
		case <-ctx.Done():
			return application.ProbeMeasurement{}, ctx.Err()
		}
	}
	if err := p.errors[request.Endpoint.Name]; err != nil {
		return application.ProbeMeasurement{}, err
	}
	return application.ProbeMeasurement{Latency: p.latencies[request.Endpoint.Name]}, nil
}

func newProbeService(t *testing.T, prober application.EndpointProber, count int) (*application.Service, *storage.Store) {
	t.Helper()
	root := t.TempDir()
	store := storage.NewStore(storage.Paths{
		DataDir: filepath.Join(root, "data"), StateFile: filepath.Join(root, "data", "state.json"),
	})
	service := application.NewService(
		store, application.EndpointParserFunc(vless.Parse), nil, nil, prober,
		storage.NewConfigStore(filepath.Join(root, "config", "config.json")),
	)
	for number := 1; number <= count; number++ {
		link := strings.Replace(applicationTestLink, "example.com", fmt.Sprintf("server%d.example", number), 1)
		link = strings.Replace(link, "#Secret", fmt.Sprintf("#server%d", number), 1)
		if _, err := service.AddManual(fmt.Sprintf("server%d", number), link); err != nil {
			t.Fatal(err)
		}
	}
	return service, store
}

func TestCheckSourceSortsReadyByLatencyAndFailuresByNumber(t *testing.T) {
	prober := &scriptedProber{
		latencies: map[string]time.Duration{"server1": 30 * time.Millisecond, "server3": 10 * time.Millisecond},
		errors: map[string]error{
			"server2": application.NewProbeError(application.ProbeFailureNetwork, errors.New("offline")),
			"server4": application.NewProbeError(application.ProbeFailureTLS, errors.New("bad certificate")),
		},
	}
	service, _ := newProbeService(t, prober, 4)
	summary, err := service.CheckSource(context.Background(), domain.ManualSource, nil)
	var failed *application.CheckFailedError
	if !errors.As(err, &failed) || failed.Failed != 2 || failed.Total != 4 {
		t.Fatalf("check error = %v", err)
	}
	if summary.TargetHost != "www.gstatic.com" || summary.Succeeded != 2 || summary.Failed != 2 {
		t.Fatalf("summary = %+v", summary)
	}
	wantNames := []string{"server3", "server1", "server2", "server4"}
	wantFailures := []application.ProbeFailure{"", "", application.ProbeFailureNetwork, application.ProbeFailureTLS}
	for index := range wantNames {
		if summary.Results[index].Name != wantNames[index] || summary.Results[index].Failure != wantFailures[index] {
			t.Fatalf("result %d = %+v", index, summary.Results[index])
		}
	}
}

func TestCheckSourceStartsAllRowsTogetherInOneBatch(t *testing.T) {
	release := make(chan struct{})
	prober := &scriptedProber{latencies: map[string]time.Duration{}, errors: map[string]error{}, release: release}
	service, _ := newProbeService(t, prober, 23)
	done := make(chan error, 1)
	go func() {
		_, err := service.CheckSource(context.Background(), domain.ManualSource, nil)
		done <- err
	}()
	deadline := time.Now().Add(time.Second)
	for {
		prober.mu.Lock()
		current, maximum := prober.current, prober.maxCurrent
		prober.mu.Unlock()
		if current == 23 {
			if maximum != 23 {
				t.Fatalf("maximum concurrency = %d", maximum)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not all rows started concurrently: current=%d max=%d", current, maximum)
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	prober.mu.Lock()
	defer prober.mu.Unlock()
	if prober.maxCurrent != 23 || len(prober.calls) != 23 || prober.prepared != 1 || prober.closed != 1 {
		t.Fatalf("maximum=%d calls=%d", prober.maxCurrent, len(prober.calls))
	}
	for _, deadline := range prober.deadlines {
		if !deadline.Equal(prober.deadlines[0]) {
			t.Fatal("rows received different deadlines")
		}
	}
}

func TestCheckSourceCancellationReturnsCanceledRows(t *testing.T) {
	release := make(chan struct{})
	prober := &scriptedProber{latencies: map[string]time.Duration{}, errors: map[string]error{}, release: release}
	service, _ := newProbeService(t, prober, 5)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan application.CheckSummary, 1)
	go func() {
		summary, _ := service.CheckSource(ctx, domain.ManualSource, nil)
		done <- summary
	}()
	deadline := time.Now().Add(time.Second)
	for {
		prober.mu.Lock()
		started := len(prober.calls) == 5
		prober.mu.Unlock()
		if started {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("probes never started")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	summary := <-done
	if summary.Failed != 5 {
		t.Fatalf("summary=%+v", summary)
	}
	for _, result := range summary.Results {
		if result.Failure != application.ProbeFailureCanceled {
			t.Fatalf("canceled result = %+v", result)
		}
	}
}

func TestCheckSourcePreservesReadyRowsWhenSharedBudgetExpires(t *testing.T) {
	prober := &scriptedProber{
		latencies: map[string]time.Duration{"server1": time.Millisecond},
		release:   make(chan struct{}), hangNames: map[string]bool{"server2": true, "server3": true},
		prepareDelay: 50 * time.Millisecond,
	}
	service, _ := newProbeService(t, prober, 3)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	started := time.Now()
	summary, err := service.CheckSource(ctx, "manual", nil)
	if err == nil || summary.Succeeded != 1 || summary.Failed != 2 || summary.Results[0].Name != "server1" {
		t.Fatalf("summary=%+v error=%v", summary, err)
	}
	for _, result := range summary.Results[1:] {
		if result.Failure != application.ProbeFailureTimeout {
			t.Fatalf("failure=%s", result.Failure)
		}
	}
	if prober.prepared != 1 || prober.closed != 1 {
		t.Fatalf("prepare=%d close=%d", prober.prepared, prober.closed)
	}
	for _, deadline := range prober.deadlines {
		want, _ := ctx.Deadline()
		if !deadline.Equal(want) {
			t.Fatal("preparation reset work deadline")
		}
	}
	if time.Since(started) > time.Second {
		t.Fatal("shared deadline ignored")
	}
}

func TestCheckBatchFailureAndCleanupFailureReturnNonzero(t *testing.T) {
	for _, stage := range []string{"prepare", "cleanup"} {
		t.Run(stage, func(t *testing.T) {
			prober := &scriptedProber{}
			if stage == "prepare" {
				prober.prepareErr = errors.New("private-key")
			} else {
				prober.closeErr = errors.New("private-key")
			}
			service, _ := newProbeService(t, prober, 3)
			summary, err := service.CheckSource(context.Background(), "manual", nil)
			if err == nil || strings.Contains(err.Error(), "private-key") {
				t.Fatalf("unsafe or absent error=%v", err)
			}
			if len(summary.Results) != 3 {
				t.Fatal("missing result rows")
			}
			if stage == "prepare" && summary.Failed != 3 {
				t.Fatal("batch startup failure not reported")
			}
			if stage == "cleanup" && prober.closed != 1 {
				t.Fatal("cleanup not attempted")
			}
		})
	}
}

func (r *recordingRuntime) RunTarget(target application.RuntimeTarget) error {
	return r.Run(target.Endpoint, target.Settings.Port, target.Settings.XrayPath)
}
