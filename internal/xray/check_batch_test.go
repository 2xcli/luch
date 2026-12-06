package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/protocol/vless"
	"luch/internal/storage"
)

func TestCheckSourceAll23HangReturnsWithin15Seconds(t *testing.T) {
	var reached atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		reached.Add(1)
		<-req.Context().Done()
	}))
	defer target.Close()
	runtime, marker := newSyntheticProbeRuntime(t, "ignore-term")
	runtime.probeTLSConfig = target.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	root := t.TempDir()
	store := storage.NewStore(storage.Paths{DataDir: root, StateFile: filepath.Join(root, "state.json")})
	settingsPath := filepath.Join(root, "config.json")
	config, _ := json.Marshal(storage.Config{Port: 10808, XrayPath: marker.wrapper, CheckURL: target.URL})
	if err := os.WriteFile(settingsPath, config, 0o600); err != nil {
		t.Fatal(err)
	}
	service := application.NewService(store, application.EndpointParserFunc(vless.Parse), nil, nil, runtime, storage.NewConfigStore(settingsPath))
	for i := range 23 {
		if _, err := service.AddManual("server"+strconv.Itoa(i), fmt.Sprintf("vless://%s@server%d.example:443?security=none&type=tcp", probeTestUUID, i)); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.ReadFile(filepath.Join(root, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	summary, err := service.CheckSource(context.Background(), "manual", nil, nil)
	elapsed := time.Since(started)
	if err == nil || len(summary.Results) != 23 || summary.Failed != 23 || reached.Load() != 23 {
		t.Fatalf("failed=%d rows=%d reached=%d error=%v", summary.Failed, len(summary.Results), reached.Load(), err)
	}
	for _, row := range summary.Results {
		if row.Failure != application.ProbeFailureTimeout {
			t.Fatalf("failure=%s", row.Failure)
		}
	}
	if elapsed >= application.CheckOperationBudget {
		t.Fatalf("entire check took %s, want <15s", elapsed)
	}
	if elapsed < application.CheckWorkBudget {
		t.Fatalf("check ended before work budget: %s", elapsed)
	}
	assertProbeCleanup(t, runtime.runtimeDir, marker.pid)
	after, err := os.ReadFile(filepath.Join(root, "state.json"))
	if err != nil || string(before) != string(after) {
		t.Fatal("check changed catalog")
	}
	t.Logf("23 simultaneous hanging HTTPS requests, SIGTERM ignored, cleanup included: %s", elapsed)
}

func TestPreparedCheckKeepsRowFailuresAndCleansOnce(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer target.Close()
	runtime, marker := newSyntheticProbeRuntime(t, "proxy")
	runtime.probeTLSConfig = target.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	requests := []application.ProbeRequest{
		{Endpoint: domain.Endpoint{Protocol: "invalid"}, XrayPath: marker.wrapper, TargetURL: target.URL},
		{Endpoint: runtimeEndpoint(), XrayPath: marker.wrapper, TargetURL: target.URL},
		{Endpoint: runtimeEndpoint(), XrayPath: marker.wrapper, TargetURL: "http://invalid.example"},
	}
	batch, err := runtime.PrepareCheck(context.Background(), requests)
	if err != nil {
		t.Fatal(err)
	}
	defer batch.Close()
	_, err = batch.Probe(context.Background(), 0)
	assertProbeFailure(t, err, application.ProbeFailureXray)
	if _, err := batch.Probe(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	_, err = batch.Probe(context.Background(), 2)
	assertProbeFailure(t, err, application.ProbeFailureHTTP)
	if err := batch.Close(); err != nil {
		t.Fatal(err)
	}
	if err := batch.Close(); err != nil {
		t.Fatal(err)
	}
	assertProbeCleanup(t, runtime.runtimeDir, marker.pid)
}

func TestCheckPreparationHonorsCallerDeadline(t *testing.T) {
	runtime, marker := newSyntheticProbeRuntime(t, "validation-hang")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := runtime.PrepareCheck(ctx, []application.ProbeRequest{{Endpoint: runtimeEndpoint(), XrayPath: marker.wrapper, TargetURL: "https://example.com"}})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error=%v", err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("preparation exceeded caller budget")
	}
	assertProbeCleanup(t, runtime.runtimeDir, marker.pid)
}

func TestCheckDocument2000UniqueMappingsAndCoreValidation(t *testing.T) {
	doc := checkDocument{document: document{Log: logConfig{LogLevel: "warning"}}}
	for i := range 2000 {
		endpointDoc, err := renderDocument(runtimeEndpoint(), 20000+i, nil)
		if err != nil {
			t.Fatal(err)
		}
		doc.add(i, endpointDoc)
	}
	for i, rule := range doc.Routing.Rules {
		if len(rule.InboundTags) != 1 || rule.InboundTags[0] != doc.Inbounds[i].Tag || rule.OutboundTag != doc.Outbounds[i].Tag || doc.Inbounds[i].Listen != loopbackAddress || doc.Inbounds[i].Port != 20000+i {
			t.Fatalf("incorrect mapping for row %d", i)
		}
		if i > 0 && (doc.Inbounds[i].Tag == doc.Inbounds[i-1].Tag || doc.Outbounds[i].Tag == doc.Outbounds[i-1].Tag) {
			t.Fatal("duplicate tag")
		}
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray not installed; mapping assertions passed")
	}
	path := filepath.Join(t.TempDir(), "batch.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), application.CheckWorkBudget)
	defer cancel()
	command := exec.CommandContext(ctx, executable, "run", "-test", "-c", path)
	command.Env = withoutProxyVariables(os.Environ())
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("2000-row core validation: %v: %s", err, output)
	}
}

// All probes must use their mapped outbound, even when the first outbound is
// valid. A missing rule would falsely turn invalid credentials into success.
func assertRealMixedBatch(t *testing.T, runtime *Runtime, executable, target string, valid, invalid, hanging domain.Endpoint) {
	t.Helper()
	requests := make([]application.ProbeRequest, 23)
	for i := range requests {
		requests[i] = application.ProbeRequest{Endpoint: valid, XrayPath: executable, TargetURL: target}
	}
	requests[7].Endpoint, requests[19].Endpoint = invalid, hanging
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	batch, err := runtime.PrepareCheck(ctx, requests)
	if err != nil {
		t.Fatal(err)
	}
	defer batch.Close()
	prepared := batch.(*preparedCheck)
	pid := prepared.session.command.Process.Pid
	errorsByRow := make([]error, len(requests))
	var group sync.WaitGroup
	for i := range requests {
		group.Go(func() { _, errorsByRow[i] = batch.Probe(ctx, i) })
	}
	group.Wait()
	for i, err := range errorsByRow {
		if i == 7 || i == 19 {
			if err == nil {
				t.Fatalf("row %d bypassed its failing outbound", i)
			}
		} else if err != nil {
			t.Fatalf("valid row %d failed: %v", i, err)
		}
	}
	if err := batch.Close(); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(t.TempDir(), "batch.pid")
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(pid)), 0o600); err != nil {
		t.Fatal(err)
	}
	assertProbeCleanup(t, runtime.runtimeDir, pidFile)
}
