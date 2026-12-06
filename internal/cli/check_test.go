package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"text/tabwriter"
	"time"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/storage"
)

type streamCheckRunner struct {
	fakeRunner
	probe      func(context.Context, application.ProbeRequest) (application.ProbeMeasurement, error)
	close      func() error
	prepareErr error
	prepared   int
	closed     int
}

func (r *streamCheckRunner) PrepareCheck(_ context.Context, requests []application.ProbeRequest) (application.CheckBatch, error) {
	r.prepared++
	if r.prepareErr != nil {
		return nil, r.prepareErr
	}
	return &streamCheckBatch{runner: r, requests: requests}, nil
}

type streamCheckBatch struct {
	runner   *streamCheckRunner
	requests []application.ProbeRequest
}

func (b *streamCheckBatch) Probe(ctx context.Context, index int) (application.ProbeMeasurement, error) {
	if b.runner.probe != nil {
		return b.runner.probe(ctx, b.requests[index])
	}
	return application.ProbeMeasurement{Latency: time.Millisecond}, nil
}

func (b *streamCheckBatch) Close() error {
	b.runner.closed++
	if b.runner.close != nil {
		return b.runner.close()
	}
	return nil
}

type checkWriterFunc func([]byte) (int, error)

func (write checkWriterFunc) Write(data []byte) (int, error) { return write(data) }

func addStreamCheckRows(t *testing.T, store *storage.Store, names ...string) {
	t.Helper()
	for i, name := range names {
		row := domain.Endpoint{
			ID: fmt.Sprintf("stream-%d", i), Name: name, Protocol: domain.ProtocolVLESS,
			Address: "synthetic.example:443", Link: "vless://synthetic",
		}
		if err := store.Update(func(c *domain.Catalog) error { return c.AddManual(row) }); err != nil {
			t.Fatal(err)
		}
	}
}

func releaseCheckGate(gate chan struct{}) {
	select {
	case <-gate:
	default:
		close(gate)
	}
}

func nextCheckLine(t *testing.T, lines <-chan string) string {
	t.Helper()
	select {
	case line, ok := <-lines:
		if !ok {
			t.Fatal("stdout closed before expected line")
		}
		return line
	case <-time.After(3 * time.Second):
		t.Fatal("completed output line was not visible")
		return ""
	}
}

func TestCheckStreamsToPipeBeforeOtherProbeAndCleanupFinish(t *testing.T) {
	first, second, cleanup := make(chan struct{}), make(chan struct{}), make(chan struct{})
	started := make(chan string, 2)
	cleanupStarted, cleanupFinished := make(chan struct{}), make(chan struct{})
	runner := &streamCheckRunner{
		probe: func(ctx context.Context, request application.ProbeRequest) (application.ProbeMeasurement, error) {
			started <- request.Endpoint.Name
			gate, latency := first, 10*time.Millisecond
			if request.Endpoint.Name == "server2" {
				gate, latency = second, 200*time.Millisecond
			}
			select {
			case <-gate:
				return application.ProbeMeasurement{Latency: latency}, nil
			case <-ctx.Done():
				return application.ProbeMeasurement{}, ctx.Err()
			}
		},
		close: func() error { close(cleanupStarted); <-cleanup; close(cleanupFinished); return nil },
	}
	app, store, _, errOut := newTestAppWith(t, "", "", runner, nil)
	addStreamCheckRows(t, store, "server1", "server2")
	if _, err := app.service.Use("manual", 1); err != nil {
		t.Fatal(err)
	}
	before, _ := store.Read()
	reader, writer := io.Pipe()
	app.out = checkWriterFunc(func(data []byte) (int, error) {
		if !bytes.HasSuffix(data, []byte("\n")) || bytes.Count(data, []byte("\n")) != 1 {
			t.Errorf("not one complete output line: %q", data)
		}
		if bytes.HasPrefix(data, []byte("Ready:")) {
			select {
			case <-cleanupFinished:
			default:
				t.Error("footer preceded cleanup")
			}
		}
		return writer.Write(data)
	})
	lines := make(chan string, 8)
	go func() {
		defer close(lines)
		input := bufio.NewReader(reader)
		for {
			line, err := input.ReadString('\n')
			if line != "" {
				lines <- line
			}
			if err != nil {
				return
			}
		}
	}()
	done := make(chan error, 1)
	go func() {
		err := app.Run([]string{"check", "manual"})
		writer.Close()
		done <- err
	}()
	t.Cleanup(func() {
		releaseCheckGate(first)
		releaseCheckGate(second)
		releaseCheckGate(cleanup)
		reader.Close()
		writer.Close()
	})
	transcript := nextCheckLine(t, lines) + nextCheckLine(t, lines)
	for range 2 {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("both network probes did not start concurrently")
		}
	}
	close(second)
	fast := nextCheckLine(t, lines)
	if !strings.HasPrefix(fast, "2 ") || !strings.Contains(fast, "server2") || !strings.Contains(fast, "200ms") {
		t.Fatalf("wrong first completed row: %q", fast)
	}
	select {
	case <-first:
		t.Fatal("blocked probe was released too early")
	case err := <-done:
		t.Fatalf("command returned while first probe was blocked: %v", err)
	default:
	}
	close(first)
	slow := nextCheckLine(t, lines)
	if !strings.HasPrefix(slow, "1 ") || !strings.Contains(slow, "10ms") {
		t.Fatalf("row was latency-sorted or renumbered: %q", slow)
	}
	select {
	case <-cleanupStarted:
	case <-time.After(time.Second):
		t.Fatal("cleanup did not start")
	}
	select {
	case line := <-lines:
		t.Fatalf("output before cleanup finished: %q", line)
	case err := <-done:
		t.Fatalf("command returned before cleanup: %v", err)
	default:
	}
	close(cleanup)
	transcript += fast + slow + nextCheckLine(t, lines)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for line := range lines {
		transcript += line
	}
	if strings.Count(transcript, "Target:") != 1 || strings.Count(transcript, "LATENCY/FAILURE") != 1 ||
		strings.Count(transcript, "[manual] server1") != 1 || strings.Count(transcript, "[manual] server2") != 1 ||
		strings.Count(transcript, "Ready: 2; failed: 0.") != 1 || errOut.Len() != 0 {
		t.Fatalf("duplicate/missing rows or stream leakage:\n%s\nstderr=%s", transcript, errOut)
	}
	after, _ := store.Read()
	beforeJSON, _ := json.Marshal(before)
	afterJSON, _ := json.Marshal(after)
	if !bytes.Equal(beforeJSON, afterJSON) {
		t.Fatal("streaming check changed catalog or selection")
	}
	t.Logf("actual pipe output (200ms completes before 10ms):\n%s", transcript)
}

func TestCheckOutputPreservesExistingRuneAlignmentAndLatency(t *testing.T) {
	rows := []application.ProbeResult{
		{Source: "manual", Number: 1, Name: "Москва", Status: application.ProbeStatusReady, Latency: 200 * time.Microsecond},
		{Source: "manual", Number: 2, Name: strings.Repeat("Длинное-東京-", 8), Status: application.ProbeStatusReady, Latency: 2600 * time.Microsecond},
		{Source: "manual", Number: 22, Name: "emoji 🌍", Status: application.ProbeStatusFailed, Failure: application.ProbeFailureTimeout},
	}
	var actual, prior bytes.Buffer
	output := checkOutput{out: &actual}
	if err := output.start("fixture.example", rows); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(&prior, "Target: fixture.example")
	table := tabwriter.NewWriter(&prior, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "#\tSERVER\tSTATUS\tLATENCY/FAILURE")
	for i, row := range rows {
		if err := output.result(row); err != nil {
			t.Fatal(err)
		}
		details := []string{"1ms", "3ms", "timeout"}
		fmt.Fprintf(table, "%d\t[%s] %s\t%s\t%s\n", row.Number, row.Source, row.Name, row.Status, details[i])
	}
	if err := table.Flush(); err != nil {
		t.Fatal(err)
	}
	if actual.String() != prior.String() {
		t.Fatalf("alignment changed:\nactual:\n%s\nprior:\n%s", &actual, &prior)
	}
	t.Logf("actual long/Unicode output:\n%s", &actual)
}

func TestCheckWriterErrorsCancelWorkersAndPreserveCleanupError(t *testing.T) {
	for _, stage := range []string{"target", "header", "row", "short-row", "footer"} {
		t.Run(stage, func(t *testing.T) {
			workerDone := make(chan struct{})
			runner := &streamCheckRunner{
				probe: func(ctx context.Context, request application.ProbeRequest) (application.ProbeMeasurement, error) {
					if request.Endpoint.Name == "server2" && (stage == "row" || stage == "short-row") {
						<-ctx.Done()
						close(workerDone)
						return application.ProbeMeasurement{}, ctx.Err()
					}
					return application.ProbeMeasurement{Latency: time.Millisecond}, nil
				},
				close: func() error { return errors.New("private-secret-cleanup-path") },
			}
			app, store, _, _ := newTestAppWith(t, "", "", runner, nil)
			addStreamCheckRows(t, store, "server1", "server2")
			outputErr := errors.New("synthetic output failure")
			failed := false
			app.out = checkWriterFunc(func(data []byte) (int, error) {
				if failed {
					t.Error("writer retried after failure")
				}
				match := (stage == "target" && bytes.HasPrefix(data, []byte("Target:"))) ||
					(stage == "header" && bytes.HasPrefix(data, []byte("#"))) ||
					((stage == "row" || stage == "short-row") && bytes.Contains(data, []byte("[manual] server1"))) ||
					(stage == "footer" && bytes.HasPrefix(data, []byte("Ready:")))
				if match {
					failed = true
					if stage == "short-row" {
						return len(data) - 1, nil
					}
					return 0, outputErr
				}
				return len(data), nil
			})
			err := app.Run([]string{"check", "manual"})
			want := outputErr
			if stage == "short-row" {
				want = io.ErrShortWrite
			}
			if !failed || !errors.Is(err, want) || ExitCode(err) != 1 || strings.Contains(err.Error(), "private-secret") {
				t.Fatalf("failed=%v error=%v", failed, err)
			}
			if stage == "target" || stage == "header" {
				if runner.prepared != 0 || runner.closed != 0 {
					t.Fatal("header failure started runtime")
				}
			} else if runner.closed != 1 || !strings.Contains(err.Error(), "check resource cleanup failed") {
				t.Fatalf("cleanup lost: closed=%d error=%v", runner.closed, err)
			}
			if stage == "row" || stage == "short-row" {
				select {
				case <-workerDone:
				default:
					t.Fatal("returned before canceled worker finished")
				}
			}
		})
	}
}

type checkJSONDocument struct {
	SchemaVersion int    `json:"schema_version"`
	TargetHost    string `json:"target_host"`
	Results       []struct {
		Source    string  `json:"source"`
		Number    int     `json:"number"`
		Name      string  `json:"name"`
		Status    string  `json:"status"`
		LatencyMS *int64  `json:"latency_ms"`
		Failure   *string `json:"failure"`
	} `json:"results"`
	Succeeded int `json:"succeeded"`
	Failed    int `json:"failed"`
}

func decodeCheckJSON(t *testing.T, data string) checkJSONDocument {
	t.Helper()
	if !strings.HasSuffix(data, "\n") || strings.Count(data, "\n") != 1 {
		t.Fatalf("JSON is not one newline-terminated record: %q", data)
	}
	decoder := json.NewDecoder(strings.NewReader(data))
	decoder.DisallowUnknownFields()
	var result checkJSONDocument
	if err := decoder.Decode(&result); err != nil {
		t.Fatalf("invalid JSON contract: %v: %s", err, data)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		t.Fatalf("extra JSON/stdout: %v: %s", err, data)
	}
	if result.SchemaVersion != 1 || result.TargetHost != "www.gstatic.com" || result.Results == nil {
		t.Fatalf("incomplete schema: %+v", result)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(data), &fields); err != nil || len(fields) != 5 {
		t.Fatalf("wrong top-level fields: %v %v", fields, err)
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(fields["results"], &rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if len(row) != 6 || row["latency_ms"] == nil || row["failure"] == nil {
			t.Fatalf("missing explicit nullable fields: %v", row)
		}
	}
	return result
}

func TestCheckJSONAllFormsUseFinalVersionedSummary(t *testing.T) {
	for _, form := range []string{"selected", "source", "endpoint"} {
		t.Run(form, func(t *testing.T) {
			runner := &streamCheckRunner{probe: func(_ context.Context, request application.ProbeRequest) (application.ProbeMeasurement, error) {
				switch request.Endpoint.Name {
				case "server1":
					return application.ProbeMeasurement{Latency: 20400 * time.Microsecond}, nil
				case "сервер2 🌍":
					return application.ProbeMeasurement{Latency: 200 * time.Microsecond}, nil
				default:
					return application.ProbeMeasurement{}, application.NewProbeError(application.ProbeFailureTLS, errors.New("private-credential"))
				}
			}}
			app, store, out, errOut := newTestAppWith(t, "", "", runner, nil)
			source := domain.Source{Name: "fixture", Kind: domain.SourceSubscription, SubscriptionURL: "https://fixture.invalid/sub"}
			for i, name := range []string{"server1", "сервер2 🌍", "server3"} {
				source.Endpoints = append(source.Endpoints, domain.Endpoint{
					ID: fmt.Sprintf("stream-%d", i), Name: name, Protocol: domain.ProtocolVLESS,
					Address: "synthetic.example:443", Link: "vless://synthetic",
				})
			}
			if err := store.Update(func(c *domain.Catalog) error { return c.AddSource(source) }); err != nil {
				t.Fatal(err)
			}
			if _, err := app.service.Use("fixture", 2); err != nil {
				t.Fatal(err)
			}
			args, numbers, failed := []string{"check", "--json"}, []int{2}, 0
			switch form {
			case "source":
				args, numbers, failed = []string{"check", "fixture", "--json"}, []int{2, 1, 3}, 1
			case "endpoint":
				args, numbers, failed = []string{"check", "fixture", "3", "--json"}, []int{3}, 1
			}
			err := app.Run(args)
			if (err != nil) != (failed > 0) || (err != nil && ExitCode(err) != 1) || runner.closed != 1 || errOut.Len() != 0 {
				t.Fatalf("error=%v closed=%d stderr=%s", err, runner.closed, errOut)
			}
			result := decodeCheckJSON(t, out.String())
			if len(result.Results) != len(numbers) || result.Failed != failed || result.Succeeded != len(numbers)-failed {
				t.Fatalf("summary=%+v", result)
			}
			for i, row := range result.Results {
				if row.Source != "fixture" || row.Number != numbers[i] {
					t.Fatalf("source/number changed: %+v", row)
				}
				if row.Number == 3 {
					if row.Status != "failed" || row.LatencyMS != nil || row.Failure == nil || *row.Failure != "tls" {
						t.Fatalf("failed null semantics: %+v", row)
					}
				} else {
					wantMS := int64(20)
					if row.Number == 2 {
						wantMS = 1
						if row.Name != "сервер2 🌍" {
							t.Fatal("Unicode name did not roundtrip")
						}
					}
					if row.Status != "ready" || row.LatencyMS == nil || *row.LatencyMS != wantMS || row.Failure != nil {
						t.Fatalf("ready ms/null semantics: %+v", row)
					}
				}
			}
			if strings.Contains(out.String(), "private-credential") || strings.Contains(out.String(), "Target:") || strings.Contains(out.String(), "Ready:") {
				t.Fatal("human/secret stdout leakage", out)
			}
			catalog, _ := store.Read()
			if catalog.Selected == nil || catalog.Selected.EndpointID != "stream-1" {
				t.Fatal("JSON check changed selection")
			}
			t.Logf("actual %s JSON: %s", form, out)
		})
	}
}

func TestCheckJSONWaitsForCleanupAndHandlesOutputFailure(t *testing.T) {
	for _, failure := range []string{"none", "write", "short"} {
		t.Run(failure, func(t *testing.T) {
			probeGate, cleanupGate := make(chan struct{}), make(chan struct{})
			started, cleaning, cleaned := make(chan struct{}), make(chan struct{}), make(chan struct{})
			runner := &streamCheckRunner{
				probe: func(ctx context.Context, _ application.ProbeRequest) (application.ProbeMeasurement, error) {
					close(started)
					select {
					case <-probeGate:
						return application.ProbeMeasurement{}, nil
					case <-ctx.Done():
						return application.ProbeMeasurement{}, ctx.Err()
					}
				},
				close: func() error {
					close(cleaning)
					<-cleanupGate
					close(cleaned)
					if failure != "none" {
						return errors.New("private-secret-cleanup-path")
					}
					return nil
				},
			}
			app, store, _, _ := newTestAppWith(t, "", "", runner, nil)
			addStreamCheckRows(t, store, "server1")
			writes := make(chan string, 4)
			outputErr := errors.New("JSON writer failed")
			app.out = checkWriterFunc(func(data []byte) (int, error) {
				select {
				case <-cleaned:
				default:
					t.Error("JSON written before cleanup")
				}
				writes <- string(data)
				if failure == "write" {
					return 0, outputErr
				}
				if failure == "short" {
					return len(data) - 1, nil
				}
				return len(data), nil
			})
			done := make(chan error, 1)
			go func() { done <- app.Run([]string{"check", "--json", "manual"}) }()
			t.Cleanup(func() { releaseCheckGate(probeGate); releaseCheckGate(cleanupGate) })
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("probe did not start")
			}
			select {
			case row := <-writes:
				t.Fatalf("progressive JSON: %s", row)
			default:
			}
			close(probeGate)
			select {
			case <-cleaning:
			case <-time.After(time.Second):
				t.Fatal("cleanup did not start")
			}
			select {
			case row := <-writes:
				t.Fatalf("JSON before cleanup: %s", row)
			default:
			}
			close(cleanupGate)
			err := <-done
			result := decodeCheckJSON(t, <-writes)
			if result.Results[0].LatencyMS == nil || *result.Results[0].LatencyMS != 0 {
				t.Fatal("actual zero latency changed", result)
			}
			want := error(nil)
			if failure == "write" {
				want = outputErr
			} else if failure == "short" {
				want = io.ErrShortWrite
			}
			if (err != nil) != (want != nil) || (want != nil && (!errors.Is(err, want) || ExitCode(err) != 1)) || len(writes) != 0 || runner.closed != 1 {
				t.Fatalf("error=%v extra writes=%d closed=%d", err, len(writes), runner.closed)
			}
			if want != nil && (!strings.Contains(err.Error(), "check resource cleanup failed") || strings.Contains(err.Error(), "private-secret")) {
				t.Fatalf("JSON lost safe cleanup error when output also failed: %v", err)
			}
		})
	}
}

func TestCheckJSONFailureCategoriesAndCleanupBoundary(t *testing.T) {
	for _, failure := range []string{"canceled", "timeout", "prepare", "cleanup"} {
		t.Run(failure, func(t *testing.T) {
			runner := &streamCheckRunner{}
			switch failure {
			case "canceled":
				runner.probe = func(context.Context, application.ProbeRequest) (application.ProbeMeasurement, error) {
					return application.ProbeMeasurement{}, context.Canceled
				}
			case "timeout":
				runner.probe = func(context.Context, application.ProbeRequest) (application.ProbeMeasurement, error) {
					return application.ProbeMeasurement{}, context.DeadlineExceeded
				}
			case "prepare":
				runner.prepareErr = errors.New("private-key")
			case "cleanup":
				runner.close = func() error { return errors.New("private-key") }
			}
			app, store, out, _ := newTestAppWith(t, "", "", runner, nil)
			addStreamCheckRows(t, store, "server1")
			err := app.Run([]string{"check", "--json", "manual"})
			if err == nil || ExitCode(err) != 1 || strings.Contains(err.Error(), "private-key") {
				t.Fatalf("error=%v", err)
			}
			result := decodeCheckJSON(t, out.String())
			row := result.Results[0]
			if failure == "cleanup" {
				if result.Failed != 0 || result.Succeeded != 1 || row.Status != "ready" || row.Failure != nil || runner.closed != 1 {
					t.Fatalf("cleanup must not rewrite probe results: %+v", result)
				}
			} else {
				want := failure
				if failure == "prepare" {
					want = "xray"
				}
				if result.Failed != 1 || row.Failure == nil || *row.Failure != want || row.LatencyMS != nil {
					t.Fatalf("failure=%s result=%+v", failure, result)
				}
			}
		})
	}
}

func TestCheckJSONUsageAndPreflightHaveNoArtifact(t *testing.T) {
	for _, args := range [][]string{
		{"--json", "--json"}, {"--unknown"}, {"manual", "--unknown"}, {"--json", "manual", "0"},
		{"--json", "manual", "1", "extra"}, {"--json", "manual", "--json", "1"},
	} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			runner := &streamCheckRunner{}
			app, _, out, _ := newTestAppWith(t, "", "", runner, nil)
			err := app.Run(append([]string{"check"}, args...))
			if err == nil || ExitCode(err) != 2 || out.Len() != 0 || runner.prepared != 0 {
				t.Fatalf("error=%v stdout=%s prepared=%d", err, out, runner.prepared)
			}
		})
	}
	for _, args := range [][]string{{"check", "--json"}, {"check", "--json", "missing"}} {
		app, _, out, _ := newTestAppWith(t, "", "", &streamCheckRunner{}, nil)
		err := app.Run(args)
		if err == nil || ExitCode(err) != 1 || out.Len() != 0 {
			t.Fatalf("preflight error=%v stdout=%s", err, out)
		}
	}
}

func TestCheckBrokenStdoutCancelsAndCleans(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"human", "json"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, executable, "-test.run=^TestCheckBrokenStdoutHelper$")
			command.Env = append(os.Environ(), "LUCH_CHECK_BROKEN_STDOUT="+mode, "LUCH_CHECK_PIPE_ROOT="+root, "TMPDIR="+root)
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			defer writer.Close()
			gateReader, gateWriter, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer gateReader.Close()
			defer gateWriter.Close()
			var stderr bytes.Buffer
			command.Stdin, command.Stdout, command.Stderr = gateReader, writer, &stderr
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			writer.Close()
			gateReader.Close()
			if mode == "human" {
				// Let Start finish, then break the real fd 1 pipe before the
				// first row is released from inherited stdin.
				input := bufio.NewReader(reader)
				for range 2 {
					if _, err := input.ReadString('\n'); err != nil {
						t.Fatalf("read initial check header: %v", err)
					}
				}
			}
			reader.Close()
			if _, err := gateWriter.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			gateWriter.Close()
			waitErr := command.Wait()
			var exit *exec.ExitError
			if !errors.As(waitErr, &exit) || exit.ExitCode() != 1 {
				t.Fatalf("broken stdout did not return ordinary failure: %v stderr=%s", waitErr, &stderr)
			}
			for _, name := range []string{"worker", "cleanup"} {
				if _, err := os.Stat(filepath.Join(root, name)); err != nil {
					t.Fatalf("broken stdout skipped %s: %v stderr=%s", name, err, &stderr)
				}
			}
			if stderr.Len() != 0 {
				t.Fatalf("unexpected helper diagnostic: %s", &stderr)
			}
		})
	}
}

func TestCheckBrokenStdoutHelper(t *testing.T) {
	mode := os.Getenv("LUCH_CHECK_BROKEN_STDOUT")
	if mode == "" {
		return
	}
	root := os.Getenv("LUCH_CHECK_PIPE_ROOT")
	runner := &streamCheckRunner{
		probe: func(ctx context.Context, request application.ProbeRequest) (application.ProbeMeasurement, error) {
			if request.Endpoint.Name == "server1" {
				var gate [1]byte
				if _, err := os.Stdin.Read(gate[:]); err != nil {
					return application.ProbeMeasurement{}, err
				}
			} else {
				if mode == "human" {
					<-ctx.Done()
				}
				if err := os.WriteFile(filepath.Join(root, "worker"), []byte("done"), 0o600); err != nil {
					return application.ProbeMeasurement{}, err
				}
				if mode == "human" {
					return application.ProbeMeasurement{}, ctx.Err()
				}
			}
			return application.ProbeMeasurement{Latency: time.Millisecond}, nil
		},
		close: func() error {
			if _, err := os.Stat(filepath.Join(root, "worker")); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(root, "cleanup"), []byte("done"), 0o600)
		},
	}
	app, store, _, _ := newTestAppWith(t, "", "", runner, nil)
	addStreamCheckRows(t, store, "server1", "server2")
	app.out = os.Stdout // fd 1 is essential: a generic io.Pipe does not raise SIGPIPE.
	args := []string{"check", "manual"}
	if mode == "json" {
		args = append(args, "--json")
	}
	err := app.Run(args)
	if !errors.Is(err, syscall.EPIPE) {
		fmt.Fprintf(os.Stderr, "expected EPIPE, got %v\n", err)
		os.Exit(3)
	}
	os.Exit(ExitCode(err))
}

func TestCheckAuxiliaryBrokenPipeDoesNotCancelRows(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"human", "json"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, executable, "-test.run=^TestCheckAuxiliaryBrokenPipeHelper$")
			command.Env = append(os.Environ(), "LUCH_CHECK_AUX_PIPE="+mode, "TMPDIR="+root)
			var stdout, stderr bytes.Buffer
			command.Stdout, command.Stderr = &stdout, &stderr
			if err := command.Run(); err != nil {
				t.Fatalf("auxiliary EPIPE affected healthy stdout/check: %v\nstdout=%s\nstderr=%s", err, &stdout, &stderr)
			}
			if stderr.Len() != 0 {
				t.Fatalf("unexpected auxiliary helper diagnostic: %s", &stderr)
			}
			if mode == "json" {
				result := decodeCheckJSON(t, stdout.String())
				if result.Succeeded != 2 || result.Failed != 0 || len(result.Results) != 2 {
					t.Fatalf("auxiliary SIGPIPE changed JSON rows: %+v", result)
				}
				for _, row := range result.Results {
					if row.Status != "ready" || row.Failure != nil {
						t.Fatalf("auxiliary SIGPIPE canceled row: %+v", row)
					}
				}
			} else if strings.Count(stdout.String(), "ready") != 2 ||
				!strings.HasSuffix(stdout.String(), "Ready: 2; failed: 0.\n") {
				t.Fatalf("auxiliary SIGPIPE changed human rows: %s", &stdout)
			}
			t.Logf("healthy %s stdout after auxiliary OS-pipe EPIPE:\n%s", mode, &stdout)
		})
	}
}

func TestCheckAuxiliaryBrokenPipeHelper(t *testing.T) {
	mode := os.Getenv("LUCH_CHECK_AUX_PIPE")
	if mode == "" {
		return
	}
	delivered := make(chan os.Signal, 1)
	signal.Notify(delivered, syscall.SIGPIPE)
	defer signal.Stop(delivered)
	started, canceled := make(chan struct{}, 2), make(chan struct{}, 2)
	release := make(chan struct{})
	runner := &streamCheckRunner{
		probe: func(ctx context.Context, _ application.ProbeRequest) (application.ProbeMeasurement, error) {
			started <- struct{}{}
			select {
			case <-release:
				if ctx.Err() == nil {
					return application.ProbeMeasurement{Latency: time.Millisecond}, nil
				}
			case <-ctx.Done():
			}
			canceled <- struct{}{}
			return application.ProbeMeasurement{}, ctx.Err()
		},
	}
	app, store, _, _ := newTestAppWith(t, "", "", runner, nil)
	addStreamCheckRows(t, store, "server1", "server2")
	app.out = os.Stdout
	args := []string{"check", "manual"}
	if mode == "json" {
		args = append(args, "--json")
	}
	done := make(chan error, 1)
	go func() { done <- app.Run(args) }()
	// Both probes are pending, so check's own signal handling is installed.
	for range 2 {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("auxiliary helper probes did not start")
		}
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	reader.Close()
	defer writer.Close()
	for range 2 {
		if _, err := writer.Write([]byte{1}); !errors.Is(err, syscall.EPIPE) {
			t.Fatalf("auxiliary OS pipe did not return EPIPE: %v", err)
		}
		select {
		case <-delivered:
		case <-time.After(time.Second):
			t.Fatal("actual auxiliary SIGPIPE was not observed")
		}
	}
	signal.Stop(delivered) // Delivery barrier; do not infer receipt from a sleep.
	// Keep probes gated after positive receipt to catch asynchronous context
	// cancellation. This bounded negative check is not the event synchronization.
	select {
	case <-canceled:
		err := <-done
		fmt.Fprintf(os.Stderr, "auxiliary OS-pipe SIGPIPE canceled pending rows: %v\n", err)
		os.Exit(3)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil || runner.closed != 1 {
		fmt.Fprintf(os.Stderr, "healthy stdout check failed or skipped cleanup: %v closed=%d\n", err, runner.closed)
		os.Exit(3)
	}
	os.Exit(0)
}
