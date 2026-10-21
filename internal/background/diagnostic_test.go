package background

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"luch/internal/diagnostic"
	"luch/internal/xray"
)

func TestManagedDiagnosticsCaptureBothModesAndCorrelateReloadRollback(t *testing.T) {
	t.Setenv("LUCH_BACKGROUND_XRAY_DIAGNOSTICS", "1")
	for _, foreground := range []bool{true, false} {
		t.Run(fmt.Sprint(foreground), func(t *testing.T) {
			f := newBackgroundFixture(t, "one.example", freePort(t))
			m := &manager{service: f.service, runtime: xray.NewRuntime(f.paths.RuntimeDir, f.paths.XrayConfig, nil, nil),
				paths: f.paths, log: f.log, foreground: foreground, output: io.Discard, version: "test-build"}
			ready, done := make(chan controlResponse, 1), make(chan error, 1)
			go func() { done <- m.serve(func(response controlResponse) { ready <- response }) }()
			first := <-ready
			if !first.OK {
				t.Fatal(first.Error)
			}
			stopped := false
			t.Cleanup(func() {
				if !stopped {
					f.client.call("stop")
					<-done
				}
			})
			unchanged, err := f.client.call("reload")
			if err != nil || !unchanged.Active.StartedAt.Equal(first.Active.StartedAt) {
				t.Fatal("same-target reload changed lifetime", err)
			}
			newPort := freePort(t)
			if err := f.settings.SetPort(newPort); err != nil {
				t.Fatal(err)
			}
			if _, err := f.client.call("reload"); err != nil {
				t.Fatal(err)
			}
			if _, err := f.service.AddManual("bad", testLink("fail.example", "bad")); err != nil {
				t.Fatal(err)
			}
			if _, err := f.service.Use("manual", 2); err != nil {
				t.Fatal(err)
			}
			if _, err := f.client.call("reload"); err == nil || !strings.Contains(err.Error(), "previous runtime restored") {
				t.Fatal("candidate failure did not rollback", err)
			}
			if !portAccepts(newPort) {
				t.Fatal("rollback lost active proxy")
			}
			if _, err := f.client.call("stop"); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			stopped = true
			logs, err := f.log.tail()
			if err != nil {
				t.Fatal(err)
			}
			for _, private := range []string{backgroundTestUUID, "private-site", "tiny", "vless://"} {
				if strings.Contains(logs, private) {
					t.Fatal("private runtime output in logs", private)
				}
			}
			for _, evidence := range []string{"xray_diagnostic", "timeout", "26.6.22", "diagnostic_repeated", "skip_equal_target", "restart_validated_target", "rollback", "elapsed_ms", "test-build"} {
				if !strings.Contains(logs, evidence) {
					t.Fatal("missing observation", evidence)
				}
			}
			rows := diagnosticLogRows(logs)
			var skippedOp, originalPID, runID string
			var requests []string
			for _, row := range rows {
				if runID == "" {
					runID = row["run_id"]
				}
				if row["run_id"] != runID || row["manager_pid"] == "" {
					t.Fatal("lost manager identity", row)
				}
				if row["event"] == "reload_decision" && row["decision"] == "skip_equal_target" {
					skippedOp, originalPID = row["op_id"], row["xray_pid"]
				}
				if row["event"] == "control_request" && row["phase"] == "start" && row["command"] == "reload" {
					requests = append(requests, row["op_id"])
				}
			}
			if len(requests) != 3 || skippedOp != requests[0] || originalPID == "" || originalPID == "0" {
				t.Fatal("missing reload ingress/process identity")
			}
			var validation, rollback bool
			for _, row := range rows {
				if row["event"] == "xray_process" && row["phase"] == "start" && row["origin_op_id"] == skippedOp {
					t.Fatal("equal reload replaced Xray")
				}
				if row["event"] == "xray_validate" && row["phase"] == "finish" && row["op_id"] == requests[1] && row["result"] == "ok" {
					validation = true
				}
				if row["event"] == "rollback" && row["phase"] == "finish" && row["op_id"] == requests[2] && row["result"] == "ok" {
					rollback = true
				}
			}
			if !validation || !rollback {
				t.Fatal("operation chain did not reach validation/rollback result")
			}
		})
	}
}

var logFieldPattern = regexp.MustCompile(`([a-z0-9_]+)=("(?:[^"\\]|\\.)*")`)

func diagnosticLogRows(logs string) []map[string]string {
	rows := []map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		row := map[string]string{}
		for _, pair := range logFieldPattern.FindAllStringSubmatch(line, -1) {
			row[pair[1]], _ = strconv.Unquote(pair[2])
		}
		rows = append(rows, row)
	}
	return rows
}

func TestManagerLogFailureDoesNotStopRuntime(t *testing.T) {
	f := newBackgroundFixture(t, "one.example", freePort(t))
	_, done := f.startManager(t)
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			f.client.call("stop")
			<-done
		}
	})
	// Atomic replacement avoids racing the asynchronous writer recreating the
	// file. The private log boundary rejects the symlink before opening it.
	if err := os.MkdirAll(f.paths.PersistentState, 0o700); err != nil {
		t.Fatal(err)
	}
	blockedPath := f.paths.LogFile + ".blocked"
	if err := os.Symlink(t.TempDir()+"/missing/log", blockedPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(blockedPath, f.paths.LogFile); err != nil {
		t.Fatal(err)
	}
	if _, err := f.client.call("reload"); err != nil {
		t.Fatal("logger failure changed reload", err)
	}
	if _, err := f.client.call("status"); err != nil {
		t.Fatal("logger failure stopped manager", err)
	}
	if _, err := f.client.call("stop"); err != nil {
		t.Fatal("logger failure blocked cleanup", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	stopped = true
}

func TestNetworkObservationChangesPauseClockFailureAndRecovery(t *testing.T) {
	var events []diagnostic.Event
	recorder := diagnostic.NewRecorder(func(event diagnostic.Event) error { events = append(events, event); return nil })
	observer := networkObservation{sink: recorder}
	wall := time.Date(2026, 10, 10, 15, 54, 0, 0, time.UTC)
	first := networkSnapshot{interfaces: [32]byte{1}, defaults: [32]byte{1}, interfaceCount: 2, upCount: 1, defaultIPv4Count: 1}
	observer.sample(observationClock{wall: wall, boot: time.Hour, mono: time.Hour}, first, nil)
	observer.sample(observationClock{wall: wall.Add(5 * time.Second), boot: time.Hour + 5*time.Second, mono: time.Hour + 5*time.Second}, first, nil)
	changed := first
	changed.interfaces, changed.defaults = [32]byte{2}, [32]byte{2}
	observer.sample(observationClock{wall: wall.Add(65 * time.Second), boot: time.Hour + 65*time.Second, mono: time.Hour + 10*time.Second}, changed, nil)
	observer.sample(observationClock{wall: wall.Add(130 * time.Second), boot: time.Hour + 70*time.Second, mono: time.Hour + 15*time.Second}, changed, errors.New("permission denied to private-path"))
	observer.sample(observationClock{wall: wall.Add(135 * time.Second), boot: time.Hour + 75*time.Second, mono: time.Hour + 20*time.Second}, changed, nil)
	// Short suspend must also be visible even below the long-gap threshold.
	observer.sample(observationClock{wall: wall.Add(142 * time.Second), boot: time.Hour + 82*time.Second, mono: time.Hour + 25*time.Second}, changed, nil)
	recorder.Close(time.Second)
	logs := fmt.Sprint(events)
	for _, value := range []string{"interfaces_changed true", "default_routes_changed true", "manager_execution_pause", "suspend_elapsed_ms 55000", "suspend_elapsed_ms 2000", "clock_change", "permission", "recovered true"} {
		if !strings.Contains(logs, value) {
			t.Fatal("missing context evidence", value, logs)
		}
	}
	if strings.Contains(logs, "private-path") || len(events) != 7 {
		t.Fatal("observer privacy or unchanged snapshot suppression failed", logs)
	}
}
