package diagnostic

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func field(event Event, key string) string {
	for index := 0; index+1 < len(event.Fields); index += 2 {
		if event.Fields[index] == key {
			return event.Fields[index+1]
		}
	}
	return ""
}

func TestRecorderBlockedStorageBoundsProducersAndShutdown(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var events []Event
	recorder := NewRecorder(func(event Event) error {
		once.Do(func() { close(entered); <-release })
		events = append(events, event)
		return nil
	})
	Emit(recorder, "first")
	<-entered
	started := time.Now()
	var producers sync.WaitGroup
	for range 4 {
		producers.Go(func() {
			for range 2000 {
				Emit(recorder, "overflow", "value", strings.Repeat("x", 1000))
			}
		})
	}
	producers.Wait()
	if time.Since(started) > time.Second || len(recorder.queue) != QueueSize {
		t.Fatal("producer blocked or queue exceeded its bound")
	}
	started = time.Now()
	recorder.Close(10 * time.Millisecond)
	if time.Since(started) > time.Second {
		t.Fatal("shutdown waited for stalled storage")
	}
	close(release)
	select {
	case <-recorder.done:
	case <-time.After(time.Second):
		t.Fatal("recorder did not drain after storage recovered")
	}
	lossSeen := false
	for _, event := range events {
		if event.Name == "diagnostic_loss" {
			lossSeen = field(event, "dropped_events") == "7744"
		}
		for _, value := range event.Fields {
			if len(value) > maxFieldBytes {
				t.Fatal("unbounded event field")
			}
		}
	}
	if !lossSeen {
		t.Fatal("lost observations were not counted")
	}
}

func TestRecorderCollapsesRepeatsAndReportsStorageFailures(t *testing.T) {
	var writes atomic.Int32
	var events []Event
	recorder := NewRecorder(func(event Event) error {
		if writes.Add(1) <= 2 {
			return errors.New("synthetic disk failure with private text")
		}
		events = append(events, event)
		return nil
	})
	for index := range 7 {
		Repeat(recorder, "xray_diagnostic", "error", "timeout", "elapsed_ms", fmt.Sprint(index))
	}
	recorder.Close(time.Second)
	var repeated, failures bool
	for _, event := range events {
		switch event.Name {
		case "diagnostic_repeated":
			repeated = field(event, "suppressed_count") == "4" && field(event, "original_event") == "xray_diagnostic"
		case "diagnostic_loss":
			failures = field(event, "write_failures") == "2"
		}
	}
	if !repeated || !failures || len(events) != 3 {
		t.Fatalf("repeat/loss summary = %+v", events)
	}
}

func TestOperationCorrelationAndSafeErrorVocabulary(t *testing.T) {
	var events []Event
	recorder := NewRecorder(func(event Event) error { events = append(events, event); return nil })
	ctx, request := Begin(context.Background(), With(recorder, "run_id", "run"), "reload")
	deadline, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	childContext, child := Begin(Inherit(deadline, ctx), recorder, "validate")
	child.End(errors.New("TLS handshake to private.example:443 failed; password=tiny"))
	request.End(nil)
	recorder.Close(time.Second)
	if len(events) != 4 || OperationID(childContext) == "" {
		t.Fatal("missing correlated stages")
	}
	for _, event := range events {
		if field(event, "op_id") != OperationID(ctx) {
			t.Fatal("lost operation correlation", event)
		}
		if strings.Contains(fmt.Sprint(event), "private.example") || strings.Contains(fmt.Sprint(event), "tiny") {
			t.Fatal("remote error text escaped its classification boundary")
		}
	}
	if field(events[2], "error") != "tls" {
		t.Fatal("error class not retained")
	}
}
