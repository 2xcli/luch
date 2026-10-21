package xray

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"luch/internal/application"
	"luch/internal/diagnostic"
)

func TestRuntimeDiagnosticsChunkPrivacyBoundsAndCategories(t *testing.T) {
	var events []diagnostic.Event
	recorder := diagnostic.NewRecorder(func(event diagnostic.Event) error { events = append(events, event); return nil })
	runtime := NewRuntime("", "", nil, nil)
	runtime.Observe(recorder)
	command := exec.Command("unused")
	process := runtime.observeCommand(context.Background(), command, application.RuntimeTarget{})
	process.start(123)
	input := "Xray 26.6.22 private-build-metadata\n" +
		"[Warning] [123456] proxy/vless/outbound: failed to dial tcp:private.example:443 > i/o timeout " +
		"vless://123e4567-e89b-42d3-a456-426614174000@private.example:443?shortId=tiny \x1b[31m\n" +
		"[Error] transport/internet/tcp: connection reset by peer tcp:[2001:db8::1]:443 token=tiny\n"
	// Splitting inside credentials/addresses must not expose partial fragments.
	for index := range len(input) {
		if _, err := command.Stdout.Write([]byte{input[index]}); err != nil {
			t.Fatal(err)
		}
	}
	command.Stdout.Write([]byte("[Info] access private-access.example:443 accepted\n"))
	command.Stderr.Write(append([]byte("[Warning] "), bytes.Repeat([]byte("secret"), runtimeLineLimit*4)...))
	command.Stderr.Write([]byte("\n[Error] unknown-module: tiny-secret private-partial.example"))
	for _, output := range process.outputs {
		if len(output.line) > runtimeLineLimit {
			t.Fatal("unbounded stream buffering")
		}
	}
	process.finish(nil)
	recorder.Close(time.Second)
	logged := fmt.Sprint(events)
	for _, private := range []string{"private", "tiny", "secret", "vless://", "123e4567", "2001:db8", "123456", "\x1b"} {
		if strings.Contains(logged, private) {
			t.Fatalf("private data %q escaped runtime output boundary", private)
		}
	}
	for _, observed := range []string{"26.6.22", "timeout", "connection_reset", "truncated", "partial", "unclassified"} {
		if !strings.Contains(logged, observed) {
			t.Fatalf("missing safe evidence %q: %s", observed, logged)
		}
	}
	for _, event := range events {
		if event.Name == "xray_diagnostic" {
			versionSeen := false
			for index := 0; index+1 < len(event.Fields); index += 2 {
				if event.Fields[index] == "xray_version" && event.Fields[index+1] == "26.6.22" {
					versionSeen = true
				}
			}
			if !versionSeen {
				t.Fatal("diagnostic tail cannot identify the running Xray version")
			}
		}
	}
}

func TestRuntimeOutputDrainsWhileLogWriterIsBlocked(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	first := true
	recorder := diagnostic.NewRecorder(func(diagnostic.Event) error {
		if first {
			first = false
			close(entered)
			<-release
		}
		return nil
	})
	defer func() { close(release); recorder.Close(time.Second) }()
	runtime := NewRuntime("", "", nil, nil)
	runtime.Observe(recorder)
	command := exec.Command("unused")
	process := runtime.observeCommand(context.Background(), command, application.RuntimeTarget{})
	process.start(123)
	<-entered
	done := make(chan struct{})
	go func() {
		for range 2000 {
			command.Stderr.Write([]byte("[Warning] core: i/o timeout private.example\n"))
		}
		process.finish(nil)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("child output waited for log disk")
	}
}
