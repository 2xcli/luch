// Package diagnostic carries private, structured runtime observations.
// Callers supply safe fields; raw configurations, addresses and errors never
// belong in an Event. Sinks used by runtime producers must not block.
package diagnostic

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

type Event struct {
	Time   time.Time
	Name   string
	Fields []string
	Repeat bool
}

type Sink interface{ Emit(Event) }

type scope struct {
	sink   Sink
	fields []string
}

func With(sink Sink, fields ...string) Sink {
	if sink == nil {
		return nil
	}
	return &scope{sink: sink, fields: append([]string(nil), fields...)}
}

func (s *scope) Emit(event Event) {
	event.Fields = append(append([]string(nil), s.fields...), event.Fields...)
	s.sink.Emit(event)
}

func Emit(sink Sink, name string, fields ...string) {
	if sink != nil {
		sink.Emit(Event{Time: time.Now(), Name: name, Fields: fields})
	}
}

func Repeat(sink Sink, name string, fields ...string) {
	if sink != nil {
		sink.Emit(Event{Time: time.Now(), Name: name, Fields: fields, Repeat: true})
	}
}

var sequence atomic.Uint64

func ID() string { return fmt.Sprintf("%d-%d", os.Getpid(), sequence.Add(1)) }

type operationKey struct{}

func OperationID(ctx context.Context) string {
	id, _ := ctx.Value(operationKey{}).(string)
	return id
}

// Inherit preserves the operation correlation across an existing deadline.
func Inherit(ctx, operation context.Context) context.Context {
	if id := OperationID(operation); id != "" {
		return context.WithValue(ctx, operationKey{}, id)
	}
	return ctx
}

type Step struct {
	sink    Sink
	name    string
	fields  []string
	started time.Time
}

func Begin(ctx context.Context, sink Sink, name string, fields ...string) (context.Context, *Step) {
	if sink == nil {
		return ctx, nil
	}
	id := OperationID(ctx)
	if id == "" {
		id = ID()
		ctx = context.WithValue(ctx, operationKey{}, id)
	}
	step := &Step{sink: sink, name: name, started: time.Now(), fields: append([]string{"op_id", id}, fields...)}
	Emit(sink, name, append(append([]string(nil), step.fields...), "phase", "start", "elapsed_ms", "0")...)
	return ctx, step
}

func (s *Step) End(err error, fields ...string) {
	if s == nil {
		return
	}
	result := "ok"
	if err != nil {
		result = "error"
	}
	values := append(append([]string(nil), s.fields...), "phase", "finish", "elapsed_ms", Milliseconds(time.Since(s.started)), "result", result)
	if err != nil {
		values = append(values, "error", Error(err))
	}
	Emit(s.sink, s.name, append(values, fields...)...)
}

func Milliseconds(elapsed time.Duration) string { return fmt.Sprint(max(0, elapsed.Milliseconds())) }

// Error returns a closed vocabulary, including for errors with remote text.
func Error(err error) string {
	if err == nil {
		return "none"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		return "timeout"
	}
	return Classify(err.Error())
}

// Classify deliberately retains no substring from its input.
func Classify(text string) string {
	value := strings.ToLower(text)
	for _, category := range []struct {
		name    string
		matches []string
	}{
		{"host_key", []string{"host key", "host-key"}},
		{"authentication", []string{"authenticate", "authentication"}},
		{"timeout", []string{"timeout", "timed out", "deadline exceeded"}},
		{"canceled", []string{"canceled", "cancelled"}},
		{"connection_refused", []string{"connection refused"}},
		{"connection_reset", []string{"connection reset", "broken pipe"}},
		{"network_unreachable", []string{"network is unreachable", "no route to host", "network unreachable"}},
		{"dns", []string{"no such host", "name resolution", "dns lookup"}},
		{"tls", []string{"tls", "certificate", "reality"}},
		{"eof", []string{"eof", "closed pipe", "closed network connection"}},
		{"busy", []string{"forwarding is busy"}},
		{"configuration", []string{"configuration", "config ", "routing", "selected server changed", "saved runtime target changed"}},
		{"process_exit", []string{"exited with status", "exit status", "signal:"}},
		{"permission", []string{"permission denied", "operation not permitted"}},
	} {
		for _, match := range category.matches {
			if strings.Contains(value, match) {
				return category.name
			}
		}
	}
	return "unclassified"
}
