package background

import (
	"context"
	"fmt"
	"os"
	"time"

	"luch/internal/application"
	"luch/internal/diagnostic"
	"luch/internal/xray"
)

func (m *manager) observe() func() {
	// Keep the file writer separate from the producer-facing log wrapper. Tests
	// and log-tail readers can retain their original logFile without races.
	file := newLogFile(m.log.path)
	version := m.version
	if version == "" {
		version = "unknown"
	}
	identity := []string{"run_id", fmt.Sprintf("%d-%s", time.Now().UnixNano(), diagnostic.ID()),
		"manager_pid", fmt.Sprint(os.Getpid()), "luch_version", version, "mode", string(m.runtimeMode())}
	recorder := diagnostic.NewRecorder(func(event diagnostic.Event) error {
		// Include identity on internally generated loss/repeat summaries too.
		event.Fields = append(append([]string(nil), identity...), event.Fields...)
		return file.writeEvent(event)
	})
	m.diagnostic = recorder
	m.log = &logFile{path: file.path, sink: m.diagnostic}
	m.runtime.Observe(m.diagnostic)
	ctx, cancel := context.WithCancel(context.Background())
	if m.networkSnapshot != nil {
		go observeNetwork(ctx, m.diagnostic, m.networkSnapshot)
	}
	return func() {
		cancel()
		recorder.Close(200 * time.Millisecond)
	}
}

func targetFields(target application.RuntimeTarget) []string {
	return []string{"endpoint_id", target.Endpoint.ID, "protocol", string(target.Endpoint.Protocol),
		"route", string(target.Settings.GlobalMode()), "profile", target.Settings.Profile,
		"port", fmt.Sprint(target.Settings.Port)}
}

func (m *manager) decision(ctx context.Context, name string, target application.RuntimeTarget, session *xray.Session) {
	fields := append(targetFields(target), "op_id", diagnostic.OperationID(ctx), "xray_pid", fmt.Sprint(session.PID()))
	diagnostic.Emit(m.diagnostic, "reload_decision", append(fields, "decision", name)...)
}
