package diagnostic

import (
	"testing"
	"time"
)

func TestWarningFloodRetainsCapacityForLifecycle(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var events []Event
	first := true
	recorder := NewRecorder(func(event Event) error {
		if first {
			first = false
			close(entered)
			<-release
		}
		events = append(events, event)
		return nil
	})
	Emit(recorder, "start")
	<-entered
	for range QueueSize * 4 {
		Repeat(recorder, "warning", "error", "timeout")
	}
	Emit(recorder, "stop")
	close(release)
	recorder.Close(time.Second)
	for _, event := range events {
		if event.Name == "stop" {
			return
		}
	}
	t.Fatal("warning flood discarded lifecycle observations")
}
