package background

import (
	"strings"
	"testing"
)

func TestControlFrameRejectsExcessTrailingValuesAndUnknownFields(t *testing.T) {
	for _, input := range []string{
		`{"version":4,"command":"status"}` + strings.Repeat(" ", maxControlMessage) + "\n",
		"{\"version\":4,\"command\":\"status\"} {}\n",
		"{\"version\":4,\"command\":\"status\",\"extra\":true}\n",
		`{"version":4,"command":"status"}`,
	} {
		var request controlRequest
		if err := decodeControl(strings.NewReader(input), &request); err == nil {
			t.Error("accepted invalid frame")
		}
	}
	var request controlRequest
	if err := decodeControl(strings.NewReader("{\"version\":4,\"command\":\"status\"}\n"), &request); err != nil {
		t.Fatal(err)
	}
}
