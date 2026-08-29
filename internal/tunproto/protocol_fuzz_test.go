package tunproto

import (
	"bytes"
	"testing"
)

func FuzzDecodeRequestNeverPanics(f *testing.F) {
	f.Add([]byte(`{"version":1,"operation":"inspect"}`))
	f.Add([]byte(`{"version":1,"operation":"shell","command":"ip route"}`))
	f.Add(bytes.Repeat([]byte{'x'}, MaxProtocolBytes+1))
	f.Fuzz(func(t *testing.T, data []byte) {
		request, err := DecodeRequest(bytes.NewReader(data))
		if err == nil {
			if validateErr := request.Validate(); validateErr != nil {
				t.Fatalf("decoded request failed validation: %v", validateErr)
			}
		}
	})
}
