package background

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestCheckStatusTransportHonorsCallerCancellation(t *testing.T) {
	for _, mode := range []string{"deadline", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "control.sock")
			listener, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			accepted := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				close(accepted)
				_, _ = io.Copy(io.Discard, conn)
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			if mode == "cancel" {
				go func() { <-accepted; cancel() }()
			}
			started := time.Now()
			_, err = (client{socketPath: path}).callRequestContext(ctx, controlRequest{Version: controlProtocolVersion, Command: "status"})
			if err == nil {
				t.Fatal("unresponsive status succeeded")
			}
			if time.Since(started) > time.Second {
				t.Fatal("status ignored caller cancellation")
			}
			<-done
		})
	}
}
