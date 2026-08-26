package background

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogRotatesAndKeepsPrivatePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "luch.log")
	log := newLogFile(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	previous := bytes.Repeat([]byte("x"), maxLogSize)
	if err := os.WriteFile(path, previous, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := log.event("manager_started", "port", "10808"); err != nil {
		t.Fatal(err)
	}
	rotated, err := os.Stat(path + ".1")
	if err != nil {
		t.Fatal(err)
	}
	if rotated.Size() != int64(len(previous)) {
		t.Fatalf("rotated log size = %d", rotated.Size())
	}
	if rotated.Mode().Perm() != 0o600 {
		t.Fatalf("rotated log mode = %o", rotated.Mode().Perm())
	}
	current, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if current.Size() >= maxLogSize || current.Mode().Perm() != 0o600 {
		t.Fatalf("current log size=%d mode=%o", current.Size(), current.Mode().Perm())
	}
	directory, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if directory.Mode().Perm() != 0o700 {
		t.Fatalf("log directory mode = %o", directory.Mode().Perm())
	}
}

func TestLogTailIsBoundedAndStartsAtCompleteLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "luch.log")
	first := strings.Repeat("a", logTailSize) + "\n"
	if err := os.WriteFile(path, []byte(first+"event=last\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	value, err := newLogFile(path).tail()
	if err != nil {
		t.Fatal(err)
	}
	if value != "event=last\n" || len(value) > logTailSize {
		t.Fatalf("tail length=%d value suffix=%q", len(value), value[max(0, len(value)-32):])
	}
}
