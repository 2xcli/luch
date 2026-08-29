package runtimeguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckGuardsShareAndExcludeTUN(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "runtime")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	first, err := AcquireCheck(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := AcquireCheck(directory)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireTUN(directory); err == nil || !strings.Contains(err.Error(), "checks") {
		t.Fatalf("TUN guard conflict = %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	tun, err := AcquireTUN(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	if _, err := AcquireCheck(directory); err == nil || !strings.Contains(err.Error(), "TUN mode") {
		t.Fatalf("check guard conflict = %v", err)
	}
}
