package storage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolvePathsUsesXDGAndSafeRuntimeFallback(t *testing.T) {
	home := filepath.Join(string(filepath.Separator), "home", "test")
	values := map[string]string{
		"XDG_CONFIG_HOME": filepath.Join(home, "cfg"),
		"XDG_DATA_HOME":   filepath.Join(home, "data"),
		"XDG_STATE_HOME":  filepath.Join(home, "state"),
	}
	paths, err := ResolvePaths(home, func(key string) string { return values[key] })
	if err != nil {
		t.Fatal(err)
	}
	if paths.ConfigFile != filepath.Join(home, "cfg", "luch", "config.json") {
		t.Fatalf("config path = %q", paths.ConfigFile)
	}
	if paths.StateFile != filepath.Join(home, "data", "luch", "state.json") {
		t.Fatalf("state path = %q", paths.StateFile)
	}
	if paths.SubscriptionIdentityFile != filepath.Join(home, "data", "luch", "subscription-identity.json") {
		t.Fatalf("subscription identity path = %q", paths.SubscriptionIdentityFile)
	}
	if paths.RuntimeDir != filepath.Join(home, "state", "luch", "runtime") {
		t.Fatalf("runtime fallback = %q", paths.RuntimeDir)
	}
	if paths.ControlSocket != filepath.Join(home, "state", "luch", "runtime", "control.sock") {
		t.Fatalf("control socket fallback = %q", paths.ControlSocket)
	}
	if paths.TUNRecoveryFile != filepath.Join(home, "state", "luch", "runtime", "tun-recovery.json") {
		t.Fatalf("TUN recovery fallback = %q", paths.TUNRecoveryFile)
	}
	if paths.LogFile != filepath.Join(home, "state", "luch", "luch.log") {
		t.Fatalf("log path = %q", paths.LogFile)
	}

	values["XDG_RUNTIME_DIR"] = filepath.Join(string(filepath.Separator), "run", "user", "1000")
	paths, err = ResolvePaths(home, func(key string) string { return values[key] })
	if err != nil {
		t.Fatal(err)
	}
	if paths.RuntimeDir != filepath.Join(string(filepath.Separator), "run", "user", "1000", "luch") {
		t.Fatalf("runtime path = %q", paths.RuntimeDir)
	}
	if paths.ControlSocket != filepath.Join(string(filepath.Separator), "run", "user", "1000", "luch", "control.sock") {
		t.Fatalf("control socket path = %q", paths.ControlSocket)
	}
	if paths.TUNRecoveryFile != filepath.Join(string(filepath.Separator), "run", "user", "1000", "luch", "tun-recovery.json") {
		t.Fatalf("TUN recovery path = %q", paths.TUNRecoveryFile)
	}
}

func TestSubscriptionIdentityPathDefaultsAndResolutionDoesNotCreateFiles(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	paths, err := ResolvePaths(home, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if paths.SubscriptionIdentityFile != filepath.Join(home, ".local", "share", "luch", "subscription-identity.json") {
		t.Fatalf("default subscription identity path = %q", paths.SubscriptionIdentityFile)
	}
	_ = NewSubscriptionIdentityStore(paths.SubscriptionIdentityFile)
	if _, err := os.Lstat(home); !os.IsNotExist(err) {
		t.Fatalf("path resolution or store construction created user data: %v", err)
	}
}

func TestResolvePathsRejectsRelativeXDGPath(t *testing.T) {
	_, err := ResolvePaths("/home/test", func(key string) string {
		if key == "XDG_DATA_HOME" {
			return "relative"
		}
		return ""
	})
	if err == nil {
		t.Fatal("relative XDG path was accepted")
	}
}
