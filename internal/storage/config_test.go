package storage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfigUsesDefaultsWhenMissing(t *testing.T) {
	config, err := LoadConfig(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatal(err)
	}
	if config.Port != 10808 || config.XrayPath != "xray" || config.Address() != "127.0.0.1:10808" {
		t.Fatalf("defaults = %+v", config)
	}
}

func TestLoadConfigIsStrict(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(validPath, []byte("{\"port\":10900,\"xray_path\":\"/usr/bin/xray\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := LoadConfig(validPath)
	if err != nil {
		t.Fatal(err)
	}
	if config.Port != 10900 || config.XrayPath != "/usr/bin/xray" {
		t.Fatalf("config = %+v", config)
	}

	unknownPath := filepath.Join(dir, "unknown.json")
	if err := os.WriteFile(unknownPath, []byte("{\"port\":10808,\"listen\":\"0.0.0.0\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(unknownPath); err == nil {
		t.Fatal("unknown config field was accepted")
	}
}

func TestConfigStoreSetPortWritesPrivateCompleteConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config", "config.json")
	store := NewConfigStore(path)
	if err := store.SetPort(10900); err != nil {
		t.Fatal(err)
	}
	config, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	if config.Port != 10900 || config.XrayPath != "xray" {
		t.Fatalf("config = %+v", config)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode = %o", info.Mode().Perm())
	}
	if err := store.SetPort(0); err == nil {
		t.Fatal("invalid port was stored")
	}
}
