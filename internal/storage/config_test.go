package storage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadConfigUsesDefaultsWhenMissing(t *testing.T) {
	config, err := LoadConfig(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatal(err)
	}
	if config.Port != 10808 || config.XrayPath != "xray" || config.CheckURL != DefaultCheckURL || config.Address() != "127.0.0.1:10808" {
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
	if config.Port != 10900 || config.XrayPath != "/usr/bin/xray" || config.CheckURL != DefaultCheckURL {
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
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "check_url") {
		t.Fatalf("default check_url was persisted: %s", data)
	}
}

func TestLoadConfigValidatesCheckURL(t *testing.T) {
	dir := t.TempDir()
	for _, test := range []struct {
		name string
		url  string
		ok   bool
	}{
		{name: "custom HTTPS", url: "https://connectivity.example/check?region=eu", ok: true},
		{name: "HTTP", url: "http://example.com/check"},
		{name: "relative", url: "/check"},
		{name: "userinfo", url: "https://user:password@example.com/check"},
		{name: "fragment", url: "https://example.com/check#secret"},
		{name: "empty", url: ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(test.name, " ", "-")+".json")
			data, err := json.Marshal(Config{Port: DefaultPort, XrayPath: "xray", CheckURL: test.url})
			if err != nil {
				t.Fatal(err)
			}
			if test.url == "" {
				data = []byte(`{"port":10808,"xray_path":"xray","check_url":""}`)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err = LoadConfig(path)
			if test.ok && err != nil {
				t.Fatal(err)
			}
			if !test.ok && err == nil {
				t.Fatalf("invalid check_url %q was accepted", test.url)
			}
		})
	}
}

func TestConfigStoreSetPortPreservesCustomCheckURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	custom := "https://connectivity.example/check"
	data, err := json.Marshal(Config{Port: DefaultPort, XrayPath: "xray", CheckURL: custom})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	store := NewConfigStore(path)
	if err := store.SetPort(10900); err != nil {
		t.Fatal(err)
	}
	config, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	if config.Port != 10900 || config.CheckURL != custom {
		t.Fatalf("config = %+v", config)
	}
}
