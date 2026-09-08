package storage

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"luch/internal/application"
	"luch/internal/domain"
)

func acceptRoute(application.Settings) error { return nil }

func TestRoutingConfigStrictAndBounded(t *testing.T) {
	for _, value := range []string{`null`, `{}`, `{"version":1}`, `{"mode":"direct"}`, `{"version":2,"mode":"direct"}`, `{"version":1,"mode":"rules"}`, `{"version":1,"mode":"direct","extra":true}`, `{"version":null,"mode":"direct"}`} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(`{"routing":`+value+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); err == nil {
			t.Errorf("accepted %s", value)
		}
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{}`+strings.Repeat(" ", 64<<10)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("accepted oversized valid prefix")
	}
}

func TestRoutePersistencePreservesOtherSettingsAndRejectsBeforeSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	s := NewConfigStore(path)
	if _, err := s.UpdateRouting(domain.RouteProxy, acceptRoute); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("proxy default created config")
	}
	if err := os.WriteFile(path, []byte(`{"port":12000,"xray_path":"/opt/xray","check_url":"https://example.test/check"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateRouting(domain.RouteDirect, acceptRoute); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if _, err := s.UpdateRouting(domain.RouteProxy, func(application.Settings) error { return fmt.Errorf("reject") }); err == nil {
		t.Fatal("expected rejection")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("rejected update wrote config")
	}
	if err := s.SetPort(12001); err != nil {
		t.Fatal(err)
	}
	c, err := s.Read()
	if err != nil || c.Routing.Mode != domain.RouteDirect || c.Port != 12001 || c.XrayPath != "/opt/xray" || c.CheckURL != "https://example.test/check" {
		t.Fatalf("config=%+v err=%v", c, err)
	}
	if _, err := s.UpdateRouting(domain.RouteProxy, acceptRoute); err != nil {
		t.Fatal(err)
	}
	after, _ = os.ReadFile(path)
	if bytes.Contains(after, []byte(`"routing"`)) {
		t.Fatal("global proxy retained v1 section")
	}
}

func TestConcurrentPortAndRouteUpdatesDoNotLoseSettings(t *testing.T) {
	for i := 0; i < 12; i++ {
		s := NewConfigStore(filepath.Join(t.TempDir(), "config.json"))
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := s.SetPort(12010); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := s.UpdateRouting(domain.RouteDirect, acceptRoute); err != nil {
				t.Error(err)
			}
		}()
		wg.Wait()
		c, err := s.Read()
		if err != nil || c.Port != 12010 || c.Routing == nil || c.Routing.Mode != domain.RouteDirect {
			t.Fatalf("lost update: %+v %v", c, err)
		}
	}
}

func TestConfigLockRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "other"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "other"), filepath.Join(root, "config.lock")); err != nil {
		t.Fatal(err)
	}
	if err := NewConfigStore(filepath.Join(root, "config.json")).SetPort(12000); err == nil {
		t.Fatal("accepted symlink")
	}
}
