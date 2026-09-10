package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"luch/internal/application"
	"luch/internal/domain"
)

func TestProfileMigrationPreservesBehaviorAndBackup(t *testing.T) {
	for _, mode := range []domain.RouteMode{domain.RouteDirect, domain.RouteProxy, domain.RouteRules} {
		t.Run(string(mode), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			raw := bytes.ReplaceAll([]byte(`{"routing":`+policyJSON+`}`), []byte(`"mode":"rules"`), []byte(`"mode":"`+mode+`"`))
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			store := NewConfigStore(path)
			before, err := store.RuntimeSettings()
			if err != nil {
				t.Fatal(err)
			}
			if err := store.MigrateRouting(); err != nil {
				t.Fatal(err)
			}
			after, err := store.RuntimeSettings()
			if err != nil {
				t.Fatal(err)
			}
			if !(application.RuntimeTarget{Settings: before}).EqualEffective(application.RuntimeTarget{Settings: after}) {
				t.Fatal("migration changed effective target")
			}
			backup, err := os.ReadFile(path + ".pre-profiles")
			if err != nil || !bytes.Equal(backup, raw) {
				t.Fatal("backup differs")
			}
			profiles, err := store.RoutingProfiles()
			if err != nil || len(profiles["rules"].Rules) != 1 {
				t.Fatal("lost dormant rules")
			}
			if err := store.MigrateRouting(); err != nil {
				t.Fatal("migration not idempotent", err)
			}
		})
	}
}

func TestProfileSelectionIsIndependentOfMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	store := NewConfigStore(path)
	if err := store.MigrateRouting(); err != nil {
		t.Fatal(err)
	}
	config, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	config.Routing.Profiles["custom"] = &domain.RoutingPolicy{Default: domain.RouteDirect, Rules: []domain.RoutingRule{}}
	if err := store.save(config); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateRouting(domain.RouteDirect, acceptRoute); err != nil {
		t.Fatal(err)
	}
	selected, err := store.SelectRoutingProfile("custom", acceptRoute)
	if err != nil {
		t.Fatal(err)
	}
	if selected.Route != domain.RouteDirect || selected.PolicyEnabled() {
		t.Fatal("profile changed direct mode")
	}
	selected, err = store.UpdateRouting(domain.RouteProxy, acceptRoute)
	if err != nil {
		t.Fatal(err)
	}
	if selected.Profile != "custom" || selected.NeedsProxy() {
		t.Fatal("proxy mode did not apply all-direct profile")
	}
	before, _ := os.ReadFile(path)
	if _, err := store.SelectRoutingProfile("missing", acceptRoute); err == nil {
		t.Fatal("accepted absent profile")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("failed selection wrote config")
	}
}
