package storage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"luch/internal/application"
	"luch/internal/domain"
)

const policyJSON = `{"version":2,"mode":"rules","default":"direct","rules":[{"name":"one","match":{"domains":["Secret.TEST."]},"action":"proxy"}]}`

func TestRoutingPolicyStrictNestedDecode(t *testing.T) {
	for _, value := range []string{
		`{"version":2,"mode":"rules","default":"direct"}`,
		`{"version":2,"mode":"rules","rules":[]}`,
		`{"version":2,"mode":"rules","default":"direct","rules":null}`,
		`{"version":1,"mode":"direct","default":"proxy","rules":[]}`,
		strings.Replace(policyJSON, `"domains":["Secret.TEST."]`, `"domains":["Secret.TEST."],"ips":null`, 1),
		strings.Replace(policyJSON, `"domains"`, `"geosite"`, 1),
		strings.Replace(policyJSON, `"match":`, `"extra":true,"match":`, 1),
		strings.Replace(policyJSON, `"action":"proxy"`, `"action":"proxy","action":"direct"`, 1),
		strings.Replace(policyJSON, `"domains":["Secret.TEST."]`, `"domains":["Secret.TEST."],"domains":["another.test"]`, 1),
		strings.Replace(policyJSON, `"action":"proxy"`, `"action":"Secret.TEST."`, 1),
		strings.Replace(policyJSON, `"domains":["Secret.TEST."]`, `"domains":[123]`, 1),
		strings.Replace(policyJSON, `"name":"one"`, `"name":null`, 1),
	} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(`{"routing":`+value+`}`), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); err == nil {
			t.Fatal("accepted invalid policy")
		} else if strings.Contains(err.Error(), "Secret.TEST") {
			t.Fatal("error leaked selector")
		}
		before, _ := os.ReadFile(path)
		if _, err := NewConfigStore(path).UpdateRouting(domain.RouteDirect, acceptRoute); err == nil {
			t.Fatal("override repaired invalid policy")
		}
		after, _ := os.ReadFile(path)
		if !bytes.Equal(before, after) {
			t.Fatal("invalid policy was changed")
		}
	}
}

func TestRoutingOverridesPreserveDormantPolicyAndPort(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	initial := []byte(`{"port":12000,"routing":` + policyJSON + `}`)
	if err := os.WriteFile(path, initial, 0600); err != nil {
		t.Fatal(err)
	}
	store := NewConfigStore(path)
	settings, err := store.RuntimeSettings()
	if err != nil {
		t.Fatal(err)
	}
	identity := settings.Policy.Fingerprint()
	readOnly, _ := os.ReadFile(path)
	if !bytes.Equal(initial, readOnly) {
		t.Fatal("read migrated config")
	}
	for _, mode := range []domain.RouteMode{domain.RouteDirect, domain.RouteProxy, domain.RouteRules} {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := store.UpdateRouting(mode, acceptRoute); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			if err := store.SetPort(12001); err != nil {
				t.Error(err)
			}
		}()
		wg.Wait()
		settings, err := store.RuntimeSettings()
		if err != nil || settings.GlobalMode() != (application.Settings{Route: mode}).GlobalMode() || settings.Port != 12001 {
			t.Fatalf("lost policy/settings: %+v %v", settings, err)
		}
		config, err := store.Read()
		if err != nil || config.Routing.Version != 2 || normalizedPolicyHash(config.Routing.RoutingPolicy) != identity {
			t.Fatal("downgraded policy")
		}
	}
	// A valid empty rule array must survive serialization with both overrides.
	if err := os.WriteFile(path, []byte(`{"routing":{"version":2,"mode":"rules","default":"direct","rules":[]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []domain.RouteMode{domain.RouteDirect, domain.RouteProxy, domain.RouteRules} {
		if _, err := store.UpdateRouting(mode, acceptRoute); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRoutingWriteCannotExceedReadLimit(t *testing.T) {
	policy := &domain.RoutingPolicy{Default: domain.RouteDirect, Rules: make([]domain.RoutingRule, 256)}
	for i := range policy.Rules {
		values := make([]string, 8)
		for j := range values {
			values[j] = fmt.Sprintf("destination-number-%d.test", j)
		}
		policy.Rules[i] = domain.RoutingRule{Name: fmt.Sprintf("r%d", i), Action: domain.RouteDirect, Match: domain.RouteMatch{Domains: values}}
	}
	config := DefaultConfig()
	config.Routing = &RoutingConfig{Version: 2, Mode: domain.RouteRules, RoutingPolicy: policy}
	// Find a compact valid config that fits but whose indented encoding does not.
	for {
		compact, _ := json.Marshal(config)
		if len(compact) <= 64<<10 {
			break
		}
		config.Routing.Rules = config.Routing.Rules[:len(config.Routing.Rules)-1]
	}
	compact, _ := json.Marshal(config)
	pretty, _ := json.MarshalIndent(config, "", "  ")
	if len(pretty) <= 64<<10 {
		t.Fatal("fixture no longer exceeds output bound")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, compact, 0600); err != nil {
		t.Fatal(err)
	}
	store := NewConfigStore(path)
	if _, err := store.Read(); err != nil {
		t.Fatal(err)
	}
	if err := store.SetPort(12001); err == nil {
		t.Fatal("wrote oversized config")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(compact, after) {
		t.Fatal("failed write changed config")
	}
}

func normalizedPolicyHash(p *domain.RoutingPolicy) string {
	normalized, _ := p.Normalize()
	return normalized.Fingerprint()
}
