package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"

	"luch/internal/application"
	"luch/internal/domain"
)

func fileStore(t *testing.T) *ConfigStore {
	t.Helper()
	s := NewConfigStore(filepath.Join(t.TempDir(), "config.json"))
	if err := s.MigrateRouting(); err != nil {
		t.Fatal(err)
	}
	return s
}
func putProfile(t *testing.T, s *ConfigStore, name, data string) {
	t.Helper()
	if err := os.WriteFile(s.profilePath(name), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}
func readBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func noActiveProfile() (string, error) { return "", nil }

func TestProfileFilesStayUntouchedByControlWrites(t *testing.T) {
	s := fileStore(t)
	path, err := s.CreateRoutingProfile("ru-direct")
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(path) {
		t.Fatal("path is not absolute")
	}
	raw := `{ "rules": [{"action":"direct", "match":{"domain_suffixes":["RU"]}, "name":"ru"}], "default":"proxy" }` + "\n"
	putProfile(t, s, "ru-direct", raw)
	originalDefault := readBytes(t, s.profilePath("default"))
	if _, err := s.SelectRoutingProfile("ru-direct", acceptRoute); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []domain.RouteMode{domain.RouteDirect, domain.RouteProxy} {
		if _, err := s.UpdateRouting(mode, acceptRoute); err != nil {
			t.Fatal(err)
		}
		if err := s.SetPort(12000); err != nil {
			t.Fatal(err)
		}
		if _, err := s.RuntimeSettings(); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(readBytes(t, path), []byte(raw)) || !bytes.Equal(readBytes(t, s.profilePath("default")), originalDefault) {
		t.Fatal("control operation rewrote a policy file")
	}
	config := readBytes(t, s.path)
	if strings.Contains(string(config), `"profiles"`) || strings.Contains(string(config), `"rules"`) {
		t.Fatal("two active policy stores")
	}
	if err := s.MigrateRouting(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(config, readBytes(t, s.path)) {
		t.Fatal("version-4 migrate changed config")
	}
}

func TestBadInactiveAndMissingSelectedProfileRecovery(t *testing.T) {
	s := fileStore(t)
	if _, err := s.CreateRoutingProfile("broken"); err != nil {
		t.Fatal(err)
	}
	putProfile(t, s, "broken", `{"default":"proxy","rules":`)
	rows, err := s.ListRoutingProfiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Name != "broken" || rows[0].Err == nil || !rows[1].Selected || rows[1].Err != nil {
		t.Fatalf("unexpected rows: %+v", rows)
	}
	if err := s.ValidateConfiguration(); err == nil {
		t.Fatal("all-profile validation missed bad row")
	}
	if _, err := s.RuntimeSettings(); err != nil {
		t.Fatal("inactive row blocked runtime", err)
	}
	if _, err := s.PreviewRouting("", "default"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(s.profilePath("default"), s.profilePath("renamed")); err != nil {
		t.Fatal(err)
	}
	settings, err := s.RuntimeSettings()
	var profileErr *application.ProfileError
	if !errors.As(err, &profileErr) || settings.Profile != "default" {
		t.Fatal("missing selected file lacks diagnostic context", err)
	}
	if path, err := s.RoutingProfilePath(""); err != nil || path != s.profilePath("default") {
		t.Fatal("missing file has no repair path", path, err)
	}
	rows, err = s.ListRoutingProfiles()
	if err != nil || len(rows) != 3 {
		t.Fatal("missing selected row hidden", rows, err)
	}
	if err := s.MigrateRouting(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.profilePath("default")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("migration recreated deleted file")
	}
	if _, err := s.PreviewRouting("", "renamed"); err != nil {
		t.Fatal("rename recovery preview blocked", err)
	}
	if _, err := s.SelectRoutingProfile("renamed", acceptRoute); err != nil {
		t.Fatal("cannot recover by selecting existing file", err)
	}
	if _, err := s.RuntimeSettings(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.profilePath("renamed")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateRouting(domain.RouteDirect, acceptRoute); err != nil {
		t.Fatal("direct recovery needs an unused policy", err)
	}
	if _, err := s.UpdateRouting(domain.RouteProxy, acceptRoute); err == nil {
		t.Fatal("missing profile silently fell back")
	}
}

func TestProfileCreationNeverClobbersAndDoesNotSelect(t *testing.T) {
	s := fileStore(t)
	before := readBytes(t, s.path)
	putProfile(t, s, "empty", "")
	if _, err := s.CreateRoutingProfile("empty"); err == nil {
		t.Fatal("overwrote empty user file")
	}
	if len(readBytes(t, s.profilePath("empty"))) != 0 {
		t.Fatal("changed empty file")
	}
	for _, name := range []string{"../escape", "/absolute", "a/b", "-bad", ""} {
		if _, err := s.CreateRoutingProfile(name); err == nil {
			t.Fatalf("accepted name %q", name)
		}
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "absent"), s.profilePath("symlink")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateRoutingProfile("symlink"); err == nil {
		t.Fatal("replaced symlink")
	}
	var successes atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := s.CreateRoutingProfile("same"); err == nil {
				successes.Add(1)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatal("creation was not exclusive", successes.Load())
	}
	if string(readBytes(t, s.profilePath("same"))) != profileTemplate {
		t.Fatal("template incomplete")
	}
	if !bytes.Equal(before, readBytes(t, s.path)) {
		t.Fatal("creating profile changed selection")
	}
}

func TestProfileFilesRejectUnsafeTypesAndStrictJSON(t *testing.T) {
	s := fileStore(t)
	for _, raw := range []string{
		`null`, `[]`, `{}`, `{"default":"proxy"}`, `{"rules":[]}`, `{"default":"proxy","rules":null}`,
		`{"default":"proxy","default":"direct","rules":[]}`, `{"default":"proxy","rules":[],"extra":1}`,
		`{"default":"proxy","rules":[]} {}`, `{"default":"proxy","rules":[{"name":"ru","action":"direct","match":{"domain_suffixes":["*.ru"]}}]}`,
		strings.Repeat(" ", maxProfileBytes+1),
	} {
		putProfile(t, s, "default", raw)
		if _, err := s.RuntimeSettings(); err == nil {
			t.Fatalf("accepted invalid profile %q", raw[:min(80, len(raw))])
		}
	}
	if err := os.Remove(s.profilePath("default")); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "private")
	if err := os.WriteFile(target, []byte(profileTemplate), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, s.profilePath("default")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RuntimeSettings(); err == nil {
		t.Fatal("followed profile symlink")
	}
	if err := os.Remove(s.profilePath("default")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(s.profilePath("default"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RuntimeSettings(); err == nil {
		t.Fatal("accepted FIFO")
	}
	if err := os.Remove(s.profilePath("default")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.routesPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(target), s.routesPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateRoutingProfile("outside"); err == nil {
		t.Fatal("followed directory symlink")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(target), "outside.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrote outside routing directory")
	}
}

func TestMigrationFromInlineProfilesAndConflicts(t *testing.T) {
	for _, raw := range []string{
		`{"port":12000,"routing":{"version":1,"mode":"direct"}}`,
		`{"routing":{"version":3,"mode":"proxy","profile":"custom","profiles":{"custom":{"default":"direct","rules":[]},"unused":{"default":"proxy","rules":[{"name":"ru","match":{"domain_suffixes":["ru"]},"action":"direct"}]}}}}`,
	} {
		s := NewConfigStore(filepath.Join(t.TempDir(), "config.json"))
		if err := os.WriteFile(s.path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		before, err := s.RuntimeSettings()
		if err != nil {
			t.Fatal(err)
		}
		// The earlier migration backup has a different purpose and must survive.
		if err := os.WriteFile(s.path+".pre-profiles", []byte("older backup"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := s.MigrateRouting(); err != nil {
			t.Fatal(err)
		}
		after, err := s.RuntimeSettings()
		if err != nil {
			t.Fatal(err)
		}
		if !(application.RuntimeTarget{Settings: before}).EqualEffective(application.RuntimeTarget{Settings: after}) {
			t.Fatal("migration changed behavior")
		}
		if string(readBytes(t, s.path+".pre-route-files")) != raw {
			t.Fatal("raw config backup differs")
		}
		if string(readBytes(t, s.path+".pre-profiles")) != "older backup" {
			t.Fatal("old backup overwritten")
		}
		c, err := s.Read()
		if err != nil || c.Routing.Version != 4 || c.Routing.Profiles != nil {
			t.Fatal("inline copy survived", err)
		}
	}
	for _, conflict := range []string{"profile", "backup"} {
		s := NewConfigStore(filepath.Join(t.TempDir(), "config.json"))
		raw := []byte(`{"port":10809}`)
		if err := os.WriteFile(s.path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		var target string
		if conflict == "profile" {
			if err := os.Mkdir(s.routesPath(), 0700); err != nil {
				t.Fatal(err)
			}
			target = s.profilePath("default")
		} else {
			target = s.path + ".pre-route-files"
		}
		if err := os.WriteFile(target, []byte("user edit"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := s.MigrateRouting(); err == nil {
			t.Fatal("accepted migration conflict")
		}
		if !bytes.Equal(readBytes(t, s.path), raw) || string(readBytes(t, target)) != "user edit" {
			t.Fatal("conflict changed user files")
		}
	}
}

func TestRemovalProtectsSelectionAndActiveProfile(t *testing.T) {
	s := fileStore(t)
	if err := s.RemoveRoutingProfile("default", noActiveProfile); err == nil {
		t.Fatal("removed selected file")
	}
	if _, err := s.CreateRoutingProfile("spare"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveRoutingProfile("spare", func() (string, error) { return "spare", nil }); err == nil {
		t.Fatal("removed applied file")
	}
	if err := s.RemoveRoutingProfile("spare", func() (string, error) { return "", errors.New("manager unavailable") }); err == nil {
		t.Fatal("ignored unknown active state")
	}
	if err := s.RemoveRoutingProfile("spare", noActiveProfile); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.profilePath("spare")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unused file remains")
	}
}

func TestVersion4StrictShape(t *testing.T) {
	for _, routing := range []string{
		`{"version":4,"mode":"proxy"}`, `{"version":4,"mode":"rules","profile":"one"}`,
		`{"version":4,"mode":"proxy","profile":"../one"}`,
		`{"version":4,"mode":"proxy","profile":"one","profiles":{}}`,
		`{"version":4,"mode":"proxy","profile":"one","default":"proxy","rules":[]}`,
	} {
		var c Config
		if err := json.Unmarshal([]byte(`{"routing":`+routing+`}`), &c); err == nil {
			t.Fatal("accepted mixed/invalid schema", routing)
		}
	}
}
