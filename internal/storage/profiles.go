package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"

	"golang.org/x/sys/unix"

	"luch/internal/application"
	"luch/internal/domain"
)

func defaultRoutingPolicy() *domain.RoutingPolicy {
	return &domain.RoutingPolicy{Default: domain.RouteProxy, Rules: []domain.RoutingRule{}}
}

func (r *RoutingConfig) validateProfiles() error {
	if !r.Mode.ActionValid() || r.RoutingPolicy != nil || !domain.ValidName(r.Profile) || len(r.Profiles) == 0 || len(r.Profiles) > 64 {
		return errors.New("routing version 3 requires mode direct|proxy, profile and 1-64 profiles")
	}
	for name, policy := range r.Profiles {
		if !domain.ValidName(name) || policy == nil {
			return errors.New("invalid routing profile")
		}
		if _, err := policy.Normalize(); err != nil {
			return fmt.Errorf("profile %s: %w", name, err)
		}
	}
	if r.Profiles[r.Profile] == nil {
		return errors.New("selected routing profile does not exist")
	}
	return nil
}

func (s *ConfigStore) RoutingProfiles() (map[string]*domain.RoutingPolicy, error) {
	c, err := s.Read()
	if err != nil {
		return nil, err
	}
	if c.Routing != nil && c.Routing.Version == fileRoutingVersion {
		rows, err := s.ListRoutingProfiles()
		if err != nil {
			return nil, err
		}
		result := make(map[string]*domain.RoutingPolicy, len(rows))
		for _, row := range rows {
			if row.Err != nil {
				return nil, row.Err
			}
			result[row.Name] = row.Policy
		}
		return result, nil
	}
	return migratedRouting(c).Profiles, nil
}

func migratedRouting(c Config) *RoutingConfig {
	if c.Routing != nil && c.Routing.Version == 3 {
		return c.Routing
	}
	settings := c.settings()
	r := &RoutingConfig{Version: 3, Mode: settings.GlobalMode(), Profile: settings.Profile,
		Profiles: map[string]*domain.RoutingPolicy{"default": defaultRoutingPolicy()}}
	if c.Routing != nil && c.Routing.Version == 2 {
		r.Profiles["rules"] = c.Routing.RoutingPolicy
	}
	return r
}

// MigrateRouting is explicit: reads and unrelated config writes never migrate.
func (s *ConfigStore) MigrateRouting() error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	c, err := s.Read()
	if err != nil {
		return err
	}
	if c.Routing != nil && c.Routing.Version == fileRoutingVersion {
		return nil
	}
	previous := migratedRouting(c)
	raw, err := os.ReadFile(s.path)
	configExists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	backup := s.path + ".pre-route-files"
	if configExists {
		if _, err := os.Lstat(backup); err == nil {
			return fmt.Errorf("routing backup already exists: %s", backup)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	dir, err := s.openRoutes(true)
	if err != nil {
		return err
	}
	defer dir.Close()
	existing, err := profileNames(dir)
	if err != nil {
		return err
	}
	if len(existing)+len(previous.Profiles) > maxProfileFiles {
		return errors.New("migration would exceed 64 profile files")
	}
	names := make([]string, 0, len(previous.Profiles))
	for name := range previous.Profiles {
		var stat unix.Stat_t
		err := unix.Fstatat(int(dir.Fd()), name+".json", &stat, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			return fmt.Errorf("profile already exists; migration will not overwrite %s", s.profilePath(name))
		}
		if !errors.Is(err, unix.ENOENT) {
			return err
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var created []createdProfile
	committed := false
	defer func() {
		if !committed {
			rollbackCreated(dir, created)
		}
	}()
	for _, name := range names {
		data, err := json.MarshalIndent(previous.Profiles[name], "", "  ")
		if err != nil {
			return err
		}
		data = append(data, '\n')
		if len(data) > maxProfileBytes {
			return errors.New("migrated profile exceeds 64 KiB")
		}
		file, err := createProfileFile(dir, name, data)
		if file.info != nil {
			created = append(created, file)
		}
		if err != nil {
			return fmt.Errorf("create migrated profile %s: %w", s.profilePath(name), err)
		}
	}
	if err := dir.Sync(); err != nil {
		return err
	}
	if configExists {
		f, err := os.OpenFile(backup, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return fmt.Errorf("create routing backup: %w", err)
		}
		_, writeErr := f.Write(raw)
		syncErr := f.Sync()
		closeErr := f.Close()
		if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
			return err
		}
	}
	c.Routing = &RoutingConfig{Version: fileRoutingVersion, Mode: previous.Mode, Profile: previous.Profile}
	if err := s.save(c); err != nil {
		// Atomic rename may have committed before a directory-sync failure.
		// Retain files if the config references them or cannot be re-read safely.
		current, readErr := s.Read()
		committed = readErr != nil || current.Routing != nil && current.Routing.Version == fileRoutingVersion
		return err
	}
	committed = true
	return nil
}

func (s *ConfigStore) SelectRoutingProfile(name string, validate func(application.Settings) error) (application.Settings, error) {
	unlock, err := s.lock()
	if err != nil {
		return application.Settings{}, err
	}
	defer unlock()
	c, err := s.Read()
	if err != nil {
		return application.Settings{}, err
	}
	if c.Routing == nil || c.Routing.Version != 3 && c.Routing.Version != fileRoutingVersion {
		return application.Settings{}, errors.New("run luch config migrate before selecting named routing profiles")
	}
	c.Routing.Profile = name
	if err = c.Validate(); err != nil {
		return application.Settings{}, err
	}
	if c.Routing.Version == fileRoutingVersion {
		if _, err = s.readProfile(name); err != nil {
			return application.Settings{}, err
		}
	}
	settings, err := s.resolveSettings(c)
	if err != nil {
		return application.Settings{}, err
	}
	if err = validate(settings); err != nil {
		return application.Settings{}, err
	}
	if err = s.save(c); err != nil {
		return application.Settings{}, err
	}
	return settings, nil
}
