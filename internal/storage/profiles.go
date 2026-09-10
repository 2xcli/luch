package storage

import (
	"errors"
	"fmt"
	"os"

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
	if c.Routing != nil && c.Routing.Version == 3 {
		return nil
	}
	raw, err := os.ReadFile(s.path)
	if err == nil {
		backup := s.path + ".pre-profiles"
		f, e := os.OpenFile(backup, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return fmt.Errorf("create routing backup: %w", e)
		}
		_, e = f.Write(raw)
		if e == nil {
			e = f.Sync()
		}
		closeErr := f.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	c.Routing = migratedRouting(c)
	return s.save(c)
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
	if c.Routing == nil || c.Routing.Version != 3 {
		return application.Settings{}, errors.New("run luch config migrate before selecting named routing profiles")
	}
	c.Routing.Profile = name
	if err = c.Validate(); err != nil {
		return application.Settings{}, err
	}
	settings := c.settings()
	if err = validate(settings); err != nil {
		return application.Settings{}, err
	}
	if err = s.save(c); err != nil {
		return application.Settings{}, err
	}
	return settings, nil
}
