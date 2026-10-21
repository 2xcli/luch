package application

import (
	"errors"
	"fmt"

	"luch/internal/domain"
)

type ProfileStore interface {
	ListRoutingProfiles() ([]RoutingProfile, error)
	RoutingProfilePath(string) (string, error)
	CreateRoutingProfile(string) (string, error)
	RemoveRoutingProfile(string, func() (string, error)) error
	PreviewRouting(domain.RouteMode, string) (Settings, error)
	ValidateConfiguration() error
	RoutingProfiles() (map[string]*domain.RoutingPolicy, error)
	SelectRoutingProfile(string, func(Settings) error) (Settings, error)
	MigrateRouting() error
}

func (s *Service) RoutingProfiles() (map[string]*domain.RoutingPolicy, error) {
	store, ok := s.settings.(ProfileStore)
	if !ok {
		return nil, errors.New("routing profile storage is not configured")
	}
	return store.RoutingProfiles()
}

func (s *Service) SelectRoutingProfile(name string, control RouteControl) (RouteResult, error) {
	store, ok := s.settings.(ProfileStore)
	if !ok {
		return RouteResult{}, errors.New("routing profile storage is not configured")
	}
	return s.changeRouting(control, func(validate func(Settings) error) (Settings, error) {
		return store.SelectRoutingProfile(name, validate)
	})
}

func (s *Service) MigrateRouting() error {
	store, ok := s.settings.(ProfileStore)
	if !ok {
		return errors.New("routing profile storage is not configured")
	}
	return store.MigrateRouting()
}

// RoutingProfile describes one editable policy independently of active runtime.
type RoutingProfile struct {
	Name     string
	Path     string
	Selected bool
	Inline   bool
	Policy   *domain.RoutingPolicy
	Err      error
}

// ProfileError preserves enough settings for diagnostics without permitting an
// unresolved policy to become a runtime target.
type ProfileError struct {
	Name, Path string
	Err        error
}

func (e *ProfileError) Error() string {
	return fmt.Sprintf("routing profile %s (%s): %v", e.Name, e.Path, e.Err)
}
func (e *ProfileError) Unwrap() error { return e.Err }

func (s *Service) ListRoutingProfiles() ([]RoutingProfile, error) {
	store, ok := s.settings.(ProfileStore)
	if !ok {
		return nil, errors.New("routing profile storage is not configured")
	}
	return store.ListRoutingProfiles()
}
func (s *Service) RoutingProfilePath(name string) (string, error) {
	store, ok := s.settings.(ProfileStore)
	if !ok {
		return "", errors.New("routing profile storage is not configured")
	}
	return store.RoutingProfilePath(name)
}
func (s *Service) CreateRoutingProfile(name string) (string, error) {
	store, ok := s.settings.(ProfileStore)
	if !ok {
		return "", errors.New("routing profile storage is not configured")
	}
	return store.CreateRoutingProfile(name)
}
func (s *Service) RemoveRoutingProfile(name string, control RouteControl) (err error) {
	store, ok := s.settings.(ProfileStore)
	if !ok {
		return errors.New("routing profile storage is not configured")
	}
	if control == nil {
		return errors.New("route runtime control is not configured")
	}
	guard, err := control.AcquireRouteGuard()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, guard.Close()) }()
	return store.RemoveRoutingProfile(name, func() (string, error) {
		active, err := control.Active()
		if err != nil {
			return "", err
		}
		if active == nil {
			return "", nil
		}
		if err := routeMutationAllowed(active); err != nil {
			return "", err
		}
		return active.Profile, nil
	})
}
func (s *Service) PreviewRouting(mode domain.RouteMode, profile string) (Settings, error) {
	store, ok := s.settings.(ProfileStore)
	if !ok {
		settings, err := s.Settings()
		if mode != "" {
			settings.Route = mode
		}
		if profile != "" {
			return Settings{}, errors.New("routing profile storage is not configured")
		}
		return settings, err
	}
	return store.PreviewRouting(mode, profile)
}
func (s *Service) ValidateConfiguration() error {
	if store, ok := s.settings.(ProfileStore); ok {
		return store.ValidateConfiguration()
	}
	_, err := s.Settings()
	return err
}

// BaseSettings excludes file-backed normal routing from checks, inspection and TUN.
func (s *Service) BaseSettings() (Settings, error) {
	if store, ok := s.settings.(interface{ BaseSettings() (Settings, error) }); ok {
		return store.BaseSettings()
	}
	return s.Settings()
}
