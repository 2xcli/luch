package application

import (
	"errors"

	"luch/internal/domain"
)

type ProfileStore interface {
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
