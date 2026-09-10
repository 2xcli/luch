package application

import (
	"context"
	"errors"

	"luch/internal/domain"
)

func (s *Service) AddSSH(name string, config domain.SSHConfig) (domain.Endpoint, error) {
	endpoint, err := domain.NewSSHEndpoint(name, config)
	if err != nil {
		return domain.Endpoint{}, err
	}
	if err := s.store.Update(func(c *domain.Catalog) error { return c.AddManual(endpoint) }); err != nil {
		return domain.Endpoint{}, err
	}
	return endpoint, nil
}

func (s *Service) SetSSHSecret(id string, secret domain.SSHSecret) error {
	if len(secret.Password) > 1024 || len(secret.Passphrase) > 1024 {
		return errors.New("SSH secret exceeds 1024 bytes")
	}
	s.secretMu.Lock()
	defer s.secretMu.Unlock()
	if s.secrets == nil {
		s.secrets = make(map[string]domain.SSHSecret)
	}
	s.secrets[id] = secret
	return nil
}

func (s *Service) RetainSSHSecret(id string) {
	s.secretMu.Lock()
	defer s.secretMu.Unlock()
	for existing := range s.secrets {
		if existing != id {
			delete(s.secrets, existing)
		}
	}
}

func (s *Service) withSSHSecret(endpoint domain.Endpoint) domain.Endpoint {
	if endpoint.SSH == nil {
		return endpoint
	}
	config := *endpoint.SSH
	s.secretMu.Lock()
	config.Secret = s.secrets[endpoint.ID]
	s.secretMu.Unlock()
	endpoint.SSH = &config
	return endpoint
}

// InputEndpoints snapshots the endpoints whose credentials the CLI may need.
// It never selects an endpoint or starts the check's work deadline.
func (s *Service) InputEndpoints(source string, number int) ([]domain.Endpoint, error) {
	return s.InputEndpointsContext(context.Background(), source, number)
}

func (s *Service) InputEndpointsContext(ctx context.Context, source string, number int) ([]domain.Endpoint, error) {
	catalog, err := s.checkCatalog(ctx)
	if err != nil {
		return nil, err
	}
	if source == "" {
		_, endpoint, ok := catalog.SelectedEndpoint()
		if !ok {
			return nil, nil
		}
		return []domain.Endpoint{s.withSSHSecret(endpoint)}, nil
	}
	group, ok := catalog.Source(source)
	if !ok {
		return nil, errors.New("source not found")
	}
	if number > 0 {
		if number > len(group.Endpoints) {
			return nil, errors.New("endpoint number is out of range")
		}
		return []domain.Endpoint{s.withSSHSecret(group.Endpoints[number-1])}, nil
	}
	result := make([]domain.Endpoint, len(group.Endpoints))
	for i, e := range group.Endpoints {
		result[i] = s.withSSHSecret(e)
	}
	return result, nil
}

func (s *Service) SelectedSSHSecret() (string, domain.SSHSecret) {
	endpoints, err := s.InputEndpoints("", 0)
	if err != nil || len(endpoints) != 1 || endpoints[0].SSH == nil {
		return "", domain.SSHSecret{}
	}
	return endpoints[0].ID, endpoints[0].SSH.Secret
}
