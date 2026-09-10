package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"luch/internal/domain"
)

const currentStateVersion = 1

type Store struct {
	paths Paths
}

type stateDTO struct {
	Version  int           `json:"version"`
	Selected *selectionDTO `json:"selected,omitempty"`
	Sources  []sourceDTO   `json:"sources"`
}

type selectionDTO struct {
	Source     string `json:"source"`
	EndpointID string `json:"endpoint_id"`
}

type sourceDTO struct {
	Name            string        `json:"name"`
	Kind            string        `json:"kind"`
	SubscriptionURL string        `json:"subscription_url,omitempty"`
	Endpoints       []endpointDTO `json:"endpoints"`
}

type endpointDTO struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Protocol string            `json:"protocol"`
	Address  string            `json:"address"`
	Link     string            `json:"link"`
	SSH      *domain.SSHConfig `json:"ssh,omitempty"`
}

func NewStore(paths Paths) *Store {
	return &Store{paths: paths}
}

func (s *Store) Read() (domain.Catalog, error) {
	return s.ReadContext(context.Background())
}

// ReadContext bounds lock contention for time-limited checks.
func (s *Store) ReadContext(ctx context.Context) (domain.Catalog, error) {
	unlock, err := s.lockContext(ctx)
	if err != nil {
		return domain.Catalog{}, err
	}
	defer unlock()
	return s.loadUnlocked()
}

func (s *Store) Update(change func(*domain.Catalog) error) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()

	catalog, err := s.loadUnlocked()
	if err != nil {
		return err
	}
	if err := change(&catalog); err != nil {
		return err
	}
	return s.saveUnlocked(catalog)
}

func (s *Store) lock() (func(), error) {
	return s.lockContext(context.Background())
}

func (s *Store) lockContext(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := secureDir(s.paths.DataDir); err != nil {
		return nil, err
	}
	path := filepath.Join(s.paths.DataDir, ".lock")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open state lock: %w", err)
	}
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return nil, fmt.Errorf("secure state lock: %w", err)
	}
	for {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EINTR) {
			file.Close()
			return nil, fmt.Errorf("lock state: %w", err)
		}
		select {
		case <-ctx.Done():
			file.Close()
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	return func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
	}, nil
}

func (s *Store) loadUnlocked() (domain.Catalog, error) {
	file, err := os.Open(s.paths.StateFile)
	if errors.Is(err, os.ErrNotExist) {
		return domain.NewCatalog(), nil
	}
	if err != nil {
		return domain.Catalog{}, fmt.Errorf("open state: %w", err)
	}
	defer file.Close()

	decoder := json.NewDecoder(io.LimitReader(file, 16<<20))
	decoder.DisallowUnknownFields()
	var dto stateDTO
	if err := decoder.Decode(&dto); err != nil {
		return domain.Catalog{}, fmt.Errorf("decode state: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return domain.Catalog{}, errors.New("decode state: multiple JSON values")
		}
		return domain.Catalog{}, fmt.Errorf("decode state: %w", err)
	}
	dto, err = migrateState(dto)
	if err != nil {
		return domain.Catalog{}, err
	}
	catalog := fromDTO(dto)
	if err := catalog.Validate(); err != nil {
		return domain.Catalog{}, fmt.Errorf("validate state: %w", err)
	}
	return catalog, nil
}

func (s *Store) saveUnlocked(catalog domain.Catalog) error {
	if err := catalog.Validate(); err != nil {
		return fmt.Errorf("validate state: %w", err)
	}
	data, err := json.MarshalIndent(toDTO(catalog), "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	data = append(data, '\n')
	if err := writeAtomic(s.paths.StateFile, data, 0o600); err != nil {
		return fmt.Errorf("save state: %w", err)
	}
	return nil
}

func secureDir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return fmt.Errorf("create private directory: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect private directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("private data path is not a directory")
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return fmt.Errorf("secure private directory: %w", err)
	}
	return nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) (retErr error) {
	if err := secureDir(filepath.Dir(path)); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".state-*")
	if err != nil {
		return fmt.Errorf("create temporary state: %w", err)
	}
	temporary := file.Name()
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
		_ = os.Remove(temporary)
	}()
	if err := file.Chmod(mode); err != nil {
		return fmt.Errorf("secure temporary state: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("write temporary state: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync temporary state: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close temporary state: %w", err)
	}
	closed = true
	if err := os.Rename(temporary, path); err != nil {
		return fmt.Errorf("replace state: %w", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("secure state: %w", err)
	}
	directory, err := os.Open(filepath.Dir(path))
	if err == nil {
		syncErr := directory.Sync()
		closeErr := directory.Close()
		if syncErr != nil {
			return fmt.Errorf("sync state directory: %w", syncErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close state directory: %w", closeErr)
		}
	}
	return nil
}

func toDTO(catalog domain.Catalog) stateDTO {
	dto := stateDTO{Version: currentStateVersion, Sources: make([]sourceDTO, 0, len(catalog.Sources))}
	if catalog.Selected != nil {
		dto.Selected = &selectionDTO{Source: catalog.Selected.Source, EndpointID: catalog.Selected.EndpointID}
	}
	for _, source := range catalog.Sources {
		sourceValue := sourceDTO{
			Name: source.Name, Kind: string(source.Kind), SubscriptionURL: source.SubscriptionURL,
			Endpoints: make([]endpointDTO, 0, len(source.Endpoints)),
		}
		for _, endpoint := range source.Endpoints {
			if endpoint.Protocol == domain.ProtocolSSH {
				dto.Version = 2
			}
			sourceValue.Endpoints = append(sourceValue.Endpoints, endpointDTO{
				ID: endpoint.ID, Name: endpoint.Name, Protocol: string(endpoint.Protocol), Address: endpoint.Address, Link: endpoint.Link, SSH: endpoint.SSH,
			})
		}
		dto.Sources = append(dto.Sources, sourceValue)
	}
	return dto
}

// migrateState is the single compatibility boundary for future sequential
// catalog migrations. Version 1 is the current baseline and is returned
// unchanged; newer or unknown historical versions fail without rewriting it.
func migrateState(dto stateDTO) (stateDTO, error) {
	switch dto.Version {
	case currentStateVersion, 2:
		if dto.Version == 1 {
			for _, s := range dto.Sources {
				for _, e := range s.Endpoints {
					if e.SSH != nil || e.Protocol == string(domain.ProtocolSSH) {
						return stateDTO{}, errors.New("SSH endpoints require state version 2")
					}
				}
			}
		}
		return dto, nil
	default:
		return stateDTO{}, fmt.Errorf("unsupported state version %d", dto.Version)
	}
}

func fromDTO(dto stateDTO) domain.Catalog {
	catalog := domain.Catalog{Sources: make([]domain.Source, 0, len(dto.Sources))}
	if dto.Selected != nil {
		catalog.Selected = &domain.Selection{Source: dto.Selected.Source, EndpointID: dto.Selected.EndpointID}
	}
	for _, source := range dto.Sources {
		sourceValue := domain.Source{
			Name: source.Name, Kind: domain.SourceKind(source.Kind), SubscriptionURL: source.SubscriptionURL,
			Endpoints: make([]domain.Endpoint, 0, len(source.Endpoints)),
		}
		for _, endpoint := range source.Endpoints {
			sourceValue.Endpoints = append(sourceValue.Endpoints, domain.Endpoint{
				ID: endpoint.ID, Name: endpoint.Name, Protocol: domain.Protocol(endpoint.Protocol), Address: endpoint.Address, Link: endpoint.Link, SSH: endpoint.SSH,
			})
		}
		catalog.Sources = append(catalog.Sources, sourceValue)
	}
	return catalog
}
