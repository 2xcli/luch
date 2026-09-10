package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"luch/internal/application"
	"luch/internal/domain"
)

const (
	DefaultPort     = 10808
	DefaultCheckURL = "https://www.gstatic.com/generate_204"
	maxCheckURLSize = 2048
)

type Config struct {
	Port     int            `json:"port"`
	XrayPath string         `json:"xray_path"`
	CheckURL string         `json:"check_url,omitempty"`
	Routing  *RoutingConfig `json:"routing,omitempty"`
}

type RoutingConfig struct {
	Version int              `json:"version"`
	Mode    domain.RouteMode `json:"mode"`
	*domain.RoutingPolicy
	Profile  string                           `json:"profile,omitempty"`
	Profiles map[string]*domain.RoutingPolicy `json:"profiles,omitempty"`
}

type ConfigStore struct {
	path string
}

func NewConfigStore(path string) *ConfigStore {
	return &ConfigStore{path: path}
}

func DefaultConfig() Config {
	return Config{Port: DefaultPort, XrayPath: "xray", CheckURL: DefaultCheckURL}
}

func LoadConfig(path string) (Config, error) {
	config := DefaultConfig()
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return config, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("open config: %w", err)
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, (64<<10)+1))
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	if len(data) > 64<<10 {
		return Config{}, errors.New("config exceeds 64 KiB")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return Config{}, errors.New("decode config: invalid JSON object")
	}
	if fields == nil {
		return Config{}, errors.New("config must be a JSON object")
	}
	if raw, ok := fields["routing"]; ok && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return Config{}, errors.New("config routing must not be null")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return Config{}, errors.New("decode config: multiple JSON values")
		}
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	if err := config.Validate(); err != nil {
		return Config{}, err
	}
	return config, nil
}

func (s *ConfigStore) Read() (Config, error) {
	return LoadConfig(s.path)
}

func (s *ConfigStore) RuntimeSettings() (application.Settings, error) {
	config, err := s.Read()
	if err != nil {
		return application.Settings{}, err
	}
	return s.resolveSettings(config)
}

func (c Config) settings() application.Settings {
	mode := domain.RouteProxy
	var policy *domain.RoutingPolicy
	if c.Routing != nil {
		mode = c.Routing.Mode
		policy, _ = c.Routing.RoutingPolicy.Normalize() // Read/Validate established validity.
	}
	profile := "default"
	if c.Routing != nil && c.Routing.Version == fileRoutingVersion {
		profile = c.Routing.Profile
		policy = nil
	} else if c.Routing != nil && c.Routing.Version == 3 {
		profile = c.Routing.Profile
		policy, _ = c.Routing.Profiles[profile].Normalize()
	} else if c.Routing != nil && c.Routing.Version == 2 && mode != domain.RouteProxy {
		profile = "rules"
		if mode == domain.RouteRules {
			mode = domain.RouteProxy
		}
	} else {
		policy = defaultRoutingPolicy()
	}
	return application.Settings{Port: c.Port, XrayPath: c.XrayPath, CheckURL: c.CheckURL, Route: mode, Policy: policy, Profile: profile}
}

func (s *ConfigStore) UpdateRouting(mode domain.RouteMode, validate func(application.Settings) error) (application.Settings, error) {
	unlock, err := s.lock()
	if err != nil {
		return application.Settings{}, err
	}
	defer unlock()
	config, err := s.Read()
	if err != nil {
		return application.Settings{}, err
	}
	previousMode := domain.RouteProxy
	if config.Routing != nil {
		previousMode = config.Routing.Mode
	}
	if mode == domain.RouteRules && (config.Routing == nil || config.Routing.Version != 2) {
		return application.Settings{}, errors.New("rules routing requires a complete version-2 policy in config.json")
	}
	if config.Routing == nil {
		config.Routing = &RoutingConfig{Version: 1}
	}
	config.Routing.Mode = mode
	if err := config.Validate(); err != nil {
		return application.Settings{}, err
	}
	settings, err := s.resolveSettings(config)
	if err != nil {
		return application.Settings{}, err
	}
	if err := validate(settings); err != nil {
		return application.Settings{}, err
	}
	if mode == domain.RouteProxy && config.Routing.Version == 1 {
		config.Routing = nil
	}
	if previousMode != mode {
		if err := s.save(config); err != nil {
			return application.Settings{}, err
		}
	}
	return settings, nil
}

func (s *ConfigStore) SetPort(port int) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	config, err := s.Read()
	if err != nil {
		return err
	}
	config.Port = port
	if err := config.Validate(); err != nil {
		return err
	}
	return s.save(config)
}

func (s *ConfigStore) save(config Config) error {
	persisted := config
	// Keep the new default absent on disk so an older strict reader can still
	// open configs written only by `luch config set port`.
	if persisted.CheckURL == DefaultCheckURL {
		persisted.CheckURL = ""
	}
	data, err := json.MarshalIndent(persisted, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	data = append(data, '\n')
	if len(data) > 64<<10 {
		return errors.New("encoded config exceeds 64 KiB; reduce routing rules before saving")
	}
	if err := writeAtomic(s.path, data, 0o600); err != nil {
		return fmt.Errorf("save config: %w", err)
	}
	return nil
}

func (c Config) Validate() error {
	if c.Routing != nil {
		if err := c.Routing.Validate(); err != nil {
			return err
		}
	}
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("config port must be between 1 and 65535")
	}
	xrayPath := strings.TrimSpace(c.XrayPath)
	if xrayPath == "" {
		return errors.New("config xray_path must not be empty")
	}
	if strings.ContainsRune(xrayPath, filepath.Separator) && !filepath.IsAbs(xrayPath) {
		return errors.New("config xray_path must be an executable name or an absolute path")
	}
	if err := validateCheckURL(c.CheckURL); err != nil {
		return err
	}
	return nil
}

func validateCheckURL(raw string) error {
	if len(raw) == 0 {
		return errors.New("config check_url must not be empty")
	}
	if len(raw) > maxCheckURLSize {
		return fmt.Errorf("config check_url must not exceed %d bytes", maxCheckURLSize)
	}
	target, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("config check_url is invalid: %w", err)
	}
	if target.Scheme != "https" || target.Host == "" || target.Hostname() == "" || target.Opaque != "" {
		return errors.New("config check_url must be an absolute HTTPS URL")
	}
	if target.User != nil {
		return errors.New("config check_url must not contain user information")
	}
	if target.Fragment != "" {
		return errors.New("config check_url must not contain a fragment")
	}
	return nil
}

func (c Config) Address() string {
	return fmt.Sprintf("127.0.0.1:%d", c.Port)
}
