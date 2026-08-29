package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultPort     = 10808
	DefaultCheckURL = "https://www.gstatic.com/generate_204"
	maxCheckURLSize = 2048
)

type Config struct {
	Port     int    `json:"port"`
	XrayPath string `json:"xray_path"`
	CheckURL string `json:"check_url,omitempty"`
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

	decoder := json.NewDecoder(io.LimitReader(file, 64<<10))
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

func (s *ConfigStore) RuntimeSettings() (int, string, string, error) {
	config, err := s.Read()
	if err != nil {
		return 0, "", "", err
	}
	return config.Port, config.XrayPath, config.CheckURL, nil
}

func (s *ConfigStore) SetPort(port int) error {
	config, err := s.Read()
	if err != nil {
		return err
	}
	config.Port = port
	if err := config.Validate(); err != nil {
		return err
	}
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
	if err := writeAtomic(s.path, data, 0o600); err != nil {
		return fmt.Errorf("save config: %w", err)
	}
	return nil
}

func (c Config) Validate() error {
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
