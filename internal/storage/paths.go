package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Paths struct {
	ConfigFile               string
	DataDir                  string
	StateFile                string
	SubscriptionIdentityFile string
	PersistentState          string
	RuntimeDir               string
	XrayConfig               string
	ControlSocket            string
	TUNRecoveryFile          string
	LogFile                  string
}

func DefaultPaths() (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, fmt.Errorf("resolve home directory: %w", err)
	}
	return ResolvePaths(home, os.Getenv)
}

func ResolvePaths(home string, getenv func(string) string) (Paths, error) {
	if !filepath.IsAbs(home) {
		return Paths{}, errors.New("home directory must be absolute")
	}

	configHome, err := xdgBase("XDG_CONFIG_HOME", filepath.Join(home, ".config"), getenv)
	if err != nil {
		return Paths{}, err
	}
	dataHome, err := xdgBase("XDG_DATA_HOME", filepath.Join(home, ".local", "share"), getenv)
	if err != nil {
		return Paths{}, err
	}
	stateHome, err := xdgBase("XDG_STATE_HOME", filepath.Join(home, ".local", "state"), getenv)
	if err != nil {
		return Paths{}, err
	}

	dataDir := filepath.Join(dataHome, "luch")
	persistentState := filepath.Join(stateHome, "luch")
	runtimeDir := filepath.Join(persistentState, "runtime")
	if runtimeHome := strings.TrimSpace(getenv("XDG_RUNTIME_DIR")); runtimeHome != "" {
		if !filepath.IsAbs(runtimeHome) {
			return Paths{}, errors.New("XDG_RUNTIME_DIR must be absolute")
		}
		runtimeDir = filepath.Join(filepath.Clean(runtimeHome), "luch")
	}
	return Paths{
		ConfigFile:               filepath.Join(configHome, "luch", "config.json"),
		DataDir:                  dataDir,
		StateFile:                filepath.Join(dataDir, "state.json"),
		SubscriptionIdentityFile: filepath.Join(dataDir, "subscription-identity.json"),
		PersistentState:          persistentState,
		RuntimeDir:               runtimeDir,
		XrayConfig:               filepath.Join(runtimeDir, "xray.json"),
		ControlSocket:            filepath.Join(runtimeDir, "control.sock"),
		TUNRecoveryFile:          filepath.Join(runtimeDir, "tun-recovery.json"),
		LogFile:                  filepath.Join(persistentState, "luch.log"),
	}, nil
}

func xdgBase(key, fallback string, getenv func(string) string) (string, error) {
	value := strings.TrimSpace(getenv(key))
	if value == "" {
		return fallback, nil
	}
	if !filepath.IsAbs(value) {
		return "", fmt.Errorf("%s must be absolute", key)
	}
	return filepath.Clean(value), nil
}
