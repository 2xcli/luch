package storage

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"

	"luch/internal/application"
	"luch/internal/domain"
)

const fileRoutingVersion = 4
const maxProfileFiles = 64
const maxProfileBytes = 64 << 10
const profileTemplate = "{\n  \"default\": \"proxy\",\n  \"rules\": []\n}\n"

func (s *ConfigStore) routesPath() string { return filepath.Join(filepath.Dir(s.path), "routes") }
func (s *ConfigStore) profilePath(name string) string {
	return filepath.Join(s.routesPath(), name+".json")
}

func (s *ConfigStore) openRoutes(create bool) (*os.File, error) {
	if create {
		if err := os.Mkdir(s.routesPath(), 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	fd, err := unix.Open(s.routesPath(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open routing directory %s: %w", s.routesPath(), err)
	}
	return os.NewFile(uintptr(fd), s.routesPath()), nil
}

func profileNames(dir *os.File) ([]string, error) {
	// Bound irrelevant entries as well as JSON files; runtime reads do not scan.
	entries, err := dir.Readdirnames(4097)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > 4096 {
		return nil, errors.New("routing directory exceeds 4096 entries")
	}
	var names []string
	for _, entry := range entries {
		if strings.HasSuffix(entry, ".json") {
			names = append(names, strings.TrimSuffix(entry, ".json"))
		}
	}
	if len(names) > maxProfileFiles {
		return nil, errors.New("routing directory exceeds 64 profiles")
	}
	sort.Strings(names)
	return names, nil
}

func readProfileData(dir *os.File, name string) ([]byte, os.FileInfo, error) {
	fd, err := unix.Openat(int(dir.Fd()), name+".json", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	file := os.NewFile(uintptr(fd), name+".json")
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, errors.New("profile must be a regular file, not a symlink or special file")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxProfileBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > maxProfileBytes {
		return nil, nil, errors.New("profile exceeds 64 KiB")
	}
	return data, info, nil
}

func decodeProfile(data []byte) (*domain.RoutingPolicy, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := routingJSONValue(decoder); err != nil {
		return nil, err
	}
	decoder = json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var policy *domain.RoutingPolicy
	if err := decoder.Decode(&policy); err != nil || policy == nil {
		return nil, errors.New("profile requires a JSON object with default and rules; invalid field or value type")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("profile must contain exactly one JSON object")
	}
	return policy.Normalize()
}

func (s *ConfigStore) readProfile(name string) (*domain.RoutingPolicy, error) {
	if !domain.ValidName(name) {
		return nil, errors.New("invalid routing profile name")
	}
	dir, err := s.openRoutes(false)
	if err != nil {
		return nil, &application.ProfileError{Name: name, Path: s.profilePath(name), Err: err}
	}
	defer dir.Close()
	return s.readProfileAt(dir, name)
}

func (s *ConfigStore) readProfileAt(dir *os.File, name string) (*domain.RoutingPolicy, error) {
	data, _, err := readProfileData(dir, name)
	var policy *domain.RoutingPolicy
	if err == nil {
		policy, err = decodeProfile(data)
	}
	if err != nil {
		return nil, &application.ProfileError{Name: name, Path: s.profilePath(name), Err: err}
	}
	return policy, nil
}

// resolveSettings only dereferences the selected file; global direct needs none.
func (s *ConfigStore) resolveSettings(c Config) (application.Settings, error) {
	settings := c.settings()
	if c.Routing != nil && c.Routing.Version == fileRoutingVersion && settings.GlobalMode() == domain.RouteProxy {
		policy, err := s.readProfile(settings.Profile)
		settings.Policy = policy
		return settings, err
	}
	return settings, nil
}

// BaseSettings omits file-backed normal routing for independent checks,
// diagnostics and TUN, whose effective target is always all-proxy.
func (s *ConfigStore) BaseSettings() (application.Settings, error) {
	c, err := s.Read()
	if err != nil {
		return application.Settings{}, err
	}
	return c.settings(), nil
}

func (s *ConfigStore) PreviewRouting(mode domain.RouteMode, profile string) (application.Settings, error) {
	c, err := s.Read()
	if err != nil {
		return application.Settings{}, err
	}
	if profile != "" {
		if c.Routing == nil || c.Routing.Version < 3 {
			return application.Settings{}, errors.New("run luch config migrate before selecting named routing profiles")
		}
		c.Routing.Profile = profile
	}
	if mode != "" {
		if c.Routing == nil {
			c.Routing = &RoutingConfig{Version: 1}
		}
		c.Routing.Mode = mode
	}
	if err := c.Validate(); err != nil {
		return application.Settings{}, err
	}
	if profile != "" && c.Routing.Version == fileRoutingVersion {
		if _, err := s.readProfile(profile); err != nil {
			return application.Settings{}, err
		}
	}
	return s.resolveSettings(c)
}

func (s *ConfigStore) ListRoutingProfiles() ([]application.RoutingProfile, error) {
	c, err := s.Read()
	if err != nil {
		return nil, err
	}
	if c.Routing == nil || c.Routing.Version != fileRoutingVersion {
		r := migratedRouting(c)
		rows := make([]application.RoutingProfile, 0, len(r.Profiles))
		for name, policy := range r.Profiles {
			rows = append(rows, application.RoutingProfile{Name: name, Path: s.path, Selected: name == r.Profile, Policy: policy, Inline: true})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
		return rows, nil
	}
	dir, err := s.openRoutes(false)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return []application.RoutingProfile{{Name: c.Routing.Profile, Path: s.profilePath(c.Routing.Profile), Selected: true, Err: errors.New("profile file is missing")}}, nil
	}
	defer dir.Close()
	names, err := profileNames(dir)
	if err != nil {
		return nil, err
	}
	rows := make([]application.RoutingProfile, 0, len(names)+1)
	selectedFound := false
	for _, name := range names {
		row := application.RoutingProfile{Name: name, Path: s.profilePath(name), Selected: name == c.Routing.Profile}
		selectedFound = selectedFound || row.Selected
		if !domain.ValidName(name) {
			row.Err = errors.New("invalid profile filename")
		} else {
			row.Policy, row.Err = s.readProfileAt(dir, name)
		}
		rows = append(rows, row)
	}
	if !selectedFound {
		rows = append(rows, application.RoutingProfile{Name: c.Routing.Profile, Path: s.profilePath(c.Routing.Profile), Selected: true, Err: errors.New("profile file is missing")})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	return rows, nil
}

func (s *ConfigStore) RoutingProfilePath(name string) (string, error) {
	c, err := s.Read()
	if err != nil {
		return "", err
	}
	if c.Routing == nil || c.Routing.Version != fileRoutingVersion {
		return "", errors.New("profiles are inline; run luch config migrate to create editable profile files")
	}
	if name == "" {
		name = c.Routing.Profile
	}
	if !domain.ValidName(name) {
		return "", errors.New("invalid routing profile name")
	}
	// A missing/invalid selected file still has a useful repair path.
	return filepath.Abs(s.profilePath(name))
}

func (s *ConfigStore) ValidateConfiguration() error {
	rows, err := s.ListRoutingProfiles()
	if err != nil {
		return err
	}
	var failures []error
	for _, row := range rows {
		if row.Err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", row.Path, row.Err))
		}
	}
	return errors.Join(failures...)
}

type createdProfile struct {
	name string
	data []byte
	info os.FileInfo
}

func createProfileFile(dir *os.File, name string, data []byte) (createdProfile, error) {
	temp := ".profile-" + rand.Text()
	fd, err := unix.Openat(int(dir.Fd()), temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return createdProfile{}, err
	}
	defer unix.Unlinkat(int(dir.Fd()), temp, 0)
	file := os.NewFile(uintptr(fd), temp)
	info, statErr := file.Stat()
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(statErr, writeErr, syncErr, closeErr); err != nil {
		return createdProfile{}, err
	}
	// Link publishes a fully written file exclusively, including against symlinks.
	if err := unix.Linkat(int(dir.Fd()), temp, int(dir.Fd()), name+".json", 0); err != nil {
		return createdProfile{}, err
	}
	return createdProfile{name: name, data: data, info: info}, nil
}

func rollbackCreated(dir *os.File, created []createdProfile) {
	for _, item := range created {
		data, info, err := readProfileData(dir, item.name)
		if err == nil && item.info != nil && os.SameFile(item.info, info) && bytes.Equal(data, item.data) {
			_ = unix.Unlinkat(int(dir.Fd()), item.name+".json", 0)
		}
	}
	_ = dir.Sync()
}

func (s *ConfigStore) CreateRoutingProfile(name string) (string, error) {
	if !domain.ValidName(name) {
		return "", errors.New("NAME must contain 1-32 ASCII letters, digits, '_' or '-'")
	}
	unlock, err := s.lock()
	if err != nil {
		return "", err
	}
	defer unlock()
	c, err := s.Read()
	if err != nil {
		return "", err
	}
	if c.Routing == nil || c.Routing.Version != fileRoutingVersion {
		return "", errors.New("run luch config migrate before creating profile files")
	}
	dir, err := s.openRoutes(true)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	names, err := profileNames(dir)
	if err != nil {
		return "", err
	}
	if len(names) >= maxProfileFiles {
		return "", errors.New("routing directory already contains 64 profiles")
	}
	created, err := createProfileFile(dir, name, []byte(profileTemplate))
	if err != nil {
		return "", fmt.Errorf("create %s (existing files are never overwritten): %w", s.profilePath(name), err)
	}
	if err = dir.Sync(); err != nil {
		rollbackCreated(dir, []createdProfile{created})
		return "", err
	}
	return filepath.Abs(s.profilePath(name))
}

func (s *ConfigStore) RemoveRoutingProfile(name string, activeProfile func() (string, error)) error {
	if !domain.ValidName(name) {
		return errors.New("invalid routing profile name")
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	c, err := s.Read()
	if err != nil {
		return err
	}
	if c.Routing == nil || c.Routing.Version != fileRoutingVersion {
		return errors.New("run luch config migrate before removing profile files")
	}
	if c.Routing.Profile == name {
		return errors.New("cannot remove the selected profile; select another profile first")
	}
	active, err := activeProfile()
	if err != nil {
		return err
	}
	if active == name {
		return errors.New("cannot remove the applied profile; apply another profile first")
	}
	dir, err := s.openRoutes(false)
	if err != nil {
		return err
	}
	defer dir.Close()
	var stat unix.Stat_t
	if err = unix.Fstatat(int(dir.Fd()), name+".json", &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return errors.New("profile must be a regular file")
	}
	if err = unix.Unlinkat(int(dir.Fd()), name+".json", 0); err != nil {
		return err
	}
	return dir.Sync()
}
