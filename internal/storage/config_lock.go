package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// All cooperating config writers hold this lock only for read/modify/save.
func (s *ConfigStore) lock() (func(), error) {
	if err := secureDir(filepath.Dir(s.path)); err != nil {
		return nil, err
	}
	path := filepath.Join(filepath.Dir(s.path), "config.lock")
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open config lock: %w", err)
	}
	file := os.NewFile(uintptr(fd), path)
	fail := func(err error) (func(), error) { _ = file.Close(); return nil, err }
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return fail(err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		return fail(errors.New("config lock must be an owned regular file"))
	}
	if err := file.Chmod(0o600); err != nil {
		return fail(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			return fail(err)
		}
		if time.Now().After(deadline) {
			return fail(errors.New("config is busy; retry command"))
		}
		time.Sleep(10 * time.Millisecond)
	}
	return func() { _ = unix.Flock(fd, unix.LOCK_UN); _ = file.Close() }, nil
}
