package runtimeguard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

const lockName = ".tun-mode.lock"

type Lock struct {
	file *os.File
}

func AcquireCheck(directory string) (*Lock, error) {
	return acquire(directory, syscall.LOCK_SH, "TUN mode is starting or active")
}

func AcquireRoute(directory string) (*Lock, error) {
	return acquire(directory, syscall.LOCK_SH, "TUN mode is starting or active; stop TUN before changing route")
}

func AcquireTUN(directory string) (*Lock, error) {
	return acquire(directory, syscall.LOCK_EX, "server checks are active or a route update is in progress")
}

func acquire(directory string, mode int, conflict string) (*Lock, error) {
	if directory == "" || !filepath.IsAbs(directory) {
		return nil, errors.New("runtime guard directory must be absolute")
	}
	path := filepath.Join(directory, lockName)
	descriptor, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open runtime mode guard: %w", err)
	}
	file := os.NewFile(uintptr(descriptor), path)
	fail := func(err error) (*Lock, error) {
		_ = file.Close()
		return nil, err
	}
	if err := file.Chmod(0o600); err != nil {
		return fail(fmt.Errorf("secure runtime mode guard: %w", err))
	}
	if err := syscall.Flock(descriptor, mode|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return fail(errors.New(conflict))
		}
		return fail(fmt.Errorf("lock runtime mode guard: %w", err))
	}
	return &Lock{file: file}, nil
}

func (l *Lock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	file := l.file
	l.file = nil
	unlockErr := syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
	closeErr := file.Close()
	if unlockErr != nil {
		return fmt.Errorf("unlock runtime mode guard: %w", unlockErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close runtime mode guard: %w", closeErr)
	}
	return nil
}
