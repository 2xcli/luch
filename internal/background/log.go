package background

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"luch/internal/diagnostic"
)

const (
	maxLogSize  = 1 << 20
	logTailSize = 64 << 10
)

type logFile struct {
	path string
	mu   sync.Mutex
	sink diagnostic.Sink
}

func newLogFile(path string) *logFile {
	return &logFile{path: path}
}

func (l *logFile) event(name string, fields ...string) error {
	if l.sink != nil {
		// Existing lifecycle callers can carry validation/remote errors. Persist
		// categories rather than the free-form error or user display labels.
		safe := make([]string, 0, len(fields))
		for index := 0; index+1 < len(fields); index += 2 {
			key, value := fields[index], fields[index+1]
			if key == "error" {
				value = diagnostic.Classify(value)
			}
			if key == "source" || key == "server" {
				continue
			}
			safe = append(safe, key, value)
		}
		diagnostic.Emit(l.sink, name, safe...)
		return nil
	}
	return l.writeEvent(diagnostic.Event{Time: time.Now(), Name: name, Fields: fields})
}

func (l *logFile) writeEvent(event diagnostic.Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	line := event.Time.UTC().Format(time.RFC3339Nano) + " event=" + safeLogValue(event.Name)
	for index := 0; index+1 < len(event.Fields); index += 2 {
		line += " " + safeLogKey(event.Fields[index]) + "=" + safeLogValue(event.Fields[index+1])
	}
	line += "\n"
	if err := l.rotateIfNeeded(int64(len(line))); err != nil {
		return err
	}
	file, err := l.openAppend()
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := io.WriteString(file, line); err != nil {
		return fmt.Errorf("write Luch log: %w", err)
	}
	return nil
}

func (l *logFile) openAppend() (*os.File, error) {
	if err := secureLogDir(filepath.Dir(l.path)); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(l.path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, errors.New("Luch log path is not a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect Luch log: %w", err)
	}
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open Luch log: %w", err)
	}
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return nil, fmt.Errorf("secure Luch log: %w", err)
	}
	return file, nil
}

func (l *logFile) rotateIfNeeded(incoming int64) error {
	info, err := os.Lstat(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect Luch log: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("Luch log path is not a regular file")
	}
	if err := os.Chmod(l.path, 0o600); err != nil {
		return fmt.Errorf("secure Luch log: %w", err)
	}
	if info.Size()+incoming <= maxLogSize {
		return nil
	}
	if err := os.Rename(l.path, l.path+".1"); err != nil {
		return fmt.Errorf("rotate Luch log: %w", err)
	}
	return nil
}

func (l *logFile) tail() (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	info, err := os.Lstat(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect Luch log: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", errors.New("Luch log path is not a regular file")
	}
	file, err := os.Open(l.path)
	if err != nil {
		return "", fmt.Errorf("open Luch log: %w", err)
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil {
		return "", fmt.Errorf("inspect Luch log: %w", err)
	}
	start := info.Size() - logTailSize
	if start < 0 {
		start = 0
	}
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		return "", fmt.Errorf("seek Luch log: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(file, logTailSize))
	if err != nil {
		return "", fmt.Errorf("read Luch log: %w", err)
	}
	if start > 0 {
		if index := strings.IndexByte(string(data), '\n'); index >= 0 {
			data = data[index+1:]
		}
	}
	return string(data), nil
}

func secureLogDir(path string) error {
	if path == "" || !filepath.IsAbs(path) {
		return errors.New("Luch log directory must be absolute")
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return fmt.Errorf("create Luch log directory: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect Luch log directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("Luch log path is not a directory")
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return fmt.Errorf("secure Luch log directory: %w", err)
	}
	return nil
}

func safeLogKey(value string) string {
	var builder strings.Builder
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '_' {
			builder.WriteRune(character)
		}
	}
	if builder.Len() == 0 {
		return "field"
	}
	return builder.String()
}

func safeLogValue(value string) string {
	value = strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return ' '
		}
		return character
	}, value)
	if len(value) > 2048 {
		value = strings.ToValidUTF8(value[:2048], "") + "..."
	}
	return fmt.Sprintf("%q", value)
}
