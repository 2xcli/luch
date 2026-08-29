package storage

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	tunRecoveryVersion = 1
	tunRecoveryLimit   = 1024
)

// TUNRecoveryRecord is non-secret evidence for read-only post-crash
// inspection. Live kernel identity remains authoritative for ownership.
type TUNRecoveryRecord struct {
	Version        int    `json:"version"`
	TransactionID  string `json:"transaction_id"`
	InterfaceIndex int    `json:"interface_index"`
	IPv4           bool   `json:"ipv4"`
	IPv6           bool   `json:"ipv6"`
}

type TUNRecoveryStore struct {
	path string
}

func NewTUNRecoveryStore(path string) *TUNRecoveryStore {
	return &TUNRecoveryStore{path: path}
}

func (s *TUNRecoveryStore) Write(record TUNRecoveryRecord) error {
	if s == nil || s.path == "" {
		return errors.New("TUN recovery path is not configured")
	}
	record.Version = tunRecoveryVersion
	if err := validateTUNRecoveryRecord(record); err != nil {
		return err
	}
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode TUN recovery record: %w", err)
	}
	data = append(data, '\n')
	if err := writeAtomic(s.path, data, 0o600); err != nil {
		return fmt.Errorf("write TUN recovery record: %w", err)
	}
	return nil
}

func (s *TUNRecoveryStore) Read() (*TUNRecoveryRecord, error) {
	if s == nil || s.path == "" {
		return nil, errors.New("TUN recovery path is not configured")
	}
	file, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open TUN recovery record: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect TUN recovery record: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return nil, errors.New("TUN recovery record is not a private regular file")
	}
	if info.Size() > tunRecoveryLimit {
		return nil, errors.New("TUN recovery record exceeds the size limit")
	}
	decoder := json.NewDecoder(io.LimitReader(file, tunRecoveryLimit+1))
	decoder.DisallowUnknownFields()
	var record TUNRecoveryRecord
	if err := decoder.Decode(&record); err != nil {
		return nil, fmt.Errorf("decode TUN recovery record: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("decode TUN recovery record: multiple JSON values")
		}
		return nil, fmt.Errorf("decode TUN recovery record: %w", err)
	}
	if err := validateTUNRecoveryRecord(record); err != nil {
		return nil, err
	}
	return &record, nil
}

func (s *TUNRecoveryStore) Remove() error {
	if s == nil || s.path == "" {
		return errors.New("TUN recovery path is not configured")
	}
	info, err := os.Lstat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect TUN recovery record before removal: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refuse to remove non-regular TUN recovery path")
	}
	if err := os.Remove(s.path); err != nil {
		return fmt.Errorf("remove TUN recovery record: %w", err)
	}
	return nil
}

func validateTUNRecoveryRecord(record TUNRecoveryRecord) error {
	if record.Version != tunRecoveryVersion {
		return fmt.Errorf("unsupported TUN recovery version %d", record.Version)
	}
	transaction, err := hex.DecodeString(record.TransactionID)
	if err != nil || len(transaction) != 16 || hex.EncodeToString(transaction) != record.TransactionID {
		return errors.New("TUN recovery transaction identity is invalid")
	}
	if record.InterfaceIndex < 1 {
		return errors.New("TUN recovery interface index is invalid")
	}
	if !record.IPv4 && !record.IPv6 {
		return errors.New("TUN recovery address families are empty")
	}
	return nil
}
