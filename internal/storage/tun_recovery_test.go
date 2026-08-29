package storage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTUNRecoveryStoreRoundTripAndRemoval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime", "tun-recovery.json")
	store := NewTUNRecoveryStore(path)
	record := TUNRecoveryRecord{
		TransactionID:  "00112233445566778899aabbccddeeff",
		InterfaceIndex: 7,
		IPv4:           true,
	}
	if err := store.Write(record); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	if loaded == nil || loaded.Version != tunRecoveryVersion ||
		loaded.TransactionID != record.TransactionID || loaded.InterfaceIndex != 7 || !loaded.IPv4 || loaded.IPv6 {
		t.Fatalf("recovery round trip = %+v", loaded)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("recovery mode = %o", info.Mode().Perm())
	}
	if err := store.Remove(); err != nil {
		t.Fatal(err)
	}
	if loaded, err := store.Read(); err != nil || loaded != nil {
		t.Fatalf("recovery after remove = %+v, %v", loaded, err)
	}
}

func TestTUNRecoveryStoreRejectsUnsafeOrInvalidRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tun-recovery.json")
	store := NewTUNRecoveryStore(path)
	if err := os.WriteFile(path, []byte(`{"version":1,"transaction_id":"bad","interface_index":1,"ipv4":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(); err == nil {
		t.Fatal("unsafe recovery record was accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(); err == nil {
		t.Fatal("invalid recovery record was accepted")
	}
}
