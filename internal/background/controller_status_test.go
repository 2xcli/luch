package background

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"luch/internal/application"
	"luch/internal/storage"
	"luch/internal/tun"
)

type fakeResidueObserver struct {
	observation tun.ResidueObservation
	err         error
	evidence    *tun.RecoveryEvidence
}

func (o *fakeResidueObserver) Observe(_ context.Context, evidence *tun.RecoveryEvidence) (tun.ResidueObservation, error) {
	o.evidence = evidence
	return o.observation, o.err
}

func TestStoppedTUNStatusUsesRecoveryEvidenceAndMapsOwnedResidue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run", "tun-recovery.json")
	if err := storage.NewTUNRecoveryStore(path).Write(storage.TUNRecoveryRecord{
		TransactionID:  "00112233445566778899aabbccddeeff",
		InterfaceIndex: 11,
		IPv4:           true,
	}); err != nil {
		t.Fatal(err)
	}
	observer := &fakeResidueObserver{observation: tun.ResidueObservation{
		Kind: tun.ResidueOwned, RecordPresent: true, InterfacePresent: true,
		IPv4Routes: 2, OwnershipVerified: true,
	}}
	controller := &Controller{paths: storage.Paths{TUNRecoveryFile: path}, observer: observer}
	status, err := controller.StoppedTUNStatus()
	if err != nil {
		t.Fatal(err)
	}
	if status.Kind != application.TUNResidueOwned || !status.InterfacePresent || status.IPv4Routes != 2 {
		t.Fatalf("stopped TUN status = %+v", status)
	}
	if observer.evidence == nil || observer.evidence.InterfaceIndex != 11 || !observer.evidence.Families.IPv4 {
		t.Fatalf("recovery evidence = %+v", observer.evidence)
	}
}

func TestStoppedTUNStatusReportsInspectionFailureWithoutCleanup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run", "tun-recovery.json")
	observer := &fakeResidueObserver{err: errors.New("inspection failed")}
	controller := &Controller{paths: storage.Paths{TUNRecoveryFile: path}, observer: observer}
	status, err := controller.StoppedTUNStatus()
	if err != nil {
		t.Fatal(err)
	}
	if status.Kind != application.TUNResidueInspectionFailed {
		t.Fatalf("stopped TUN status = %+v", status)
	}
}
