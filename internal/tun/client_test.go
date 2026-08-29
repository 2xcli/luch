package tun

import (
	"encoding/binary"
	"os"
	"testing"
)

func TestVerifyInstallationAcceptsOnlyExactProtectedHelper(t *testing.T) {
	facts := protectedFacts(1234)
	capabilities := capabilityBytes(capabilityRevision2, true, 1<<capabilityNetAdmin, 0)
	if err := verifyInstallation(facts, 1234, capabilities); err != nil {
		t.Fatal(err)
	}

	tests := map[string]func([]pathFact, []byte) ([]pathFact, []byte){
		"non-root parent": func(facts []pathFact, caps []byte) ([]pathFact, []byte) {
			facts[2].uid = 1000
			return facts, caps
		},
		"writable parent": func(facts []pathFact, caps []byte) ([]pathFact, []byte) {
			facts[3].mode = os.ModeDir | 0o775
			return facts, caps
		},
		"wrong group": func(facts []pathFact, caps []byte) ([]pathFact, []byte) {
			facts[len(facts)-1].gid = 999
			return facts, caps
		},
		"setuid": func(facts []pathFact, caps []byte) ([]pathFact, []byte) {
			facts[len(facts)-1].mode |= os.ModeSetuid
			return facts, caps
		},
		"extra capability": func(facts []pathFact, _ []byte) ([]pathFact, []byte) {
			return facts, capabilityBytes(capabilityRevision2, true, (1<<capabilityNetAdmin)|(1<<10), 0)
		},
		"missing effective": func(facts []pathFact, _ []byte) ([]pathFact, []byte) {
			return facts, capabilityBytes(capabilityRevision2, false, 1<<capabilityNetAdmin, 0)
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			copyFacts := append([]pathFact(nil), facts...)
			changedFacts, changedCaps := mutate(copyFacts, append([]byte(nil), capabilities...))
			if err := verifyInstallation(changedFacts, 1234, changedCaps); err == nil {
				t.Fatal("unsafe helper installation was accepted")
			}
		})
	}
}

func TestExactNetAdminCapabilityAcceptsRootRevision3(t *testing.T) {
	data := capabilityBytes(capabilityRevision3, true, 1<<capabilityNetAdmin, 0)
	if !exactNetAdminCapability(data) {
		t.Fatal("root revision 3 cap_net_admin=ep was rejected")
	}
	data = capabilityBytes(capabilityRevision3, true, 1<<capabilityNetAdmin, 1000)
	if exactNetAdminCapability(data) {
		t.Fatal("namespaced non-root capability was accepted")
	}
}

func TestAuthorizedGroupAcceptsPrimaryOrSupplementaryMembership(t *testing.T) {
	if !authorizedGroup(42, 42, nil) || !authorizedGroup(42, 7, []int{8, 42}) {
		t.Fatal("valid helper group membership was rejected")
	}
	if authorizedGroup(42, 7, []int{8, 9}) {
		t.Fatal("unrelated helper group membership was accepted")
	}
}

func protectedFacts(gid uint32) []pathFact {
	return []pathFact{
		{path: "/", mode: os.ModeDir | 0o755, uid: 0},
		{path: "/usr", mode: os.ModeDir | 0o755, uid: 0},
		{path: "/usr/libexec", mode: os.ModeDir | 0o755, uid: 0},
		{path: "/usr/libexec/luch", mode: os.ModeDir | 0o755, uid: 0},
		{path: HelperPath, mode: 0o750, uid: 0, gid: gid},
	}
}

func capabilityBytes(revision uint32, effective bool, permitted uint32, rootID uint32) []byte {
	length := 20
	if revision == capabilityRevision3 {
		length = 24
	}
	data := make([]byte, length)
	magic := revision
	if effective {
		magic |= capabilityEffective
	}
	binary.LittleEndian.PutUint32(data[0:4], magic)
	binary.LittleEndian.PutUint32(data[4:8], permitted)
	if length == 24 {
		binary.LittleEndian.PutUint32(data[20:24], rootID)
	}
	return data
}
