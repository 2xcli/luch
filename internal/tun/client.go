package tun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	capabilityEffective    = 0x000001
	capabilityRevision2    = 0x02000000
	capabilityRevision3    = 0x03000000
	capabilityRevisionMask = 0xff000000
	capabilityNetAdmin     = 12
)

type Client struct {
	path         string
	group        string
	lstat        func(string) (os.FileInfo, error)
	lookupGroup  func(string) (*user.Group, error)
	readCaps     func(string) ([]byte, error)
	groups       func() ([]int, error)
	effectiveGID func() int
}

type pathFact struct {
	path string
	mode os.FileMode
	uid  uint32
	gid  uint32
}

func NewClient() *Client {
	return &Client{
		path: HelperPath, group: HelperGroup, lstat: os.Lstat,
		lookupGroup: user.LookupGroup, readCaps: readCapabilities,
		groups: os.Getgroups, effectiveGID: os.Getegid,
	}
}

// VerifyInstallation verifies the helper installation without executing it.
func (c *Client) VerifyInstallation() error {
	group, err := c.lookupGroup(c.group)
	if err != nil {
		return fmt.Errorf("TUN helper group %q is unavailable", c.group)
	}
	gid, err := strconv.ParseUint(group.Gid, 10, 32)
	if err != nil {
		return errors.New("TUN helper group has an invalid numeric ID")
	}
	groups, err := c.groups()
	if err != nil {
		return fmt.Errorf("inspect current TUN helper group membership: %w", err)
	}
	if !authorizedGroup(uint32(gid), c.effectiveGID(), groups) {
		return fmt.Errorf("current user is not a member of the TUN helper group %q", c.group)
	}
	facts, err := c.pathFacts()
	if err != nil {
		return err
	}
	capabilities, err := c.readCaps(c.path)
	if err != nil {
		return err
	}
	return verifyInstallation(facts, uint32(gid), capabilities)
}

func authorizedGroup(expected uint32, effective int, supplementary []int) bool {
	if effective >= 0 && uint32(effective) == expected {
		return true
	}
	for _, group := range supplementary {
		if group >= 0 && uint32(group) == expected {
			return true
		}
	}
	return false
}

func (c *Client) pathFacts() ([]pathFact, error) {
	if !filepath.IsAbs(c.path) || filepath.Clean(c.path) != c.path {
		return nil, errors.New("TUN helper path is not the approved absolute path")
	}
	parts := []string{string(filepath.Separator)}
	current := string(filepath.Separator)
	relative, err := filepath.Rel(current, c.path)
	if err != nil {
		return nil, fmt.Errorf("resolve TUN helper path: %w", err)
	}
	for _, part := range splitPath(relative) {
		current = filepath.Join(current, part)
		parts = append(parts, current)
	}
	facts := make([]pathFact, 0, len(parts))
	for _, path := range parts {
		info, err := c.lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("TUN helper is not installed at %s", HelperPath)
		}
		if err != nil {
			return nil, fmt.Errorf("inspect TUN helper path: %w", err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, errors.New("TUN helper path has unsupported ownership metadata")
		}
		facts = append(facts, pathFact{path: path, mode: info.Mode(), uid: stat.Uid, gid: stat.Gid})
	}
	return facts, nil
}

func verifyInstallation(facts []pathFact, expectedGID uint32, capabilities []byte) error {
	if len(facts) < 2 || facts[len(facts)-1].path != HelperPath {
		return errors.New("TUN helper installation path is incomplete")
	}
	for index, fact := range facts {
		if fact.mode&os.ModeSymlink != 0 {
			return errors.New("TUN helper path contains a symbolic link")
		}
		if fact.uid != 0 {
			return errors.New("TUN helper path is not owned by root")
		}
		if index < len(facts)-1 {
			if !fact.mode.IsDir() {
				return errors.New("TUN helper parent path is not a directory")
			}
			if fact.mode.Perm()&0o022 != 0 {
				return errors.New("TUN helper parent path is group- or world-writable")
			}
			continue
		}
		if !fact.mode.IsRegular() {
			return errors.New("TUN helper is not a regular file")
		}
		if fact.gid != expectedGID {
			return errors.New("TUN helper does not belong to the approved group")
		}
		if fact.mode.Perm() != 0o750 || fact.mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return errors.New("TUN helper mode must be exactly 0750 without special bits")
		}
	}
	if !exactNetAdminCapability(capabilities) {
		return errors.New("TUN helper capability must be exactly cap_net_admin=ep")
	}
	return nil
}

func readCapabilities(path string) ([]byte, error) {
	size, err := unix.Getxattr(path, "security.capability", nil)
	if err != nil {
		return nil, fmt.Errorf("read TUN helper capabilities: %w", err)
	}
	data := make([]byte, size)
	read, err := unix.Getxattr(path, "security.capability", data)
	if err != nil {
		return nil, fmt.Errorf("read TUN helper capabilities: %w", err)
	}
	return data[:read], nil
}

func exactNetAdminCapability(data []byte) bool {
	if len(data) != 20 && len(data) != 24 {
		return false
	}
	magic := binary.LittleEndian.Uint32(data[:4])
	revision := magic & capabilityRevisionMask
	if magic != revision|capabilityEffective {
		return false
	}
	if revision == capabilityRevision2 && len(data) != 20 {
		return false
	}
	if revision == capabilityRevision3 {
		if len(data) != 24 || binary.LittleEndian.Uint32(data[20:24]) != 0 {
			return false
		}
	} else if revision != capabilityRevision2 {
		return false
	}
	expected := uint32(1 << capabilityNetAdmin)
	return binary.LittleEndian.Uint32(data[4:8]) == expected &&
		binary.LittleEndian.Uint32(data[8:12]) == 0 &&
		binary.LittleEndian.Uint32(data[12:16]) == 0 &&
		binary.LittleEndian.Uint32(data[16:20]) == 0
}

func splitPath(path string) []string {
	var parts []string
	for path != "." && path != string(filepath.Separator) && path != "" {
		directory, file := filepath.Split(path)
		if file != "" {
			parts = append([]string{file}, parts...)
		}
		path = filepath.Clean(directory)
	}
	return parts
}
