package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	subscriptionIdentityVersion  = 1
	subscriptionIdentityMaxBytes = 4 << 10
	subscriptionIdentityLockName = "subscription-identity.lock"
	subscriptionIdentityWait     = 3 * time.Second
	subscriptionIdentityPrefix   = ".subscription-identity-"
	identityReceiptMaxBytes      = 512
)

type identityPersistenceStep uint8

const (
	identityWriteTemporary identityPersistenceStep = iota
	identitySyncFile
	identityPublish
	identityRemoveTemporary
	identitySyncDirectory
	identitySyncLock
	identitySyncCreatedDirectory
	identityPublishDirectory
	identityDirectoryPublished
	identitySyncBootstrapParent
	identityClearReceipt
	identitySyncClearedReceipt
	identityGenerateSecret
	identityInspectDirectoryCollision
)

type identityDirectoryReceipt struct {
	Version     int    `json:"version"`
	Depth       int    `json:"pending_depth"`
	AnchorDev   uint64 `json:"anchor_device"`
	AnchorInode uint64 `json:"anchor_inode"`
	TopDev      uint64 `json:"top_device"`
	TopInode    uint64 `json:"top_inode"`
}

type identityStagedDirectory struct {
	parent *os.File
	file   *os.File
	name   string
	stat   unix.Stat_t
}

// SubscriptionIdentityStore owns one immutable installation secret. Constructors
// do no I/O, and every load revalidates the file rather than caching its contents.
type SubscriptionIdentityStore struct {
	path string

	// A narrow fault-injection seam for persistence ordering and recovery tests.
	beforePersistence func(identityPersistenceStep) error
	// Tests can force the compatible held-FD chmod path on newer kernels.
	chmodNewDirectory func(int) error
	// Models a rename whose namespace effect and reported result disagree.
	renameDirectory func(int, string, string) error
}

func NewSubscriptionIdentityStore(path string) *SubscriptionIdentityStore {
	return &SubscriptionIdentityStore{path: path}
}

// LoadOrCreate returns a secret only after its file, final directory and any
// pending directory bootstrap have been synced. Existing directory hierarchies
// are caller-provisioned; unrelated ancestors are not opened or synced.
func (s *SubscriptionIdentityStore) LoadOrCreate(ctx context.Context) ([32]byte, error) {
	if err := s.contextError(ctx); err != nil {
		return [32]byte{}, err
	}
	if !filepath.IsAbs(s.path) || filepath.Clean(s.path) != s.path || s.path == string(filepath.Separator) {
		return [32]byte{}, s.problem("file path must be absolute and clean")
	}
	directory, lock, err := s.openIdentityDirectory(ctx)
	if err != nil {
		return [32]byte{}, err
	}
	defer directory.Close()
	if lock == nil {
		lock, err = s.lockIdentity(ctx, directory)
		if err != nil {
			return [32]byte{}, err
		}
	}
	defer func() {
		_ = unix.Flock(int(lock.Fd()), unix.LOCK_UN)
		_ = lock.Close()
	}()
	if err := s.contextError(ctx); err != nil {
		return [32]byte{}, err
	}
	if err := s.finishIdentityBootstrap(ctx, directory, lock); err != nil {
		return [32]byte{}, err
	}
	secret, exists, err := s.readIdentity(ctx, directory)
	if err != nil {
		return [32]byte{}, err
	}
	if !exists {
		secret, err = s.createIdentity(ctx, directory)
		if err != nil {
			return [32]byte{}, err
		}
	}
	// Sync existing identities too: a previous process may have published the
	// file and then failed or died before syncing its directory.
	if err := s.persistenceStep(identitySyncDirectory); err != nil {
		return [32]byte{}, s.problem("cannot sync identity directory; keep the identity file and retry without deleting it")
	}
	if err := directory.Sync(); err != nil {
		return [32]byte{}, s.problem("cannot sync identity directory; keep the identity file and retry without deleting it")
	}
	if err := s.contextError(ctx); err != nil {
		return [32]byte{}, err
	}
	return secret, nil
}

func (s *SubscriptionIdentityStore) openIdentityDirectory(ctx context.Context) (*os.File, *os.File, error) {
	path := filepath.Dir(s.path)
	for attempt := 0; attempt < 8; attempt++ {
		if err := s.contextError(ctx); err != nil {
			return nil, nil, err
		}
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err == nil {
			file := os.NewFile(uintptr(fd), path)
			stat, statErr := identityStat(file)
			if statErr != nil {
				file.Close()
				return nil, nil, s.problem("cannot inspect private data directory")
			}
			if reason := identityDirectoryProblem(stat); reason != "" {
				file.Close()
				return nil, nil, s.problem(reason)
			}
			return file, nil, nil
		}
		if !errors.Is(err, unix.ENOENT) {
			return nil, nil, s.problem("cannot open private data directory safely; inspect its path, ownership and permissions")
		}
		anchor, missing, err := s.identityDirectoryAnchor(ctx, path)
		if err != nil {
			return nil, nil, err
		}
		if anchor == nil {
			continue
		}
		directory, lock, won, err := s.stageIdentityDirectory(ctx, anchor, missing)
		anchor.Close()
		if err != nil || won {
			return directory, lock, err
		}
		// A cooperating directory publisher (or caller provisioning directories)
		// won. Reopen its final directory and inspect its receipt under its lock.
	}
	return nil, nil, s.problem("data directory changed repeatedly during initialization; preserve existing objects and retry")
}

func (s *SubscriptionIdentityStore) identityDirectoryAnchor(ctx context.Context, path string) (*os.File, []string, error) {
	var missing []string
	races := 0
	for {
		if err := s.contextError(ctx); err != nil {
			return nil, nil, err
		}
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err == nil {
			if len(missing) == 0 {
				// The final directory appeared after the first open. Let the
				// ordinary no-follow validation inspect it on the next attempt.
				unix.Close(fd)
				return nil, nil, nil
			}
			return os.NewFile(uintptr(fd), path), missing, nil
		}
		if !errors.Is(err, unix.ENOENT) {
			return nil, nil, s.problem("cannot open the direct parent needed for new-directory persistence; provision the private directory or inspect parent permissions")
		}
		if info, inspectErr := os.Lstat(path); inspectErr == nil {
			// A directory publisher may win between open and Lstat. Reopen
			// that directory, but never mistake a dangling symlink for absence.
			if info.IsDir() && info.Mode()&os.ModeSymlink == 0 && races < 8 {
				races++
				continue
			}
			return nil, nil, s.problem("a parent path exists but cannot be followed safely; inspect it without deleting or replacing the identity")
		} else if !errors.Is(inspectErr, os.ErrNotExist) {
			return nil, nil, s.problem("a parent path exists but cannot be followed safely; inspect it without deleting or replacing the identity")
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil, nil, s.problem("cannot find an existing parent directory")
		}
		missing = append(missing, filepath.Base(path))
		path = parent
	}
}

func (s *SubscriptionIdentityStore) stageIdentityDirectory(ctx context.Context, anchor *os.File, missing []string) (_ *os.File, _ *os.File, won bool, retErr error) {
	if anchor == nil {
		return nil, nil, false, nil
	}
	anchorStat, err := identityStat(anchor)
	if err != nil {
		return nil, nil, false, s.problem("cannot inspect directory bootstrap parent")
	}
	var made []identityStagedDirectory
	var lock *os.File
	var lockStat unix.Stat_t
	cleanupUnpublished, handedOff := true, false
	defer func() {
		if cleanupUnpublished {
			if lock != nil {
				unlinkKnownIdentityEntry(made[len(made)-1].file, subscriptionIdentityLockName, lockStat, 0)
			}
			for index := len(made) - 1; index >= 0; index-- {
				item := made[index]
				unlinkKnownIdentityEntry(item.parent, item.name, item.stat, unix.AT_REMOVEDIR)
			}
		}
		if lock != nil && !handedOff {
			lock.Close()
		}
		for index, item := range made {
			if !handedOff || index != len(made)-1 {
				item.file.Close()
			}
		}
	}()
	parent := anchor
	for index := len(missing) - 1; index >= 0; index-- {
		if err := s.contextError(ctx); err != nil {
			return nil, nil, false, err
		}
		name := missing[index]
		if len(made) == 0 {
			name = subscriptionIdentityPrefix + "dir-" + rand.Text()
		}
		item, err := s.newIdentityDirectoryAt(parent, name)
		if err != nil {
			return nil, nil, false, err
		}
		made = append(made, item)
		parent = item.file
	}
	top := made[0]
	receipt := identityDirectoryReceipt{
		Version: 1, Depth: len(missing),
		AnchorDev: uint64(anchorStat.Dev), AnchorInode: anchorStat.Ino,
		TopDev: uint64(top.stat.Dev), TopInode: top.stat.Ino,
	}
	data, err := json.Marshal(receipt)
	if err != nil || len(data)+1 > identityReceiptMaxBytes {
		return nil, nil, false, s.problem("cannot encode bounded directory bootstrap receipt")
	}
	data = append(data, '\n')
	var created bool
	lock, created, err = s.prepareIdentityLock(ctx, parent, data)
	if err != nil {
		return nil, nil, false, err
	}
	if !created {
		return nil, nil, false, s.problem("unpublished directory staging contents changed; inspect owned staging objects before retrying")
	}
	lockStat, err = identityStat(lock)
	if err != nil {
		return nil, nil, false, s.problem("cannot inspect staged directory lock")
	}
	// The synced receipt and held flock precede every created-directory sync
	// and publication. A visible new tree can never lack its recovery evidence.
	for index := len(made) - 1; index >= 0; index-- {
		if err := s.persistenceStep(identitySyncCreatedDirectory); err != nil {
			return nil, nil, false, s.problem("cannot sync unpublished directory tree; inspect owned staging objects and retry")
		}
		if err := made[index].file.Sync(); err != nil {
			return nil, nil, false, s.problem("cannot sync unpublished directory tree; inspect filesystem support and retry")
		}
	}
	if err := s.contextError(ctx); err != nil {
		return nil, nil, false, err
	}
	// A rename error is not proof of nonpublication (for example after a
	// remote filesystem applied the operation). Held child FDs can now point
	// into a published tree, so cleanup must stop before any publication call.
	cleanupUnpublished = false
	if err := s.persistenceStep(identityPublishDirectory); err != nil {
		return nil, nil, false, s.problem("directory publication outcome is uncertain; preserve staging and pending receipts and retry")
	}
	destination := missing[len(missing)-1]
	if s.renameDirectory != nil {
		err = s.renameDirectory(int(anchor.Fd()), top.name, destination)
	} else {
		err = unix.Renameat2(int(anchor.Fd()), top.name, int(anchor.Fd()), destination, unix.RENAME_NOREPLACE)
	}
	if errors.Is(err, unix.EEXIST) && s.provenUnpublishedDirectoryCollision(anchor, top.name, destination, top.stat) {
		cleanupUnpublished = true
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, s.problem("directory publication outcome is uncertain; preserve staging and pending receipts and retry")
	}
	if err := s.persistenceStep(identityDirectoryPublished); err != nil {
		return nil, nil, false, s.problem("directory bootstrap remains pending; preserve its lock receipt and retry")
	}
	handedOff = true
	return parent, lock, true, nil
}

func (s *SubscriptionIdentityStore) provenUnpublishedDirectoryCollision(anchor *os.File, source, destination string, prepared unix.Stat_t) bool {
	// A mere EEXIST or a different destination inode is insufficient: our
	// prepared top must still be bound to its original staging name as well.
	// Failed/uncertain lookups, or our inode at the destination, forbid cleanup.
	var original, winner unix.Stat_t
	if s.persistenceStep(identityInspectDirectoryCollision) != nil ||
		unix.Fstatat(int(anchor.Fd()), source, &original, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		original.Dev != prepared.Dev || original.Ino != prepared.Ino || original.Mode&unix.S_IFMT != unix.S_IFDIR {
		return false
	}
	if s.persistenceStep(identityInspectDirectoryCollision) != nil ||
		unix.Fstatat(int(anchor.Fd()), destination, &winner, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return false
	}
	return winner.Dev != prepared.Dev || winner.Ino != prepared.Ino
}

func (s *SubscriptionIdentityStore) newIdentityDirectoryAt(parent *os.File, name string) (identityStagedDirectory, error) {
	if err := unix.Mkdirat(int(parent.Fd()), name, 0o700); err != nil {
		return identityStagedDirectory{}, s.problem("cannot create private staging directory; inspect parent permissions and retry")
	}
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return identityStagedDirectory{}, s.problem("cannot obtain a safe staging-directory descriptor; inspect owned unpublished staging objects")
	}
	pathFile := os.NewFile(uintptr(fd), name)
	defer pathFile.Close()
	stat, err := identityStat(pathFile)
	if err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != uint32(os.Geteuid()) {
		return identityStagedDirectory{}, s.problem("new staging directory changed ownership or type; inspect unpublished staging objects")
	}
	ok := false
	defer func() {
		if !ok {
			unlinkKnownIdentityEntry(parent, name, stat, unix.AT_REMOVEDIR)
		}
	}()
	chmod := s.chmodNewDirectory
	if chmod == nil {
		chmod = chmodNewIdentityDirectory
	}
	if err := chmod(fd); err != nil {
		return identityStagedDirectory{}, s.problem("cannot set safe permissions through a held staging-directory descriptor; no directory tree was published")
	}
	secured, err := identityStat(pathFile)
	if err != nil || secured.Dev != stat.Dev || secured.Ino != stat.Ino || identityDirectoryProblem(secured) != "" {
		return identityStagedDirectory{}, s.problem("new staging directory did not retain owned mode 0700; no directory tree was published")
	}
	readFD, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return identityStagedDirectory{}, s.problem("cannot open secured staging directory")
	}
	ok = true
	return identityStagedDirectory{parent: parent, file: os.NewFile(uintptr(readFD), name), name: name, stat: secured}, nil
}

func chmodNewIdentityDirectory(fd int) error {
	err := unix.Fchmodat(fd, "", 0o700, unix.AT_EMPTY_PATH)
	if !errors.Is(err, unix.EOPNOTSUPP) && !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EINVAL) {
		return err
	}
	return chmodNewIdentityDirectoryViaProc(fd, "/proc/self/fd")
}

func chmodNewIdentityDirectoryViaProc(fd int, procFDDirectory string) error {
	// Never readlink and chmod the resulting pathname. This descriptor stays
	// held continuously, and the proc magic link must resolve to that inode.
	var held, viaProc unix.Stat_t
	if err := unix.Fstat(fd, &held); err != nil {
		return err
	}
	if held.Mode&unix.S_IFMT != unix.S_IFDIR || held.Uid != uint32(os.Geteuid()) {
		return unix.EPERM
	}
	path := filepath.Join(procFDDirectory, fmt.Sprint(fd))
	if err := unix.Fstatat(unix.AT_FDCWD, path, &viaProc, 0); err != nil {
		return err
	}
	if held.Dev != viaProc.Dev || held.Ino != viaProc.Ino || held.Mode&unix.S_IFMT != viaProc.Mode&unix.S_IFMT {
		return unix.EPERM
	}
	if err := unix.Fchmodat(unix.AT_FDCWD, path, 0o700, 0); err != nil {
		return err
	}
	if err := unix.Fstat(fd, &held); err != nil {
		return err
	}
	if reason := identityDirectoryProblem(held); reason != "" {
		return unix.EPERM
	}
	return nil
}

func (s *SubscriptionIdentityStore) prepareIdentityLock(ctx context.Context, directory *os.File, receipt []byte) (_ *os.File, created bool, retErr error) {
	temporary := subscriptionIdentityPrefix + "lock-" + rand.Text()
	fd, err := unix.Openat(int(directory.Fd()), temporary,
		unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, false, s.problem("cannot prepare private subscription identity lock")
	}
	file := os.NewFile(uintptr(fd), temporary)
	stat, err := identityStat(file)
	keep := false
	defer func() {
		unlinkKnownIdentityEntry(directory, temporary, stat, 0)
		if !keep {
			file.Close()
		}
	}()
	if err != nil || file.Chmod(0o600) != nil {
		return nil, false, s.problem("cannot secure newly created subscription identity lock")
	}
	stat, err = identityStat(file)
	if err != nil || identityFileProblem(stat, "new lock") != "" {
		return nil, false, s.problem("new subscription identity lock changed ownership, type or permissions")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, false, s.problem("cannot lock newly created subscription identity lock")
	}
	if len(receipt) > 0 {
		if n, err := file.Write(receipt); err != nil || n != len(receipt) {
			return nil, false, s.problem("cannot write directory bootstrap receipt")
		}
	}
	if err := s.persistenceStep(identitySyncLock); err != nil {
		return nil, false, s.problem("cannot sync new lock and directory bootstrap receipt")
	}
	if err := file.Sync(); err != nil {
		return nil, false, s.problem("cannot sync new lock and directory bootstrap receipt")
	}
	if err := s.contextError(ctx); err != nil {
		return nil, false, err
	}
	err = unix.Renameat2(int(directory.Fd()), temporary, int(directory.Fd()), subscriptionIdentityLockName, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EEXIST) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, s.problem("cannot publish ready mode-0600 subscription identity lock without replacement")
	}
	keep = true
	return file, true, nil
}

func identityStat(file *os.File) (unix.Stat_t, error) {
	var stat unix.Stat_t
	err := unix.Fstat(int(file.Fd()), &stat)
	return stat, err
}

func unlinkKnownIdentityEntry(directory *os.File, name string, expected unix.Stat_t, flags int) {
	var actual unix.Stat_t
	if unix.Fstatat(int(directory.Fd()), name, &actual, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		actual.Dev == expected.Dev && actual.Ino == expected.Ino && actual.Mode&unix.S_IFMT == expected.Mode&unix.S_IFMT {
		_ = unix.Unlinkat(int(directory.Fd()), name, flags)
	}
}

func (s *SubscriptionIdentityStore) finishIdentityBootstrap(ctx context.Context, directory, lock *os.File) error {
	if _, err := lock.Seek(0, io.SeekStart); err != nil {
		return s.problem("cannot read directory bootstrap receipt; preserve the lock and identity")
	}
	data, err := io.ReadAll(io.LimitReader(lock, identityReceiptMaxBytes+1))
	if err != nil || len(data) > identityReceiptMaxBytes {
		return s.problem("directory bootstrap receipt is unreadable or exceeds 512 bytes; preserve it for recovery")
	}
	if len(data) == 0 {
		return nil
	}
	receipt, err := decodeIdentityDirectoryReceipt(data)
	if err != nil {
		return s.problem("invalid directory bootstrap receipt; preserve the lock and identity for verified recovery")
	}
	topPath := filepath.Dir(s.path)
	for level := 1; level < receipt.Depth; level++ {
		parent := filepath.Dir(topPath)
		if parent == topPath {
			return s.problem("invalid directory bootstrap depth; preserve the lock and identity")
		}
		topPath = parent
	}
	anchorPath := filepath.Dir(topPath)
	if anchorPath == topPath {
		return s.problem("invalid directory bootstrap depth; preserve the lock and identity")
	}
	if err := s.contextError(ctx); err != nil {
		return err
	}
	anchorFD, err := unix.Open(anchorPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return s.problem("cannot open pending bootstrap parent for sync; preserve its receipt and inspect parent permissions")
	}
	anchor := os.NewFile(uintptr(anchorFD), anchorPath)
	defer anchor.Close()
	anchorStat, err := identityStat(anchor)
	if err != nil || uint64(anchorStat.Dev) != receipt.AnchorDev || anchorStat.Ino != receipt.AnchorInode {
		return s.problem("directory bootstrap parent no longer matches its receipt; preserve all objects for verified recovery")
	}
	fd, err := unix.Openat(anchorFD, filepath.Base(topPath), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return s.problem("cannot verify published bootstrap directory; preserve its receipt and identity")
	}
	current := os.NewFile(uintptr(fd), topPath)
	defer func() { current.Close() }()
	topStat, err := identityStat(current)
	if err != nil || uint64(topStat.Dev) != receipt.TopDev || topStat.Ino != receipt.TopInode || identityDirectoryProblem(topStat) != "" {
		return s.problem("published bootstrap directory no longer matches its receipt; preserve all objects for verified recovery")
	}
	relative, err := filepath.Rel(topPath, filepath.Dir(s.path))
	if err != nil {
		return s.problem("cannot verify bootstrap directory relationship")
	}
	if relative != "." {
		for _, component := range strings.Split(relative, string(filepath.Separator)) {
			nextFD, err := unix.Openat(int(current.Fd()), component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				return s.problem("bootstrap directory relationship changed; preserve its receipt and identity")
			}
			next := os.NewFile(uintptr(nextFD), component)
			stat, err := identityStat(next)
			if err != nil || identityDirectoryProblem(stat) != "" {
				next.Close()
				return s.problem("bootstrap child has unsafe ownership or permissions; preserve its receipt and identity")
			}
			current.Close()
			current = next
		}
	}
	actual, err := identityStat(current)
	expected, expectedErr := identityStat(directory)
	lockStat, lockErr := identityStat(lock)
	var namedLock unix.Stat_t
	namedErr := unix.Fstatat(int(directory.Fd()), subscriptionIdentityLockName, &namedLock, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil || expectedErr != nil || actual.Dev != expected.Dev || actual.Ino != expected.Ino ||
		lockErr != nil || namedErr != nil || lockStat.Dev != namedLock.Dev || lockStat.Ino != namedLock.Ino {
		return s.problem("bootstrap receipt is not attached to the current private directory and lock; preserve all objects")
	}
	if err := s.contextError(ctx); err != nil {
		return err
	}
	if err := s.persistenceStep(identitySyncBootstrapParent); err != nil {
		return s.problem("cannot sync pending bootstrap parent; preserve its receipt and retry")
	}
	if err := anchor.Sync(); err != nil {
		return s.problem("cannot sync pending bootstrap parent; preserve its receipt and inspect filesystem support")
	}
	if err := s.persistenceStep(identityClearReceipt); err != nil {
		return s.problem("cannot clear completed bootstrap receipt; preserve it and retry")
	}
	if err := lock.Truncate(0); err != nil {
		return s.problem("cannot clear completed bootstrap receipt; preserve it and retry")
	}
	if err := s.persistenceStep(identitySyncClearedReceipt); err != nil {
		return s.problem("cannot sync completed bootstrap receipt; preserve the lock and retry")
	}
	if err := lock.Sync(); err != nil {
		return s.problem("cannot sync completed bootstrap receipt; preserve the lock and retry")
	}
	return s.contextError(ctx)
}

func decodeIdentityDirectoryReceipt(data []byte) (identityDirectoryReceipt, error) {
	invalid := errors.New("invalid directory bootstrap receipt")
	var receipt identityDirectoryReceipt
	decoder := json.NewDecoder(bytes.NewReader(data))
	open, err := decoder.Token()
	if err != nil || open != json.Delim('{') {
		return receipt, invalid
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] {
			return identityDirectoryReceipt{}, invalid
		}
		seen[name] = true
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return identityDirectoryReceipt{}, invalid
		}
		switch name {
		case "version":
			err = json.Unmarshal(raw, &receipt.Version)
		case "pending_depth":
			err = json.Unmarshal(raw, &receipt.Depth)
		case "anchor_device":
			err = json.Unmarshal(raw, &receipt.AnchorDev)
		case "anchor_inode":
			err = json.Unmarshal(raw, &receipt.AnchorInode)
		case "top_device":
			err = json.Unmarshal(raw, &receipt.TopDev)
		case "top_inode":
			err = json.Unmarshal(raw, &receipt.TopInode)
		default:
			return identityDirectoryReceipt{}, invalid
		}
		if err != nil {
			return identityDirectoryReceipt{}, invalid
		}
	}
	close, err := decoder.Token()
	if err != nil || close != json.Delim('}') || len(seen) != 6 || receipt.Version != 1 || receipt.Depth < 1 {
		return identityDirectoryReceipt{}, invalid
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return identityDirectoryReceipt{}, invalid
	}
	return receipt, nil
}

func (s *SubscriptionIdentityStore) lockIdentity(ctx context.Context, directory *os.File) (*os.File, error) {
	fd, err := unix.Openat(int(directory.Fd()), subscriptionIdentityLockName,
		unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		file, created, prepareErr := s.prepareIdentityLock(ctx, directory, nil)
		if prepareErr != nil || created {
			return file, prepareErr
		}
		fd, err = unix.Openat(int(directory.Fd()), subscriptionIdentityLockName,
			unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	}
	if err != nil {
		return nil, s.problem("cannot open subscription-identity.lock safely; inspect its type, ownership and permissions")
	}
	file := os.NewFile(uintptr(fd), subscriptionIdentityLockName)
	fail := func(reason string) (*os.File, error) {
		_ = file.Close()
		return nil, s.problem(reason)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return fail("cannot inspect subscription-identity.lock")
	}
	if reason := identityFileProblem(stat, "subscription-identity.lock"); reason != "" {
		return fail(reason)
	}
	wait, cancel := context.WithTimeout(ctx, subscriptionIdentityWait)
	defer cancel()
	for {
		if err := wait.Err(); err != nil {
			_ = file.Close()
			if err := s.contextError(ctx); err != nil {
				return nil, err
			}
			return nil, s.problem("subscription-identity.lock is busy; retry the command without deleting the lock or identity")
		}
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return file, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
			return fail("cannot lock subscription-identity.lock; inspect its path and filesystem")
		}
		select {
		case <-wait.Done():
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func identityDirectoryProblem(stat unix.Stat_t) string {
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != uint32(os.Geteuid()) {
		return "private data directory must be owned by the current user and must not be a symlink"
	}
	if stat.Mode&0o7777 != 0o700 {
		return "private data directory must have mode 0700; inspect and correct its permissions without deleting the identity"
	}
	return ""
}

func identityFileProblem(stat unix.Stat_t, name string) string {
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != uint32(os.Geteuid()) {
		return name + " must be a regular file owned by the current user, not a symlink or special file"
	}
	if stat.Nlink != 1 {
		return name + " has unwanted hard links; preserve the identity and inspect links, removing only proven orphan " +
			subscriptionIdentityPrefix + "* temporary links before retrying"
	}
	if stat.Mode&0o7777 != 0o600 {
		return name + " must have mode 0600; inspect and correct its permissions without deleting or replacing it"
	}
	return ""
}

func (s *SubscriptionIdentityStore) readIdentity(ctx context.Context, directory *os.File) ([32]byte, bool, error) {
	fd, err := unix.Openat(int(directory.Fd()), filepath.Base(s.path),
		unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return [32]byte{}, false, nil
	}
	if err != nil {
		return [32]byte{}, true, s.problem("cannot open identity safely; inspect its type, ownership and permissions without deleting it")
	}
	file := os.NewFile(uintptr(fd), filepath.Base(s.path))
	defer file.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return [32]byte{}, true, s.problem("cannot inspect identity file; keep it and retry")
	}
	if reason := identityFileProblem(stat, "identity file"); reason != "" {
		return [32]byte{}, true, s.problem(reason)
	}
	data, err := io.ReadAll(io.LimitReader(file, subscriptionIdentityMaxBytes+1))
	if err != nil {
		return [32]byte{}, true, s.problem("cannot read identity file; keep it and inspect its permissions and filesystem")
	}
	if len(data) > subscriptionIdentityMaxBytes {
		return [32]byte{}, true, s.problem("identity exceeds 4 KiB; restore a trusted backup without rotating the identity")
	}
	secret, err := decodeSubscriptionIdentity(data)
	if err != nil {
		return [32]byte{}, true, s.problem("invalid, unsupported or damaged identity file; restore a trusted backup without deleting or rotating it")
	}
	if err := s.contextError(ctx); err != nil {
		return [32]byte{}, true, err
	}
	if err := s.persistenceStep(identitySyncFile); err != nil {
		return [32]byte{}, true, s.problem("cannot sync identity file; keep it and retry without deleting it")
	}
	if err := file.Sync(); err != nil {
		return [32]byte{}, true, s.problem("cannot sync identity file; keep it and retry without deleting it")
	}
	if err := file.Close(); err != nil {
		return [32]byte{}, true, s.problem("cannot close identity file after sync; keep it and retry without deleting it")
	}
	return secret, true, nil
}

func (s *SubscriptionIdentityStore) createIdentity(ctx context.Context, directory *os.File) ([32]byte, error) {
	if err := s.contextError(ctx); err != nil {
		return [32]byte{}, err
	}
	if err := s.persistenceStep(identityGenerateSecret); err != nil {
		return [32]byte{}, s.problem("cannot begin installation secret initialization")
	}
	var candidate [32]byte
	_, _ = rand.Read(candidate[:])
	data, err := json.Marshal(struct {
		Version  int    `json:"version"`
		Secret   string `json:"secret"`
		Checksum string `json:"checksum"`
	}{subscriptionIdentityVersion, hex.EncodeToString(candidate[:]), subscriptionIdentityChecksum(candidate)})
	if err != nil {
		return [32]byte{}, s.problem("cannot encode new identity")
	}
	data = append(data, '\n')
	temporary := subscriptionIdentityPrefix + rand.Text()
	fd, err := unix.Openat(int(directory.Fd()), temporary,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return [32]byte{}, s.problem("cannot create private temporary identity; inspect directory permissions and filesystem")
	}
	file := os.NewFile(uintptr(fd), temporary)
	defer file.Close()
	published := false
	removed := false
	defer func() {
		if !published && !removed {
			_ = unix.Unlinkat(int(directory.Fd()), temporary, 0)
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		return [32]byte{}, s.problem("cannot secure temporary identity")
	}
	if err := s.persistenceStep(identityWriteTemporary); err != nil {
		return [32]byte{}, s.problem("cannot write temporary identity; retry without deleting an existing identity")
	}
	n, err := file.Write(data)
	if err != nil || n != len(data) {
		return [32]byte{}, s.problem("cannot write complete temporary identity; retry without deleting an existing identity")
	}
	if err := s.persistenceStep(identitySyncFile); err != nil {
		return [32]byte{}, s.problem("cannot sync temporary identity; retry without deleting an existing identity")
	}
	if err := file.Sync(); err != nil {
		return [32]byte{}, s.problem("cannot sync temporary identity; retry without deleting an existing identity")
	}
	if err := file.Close(); err != nil {
		return [32]byte{}, s.problem("cannot close temporary identity after sync")
	}
	if err := s.contextError(ctx); err != nil {
		return [32]byte{}, err
	}
	if err := s.persistenceStep(identityPublish); err != nil {
		return [32]byte{}, s.problem("cannot publish identity; retry without deleting an existing identity")
	}
	err = unix.Linkat(int(directory.Fd()), temporary, int(directory.Fd()), filepath.Base(s.path), 0)
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return [32]byte{}, s.problem("cannot publish identity without replacement; inspect filesystem support and keep any existing identity")
	}
	if err == nil {
		published = true
	}
	if err := s.persistenceStep(identityRemoveTemporary); err != nil {
		return [32]byte{}, s.problem("cannot remove temporary identity link; preserve the identity and remove only proven orphan temporary hard links before retrying")
	}
	if err := unix.Unlinkat(int(directory.Fd()), temporary, 0); err != nil {
		return [32]byte{}, s.problem("cannot remove temporary identity link; preserve the identity and remove only proven orphan temporary hard links before retrying")
	}
	removed = true
	if !published {
		// Exclusive publication can lose to a non-cooperating creator too.
		// Return only the validated, synced winner, never our random candidate.
		winner, exists, err := s.readIdentity(ctx, directory)
		if err != nil {
			return [32]byte{}, err
		}
		if !exists {
			return [32]byte{}, s.problem("identity changed during initialization; preserve any existing file and retry")
		}
		return winner, nil
	}
	return candidate, nil
}

func subscriptionIdentityChecksum(secret [32]byte) string {
	// Version 1 requires {version:1, secret:<64 lowercase hex>, checksum:<64
	// lowercase hex>}. The checksum is SHA256 of this domain separator plus the
	// raw 32-byte secret. It detects accidental damage, not intentional edits.
	sum := sha256.Sum256(append([]byte("luch/subscription-identity/v1\x00"), secret[:]...))
	return hex.EncodeToString(sum[:])
}

func decodeSubscriptionIdentity(data []byte) ([32]byte, error) {
	invalid := errors.New("invalid subscription identity")
	decoder := json.NewDecoder(bytes.NewReader(data))
	open, err := decoder.Token()
	if err != nil || open != json.Delim('{') {
		return [32]byte{}, invalid
	}
	seen := map[string]bool{}
	var version int
	var encoded, checksum string
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] {
			return [32]byte{}, invalid
		}
		seen[name] = true
		switch name {
		case "version":
			err = decoder.Decode(&version)
		case "secret":
			err = decoder.Decode(&encoded)
		case "checksum":
			err = decoder.Decode(&checksum)
		default:
			return [32]byte{}, invalid
		}
		if err != nil {
			return [32]byte{}, invalid
		}
	}
	close, err := decoder.Token()
	if err != nil || close != json.Delim('}') || len(seen) != 3 || version != subscriptionIdentityVersion {
		return [32]byte{}, invalid
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return [32]byte{}, invalid
	}
	raw, err := hex.DecodeString(encoded)
	if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != encoded {
		return [32]byte{}, invalid
	}
	secret := [32]byte(raw)
	if checksum != subscriptionIdentityChecksum(secret) {
		return [32]byte{}, invalid
	}
	return secret, nil
}

func (s *SubscriptionIdentityStore) persistenceStep(step identityPersistenceStep) error {
	if s.beforePersistence != nil {
		return s.beforePersistence(step)
	}
	return nil
}

func (s *SubscriptionIdentityStore) problem(reason string) error {
	return fmt.Errorf("subscription identity %q: %s", s.path, reason)
}

func (s *SubscriptionIdentityStore) contextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("subscription identity %q: %w", s.path, err)
	}
	return nil
}
