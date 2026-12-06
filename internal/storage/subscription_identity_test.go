package storage

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func testSubscriptionIdentity(t *testing.T) (*SubscriptionIdentityStore, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "data", "subscription-identity.json")
	return NewSubscriptionIdentityStore(path), path
}

func identityFixture() ([32]byte, []byte) {
	var secret [32]byte
	for index := range secret {
		secret[index] = byte(index + 1)
	}
	data := fmt.Sprintf("{\"version\":1,\"secret\":%q,\"checksum\":%q}\n",
		hex.EncodeToString(secret[:]), subscriptionIdentityChecksum(secret))
	return secret, []byte(data)
}

func writeIdentityFixture(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func identityFileSnapshot(t *testing.T, path string) (os.FileInfo, []byte) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return info, data
}

func requireIdentityUnchanged(t *testing.T, path string, before os.FileInfo, data []byte) {
	t.Helper()
	after, actual := identityFileSnapshot(t, path)
	if !os.SameFile(before, after) || !bytes.Equal(data, actual) || before.Mode() != after.Mode() {
		t.Fatal("identity file was replaced, modified or chmodded")
	}
}

func requireNoReturnedIdentity(t *testing.T, secret [32]byte, err error) {
	t.Helper()
	if err == nil || secret != [32]byte{} {
		t.Fatal("unsuccessful persistence returned a usable identity")
	}
}

func TestSubscriptionIdentityIsLazyPrivateStableAndNotCached(t *testing.T) {
	store, path := testSubscriptionIdentity(t)
	if _, err := os.Lstat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("constructor created data: %v", err)
	}
	secret, err := store.LoadOrCreate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if secret == [32]byte{} {
		t.Fatal("random installation secret was empty")
	}
	for _, entry := range []struct {
		path string
		mode os.FileMode
	}{
		{filepath.Dir(path), 0o700},
		{path, 0o600},
		{filepath.Join(filepath.Dir(path), subscriptionIdentityLockName), 0o600},
	} {
		info, err := os.Lstat(entry.path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != entry.mode || info.Mode()&os.ModeSymlink != 0 {
			t.Fatal("identity storage is not private")
		}
	}
	before, data := identityFileSnapshot(t, path)
	var stored struct {
		Version  int    `json:"version"`
		Secret   string `json:"secret"`
		Checksum string `json:"checksum"`
	}
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Version != 1 || stored.Secret != hex.EncodeToString(secret[:]) ||
		stored.Checksum != subscriptionIdentityChecksum(secret) || len(data) > subscriptionIdentityMaxBytes {
		t.Fatal("unexpected persisted identity format")
	}
	for _, reader := range []*SubscriptionIdentityStore{store, NewSubscriptionIdentityStore(path)} {
		got, err := reader.LoadOrCreate(context.Background())
		if err != nil || got != secret {
			t.Fatalf("installation identity changed across loads: %v", err)
		}
		requireIdentityUnchanged(t, path, before, data)
	}
	other, _ := testSubscriptionIdentity(t)
	second, err := other.LoadOrCreate(context.Background())
	if err != nil || second == secret {
		t.Fatalf("distinct installations did not get independent secrets: %v", err)
	}
	broken := []byte("{\"secret\":\"broken-after-first-load\"}")
	if err := os.WriteFile(path, broken, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := store.LoadOrCreate(context.Background())
	requireNoReturnedIdentity(t, got, err)
	requireIdentityUnchanged(t, path, before, broken)
}

func TestSubscriptionIdentityStrictBoundedFormatAndIntegrity(t *testing.T) {
	secret, valid := identityFixture()
	encoded := hex.EncodeToString(secret[:])
	checksum := subscriptionIdentityChecksum(secret)
	object := strings.TrimSpace(string(valid))
	cases := map[string]string{
		"empty":                  "",
		"empty object":           "{}",
		"null root":              "null",
		"array root":             "[]",
		"string root":            `"private-json-data"`,
		"malformed":              `{"version":`,
		"unknown":                strings.TrimSuffix(object, "}") + `,"unknown":"private-json-data"}`,
		"unknown version":        strings.Replace(object, `"version":1`, `"version":2`, 1),
		"string version":         strings.Replace(object, `"version":1`, `"version":"1"`, 1),
		"fractional version":     strings.Replace(object, `"version":1`, `"version":1.0`, 1),
		"null version":           strings.Replace(object, `"version":1`, `"version":null`, 1),
		"missing version":        strings.Replace(object, `"version":1,`, "", 1),
		"duplicate version":      strings.Replace(object, `"version":1`, `"version":1,"version":1`, 1),
		"duplicate escaped key":  strings.Replace(object, `"version":1`, `"version":1,"ver\u0073ion":1`, 1),
		"duplicate secret":       strings.Replace(object, `"secret":`, `"secret":"private-json-data","secret":`, 1),
		"duplicate checksum":     strings.Replace(object, `"checksum":`, `"checksum":"private-json-data","checksum":`, 1),
		"missing secret":         fmt.Sprintf(`{"version":1,"checksum":%q}`, checksum),
		"missing checksum":       fmt.Sprintf(`{"version":1,"secret":%q}`, encoded),
		"null secret":            strings.Replace(object, fmt.Sprintf("%q", encoded), "null", 1),
		"number secret":          strings.Replace(object, fmt.Sprintf("%q", encoded), "123", 1),
		"uppercase secret":       strings.Replace(object, encoded, strings.ToUpper(encoded), 1),
		"short secret":           strings.Replace(object, encoded, encoded[:62], 1),
		"long secret":            strings.Replace(object, encoded, encoded+"00", 1),
		"nonhex secret":          strings.Replace(object, encoded, "zz"+encoded[2:], 1),
		"damaged valid hex":      strings.Replace(object, encoded, "00"+encoded[2:], 1),
		"null checksum":          strings.Replace(object, fmt.Sprintf("%q", checksum), "null", 1),
		"number checksum":        strings.Replace(object, fmt.Sprintf("%q", checksum), "123", 1),
		"uppercase checksum":     strings.Replace(object, checksum, strings.ToUpper(checksum), 1),
		"short checksum":         strings.Replace(object, checksum, checksum[:62], 1),
		"changed checksum":       strings.Replace(object, checksum, strings.Repeat("0", 64), 1),
		"trailing object":        object + "{}",
		"trailing null":          object + " null",
		"trailing private bytes": object + " private-json-data",
		"oversized":              object + strings.Repeat(" ", subscriptionIdentityMaxBytes-len(object)+1),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			store, path := testSubscriptionIdentity(t)
			writeIdentityFixture(t, path, []byte(content))
			before, data := identityFileSnapshot(t, path)
			got, err := store.LoadOrCreate(context.Background())
			requireNoReturnedIdentity(t, got, err)
			for _, private := range []string{encoded, checksum, "private-json-data"} {
				if strings.Contains(err.Error(), private) {
					t.Fatal("identity validation exposed private file data")
				}
			}
			if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "restore") {
				t.Fatal("identity error does not identify its local recovery path")
			}
			requireIdentityUnchanged(t, path, before, data)
		})
	}
	t.Run("full-size valid whitespace and reordered fields", func(t *testing.T) {
		store, path := testSubscriptionIdentity(t)
		content := fmt.Sprintf(" {\"checksum\":%q,\"secret\":%q,\"version\":1}", checksum, encoded)
		content += strings.Repeat(" ", subscriptionIdentityMaxBytes-len(content))
		writeIdentityFixture(t, path, []byte(content))
		before, data := identityFileSnapshot(t, path)
		got, err := store.LoadOrCreate(context.Background())
		if err != nil || got != secret {
			t.Fatalf("valid bounded file was rejected: %v", err)
		}
		requireIdentityUnchanged(t, path, before, data)
	})
}

func TestSubscriptionIdentityRejectsUnsafeIdentityObjectsWithoutReplacement(t *testing.T) {
	_, data := identityFixture()
	cases := map[string]func(*testing.T, string){
		"symlink": func(t *testing.T, path string) {
			target := filepath.Join(filepath.Dir(path), "target")
			writeIdentityFixture(t, target, data)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		},
		"hard link": func(t *testing.T, path string) {
			writeIdentityFixture(t, path, data)
			if err := os.Link(path, path+".extra"); err != nil {
				t.Fatal(err)
			}
		},
		"directory": func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"fifo": func(t *testing.T, path string) {
			if err := unix.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"public permissions": func(t *testing.T, path string) {
			writeIdentityFixture(t, path, data)
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"read-only permissions": func(t *testing.T, path string) {
			writeIdentityFixture(t, path, data)
			if err := os.Chmod(path, 0o400); err != nil {
				t.Fatal(err)
			}
		},
		"inaccessible permissions": func(t *testing.T, path string) {
			writeIdentityFixture(t, path, data)
			if err := os.Chmod(path, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
		},
	}
	for name, prepare := range cases {
		t.Run(name, func(t *testing.T) {
			store, path := testSubscriptionIdentity(t)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			prepare(t, path)
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			got, err := store.LoadOrCreate(context.Background())
			requireNoReturnedIdentity(t, got, err)
			if time.Since(start) > time.Second {
				t.Fatal("unsafe identity object caused blocking I/O")
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
				t.Fatalf("unsafe object was replaced or chmodded: %v", err)
			}
			if before.Mode().IsRegular() {
				if err := os.Chmod(path, 0o600); err != nil {
					t.Fatal(err)
				}
				actual, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(actual, data) {
					t.Fatalf("unsafe identity contents changed: %v", err)
				}
			}
			if before.Mode()&os.ModeSymlink != 0 {
				target, err := os.ReadFile(filepath.Join(filepath.Dir(path), "target"))
				if err != nil || !bytes.Equal(target, data) {
					t.Fatalf("symlink target changed: %v", err)
				}
			}
		})
	}
}

func TestSubscriptionIdentityRejectsUnsafeDirectoryAndLockWithoutRepair(t *testing.T) {
	_, data := identityFixture()
	for _, kind := range []string{"directory permissions", "directory symlink", "lock permissions", "lock symlink", "lock hard link", "lock directory", "lock fifo"} {
		t.Run(kind, func(t *testing.T) {
			store, path := testSubscriptionIdentity(t)
			directory := filepath.Dir(path)
			writeIdentityFixture(t, path, data)
			identityBefore, contents := identityFileSnapshot(t, path)
			target := directory
			switch kind {
			case "directory permissions":
				if err := os.Chmod(directory, 0o755); err != nil {
					t.Fatal(err)
				}
			case "directory symlink":
				moved := directory + ".moved"
				if err := os.Rename(directory, moved); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(moved, directory); err != nil {
					t.Fatal(err)
				}
			default:
				target = filepath.Join(directory, subscriptionIdentityLockName)
				switch kind {
				case "lock permissions":
					if err := os.WriteFile(target, nil, 0o644); err != nil {
						t.Fatal(err)
					}
				case "lock symlink":
					if err := os.Symlink(path, target); err != nil {
						t.Fatal(err)
					}
				case "lock hard link":
					if err := os.Link(path, target); err != nil {
						t.Fatal(err)
					}
				case "lock directory":
					if err := os.Mkdir(target, 0o700); err != nil {
						t.Fatal(err)
					}
				case "lock fifo":
					if err := unix.Mkfifo(target, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			before, err := os.Lstat(target)
			if err != nil {
				t.Fatal(err)
			}
			got, err := store.LoadOrCreate(context.Background())
			requireNoReturnedIdentity(t, got, err)
			after, err := os.Lstat(target)
			if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
				t.Fatalf("unsafe directory or lock was repaired or replaced: %v", err)
			}
			requireIdentityUnchanged(t, path, identityBefore, contents)
		})
	}
}

func TestSubscriptionIdentityOwnershipAndSpecialModeValidation(t *testing.T) {
	owned := uint32(os.Geteuid())
	for _, changed := range []struct {
		name string
		edit func(*unix.Stat_t)
	}{
		{"foreign owner", func(stat *unix.Stat_t) { stat.Uid = owned + 1 }},
		{"setuid", func(stat *unix.Stat_t) { stat.Mode |= unix.S_ISUID }},
		{"setgid", func(stat *unix.Stat_t) { stat.Mode |= unix.S_ISGID }},
		{"extra links", func(stat *unix.Stat_t) { stat.Nlink = 2 }},
		{"unlinked file", func(stat *unix.Stat_t) { stat.Nlink = 0 }},
		{"special type", func(stat *unix.Stat_t) { stat.Mode = unix.S_IFSOCK | 0o600 }},
	} {
		t.Run(changed.name, func(t *testing.T) {
			stat := unix.Stat_t{Uid: owned, Mode: unix.S_IFREG | 0o600, Nlink: 1}
			if reason := identityFileProblem(stat, "identity file"); reason != "" {
				t.Fatal("valid ownership fixture rejected")
			}
			changed.edit(&stat)
			if reason := identityFileProblem(stat, "identity file"); reason == "" {
				t.Fatal("unsafe owner, mode or link count accepted")
			}
		})
	}
	if identityDirectoryProblem(unix.Stat_t{Uid: owned + 1, Mode: unix.S_IFDIR | 0o700}) == "" {
		t.Fatal("foreign-owned data directory accepted")
	}
}

func holdSubscriptionIdentityLock(t *testing.T, path string) func() {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(filepath.Join(filepath.Dir(path), subscriptionIdentityLockName), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX); err != nil {
		file.Close()
		t.Fatal(err)
	}
	return func() {
		_ = unix.Flock(int(file.Fd()), unix.LOCK_UN)
		_ = file.Close()
	}
}

func TestSubscriptionIdentityCancellationAndBoundedLockWait(t *testing.T) {
	t.Run("already canceled creates nothing", func(t *testing.T) {
		store, path := testSubscriptionIdentity(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got, err := store.LoadOrCreate(ctx)
		requireNoReturnedIdentity(t, got, err)
		if !errors.Is(err, context.Canceled) {
			t.Fatal("cancellation lost its cause")
		}
		if _, err := os.Lstat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("canceled load created data")
		}
	})
	for _, kind := range []string{"caller deadline", "caller cancellation", "bounded background wait"} {
		t.Run(kind, func(t *testing.T) {
			store, path := testSubscriptionIdentity(t)
			unlock := holdSubscriptionIdentityLock(t, path)
			defer unlock()
			ctx := context.Background()
			var cancel context.CancelFunc
			switch kind {
			case "caller deadline":
				ctx, cancel = context.WithTimeout(ctx, 40*time.Millisecond)
				defer cancel()
			case "caller cancellation":
				ctx, cancel = context.WithCancel(ctx)
				defer cancel()
				go func() {
					time.Sleep(40 * time.Millisecond)
					cancel()
				}()
			}
			start := time.Now()
			got, err := store.LoadOrCreate(ctx)
			elapsed := time.Since(start)
			requireNoReturnedIdentity(t, got, err)
			switch kind {
			case "caller deadline":
				if !errors.Is(err, context.DeadlineExceeded) || elapsed > time.Second {
					t.Fatal("lock wait ignored caller deadline")
				}
			case "caller cancellation":
				if !errors.Is(err, context.Canceled) || elapsed > time.Second {
					t.Fatal("lock wait ignored cancellation")
				}
			case "bounded background wait":
				if !strings.Contains(err.Error(), "busy") || elapsed < subscriptionIdentityWait || elapsed > subscriptionIdentityWait+2*time.Second {
					t.Fatal("background lock wait was not bounded")
				}
			}
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unsuccessful lock wait created an identity")
			}
		})
	}
}

func TestSubscriptionIdentityConcurrentGoroutinesUseOneWinner(t *testing.T) {
	_, path := testSubscriptionIdentity(t)
	const count = 32
	results := make([][32]byte, count)
	failures := make([]error, count)
	start := make(chan struct{})
	var workers sync.WaitGroup
	for index := range results {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			results[index], failures[index] = NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background())
		}()
	}
	close(start)
	workers.Wait()
	for index := range results {
		if failures[index] != nil || results[index] != results[0] || results[index] == [32]byte{} {
			t.Fatalf("concurrent initializer did not return persisted winner: %v", failures[index])
		}
	}
	_, data := identityFileSnapshot(t, path)
	persisted, err := decodeSubscriptionIdentity(data)
	if err != nil || persisted != results[0] {
		t.Fatalf("returned concurrent winner differs from disk: %v", err)
	}
}

func TestSubscriptionIdentityPersistenceFailuresDoNotReleaseCandidates(t *testing.T) {
	for _, step := range []identityPersistenceStep{identityWriteTemporary, identitySyncFile, identityPublish} {
		t.Run(fmt.Sprint(step), func(t *testing.T) {
			store, path := testSubscriptionIdentity(t)
			secret, data := identityFixture()
			privateError := errors.New(hex.EncodeToString(secret[:]) + string(data))
			store.beforePersistence = func(at identityPersistenceStep) error {
				if at == step {
					return privateError
				}
				return nil
			}
			got, err := store.LoadOrCreate(context.Background())
			requireNoReturnedIdentity(t, got, err)
			if strings.Contains(err.Error(), hex.EncodeToString(secret[:])) || strings.Contains(err.Error(), subscriptionIdentityChecksum(secret)) {
				t.Fatal("persistence failure exposed internal data")
			}
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed pre-publication persistence installed an identity")
			}
			entries, err := os.ReadDir(filepath.Dir(path))
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if entry.Name() != subscriptionIdentityLockName {
					t.Fatal("failed initializer leaked a temporary file")
				}
			}
			recovered, err := NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background())
			if err != nil || recovered == [32]byte{} {
				t.Fatalf("failed initial persistence could not be retried: %v", err)
			}
		})
	}
}

func TestSubscriptionIdentityPostPublicationSyncFailurePreservesWinner(t *testing.T) {
	store, path := testSubscriptionIdentity(t)
	store.beforePersistence = func(step identityPersistenceStep) error {
		if step == identitySyncDirectory {
			return errors.New("injected directory fsync failure")
		}
		return nil
	}
	got, err := store.LoadOrCreate(context.Background())
	requireNoReturnedIdentity(t, got, err)
	before, data := identityFileSnapshot(t, path)
	published, err := decodeSubscriptionIdentity(data)
	if err != nil {
		t.Fatal("published identity became unreadable")
	}
	retry := NewSubscriptionIdentityStore(path)
	var steps []identityPersistenceStep
	retry.beforePersistence = func(step identityPersistenceStep) error {
		steps = append(steps, step)
		if step == identitySyncFile {
			return errors.New("injected existing-file fsync failure")
		}
		return nil
	}
	got, err = retry.LoadOrCreate(context.Background())
	requireNoReturnedIdentity(t, got, err)
	requireIdentityUnchanged(t, path, before, data)
	retry.beforePersistence = func(step identityPersistenceStep) error {
		steps = append(steps, step)
		return nil
	}
	got, err = retry.LoadOrCreate(context.Background())
	if err != nil || got != published {
		t.Fatalf("post-publication recovery rotated identity: %v", err)
	}
	for _, step := range steps {
		if step != identitySyncFile && step != identitySyncDirectory {
			t.Fatal("post-publication recovery attempted new identity creation")
		}
	}
	requireIdentityUnchanged(t, path, before, data)
}

func TestSubscriptionIdentityParentDirectorySyncFailureRetainsReceipt(t *testing.T) {
	store, path := testSubscriptionIdentity(t)
	store.beforePersistence = func(step identityPersistenceStep) error {
		if step == identitySyncBootstrapParent {
			return errors.New("injected parent-directory sync failure")
		}
		return nil
	}
	got, err := store.LoadOrCreate(context.Background())
	requireNoReturnedIdentity(t, got, err)
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("secret generated before directory-bootstrap persistence")
	}
	lockPath := filepath.Join(filepath.Dir(path), subscriptionIdentityLockName)
	before, receipt := identityFileSnapshot(t, lockPath)
	if len(receipt) == 0 {
		t.Fatal("pending bootstrap lost its recovery receipt")
	}
	got, err = NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background())
	if err != nil || got == [32]byte{} {
		t.Fatalf("parent-directory sync retry did not complete: %v", err)
	}
	after, cleared := identityFileSnapshot(t, lockPath)
	if !os.SameFile(before, after) || len(cleared) != 0 {
		t.Fatal("bootstrap retry replaced its lock or failed to clear the receipt")
	}
}

func TestSubscriptionIdentityRejectsNoncanonicalPaths(t *testing.T) {
	root := t.TempDir()
	for _, path := range []string{"", "identity.json", string(filepath.Separator), root + "/data/../identity.json", root + "/identity.json/"} {
		secret, err := NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background())
		requireNoReturnedIdentity(t, secret, err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("invalid identity path produced files: %v", err)
	}
}

func TestSubscriptionIdentityExclusivePublicationUsesExistingWinner(t *testing.T) {
	for _, damaged := range []bool{false, true} {
		t.Run(fmt.Sprint(damaged), func(t *testing.T) {
			store, path := testSubscriptionIdentity(t)
			winner, data := identityFixture()
			if damaged {
				data = []byte(`{"version":1,"secret":"damaged"}`)
			}
			store.beforePersistence = func(step identityPersistenceStep) error {
				if step == identityPublish {
					writeIdentityFixture(t, path, data)
				}
				return nil
			}
			got, err := store.LoadOrCreate(context.Background())
			if damaged {
				requireNoReturnedIdentity(t, got, err)
			} else if err != nil || got != winner {
				t.Fatalf("exclusive publication did not use winner: %v", err)
			}
			actual, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(actual, data) {
				t.Fatalf("publication race overwrote the winner: %v", err)
			}
		})
	}
}

func TestSubscriptionIdentityCancellationAroundPublication(t *testing.T) {
	for _, stage := range []identityPersistenceStep{identitySyncFile, identityRemoveTemporary} {
		t.Run(fmt.Sprint(stage), func(t *testing.T) {
			store, path := testSubscriptionIdentity(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			store.beforePersistence = func(step identityPersistenceStep) error {
				if step == stage {
					cancel()
				}
				return nil
			}
			got, err := store.LoadOrCreate(ctx)
			requireNoReturnedIdentity(t, got, err)
			if !errors.Is(err, context.Canceled) {
				t.Fatal("publication cancellation lost its cause")
			}
			if stage == identitySyncFile {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("canceled pre-publication write installed an identity")
				}
				return
			}
			before, data := identityFileSnapshot(t, path)
			published, err := decodeSubscriptionIdentity(data)
			if err != nil {
				t.Fatal("canceled published identity is unreadable")
			}
			got, err = NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background())
			if err != nil || got != published {
				t.Fatalf("canceled publication did not preserve identity: %v", err)
			}
			requireIdentityUnchanged(t, path, before, data)
		})
	}
}

func identityHelperCommand(t *testing.T, path, mode string) *exec.Cmd {
	t.Helper()
	command := exec.Command(os.Args[0], "-test.run=^TestSubscriptionIdentityProcessHelper$")
	command.Env = append(os.Environ(), "LUCH_TEST_IDENTITY_PATH="+path, "LUCH_TEST_IDENTITY_MODE="+mode)
	return command
}

func TestSubscriptionIdentityProcessHelper(t *testing.T) {
	path := os.Getenv("LUCH_TEST_IDENTITY_PATH")
	if path == "" {
		return
	}
	if raw := os.Getenv("LUCH_TEST_IDENTITY_UMASK"); raw != "" {
		mask, err := strconv.ParseUint(raw, 8, 32)
		if err != nil {
			os.Exit(4)
		}
		unix.Umask(int(mask))
	}
	store := NewSubscriptionIdentityStore(path)
	if os.Getenv("LUCH_TEST_IDENTITY_FORCE_PROC") == "1" {
		store.chmodNewDirectory = func(fd int) error {
			return chmodNewIdentityDirectoryViaProc(fd, "/proc/self/fd")
		}
	}
	if os.Getenv("LUCH_TEST_IDENTITY_MODE") == "bootstrap-crash" {
		store.beforePersistence = func(step identityPersistenceStep) error {
			if step == identityDirectoryPublished {
				os.Exit(0)
			}
			return nil
		}
	}
	if os.Getenv("LUCH_TEST_IDENTITY_MODE") == "crash" {
		store.beforePersistence = func(step identityPersistenceStep) error {
			if step == identityRemoveTemporary {
				os.Exit(0)
			}
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	secret, err := store.LoadOrCreate(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(3)
	}
	fmt.Fprint(os.Stdout, hex.EncodeToString(secret[:]))
	os.Exit(0)
}

func TestSubscriptionIdentityConcurrentProcessesAndRestart(t *testing.T) {
	_, path := testSubscriptionIdentity(t)
	const count = 6
	commands := make([]*exec.Cmd, count)
	outputs := make([]bytes.Buffer, count)
	for index := range commands {
		commands[index] = identityHelperCommand(t, path, "load")
		commands[index].Stdout = &outputs[index]
		if err := commands[index].Start(); err != nil {
			t.Fatal(err)
		}
	}
	for _, command := range commands {
		if err := command.Wait(); err != nil {
			t.Fatalf("concurrent identity process failed: %v", err)
		}
	}
	for index := range outputs {
		if outputs[index].Len() != 64 || !bytes.Equal(outputs[index].Bytes(), outputs[0].Bytes()) {
			t.Fatal("separate processes did not return the same persisted secret")
		}
	}
	before, data := identityFileSnapshot(t, path)
	restarted, err := identityHelperCommand(t, path, "load").Output()
	if err != nil || !bytes.Equal(restarted, outputs[0].Bytes()) {
		t.Fatalf("process restart changed installation identity: %v", err)
	}
	requireIdentityUnchanged(t, path, before, data)
}

func TestSubscriptionIdentityOrphanHardLinkFailsClosedWithoutRotation(t *testing.T) {
	for _, kind := range []string{"cleanup failure", "process crash"} {
		t.Run(kind, func(t *testing.T) {
			store, path := testSubscriptionIdentity(t)
			if kind == "process crash" {
				if err := identityHelperCommand(t, path, "crash").Run(); err != nil {
					t.Fatalf("crash fixture failed: %v", err)
				}
			} else {
				store.beforePersistence = func(step identityPersistenceStep) error {
					if step == identityRemoveTemporary {
						return errors.New("injected cleanup failure")
					}
					return nil
				}
				got, err := store.LoadOrCreate(context.Background())
				requireNoReturnedIdentity(t, got, err)
			}
			before, data := identityFileSnapshot(t, path)
			published, err := decodeSubscriptionIdentity(data)
			if err != nil {
				t.Fatal("orphaned identity is unreadable")
			}
			got, err := NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background())
			requireNoReturnedIdentity(t, got, err)
			if !strings.Contains(err.Error(), "hard links") || !strings.Contains(err.Error(), "proven orphan") {
				t.Fatal("orphan recovery error is not actionable")
			}
			requireIdentityUnchanged(t, path, before, data)
			entries, err := os.ReadDir(filepath.Dir(path))
			if err != nil {
				t.Fatal(err)
			}
			proven := 0
			for _, entry := range entries {
				if !strings.HasPrefix(entry.Name(), subscriptionIdentityPrefix) {
					continue
				}
				temporary := filepath.Join(filepath.Dir(path), entry.Name())
				info, err := os.Lstat(temporary)
				if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
					t.Fatal("fixture temporary link is not a proven orphan")
				}
				if err := os.Remove(temporary); err != nil {
					t.Fatal(err)
				}
				proven++
			}
			if proven != 1 {
				t.Fatal("fixture did not leave exactly one orphan hard link")
			}
			got, err = NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background())
			if err != nil || got != published {
				t.Fatalf("proven orphan-link recovery changed identity: %v", err)
			}
			requireIdentityUnchanged(t, path, before, data)
		})
	}
}

func TestSubscriptionIdentityExistingHierarchyBelowExecuteOnlyAncestor(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission boundary requires an ordinary user")
	}
	for _, exists := range []bool{false, true} {
		t.Run(fmt.Sprint(exists), func(t *testing.T) {
			ancestor := filepath.Join(t.TempDir(), "execute-only")
			path := filepath.Join(ancestor, "private", "subscription-identity.json")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			var wanted [32]byte
			if exists {
				var data []byte
				wanted, data = identityFixture()
				writeIdentityFixture(t, path, data)
			}
			if err := os.Chmod(ancestor, 0o100); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(ancestor, 0o700) })
			store := NewSubscriptionIdentityStore(path)
			store.beforePersistence = func(step identityPersistenceStep) error {
				switch step {
				case identitySyncCreatedDirectory, identitySyncBootstrapParent, identityPublishDirectory:
					return errors.New("unrelated directory persistence must not run")
				}
				return nil
			}
			got, err := store.LoadOrCreate(context.Background())
			if err != nil || exists && got != wanted {
				t.Fatalf("known-path private identity below execute-only ancestor failed: %v", err)
			}
			before, data := identityFileSnapshot(t, path)
			again, err := NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background())
			if err != nil || again != got {
				t.Fatalf("established identity required unrelated ancestor access: %v", err)
			}
			requireIdentityUnchanged(t, path, before, data)
		})
	}
}

func requireIdentityLockHeld(t *testing.T, path string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if err == nil {
		unix.Flock(int(file.Fd()), unix.LOCK_UN)
		t.Fatal("directory bootstrap was published without holding its lock")
	}
	if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("unexpected lock check failure: %v", err)
	}
}

func TestSubscriptionIdentityDirectoryBootstrapOrderingAndLock(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "first", "second", "third", "subscription-identity.json")
	store := NewSubscriptionIdentityStore(path)
	var steps []identityPersistenceStep
	store.beforePersistence = func(step identityPersistenceStep) error {
		steps = append(steps, step)
		if step == identityPublishDirectory {
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 1 {
				t.Fatal("private staging tree was not prepared")
			}
			stage := filepath.Join(root, entries[0].Name(), "second", "third", subscriptionIdentityLockName)
			requireIdentityLockHeld(t, stage)
		}
		if step == identityDirectoryPublished || step == identityClearReceipt || step == identitySyncClearedReceipt {
			requireIdentityLockHeld(t, filepath.Join(filepath.Dir(path), subscriptionIdentityLockName))
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("secret existed before bootstrap completion")
			}
		}
		if step == identityDirectoryPublished {
			data, err := os.ReadFile(filepath.Join(filepath.Dir(path), subscriptionIdentityLockName))
			receipt, decodeErr := decodeIdentityDirectoryReceipt(data)
			if err != nil || decodeErr != nil || receipt.Depth != 3 || len(data) > identityReceiptMaxBytes {
				t.Fatal("published tree lacks its durable bounded depth-three receipt")
			}
		}
		if step == identityGenerateSecret {
			data, err := os.ReadFile(filepath.Join(filepath.Dir(path), subscriptionIdentityLockName))
			if err != nil || len(data) != 0 {
				t.Fatal("secret generation preceded completed bootstrap")
			}
		}
		return nil
	}
	if _, err := store.LoadOrCreate(context.Background()); err != nil {
		t.Fatal(err)
	}
	wanted := []identityPersistenceStep{
		identitySyncLock,
		identitySyncCreatedDirectory, identitySyncCreatedDirectory, identitySyncCreatedDirectory,
		identityPublishDirectory, identityDirectoryPublished,
		identitySyncBootstrapParent, identityClearReceipt, identitySyncClearedReceipt,
		identityGenerateSecret, identityWriteTemporary, identitySyncFile,
		identityPublish, identityRemoveTemporary, identitySyncDirectory,
	}
	if len(steps) != len(wanted) {
		t.Fatal("unexpected bootstrap persistence sequence length")
	}
	for index := range steps {
		if steps[index] != wanted[index] {
			t.Fatalf("incorrect persistence order at step %d", index)
		}
	}
}

func pendingIdentityBootstrap(t *testing.T) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "first", "second", "third", "subscription-identity.json")
	store := NewSubscriptionIdentityStore(path)
	store.beforePersistence = func(step identityPersistenceStep) error {
		if step == identityDirectoryPublished {
			return errors.New("leave published bootstrap pending")
		}
		return nil
	}
	got, err := store.LoadOrCreate(context.Background())
	requireNoReturnedIdentity(t, got, err)
	data, err := os.ReadFile(filepath.Join(filepath.Dir(path), subscriptionIdentityLockName))
	if err != nil || len(data) == 0 {
		t.Fatalf("fixture did not retain pending receipt: %v", err)
	}
	return path, data
}

func TestSubscriptionIdentityBootstrapFailuresAndRetry(t *testing.T) {
	for _, failed := range []identityPersistenceStep{
		identitySyncLock, identitySyncCreatedDirectory, identityPublishDirectory,
		identityDirectoryPublished, identitySyncBootstrapParent, identityClearReceipt, identitySyncClearedReceipt,
	} {
		t.Run(fmt.Sprint(failed), func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "first", "second", "subscription-identity.json")
			store := NewSubscriptionIdentityStore(path)
			generated := false
			store.beforePersistence = func(step identityPersistenceStep) error {
				if step == identityGenerateSecret {
					generated = true
				}
				if step == failed {
					return errors.New("injected bootstrap persistence failure")
				}
				return nil
			}
			got, err := store.LoadOrCreate(context.Background())
			requireNoReturnedIdentity(t, got, err)
			if generated {
				t.Fatal("bootstrap failure generated a secret")
			}
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("bootstrap failure installed an identity")
			}
			if failed == identitySyncLock || failed == identitySyncCreatedDirectory {
				entries, err := os.ReadDir(root)
				if err != nil || len(entries) != 0 {
					t.Fatalf("pre-publication failure leaked a known staging tree: %v", err)
				}
			} else if failed == identityPublishDirectory {
				entries, err := os.ReadDir(root)
				if err != nil || len(entries) != 1 || !entries[0].IsDir() {
					t.Fatal("uncertain publication failed to preserve its staging tree")
				}
				pending, err := os.ReadFile(filepath.Join(root, entries[0].Name(), "second", subscriptionIdentityLockName))
				if err != nil || len(pending) == 0 {
					t.Fatal("uncertain publication removed its prepared receipt")
				}
			} else {
				receipt, err := os.ReadFile(filepath.Join(filepath.Dir(path), subscriptionIdentityLockName))
				if err != nil || (len(receipt) == 0) != (failed == identitySyncClearedReceipt) {
					t.Fatalf("post-publication failure lost unfinished receipt: %v", err)
				}
			}
			got, err = NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background())
			if err != nil || got == [32]byte{} {
				t.Fatalf("bootstrap retry failed: %v", err)
			}
			before, data := identityFileSnapshot(t, path)
			again, err := NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background())
			if err != nil || again != got {
				t.Fatalf("bootstrap retry did not retain identity: %v", err)
			}
			requireIdentityUnchanged(t, path, before, data)
		})
	}
}

func TestSubscriptionIdentityStrictBootstrapReceipt(t *testing.T) {
	cases := map[string]func([]byte) []byte{
		"whitespace":     func([]byte) []byte { return []byte(" ") },
		"null":           func([]byte) []byte { return []byte("null") },
		"empty object":   func([]byte) []byte { return []byte("{}") },
		"array":          func([]byte) []byte { return []byte("[]") },
		"malformed":      func([]byte) []byte { return []byte(`{"version":`) },
		"oversized":      func([]byte) []byte { return bytes.Repeat([]byte("x"), identityReceiptMaxBytes+1) },
		"trailing value": func(data []byte) []byte { return append(data, []byte("{}")...) },
		"unknown": func(data []byte) []byte {
			return append([]byte(`{"arbitrary_path":"/private-json-data",`), data[1:]...)
		},
		"duplicate":         func(data []byte) []byte { return append([]byte(`{"version":1,`), data[1:]...) },
		"escaped duplicate": func(data []byte) []byte { return append([]byte(`{"ver\u0073ion":1,`), data[1:]...) },
	}
	fields := []string{"version", "pending_depth", "anchor_device", "anchor_inode", "top_device", "top_inode"}
	for _, field := range fields {
		cases["null "+field] = func(data []byte) []byte {
			var object map[string]json.RawMessage
			json.Unmarshal(data, &object)
			object[field] = json.RawMessage("null")
			changed, _ := json.Marshal(object)
			return changed
		}
		cases["missing "+field] = func(data []byte) []byte {
			var object map[string]json.RawMessage
			json.Unmarshal(data, &object)
			delete(object, field)
			changed, _ := json.Marshal(object)
			return changed
		}
	}
	for _, field := range fields {
		cases["mismatch "+field] = func(data []byte) []byte {
			var object map[string]json.RawMessage
			json.Unmarshal(data, &object)
			var value uint64
			json.Unmarshal(object[field], &value)
			object[field] = json.RawMessage(fmt.Sprint(value + 1))
			changed, _ := json.Marshal(object)
			return changed
		}
	}
	for _, depth := range []string{"0", "-1", "9223372036854775807", "1.5", `"3"`} {
		cases["invalid depth "+depth] = func(data []byte) []byte {
			var object map[string]json.RawMessage
			json.Unmarshal(data, &object)
			object["pending_depth"] = json.RawMessage(depth)
			changed, _ := json.Marshal(object)
			return changed
		}
	}
	for name, modify := range cases {
		t.Run(name, func(t *testing.T) {
			path, receipt := pendingIdentityBootstrap(t)
			lockPath := filepath.Join(filepath.Dir(path), subscriptionIdentityLockName)
			damaged := modify(receipt)
			if err := os.WriteFile(lockPath, damaged, 0o600); err != nil {
				t.Fatal(err)
			}
			_, original := identityFixture()
			writeIdentityFixture(t, path, original)
			before, data := identityFileSnapshot(t, path)
			lockBefore, lockData := identityFileSnapshot(t, lockPath)
			store := NewSubscriptionIdentityStore(path)
			used := false
			store.beforePersistence = func(step identityPersistenceStep) error {
				if step == identityGenerateSecret || step == identitySyncFile || step == identitySyncBootstrapParent {
					used = true
				}
				return nil
			}
			got, err := store.LoadOrCreate(context.Background())
			requireNoReturnedIdentity(t, got, err)
			if used || strings.Contains(err.Error(), "private-json-data") {
				t.Fatal("invalid receipt reached identity use or exposed untrusted receipt data")
			}
			requireIdentityUnchanged(t, path, before, data)
			requireIdentityUnchanged(t, lockPath, lockBefore, lockData)
		})
	}
	t.Run("valid full-size bounded receipt", func(t *testing.T) {
		path, receipt := pendingIdentityBootstrap(t)
		receipt = append(receipt, bytes.Repeat([]byte(" "), identityReceiptMaxBytes-len(receipt))...)
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), subscriptionIdentityLockName), receipt, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSubscriptionIdentityBootstrapRejectsChangedChildRelationship(t *testing.T) {
	path, _ := pendingIdentityBootstrap(t)
	third := filepath.Dir(path)
	second := filepath.Dir(third)
	moved := second + ".moved"
	if err := os.Rename(second, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, second); err != nil {
		t.Fatal(err)
	}
	store := NewSubscriptionIdentityStore(path)
	store.beforePersistence = func(step identityPersistenceStep) error {
		if step == identitySyncBootstrapParent || step == identityGenerateSecret {
			t.Fatal("unverified child relationship reached bootstrap completion")
		}
		return nil
	}
	got, err := store.LoadOrCreate(context.Background())
	requireNoReturnedIdentity(t, got, err)
}

func TestSubscriptionIdentityBootstrapCancellationPreservesPendingReceipt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "first", "second", "subscription-identity.json")
	store := NewSubscriptionIdentityStore(path)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store.beforePersistence = func(step identityPersistenceStep) error {
		if step == identityDirectoryPublished {
			cancel()
		}
		if step == identityGenerateSecret {
			t.Fatal("canceled directory bootstrap generated an identity")
		}
		return nil
	}
	got, err := store.LoadOrCreate(ctx)
	requireNoReturnedIdentity(t, got, err)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("bootstrap cancellation lost its cause")
	}
	receipt, err := os.ReadFile(filepath.Join(filepath.Dir(path), subscriptionIdentityLockName))
	if err != nil || len(receipt) == 0 {
		t.Fatal("cancellation lost published pending receipt")
	}
	if _, err := NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestSubscriptionIdentityBootstrapCrashRecoversInNewProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "first", "second", "subscription-identity.json")
	if err := identityHelperCommand(t, path, "bootstrap-crash").Run(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("crashed bootstrap generated a secret")
	}
	receipt, err := os.ReadFile(filepath.Join(filepath.Dir(path), subscriptionIdentityLockName))
	if err != nil || len(receipt) == 0 {
		t.Fatal("crashed bootstrap lost its recovery receipt")
	}
	recovered, err := identityHelperCommand(t, path, "load").Output()
	if err != nil || len(recovered) != 64 {
		t.Fatalf("new process did not recover pending bootstrap: %v", err)
	}
	again, err := identityHelperCommand(t, path, "load").Output()
	if err != nil || !bytes.Equal(again, recovered) {
		t.Fatalf("recovered process identity was not stable: %v", err)
	}
}

func TestSubscriptionIdentityLosingDirectoryPublisherUsesWinnerLock(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "first", "second", "subscription-identity.json")
	loser := NewSubscriptionIdentityStore(path)
	winner := NewSubscriptionIdentityStore(path)
	published, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	finish := func() { releaseOnce.Do(func() { close(release) }) }
	defer finish()
	done := make(chan error, 1)
	winner.beforePersistence = func(step identityPersistenceStep) error {
		if step == identityDirectoryPublished {
			close(published)
			<-release
		}
		return nil
	}
	loser.beforePersistence = func(step identityPersistenceStep) error {
		if step == identityPublishDirectory {
			go func() {
				_, err := winner.LoadOrCreate(context.Background())
				done <- err
			}()
			<-published
		}
		if step == identityGenerateSecret || step == identitySyncBootstrapParent {
			t.Fatal("losing initializer bypassed winner's held bootstrap lock")
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	got, err := loser.LoadOrCreate(ctx)
	requireNoReturnedIdentity(t, got, err)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("losing initializer failed to wait on winner's lock: %v", err)
	}
	finish()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	stable, err := NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background())
	if err != nil || stable == [32]byte{} {
		t.Fatalf("winner identity did not survive publisher race: %v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 || entries[0].Name() != "first" {
		t.Fatal("losing directory publisher did not clean only its staging tree")
	}
}

func TestSubscriptionIdentityRestrictiveUmaskProcesses(t *testing.T) {
	for _, mask := range []string{"0077", "0200", "0400", "0700"} {
		for _, existing := range []bool{false, true} {
			t.Run(mask+"/"+fmt.Sprint(existing), func(t *testing.T) {
				root := t.TempDir()
				path := filepath.Join(root, "data", "nested", "subscription-identity.json")
				if existing {
					if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
						t.Fatal(err)
					}
				}
				const count = 3
				commands := make([]*exec.Cmd, count)
				outputs := make([]bytes.Buffer, count)
				diagnostics := make([]bytes.Buffer, count)
				for index := range commands {
					commands[index] = identityHelperCommand(t, path, "load")
					commands[index].Env = append(commands[index].Env, "LUCH_TEST_IDENTITY_UMASK="+mask, "LUCH_TEST_IDENTITY_FORCE_PROC=1")
					commands[index].Stdout = &outputs[index]
					commands[index].Stderr = &diagnostics[index]
					if err := commands[index].Start(); err != nil {
						t.Fatal(err)
					}
				}
				failures := make([]error, count)
				for index, command := range commands {
					failures[index] = command.Wait()
				}
				for index, err := range failures {
					if err != nil {
						t.Fatalf("restrictive-umask process failed: %v: %s", err, diagnostics[index].String())
					}
				}
				for index := range outputs {
					if outputs[index].Len() != 64 || !bytes.Equal(outputs[index].Bytes(), outputs[0].Bytes()) {
						t.Fatal("restrictive-umask processes did not share persisted identity")
					}
				}
				again, err := identityHelperCommand(t, path, "load").Output()
				if err != nil || !bytes.Equal(again, outputs[0].Bytes()) {
					t.Fatalf("ordinary retry changed restrictive-umask identity: %v", err)
				}
				for _, entry := range []struct {
					path string
					mode os.FileMode
				}{
					{filepath.Dir(path), 0o700}, {path, 0o600},
					{filepath.Join(filepath.Dir(path), subscriptionIdentityLockName), 0o600},
				} {
					info, err := os.Lstat(entry.path)
					if err != nil || info.Mode().Perm() != entry.mode {
						t.Fatalf("restrictive umask leaked into final object mode: %v", err)
					}
				}
			})
		}
	}
}

func TestSubscriptionIdentityUnsafePreexistingDirectoryIsNotUmaskRepaired(t *testing.T) {
	for _, mode := range []os.FileMode{0o500, 0o300, 0o000} {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "data", "subscription-identity.json")
			if err := os.Mkdir(filepath.Dir(path), mode); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(filepath.Dir(path), 0o700) })
			before, err := os.Lstat(filepath.Dir(path))
			if err != nil {
				t.Fatal(err)
			}
			store := NewSubscriptionIdentityStore(path)
			store.chmodNewDirectory = func(int) error {
				t.Fatal("permission repair attempted on preexisting directory")
				return nil
			}
			got, err := store.LoadOrCreate(context.Background())
			requireNoReturnedIdentity(t, got, err)
			after, err := os.Lstat(filepath.Dir(path))
			if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
				t.Fatal("preexisting directory was replaced or chmodded")
			}
		})
	}
}

func TestSubscriptionIdentityUnavailableOrMismatchedProcFallbackFailsBeforePublication(t *testing.T) {
	for _, mismatch := range []bool{false, true} {
		t.Run(fmt.Sprint(mismatch), func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "new", "nested", "subscription-identity.json")
			proc := t.TempDir()
			unrelated := filepath.Join(t.TempDir(), "unrelated")
			if err := os.Mkdir(unrelated, 0o500); err != nil {
				t.Fatal(err)
			}
			store := NewSubscriptionIdentityStore(path)
			store.chmodNewDirectory = func(fd int) error {
				if mismatch {
					if err := os.Symlink(unrelated, filepath.Join(proc, fmt.Sprint(fd))); err != nil {
						t.Fatal(err)
					}
				}
				return chmodNewIdentityDirectoryViaProc(fd, proc)
			}
			store.beforePersistence = func(step identityPersistenceStep) error {
				if step == identityPublishDirectory || step == identityGenerateSecret {
					t.Fatal("unsafe or unavailable proc fallback reached publication")
				}
				return nil
			}
			got, err := store.LoadOrCreate(context.Background())
			requireNoReturnedIdentity(t, got, err)
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 0 {
				t.Fatal("unsafe chmod fallback published or leaked known staging objects")
			}
			info, err := os.Stat(unrelated)
			if err != nil || info.Mode().Perm() != 0o500 {
				t.Fatal("proc fallback chmodded an unrelated inode")
			}
			if _, err := NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background()); err != nil {
				t.Fatalf("safe ordinary retry after unavailable chmod failed: %v", err)
			}
		})
	}
}

func TestSubscriptionIdentityStageCleanupRetainsUnknownObjects(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "first", "second", "subscription-identity.json")
	store := NewSubscriptionIdentityStore(path)
	var marker string
	store.beforePersistence = func(step identityPersistenceStep) error {
		if step == identityPublishDirectory {
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 1 {
				t.Fatal("staging fixture not prepared")
			}
			marker = filepath.Join(root, entries[0].Name(), "second", "unknown-owner-object")
			if err := os.WriteFile(marker, []byte("retain this object"), 0o600); err != nil {
				t.Fatal(err)
			}
			return errors.New("stop before publication")
		}
		return nil
	}
	got, err := store.LoadOrCreate(context.Background())
	requireNoReturnedIdentity(t, got, err)
	content, err := os.ReadFile(marker)
	if err != nil || string(content) != "retain this object" {
		t.Fatal("staging cleanup deleted an unknown object")
	}
	if _, err := NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background()); err != nil {
		t.Fatalf("new initializer could not proceed beside retained unknown staging tree: %v", err)
	}
	content, err = os.ReadFile(marker)
	if err != nil || string(content) != "retain this object" {
		t.Fatal("later initialization deleted an unknown staging tree")
	}
}

func TestSubscriptionIdentityNewDirectoryPostChmodValidation(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "first", "subscription-identity.json")
	store := NewSubscriptionIdentityStore(path)
	store.chmodNewDirectory = func(fd int) error {
		return unix.Fchmodat(unix.AT_FDCWD, filepath.Join("/proc/self/fd", fmt.Sprint(fd)), 0o500, 0)
	}
	store.beforePersistence = func(step identityPersistenceStep) error {
		if step == identityPublishDirectory || step == identityGenerateSecret {
			t.Fatal("unsafe post-chmod mode reached publication")
		}
		return nil
	}
	got, err := store.LoadOrCreate(context.Background())
	requireNoReturnedIdentity(t, got, err)
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatal("unsafe post-chmod staging directory was published or leaked")
	}
}

func TestSubscriptionIdentityLosingLockPublisherReopensWinner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "subscription-identity.json")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	winner := NewSubscriptionIdentityStore(path)
	loser := NewSubscriptionIdentityStore(path)
	var wanted [32]byte
	loser.beforePersistence = func(step identityPersistenceStep) error {
		if step == identitySyncLock {
			var err error
			wanted, err = winner.LoadOrCreate(context.Background())
			if err != nil {
				t.Fatal(err)
			}
		}
		return nil
	}
	got, err := loser.LoadOrCreate(context.Background())
	if err != nil || got != wanted {
		t.Fatalf("losing lock publisher did not reopen persisted winner: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 2 {
		t.Fatal("losing lock publisher retained a private temporary lock")
	}
}

func TestSubscriptionIdentityDirectoryRenameAppliedThenReportedError(t *testing.T) {
	for _, reported := range []struct {
		name string
		err  error
		hook bool
	}{
		{"EIO", unix.EIO, false},
		{"EEXIST replay", unix.EEXIST, false},
		{"publication hook", unix.EIO, true},
	} {
		t.Run(reported.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "first", "second", "subscription-identity.json")
			lockPath := filepath.Join(filepath.Dir(path), subscriptionIdentityLockName)
			store := NewSubscriptionIdentityStore(path)
			var before os.FileInfo
			var receipt []byte
			applyRename := func(fd int, source, destination string) error {
				before, receipt = identityFileSnapshot(t, filepath.Join(root, source, "second", subscriptionIdentityLockName))
				if err := unix.Renameat2(fd, source, fd, destination, unix.RENAME_NOREPLACE); err != nil {
					t.Fatal(err)
				}
				return reported.err
			}
			store.renameDirectory = applyRename
			store.beforePersistence = func(step identityPersistenceStep) error {
				if step == identityGenerateSecret {
					t.Fatal("ambiguous directory publication generated a secret")
				}
				if step == identityPublishDirectory && reported.hook {
					entries, err := os.ReadDir(root)
					if err != nil || len(entries) != 1 {
						t.Fatal("publication hook fixture lacks prepared tree")
					}
					parent, err := os.Open(root)
					if err != nil {
						t.Fatal(err)
					}
					defer parent.Close()
					return applyRename(int(parent.Fd()), entries[0].Name(), "first")
				}
				return nil
			}
			got, err := store.LoadOrCreate(context.Background())
			requireNoReturnedIdentity(t, got, err)
			if before == nil || len(receipt) == 0 {
				t.Fatal("real rename was not performed")
			}
			requireIdentityUnchanged(t, lockPath, before, receipt)
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("ambiguous publication installed an identity")
			}
			retry := NewSubscriptionIdentityStore(path)
			syncedParent, generated := false, false
			retry.beforePersistence = func(step identityPersistenceStep) error {
				if step == identitySyncBootstrapParent {
					requireIdentityLockHeld(t, lockPath)
					syncedParent = true
				}
				if step == identityGenerateSecret {
					if !syncedParent {
						t.Fatal("retry used published tree without required parent sync")
					}
					generated = true
				}
				return nil
			}
			got, err = retry.LoadOrCreate(context.Background())
			if err != nil || !syncedParent || !generated || got == [32]byte{} {
				t.Fatalf("ambiguous publication recovery did not complete: %v", err)
			}
			after, cleared := identityFileSnapshot(t, lockPath)
			if !os.SameFile(before, after) || len(cleared) != 0 {
				t.Fatal("recovery replaced its lock or did not clear the receipt")
			}
			stable, err := NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background())
			if err != nil || stable != got {
				t.Fatalf("recovered installation identity changed: %v", err)
			}
		})
	}
}

func TestSubscriptionIdentityDirectoryRenameErrorWithoutPublicationRetainsStage(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "first", "second", "subscription-identity.json")
	store := NewSubscriptionIdentityStore(path)
	var pendingPath string
	var before os.FileInfo
	var receipt []byte
	store.renameDirectory = func(_ int, source, _ string) error {
		pendingPath = filepath.Join(root, source, "second", subscriptionIdentityLockName)
		before, receipt = identityFileSnapshot(t, pendingPath)
		return unix.EIO
	}
	store.beforePersistence = func(step identityPersistenceStep) error {
		if step == identityGenerateSecret {
			t.Fatal("failed directory publication generated a secret")
		}
		return nil
	}
	got, err := store.LoadOrCreate(context.Background())
	requireNoReturnedIdentity(t, got, err)
	requireIdentityUnchanged(t, pendingPath, before, receipt)
	if _, err := os.Lstat(filepath.Join(root, "first")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("error-without-publication fixture published a tree")
	}
	if _, err := NewSubscriptionIdentityStore(path).LoadOrCreate(context.Background()); err != nil {
		t.Fatalf("ordinary retry could not initialize beside retained secret-free stage: %v", err)
	}
	requireIdentityUnchanged(t, pendingPath, before, receipt)
}

func TestSubscriptionIdentityDirectoryCollisionLookupFailureRetainsStage(t *testing.T) {
	for _, failedLookup := range []int{1, 2} {
		t.Run(fmt.Sprint(failedLookup), func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "first", "second", "subscription-identity.json")
			store := NewSubscriptionIdentityStore(path)
			var pendingPath string
			var before os.FileInfo
			var receipt []byte
			marker := filepath.Join(root, "first", "owner-marker")
			store.renameDirectory = func(fd int, source, destination string) error {
				pendingPath = filepath.Join(root, source, "second", subscriptionIdentityLockName)
				before, receipt = identityFileSnapshot(t, pendingPath)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(marker, []byte("keep winner"), 0o600); err != nil {
					t.Fatal(err)
				}
				err := unix.Renameat2(fd, source, fd, destination, unix.RENAME_NOREPLACE)
				if !errors.Is(err, unix.EEXIST) {
					t.Fatalf("collision fixture did not produce EEXIST: %v", err)
				}
				return err
			}
			lookups := 0
			store.beforePersistence = func(step identityPersistenceStep) error {
				if step == identityInspectDirectoryCollision {
					lookups++
					if lookups == failedLookup {
						return unix.EIO
					}
				}
				if step == identityGenerateSecret {
					t.Fatal("uncertain collision lookup was accepted as success")
				}
				return nil
			}
			got, err := store.LoadOrCreate(context.Background())
			requireNoReturnedIdentity(t, got, err)
			if lookups != failedLookup {
				t.Fatal("publication lookup failure was not exercised")
			}
			requireIdentityUnchanged(t, pendingPath, before, receipt)
			content, err := os.ReadFile(marker)
			if err != nil || string(content) != "keep winner" {
				t.Fatal("uncertain collision changed winner contents")
			}
		})
	}
}

func TestSubscriptionIdentityDifferentDestinationAloneDoesNotProveNonpublication(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "first", "second", "subscription-identity.json")
	store := NewSubscriptionIdentityStore(path)
	pendingPath := filepath.Join(root, "moved-stage", "second", subscriptionIdentityLockName)
	var before os.FileInfo
	var receipt []byte
	store.renameDirectory = func(fd int, source, destination string) error {
		before, receipt = identityFileSnapshot(t, filepath.Join(root, source, "second", subscriptionIdentityLockName))
		if err := unix.Renameat2(fd, source, fd, "moved-stage", unix.RENAME_NOREPLACE); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, destination, "second"), 0o700); err != nil {
			t.Fatal(err)
		}
		return unix.EEXIST
	}
	got, err := store.LoadOrCreate(context.Background())
	requireNoReturnedIdentity(t, got, err)
	requireIdentityUnchanged(t, pendingPath, before, receipt)
}
