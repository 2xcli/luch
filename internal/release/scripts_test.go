package release_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var releaseScripts = []string{
	"build-release",
	"install-tun-helper",
	"uninstall-tun-helper",
	"test-tun-lab",
	"smoke-tun-host",
}

func TestReleaseScriptsHavePOSIXSyntaxAndExecutableMode(t *testing.T) {
	repository := repositoryRoot(t)
	for _, name := range releaseScripts {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(repository, "scripts", name)
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o755 {
				t.Fatalf("mode = %o; want 0755", info.Mode().Perm())
			}
			if output, err := exec.Command("sh", "-n", path).CombinedOutput(); err != nil {
				t.Fatalf("sh -n: %v: %s", err, output)
			}
		})
	}
}

func TestPrivilegedHelperScriptsRefuseOrdinaryUser(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("ordinary-user refusal requires a non-root test process")
	}
	repository := repositoryRoot(t)
	for _, name := range []string{"install-tun-helper", "uninstall-tun-helper"} {
		t.Run(name, func(t *testing.T) {
			command := exec.Command(filepath.Join(repository, "scripts", name))
			output, err := command.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("exit error = %v; output=%s", err, output)
			}
			if !strings.Contains(string(output), "through sudo") {
				t.Fatalf("refusal output = %s", output)
			}
		})
	}
}

func TestReleaseScriptsRejectUnexpectedArgumentsBeforeMutation(t *testing.T) {
	repository := repositoryRoot(t)
	for _, name := range releaseScripts {
		t.Run(name, func(t *testing.T) {
			command := exec.Command(filepath.Join(repository, "scripts", name), "--unexpected")
			output, err := command.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
				t.Fatalf("exit error = %v; output=%s", err, output)
			}
		})
	}
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	directory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(directory, "..", ".."))
}
