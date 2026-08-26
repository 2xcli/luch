package xray

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"luch/internal/domain"
)

func writeFakeXray(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "xray")
	if err := os.WriteFile(path, []byte(contents), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func runtimeEndpoint() domain.Endpoint {
	return endpoint("vless://" + testUUID + "@example.test:443?security=none&type=tcp")
}

func TestRuntimeValidatesRunsSanitizesEnvironmentAndCleansUp(t *testing.T) {
	executable := writeFakeXray(t, `#!/bin/sh
case "$*" in
  "run -test -c "*)
    printf 'validated\n'
    exit 0
    ;;
  "run -c "*)
    if [ -n "$HTTP_PROXY$HTTPS_PROXY$ALL_PROXY$http_proxy$https_proxy$all_proxy" ]; then
      exit 42
    fi
    printf 'ran\n'
    exit 7
    ;;
esac
exit 64
`)
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:10808")
	t.Setenv("all_proxy", "socks5h://127.0.0.1:10808")
	root := t.TempDir()
	configPath := filepath.Join(root, "runtime", "xray.json")
	output := &bytes.Buffer{}
	runtime := NewRuntime(filepath.Dir(configPath), configPath, output, output)
	runtime.checkPort = func(int) error { return nil }
	err := runtime.Run(runtimeEndpoint(), 18080, executable)
	var processError *ProcessError
	if !errors.As(err, &processError) || processError.ExitCode() != 7 {
		t.Fatalf("runtime error = %v", err)
	}
	for _, want := range []string{"validated", "Starting Xray on 127.0.0.1:", "ran"} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("runtime output does not contain %q: %q", want, output.String())
		}
	}
	if _, err := os.Stat(configPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("runtime config remained after exit: %v", err)
	}
	info, err := os.Stat(filepath.Dir(configPath))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("runtime directory mode = %o", info.Mode().Perm())
	}
}

func TestRuntimeCheckValidatesQuietlyWithoutStartingAndCleansUp(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "started")
	executable := writeFakeXray(t, `#!/bin/sh
case "$*" in
  "run -test -c "*)
    printf 'validated\n'
    exit 0
    ;;
  "run -c "*)
    touch "`+marker+`"
    exit 0
    ;;
esac
exit 64
`)
	root := t.TempDir()
	configPath := filepath.Join(root, "runtime", "xray.json")
	output := &bytes.Buffer{}
	runtime := NewRuntime(filepath.Dir(configPath), configPath, output, output)
	runtime.checkPort = func(int) error { return nil }
	if err := runtime.Check(runtimeEndpoint(), 18080, executable); err != nil {
		t.Fatal(err)
	}
	if output.Len() != 0 {
		t.Fatalf("quiet check output = %q", output.String())
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("check started Xray: %v", err)
	}
	if _, err := os.Stat(configPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("check config remained: %v", err)
	}
}

func TestRuntimeCheckReturnsBoundedRedactedXrayDiagnostic(t *testing.T) {
	executable := writeFakeXray(t, `#!/bin/sh
printf 'synthetic parse failure in %s\n' "$4" >&2
printf 'uuid 123e4567-e89b-42d3-a456-426614174000\n' >&2
printf 'key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n' >&2
printf 'link vless://123e4567-e89b-42d3-a456-426614174000@example.test:443?pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n' >&2
exit 1
`)
	root := t.TempDir()
	configPath := filepath.Join(root, "runtime", "xray.json")
	output := &bytes.Buffer{}
	runtime := NewRuntime(filepath.Dir(configPath), configPath, output, output)
	runtime.checkPort = func(int) error { return nil }
	err := runtime.Check(runtimeEndpoint(), 18080, executable)
	if err == nil || !strings.Contains(err.Error(), "synthetic parse failure") {
		t.Fatalf("check error = %v", err)
	}
	for _, secret := range []string{configPath, testUUID, testPBK, "vless://"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("check error contains %q: %v", secret, err)
		}
	}
	if output.Len() != 0 {
		t.Fatalf("failed check wrote directly to output: %q", output.String())
	}
	if _, statErr := os.Stat(configPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("check config remained after diagnostic failure: %v", statErr)
	}
}

func TestRuntimeCheckBoundsXrayValidationTime(t *testing.T) {
	executable := writeFakeXray(t, "#!/bin/sh\nwhile :; do sleep 1; done\n")
	root := t.TempDir()
	configPath := filepath.Join(root, "runtime", "xray.json")
	runtime := NewRuntime(filepath.Dir(configPath), configPath, nil, nil)
	runtime.checkPort = func(int) error { return nil }
	runtime.validationTimeout = 50 * time.Millisecond
	started := time.Now()
	err := runtime.Check(runtimeEndpoint(), 18080, executable)
	if err == nil || !strings.Contains(err.Error(), "validation timed out") {
		t.Fatalf("check error = %v", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("validation timeout took %s", elapsed)
	}
	if _, statErr := os.Stat(configPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("check config remained after timeout: %v", statErr)
	}
}

func TestXrayDiagnosticIsTerminalSafeAndLimited(t *testing.T) {
	config := []byte(`{"id":"123e4567-e89b-42d3-a456-426614174000","password":"private-value"}`)
	raw := "\x1b[31m" + strings.Repeat("failure ", 900) + "private-value\n"
	diagnostic := sanitizeXrayDiagnostic(raw, "/runtime/xray.json", config)
	if strings.Contains(diagnostic, "\x1b") || strings.Contains(diagnostic, "private-value") {
		t.Fatalf("unsafe diagnostic = %q", diagnostic)
	}
	if len(diagnostic) > diagnosticOutputLimit+3 {
		t.Fatalf("diagnostic length = %d", len(diagnostic))
	}
}

func TestTailBufferKeepsOnlyConfiguredTail(t *testing.T) {
	buffer := &tailBuffer{limit: 5}
	if _, err := buffer.Write([]byte("1234")); err != nil {
		t.Fatal(err)
	}
	if _, err := buffer.Write([]byte("5678")); err != nil {
		t.Fatal(err)
	}
	if got := buffer.String(); got != "45678" {
		t.Fatalf("tail = %q", got)
	}
}

func TestPrivateConfigPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime", "xray.json")
	if err := writePrivateConfig(path, []byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("runtime config mode = %o", info.Mode().Perm())
	}
}

func TestRuntimeLockRejectsSecondOwner(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "runtime")
	unlock, err := acquireRuntimeLock(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err := acquireRuntimeLock(directory); err == nil || !strings.Contains(err.Error(), "already active") {
		t.Fatalf("second lock error = %v", err)
	}
}

func TestRuntimeCheckDoesNotTouchActiveRuntimeConfig(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "runtime")
	configPath := filepath.Join(directory, "xray.json")
	if err := writePrivateConfig(configPath, []byte("active\n")); err != nil {
		t.Fatal(err)
	}
	unlock, err := acquireRuntimeLock(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()

	executable := writeFakeXray(t, "#!/bin/sh\nexit 0\n")
	runtime := NewRuntime(directory, configPath, nil, nil)
	runtime.checkPort = func(int) error {
		t.Fatal("port check ran while runtime lock was held")
		return nil
	}
	if err := runtime.Check(runtimeEndpoint(), 18080, executable); err == nil || !strings.Contains(err.Error(), "already active") {
		t.Fatalf("check error = %v", err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "active\n" {
		t.Fatalf("active runtime config changed: %q", data)
	}
}

func TestRuntimeRejectsOccupiedTCPPortBeforeStartingXray(t *testing.T) {
	executable := writeFakeXray(t, "#!/bin/sh\nexit 99\n")
	root := t.TempDir()
	runtime := NewRuntime(filepath.Join(root, "runtime"), filepath.Join(root, "runtime", "xray.json"), nil, nil)
	runtime.checkPort = func(int) error {
		return errors.New("local proxy TCP port 127.0.0.1:18080 is unavailable")
	}
	err := runtime.Run(runtimeEndpoint(), 18080, executable)
	if err == nil || !strings.Contains(err.Error(), "TCP port") {
		t.Fatalf("occupied port error = %v", err)
	}
}

func TestProcessResultPreservesExitCode(t *testing.T) {
	command := exec.Command("sh", "-c", "exit 23")
	err := command.Run()
	result := processResult(err)
	var processError *ProcessError
	if !errors.As(result, &processError) || processError.ExitCode() != 23 {
		t.Fatalf("process result = %v", result)
	}
}

func TestWaitForwardsTerminationSignalToProcessGroup(t *testing.T) {
	command := exec.Command("sh", "-c", "trap 'exit 0' TERM; printf 'ready\\n'; while :; do sleep 1; done")
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "ready\n" {
		_ = command.Process.Kill()
		t.Fatalf("fake process readiness: line=%q err=%v", line, err)
	}
	signals := make(chan os.Signal, 1)
	signals <- syscall.SIGTERM
	if err := waitWithSignalChannel(command, signals); err != nil {
		t.Fatalf("forwarded termination returned %v", err)
	}
}

func TestWithoutProxyVariablesPreservesOtherEnvironment(t *testing.T) {
	result := withoutProxyVariables([]string{
		"HTTP_PROXY=http://proxy", "https_proxy=http://proxy", "PATH=/bin", "NO_PROXY=localhost",
	})
	joined := strings.Join(result, "\n")
	if strings.Contains(joined, "HTTP_PROXY") || strings.Contains(joined, "https_proxy") {
		t.Fatalf("proxy environment remained: %q", joined)
	}
	if !strings.Contains(joined, "PATH=/bin") || !strings.Contains(joined, "NO_PROXY=localhost") {
		t.Fatalf("unrelated environment was removed: %q", joined)
	}
}
