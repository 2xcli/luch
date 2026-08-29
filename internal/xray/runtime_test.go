package xray

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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

func TestCandidateValidationHonorsOperationContext(t *testing.T) {
	executable := writeFakeXray(t, "#!/bin/sh\nwhile :; do sleep 1; done\n")
	root := t.TempDir()
	configPath := filepath.Join(root, "runtime", "xray.json")
	runtime := NewRuntime(filepath.Dir(configPath), configPath, nil, nil)
	runtime.checkPort = func(int) error { return nil }
	lease, err := runtime.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	err = lease.ValidateCandidateContext(ctx, runtimeEndpoint(), 18080, executable, 0)
	if err == nil || !strings.Contains(err.Error(), "validation canceled") {
		t.Fatalf("context validation error = %v", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("context cancellation took %s", elapsed)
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

func TestLeaseTUNValidatesSchemaPassesDescriptorAndSanitizesEnvironment(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "tun-started")
	executable := writeFakeXray(t, `#!/bin/sh
if [ "$1" = "version" ]; then printf 'Xray 26.6.22 (synthetic)\n'; exit 0; fi
if [ "$1" = "convert" ]; then
  output=""
  previous=""
  for argument in "$@"; do
    if [ "$previous" = "-outpbfile" ]; then output="$argument"; fi
    previous="$argument"
  done
  [ -n "$output" ] || exit 70
  printf 'validated' > "$output"
  exit 0
fi
if [ "$XRAY_TUN_FD" != "3" ] || [ ! -e /proc/self/fd/3 ]; then exit 71; fi
if [ -n "$HTTP_PROXY$ALL_PROXY" ]; then exit 72; fi
printf 'started' > "`+marker+`"
trap 'exit 0' TERM INT
while :; do sleep 1; done
`)
	root := t.TempDir()
	configPath := filepath.Join(root, "runtime", "xray.json")
	runtime := NewRuntime(filepath.Dir(configPath), configPath, nil, nil)
	runtime.checkPort = func(int) error { return nil }
	runtime.environ = func() []string {
		return []string{"PATH=/bin:/usr/bin", "HTTP_PROXY=http://proxy", "XRAY_TUN_FD=99"}
	}
	lease, err := runtime.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	options := TUNRenderOptions{InterfaceName: "luch0", MTU: 1500, PhysicalInterface: "eth0"}
	if err := lease.ValidateTUNCandidate(runtimeEndpoint(), 18080, executable, options, 0); err != nil {
		t.Fatal(err)
	}
	descriptor, peer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	session, err := lease.StartTUN(runtimeEndpoint(), 18080, executable, options, descriptor)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = session.Stop(time.Second)
			t.Fatal("fake TUN Xray did not confirm inherited descriptor")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := descriptor.Close(); err == nil {
		_ = session.Stop(time.Second)
		t.Fatal("manager descriptor copy remained open")
	}
	if err := session.Stop(time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(configPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("TUN runtime config remained after stop: %v", err)
	}
}

func TestTUNModeRejectsElevatedXrayExecutable(t *testing.T) {
	executable := writeFakeXray(t, "#!/bin/sh\nexit 0\n")
	if err := os.Chmod(executable, 0o700|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	if err := verifyUnprivilegedExecutable(executable); err == nil {
		t.Fatal("setuid Xray executable was accepted")
	}
}

func TestValidateTUNRejectsOldXrayBeforeSchemaConversion(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "converted")
	executable := writeFakeXray(t, `#!/bin/sh
if [ "$1" = "version" ]; then printf 'Xray 26.3.27 (synthetic)\n'; exit 0; fi
printf 'converted' > "`+marker+`"
exit 0
`)
	root := t.TempDir()
	runtime := NewRuntime(filepath.Join(root, "runtime"), filepath.Join(root, "runtime", "xray.json"), nil, nil)
	runtime.checkPort = func(int) error { return nil }
	lease, err := runtime.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	err = lease.ValidateTUNCandidate(
		runtimeEndpoint(), 18080, executable,
		TUNRenderOptions{InterfaceName: "luch0", MTU: 1500, PhysicalInterface: "eth0"}, 0,
	)
	if err == nil || !strings.Contains(err.Error(), minimumTUNXrayVersion) {
		t.Fatalf("old Xray compatibility error = %v", err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("schema conversion ran for incompatible Xray: %v", err)
	}
}

func TestParseXrayVersionComparison(t *testing.T) {
	minimum, ok := parseXrayVersion("Xray 26.6.22 (Xray)")
	if !ok {
		t.Fatal("minimum version was not parsed")
	}
	older, ok := parseXrayVersion("banner\nXray 26.6.1 (Xray)\n")
	if !ok || compareVersion(older, minimum) >= 0 {
		t.Fatalf("older version=%v parsed=%v", older, ok)
	}
	newer, ok := parseXrayVersion("Xray 26.7.28 (Xray)")
	if !ok || compareVersion(newer, minimum) <= 0 {
		t.Fatalf("newer version=%v parsed=%v", newer, ok)
	}
}

func TestPdeathsigKillsTUNChildWhenManagerProcessExits(t *testing.T) {
	if os.Getenv("LUCH_PDEATH_CHILD") == "1" {
		for {
			time.Sleep(time.Hour)
		}
	}
	if os.Getenv("LUCH_PDEATH_MANAGER") == "1" {
		runPdeathManagerHelper(t)
		return
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	wrapper := filepath.Join(root, "xray")
	contents := fmt.Sprintf(
		"#!/bin/sh\nLUCH_PDEATH_CHILD=1 exec %q -test.run=TestPdeathsigKillsTUNChildWhenManagerProcessExits -- \"$@\"\n",
		executable,
	)
	if err := os.WriteFile(wrapper, []byte(contents), 0o700); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, "-test.run=TestPdeathsigKillsTUNChildWhenManagerProcessExits")
	command.Env = append(os.Environ(),
		"LUCH_PDEATH_MANAGER=1",
		"LUCH_PDEATH_ROOT="+root,
		"LUCH_PDEATH_XRAY="+wrapper,
	)
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		_ = command.Process.Kill()
		t.Fatalf("read synthetic Xray PID: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || pid < 1 {
		_ = command.Process.Kill()
		t.Fatalf("synthetic Xray PID = %q: %v", line, err)
	}
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	if err := command.Wait(); err != nil {
		t.Fatalf("synthetic manager exit: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Xray process %d survived manager process exit", pid)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTUNSessionStopEscalatesToSIGKILL(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ignoring-term")
	executable := writeFakeXray(t, `#!/bin/sh
trap '' TERM
printf 'ready' > "`+marker+`"
while :; do sleep 1; done
`)
	root := t.TempDir()
	runtime := NewRuntime(filepath.Join(root, "runtime"), filepath.Join(root, "runtime", "xray.json"), nil, nil)
	runtime.checkPort = func(int) error { return nil }
	lease, err := runtime.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	descriptor, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	session, err := lease.StartTUN(
		runtimeEndpoint(), 18080, executable,
		TUNRenderOptions{InterfaceName: "luch0", MTU: 1500, PhysicalInterface: "eth0"}, descriptor,
	)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = session.Stop(time.Second)
			t.Fatal("synthetic Xray did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	started := time.Now()
	if err := session.Stop(20 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("SIGKILL escalation exceeded the bounded stop interval")
	}
	var processError *ProcessError
	if err := session.Wait(); !errors.As(err, &processError) || processError.ExitCode() != 137 {
		t.Fatalf("escalated process result = %v", err)
	}
}

func runPdeathManagerHelper(t *testing.T) {
	root := os.Getenv("LUCH_PDEATH_ROOT")
	executable := os.Getenv("LUCH_PDEATH_XRAY")
	configPath := filepath.Join(root, "runtime", "xray.json")
	runtime := NewRuntime(filepath.Dir(configPath), configPath, nil, nil)
	runtime.checkPort = func(int) error { return nil }
	lease, err := runtime.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	session, err := lease.StartTUN(
		runtimeEndpoint(), 18080, executable,
		TUNRenderOptions{InterfaceName: "luch0", MTU: 1500, PhysicalInterface: "eth0"},
		descriptor,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(os.Stdout, session.command.Process.Pid); err != nil {
		t.Fatal(err)
	}
	_ = os.Stdout.Sync()
	os.Exit(0)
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

func TestTUNDescriptorEnvironmentReplacesBothXrayKeys(t *testing.T) {
	result := withTUNDescriptorEnvironment([]string{
		"PATH=/bin", "XRAY_TUN_FD=9", "xray.tun.fd=8",
	})
	if strings.Join(result, "\n") != "PATH=/bin\nXRAY_TUN_FD=3" {
		t.Fatalf("TUN descriptor environment = %q", result)
	}
}
