package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"luch/internal/testutil/sshserver"
)

func TestSSHDetachedCLISmoke(t *testing.T) {
	if testing.Short() {
		t.Skip("CLI binary integration")
	}
	xray, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray is not installed")
	}
	root := t.TempDir()
	binary := filepath.Join(root, "luch")
	if output, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %s %v", output, err)
	}
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer receiver.Close()
	server := sshserver.Start(t, nil)
	certPath := filepath.Join(root, "test-ca.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: receiver.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	listen, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listen.Addr().(*net.TCPAddr).Port
	listen.Close()
	configRoot := filepath.Join(root, "config")
	configDir := filepath.Join(configRoot, "luch")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{"port": port, "xray_path": xray, "check_url": receiver.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "config.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	environment := append(os.Environ(), "XDG_CONFIG_HOME="+configRoot, "XDG_DATA_HOME="+filepath.Join(root, "data"), "XDG_STATE_HOME="+filepath.Join(root, "state"), "XDG_RUNTIME_DIR="+filepath.Join(root, "run"), "SSL_CERT_FILE="+certPath)
	managerPID := 0
	waitManagerExit := func() {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for managerPID != 0 {
			stat, err := os.ReadFile("/proc/" + strconv.Itoa(managerPID) + "/stat")
			// A reaped process or zombie can no longer write fixture files.
			stateAt := bytes.LastIndexByte(stat, ')') + 2
			if os.IsNotExist(err) || err == nil && stateAt < len(stat) && (stat[stateAt] == 'Z' || stat[stateAt] == 'X') {
				managerPID = 0
				return
			}
			if time.Now().After(deadline) {
				t.Errorf("detached fixture manager %d did not exit after stop", managerPID)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	run := func(input string, args ...string) string {
		t.Helper()
		command := exec.Command(binary, args...)
		command.Env = environment
		command.Stdin = strings.NewReader(input)
		command.WaitDelay = 5 * time.Second
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("CLI %v: %s %v", args, output, err)
		}
		if bytes.Contains(output, []byte(server.Config.Password)) {
			t.Fatal("CLI disclosed secret")
		}
		if args[0] == "start" {
			// Stop acknowledges core shutdown before the detached manager finishes
			// draining diagnostics. Own its lifetime before TempDir cleanup.
			connection, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(root, "run", "luch", "control.sock"), Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := connection.SyscallConn()
			if err != nil {
				connection.Close()
				t.Fatal(err)
			}
			var peer *unix.Ucred
			var peerErr error
			err = raw.Control(func(fd uintptr) { peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
			connection.Close()
			if err != nil || peerErr != nil {
				t.Fatal(err, peerErr)
			}
			managerPID = int(peer.Pid)
		}
		if args[0] == "stop" {
			waitManagerExit()
		}
		return string(output)
	}
	input, err := json.Marshal(server.Config)
	if err != nil {
		t.Fatal(err)
	}
	run(string(input), "add", "--type", "ssh", "local-ssh")
	run("", "use", "manual", "1")
	stopped := false
	defer func() {
		if !stopped {
			command := exec.Command(binary, "stop")
			command.Env = environment
			command.Run()
			waitManagerExit()
		}
	}()
	run(server.Config.Password+"\n", "start")
	proxyURL, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(port))
	transport := receiver.Client().Transport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(proxyURL)
	transport.DisableKeepAlives = true
	defer transport.CloseIdleConnections()
	request := func() {
		t.Helper()
		response, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Get(receiver.URL)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != 204 {
			t.Fatal("incorrect HTTP status")
		}
	}
	request()
	if output := run("", "status"); !strings.Contains(output, "SSH: connected") {
		t.Fatal("SSH connection state missing", output)
	}
	run("", "route", "direct")
	request()
	run("", "route", "proxy")
	request()
	if server.Authenticated.Load() != 1 {
		t.Fatal("mode switch did not retain SSH")
	}
	if output := run(server.Config.Password+"\n", "check"); !strings.Contains(output, "Ready: 1; failed: 0") {
		t.Fatal("SSH check failed", output)
	}
	request()
	if server.Authenticated.Load() != 2 {
		t.Fatal("check did not use one independent SSH session")
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(root, "moved-key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	keyConfig := server.Config
	keyConfig.Password = ""
	keyConfig.User = "key-moved"
	keyConfig.KeyPath = keyPath
	keyInput, err := json.Marshal(keyConfig)
	if err != nil {
		t.Fatal(err)
	}
	run(string(keyInput), "add", "--type", "ssh", "missing-key")
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	check := exec.Command(binary, "check", "manual")
	check.Env = environment
	check.Stdin = strings.NewReader(server.Config.Password + "\n")
	output, checkErr := check.CombinedOutput()
	if checkErr == nil || !strings.Contains(string(output), "Ready: 1; failed: 1") {
		t.Fatalf("one bad key prevented source check: %s %v", output, checkErr)
	}
	request()
	run("", "stop")
	stopped = true
	if output := run("", "status"); !strings.Contains(output, "Luch: stopped") {
		t.Fatal("manager still active", output)
	}
	stopped = false
	run("wrong-unsaved-password\n", "start")
	response, requestErr := (&http.Client{Transport: transport, Timeout: time.Second}).Get(receiver.URL)
	if response != nil {
		response.Body.Close()
	}
	if requestErr == nil && response.StatusCode == 204 {
		t.Fatal("wrong SSH password reached target")
	}
	if output := run("", "status"); !strings.Contains(output, "SSH: blocked") {
		t.Fatal("failed authentication not reported", output)
	}
	run(server.Config.Password+"\n", "reload")
	request()
	run("", "stop")
	stopped = true
}
