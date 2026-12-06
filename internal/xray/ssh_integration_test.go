package xray

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"luch/internal/application"
	"luch/internal/cli"
	"luch/internal/domain"
	"luch/internal/storage"
	"luch/internal/testutil/sshserver"
)

func TestRealXraySSHHTTPAndSOCKSWithIndependentRouting(t *testing.T) {
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray is not installed")
	}
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "direct") }))
	defer direct.Close()
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ssh") }))
	defer remote.Close()
	server := sshserver.Start(t, func(string) (string, error) { return remote.Listener.Addr().String(), nil })
	endpoint, err := domain.NewSSHEndpoint("ssh-fixture", server.Config)
	if err != nil {
		t.Fatal(err)
	}
	port, err := availableProbePort()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	runtime := NewRuntime(root, filepath.Join(root, "xray.json"), nil, nil)
	lease, err := runtime.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	defer lease.CloseTransports()
	target := application.RuntimeTarget{Endpoint: endpoint, Settings: application.Settings{Port: port, XrayPath: executable, Route: domain.RouteProxy, Profile: "default", Policy: &domain.RoutingPolicy{Default: domain.RouteProxy, Rules: []domain.RoutingRule{}}}}
	session, err := lease.StartTargetContext(context.Background(), target, true, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { session.Stop(time.Second) }()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	ready := func() {
		t.Helper()
		if err := waitForSOCKS(context.Background(), address, session, time.Second); err != nil {
			t.Fatal(err)
		}
	}
	ready()
	if server.Accepted.Load() != 0 {
		t.Fatal("start connected eagerly")
	}
	data, err := os.ReadFile(runtime.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), server.Config.Password) || strings.Contains(string(data), server.Config.HostKey) {
		t.Fatal("SSH credentials reached Xray config")
	}
	policyHTTP(t, address, direct.Listener.Addr().String(), true, "ssh")
	policyHTTP(t, address, direct.Listener.Addr().String(), false, "ssh")
	if server.Authenticated.Load() != 1 {
		t.Fatal("HTTP and SOCKS did not share SSH transport")
	}
	bridgeAddress := lease.ssh[0].bridge.Address()
	for _, mode := range []domain.RouteMode{domain.RouteDirect, domain.RouteProxy} {
		target.Settings.Route = mode
		if err := lease.ValidateTargetContext(context.Background(), target, port); err != nil {
			t.Fatal(err)
		}
		if err := session.Stop(time.Second); err != nil {
			t.Fatal(err)
		}
		session, err = lease.StartTargetContext(context.Background(), target, true, false)
		if err != nil {
			t.Fatal(err)
		}
		lease.KeepEndpoint(target.Endpoint)
		ready()
		want := "ssh"
		if mode == domain.RouteDirect {
			want = "direct"
		}
		policyHTTP(t, address, direct.Listener.Addr().String(), true, want)
		if len(lease.ssh) != 1 || lease.ssh[0].bridge.Address() != bridgeAddress || server.Authenticated.Load() != 1 {
			t.Fatal("route change replaced SSH transport")
		}
	}
	// A named all-direct policy gets identical transport lifetime behavior.
	target.Settings.Profile = "arbitrary-name"
	target.Settings.Policy = &domain.RoutingPolicy{Default: domain.RouteDirect, Rules: []domain.RoutingRule{}}
	if err := session.Stop(time.Second); err != nil {
		t.Fatal(err)
	}
	session, err = lease.StartTargetContext(context.Background(), target, true, true)
	if err != nil {
		t.Fatal(err)
	}
	lease.KeepEndpoint(target.Endpoint)
	ready()
	policyHTTP(t, address, direct.Listener.Addr().String(), false, "direct")
	if len(lease.ssh) != 1 || server.Authenticated.Load() != 1 {
		t.Fatal("all-direct profile closed SSH")
	}
	lease.KeepEndpoint(domain.Endpoint{})
	if connection, err := net.DialTimeout("tcp", bridgeAddress, 100*time.Millisecond); err == nil {
		connection.Close()
		t.Fatal("replaced endpoint left bridge alive")
	}
}

func TestRealXraySSHCheckBatchIsolationAndMixedResults(t *testing.T) {
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray is not installed")
	}
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer receiver.Close()
	server := sshserver.Start(t, nil)
	good, err := domain.NewSSHEndpoint("good", server.Config)
	if err != nil {
		t.Fatal(err)
	}
	config := server.Config
	config.Password = "wrong-secret"
	bad, err := domain.NewSSHEndpoint("bad", config)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	runtime := NewRuntime(root, filepath.Join(root, "main.json"), nil, nil)
	runtime.probeTLSConfig = receiver.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	requests := []application.ProbeRequest{{Endpoint: good, XrayPath: executable, TargetURL: receiver.URL}, {Endpoint: bad, XrayPath: executable, TargetURL: receiver.URL}}
	batch, err := runtime.PrepareCheck(context.Background(), requests)
	if err != nil {
		t.Fatal(err)
	}
	defer batch.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := batch.Probe(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := batch.Probe(ctx, 1); err == nil {
		t.Fatal("wrong SSH password passed HTTPS check")
	}
	owned := batch.(*preparedCheck)
	addresses := []string{owned.ssh[0].Address(), owned.ssh[1].Address()}
	if _, err := os.Stat(runtime.configPath); !os.IsNotExist(err) {
		t.Fatal("check wrote main runtime config")
	}
	if err := batch.Close(); err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		if c, err := net.DialTimeout("tcp", address, 100*time.Millisecond); err == nil {
			c.Close()
			t.Fatal("check left SSH listener alive")
		}
	}
	if _, err := os.Stat(owned.directory); !os.IsNotExist(err) {
		t.Fatal("check left temporary configuration")
	}
}

type observedCLIProber struct {
	*Runtime
	batch   *preparedCheck
	cleaned chan struct{}
}

func (p *observedCLIProber) PrepareCheck(ctx context.Context, requests []application.ProbeRequest) (application.CheckBatch, error) {
	batch, err := p.Runtime.PrepareCheck(ctx, requests)
	if err != nil {
		return nil, err
	}
	p.batch = batch.(*preparedCheck)
	return &observedCLIBatch{CheckBatch: batch, cleaned: p.cleaned}, nil
}

type observedCLIBatch struct {
	application.CheckBatch
	cleaned chan struct{}
}

func (b *observedCLIBatch) Close() error {
	err := b.CheckBatch.Close()
	close(b.cleaned)
	return err
}

type checkCLIWriter func([]byte) (int, error)

func (write checkCLIWriter) Write(data []byte) (int, error) { return write(data) }

func TestRealXrayCLICheckStreamsMixedSSHAndVLESSRows(t *testing.T) {
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray is not installed")
	}
	for _, mode := range []string{"human", "json", "output-failure"} {
		t.Run(mode, func(t *testing.T) {
			release, reached := make(chan struct{}), make(chan struct{})
			receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				select {
				case <-reached:
					w.WriteHeader(204)
				case <-request.Context().Done():
				}
			}))
			defer receiver.Close()
			blocked := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				close(reached)
				select {
				case <-release:
					w.WriteHeader(204)
				case <-request.Context().Done():
				}
			}))
			defer blocked.Close()
			defer func() {
				select {
				case <-release:
				default:
					close(release)
				}
			}()
			goodSSH := sshserver.Start(t, nil)
			slowSSH := sshserver.Start(t, func(string) (string, error) { return blocked.Listener.Addr().String(), nil })
			badSSH := sshserver.Start(t, nil)
			root := t.TempDir()
			runtime := NewRuntime(filepath.Join(root, "runtime"), filepath.Join(root, "main.json"), nil, nil)
			runtime.probeTLSConfig = receiver.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			prober := &observedCLIProber{Runtime: runtime, cleaned: make(chan struct{})}
			settingsPath := filepath.Join(root, "config.json")
			config, _ := json.Marshal(storage.Config{Port: 10808, XrayPath: executable, CheckURL: receiver.URL})
			if err := os.WriteFile(settingsPath, config, 0o600); err != nil {
				t.Fatal(err)
			}
			store := storage.NewStore(storage.Paths{DataDir: root, StateFile: filepath.Join(root, "state.json")})
			service := application.NewService(store, nil, nil, nil, prober, storage.NewConfigStore(settingsPath))
			for _, row := range []struct {
				name   string
				config domain.SSHConfig
			}{{"slow", slowSSH.Config}, {"good", goodSSH.Config}, {"bad", badSSH.Config}} {
				if row.name == "bad" {
					row.config.Password = "wrong-secret"
				} else {
					row.config.Password = "" // Both real successes require CLI secret input.
				}
				if _, err := service.AddSSH(row.name, row.config); err != nil {
					t.Fatal(err)
				}
			}
			invalid := domain.Endpoint{ID: "invalid-vless", Name: "invalid-vless", Protocol: domain.ProtocolVLESS, Address: "synthetic.invalid:443", Link: "vless://invalid"}
			if err := store.Update(func(c *domain.Catalog) error { return c.AddManual(invalid) }); err != nil {
				t.Fatal(err)
			}
			if _, err := service.Use("manual", 2); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(filepath.Join(root, "state.json"))
			reader, writer := io.Pipe()
			defer reader.Close()
			defer writer.Close()
			outputErr := errors.New("synthetic stdout failure")
			out := checkCLIWriter(func(data []byte) (int, error) {
				if mode == "output-failure" && bytes.Contains(data, []byte("[manual] good")) {
					return 0, outputErr
				}
				if mode == "json" || bytes.HasPrefix(data, []byte("Ready:")) {
					select {
					case <-prober.cleaned:
					default:
						t.Error("final output preceded real runtime cleanup")
					}
				}
				return writer.Write(data)
			})
			var stderr bytes.Buffer
			app := cli.New(service, strings.NewReader("fixture-password\nfixture-password\n"), out, &stderr, "test", nil)
			lines := make(chan string, 16)
			go func() {
				defer close(lines)
				input := bufio.NewReader(reader)
				for {
					line, err := input.ReadString('\n')
					if line != "" {
						lines <- line
					}
					if err != nil {
						return
					}
				}
			}()
			done := make(chan error, 1)
			go func() {
				args := []string{"check", "manual"}
				if mode == "json" {
					args = append(args, "--json")
				}
				err := app.Run(args)
				writer.Close()
				done <- err
			}()
			select {
			case <-reached:
			case <-time.After(5 * time.Second):
				t.Fatal("gated real SSH HTTPS request never arrived")
			}
			var transcript strings.Builder
			if mode == "human" {
				for {
					select {
					case line, ok := <-lines:
						if !ok {
							t.Fatal("stdout ended before the good SSH row")
						}
						transcript.WriteString(line)
						if strings.Contains(line, "[manual] good") {
							if strings.Fields(line)[0] != "2" || !strings.Contains(line, "ready") {
								t.Fatalf("wrong early row: %s", line)
							}
							goto earlyReady
						}
					case <-time.After(5 * time.Second):
						t.Fatal("real good SSH row was withheld")
					}
				}
			earlyReady:
				select {
				case err := <-done:
					t.Fatalf("returned while real slow SSH was gated: %v", err)
				default:
				}
			}
			if mode != "output-failure" {
				close(release)
			}
			select {
			case err = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("real mixed check did not join/cleanup")
			}
			for line := range lines {
				transcript.WriteString(line)
			}
			if err == nil || cli.ExitCode(err) != 1 || (mode == "output-failure" && !errors.Is(err, outputErr)) {
				t.Fatalf("error=%v", err)
			}
			if strings.Contains(transcript.String(), "fixture-password") || strings.Contains(transcript.String(), "wrong-secret") || stderr.Len() != 0 {
				t.Fatalf("unsafe streams: stdout=%s stderr=%s", &transcript, &stderr)
			}
			if mode == "json" {
				var summary struct {
					SchemaVersion int `json:"schema_version"`
					Succeeded     int `json:"succeeded"`
					Failed        int `json:"failed"`
					Results       []struct {
						Number int    `json:"number"`
						Status string `json:"status"`
					} `json:"results"`
				}
				if err := json.Unmarshal([]byte(transcript.String()), &summary); err != nil ||
					summary.SchemaVersion != 1 || summary.Succeeded != 2 || summary.Failed != 2 || len(summary.Results) != 4 {
					t.Fatalf("mixed JSON=%s error=%v", &transcript, err)
				}
				statuses := map[int]string{}
				for _, row := range summary.Results {
					statuses[row.Number] = row.Status
				}
				if statuses[1] != "ready" || statuses[2] != "ready" || statuses[3] != "failed" || statuses[4] != "failed" {
					t.Fatal("mixed JSON changed original numbers", statuses)
				}
			} else if mode == "human" {
				for _, name := range []string{"slow", "good", "bad", "invalid-vless"} {
					if strings.Count(transcript.String(), "[manual] "+name+" ") != 1 {
						t.Fatalf("missing/duplicate real row %s:\n%s", name, &transcript)
					}
				}
				if !strings.HasSuffix(transcript.String(), "Ready: 2; failed: 2.\n") {
					t.Fatal("wrong mixed footer", transcript.String())
				}
			} else if strings.Contains(transcript.String(), "Ready:") {
				t.Fatal("footer retried after failed output")
			}
			after, _ := os.ReadFile(filepath.Join(root, "state.json"))
			if !bytes.Equal(before, after) {
				t.Fatal("mixed check changed saved catalog/selection/secrets")
			}
			batch := prober.batch
			for _, bridge := range batch.ssh {
				if connection, err := net.DialTimeout("tcp", bridge.Address(), 100*time.Millisecond); err == nil {
					connection.Close()
					t.Fatal("real check left an SSH bridge listener alive")
				}
			}
			pidPath := filepath.Join(root, "batch.pid")
			if err := os.WriteFile(pidPath, []byte(fmt.Sprint(batch.session.PID())), 0o600); err != nil {
				t.Fatal(err)
			}
			assertProbeCleanup(t, runtime.runtimeDir, pidPath)
			if _, err := os.Stat(runtime.configPath); !os.IsNotExist(err) {
				t.Fatal("mixed check wrote main runtime config")
			}
			t.Logf("actual real-Xray %s output:\n%s", mode, &transcript)
		})
	}
}
