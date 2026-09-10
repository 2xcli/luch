package background

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/storage"
	"luch/internal/testutil/sshserver"
)

func TestManagerSSHPrivateCredentialHandoffProfilesAndStop(t *testing.T) {
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray is not installed")
	}
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "SSH manager proof") }))
	defer receiver.Close()
	server := sshserver.Start(t, nil)
	f := newBackgroundFixture(t, "one.example", freePort(t))
	config, err := f.settings.Read()
	if err != nil {
		t.Fatal(err)
	}
	config.XrayPath = executable
	write := func() {
		t.Helper()
		data, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.paths.ConfigFile, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	sshConfig := server.Config
	sshConfig.Password = ""
	endpoint, err := f.service.AddSSH("ssh-fixture", sshConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Use("manual", 2); err != nil {
		t.Fatal(err)
	}
	parent := f.service
	control := NewController(f.paths, parent, nil, nil)
	if err := parent.SetSSHSecret(endpoint.ID, domain.SSHSecret{Password: server.Config.Password}); err != nil {
		t.Fatal(err)
	}
	// Simulate a fresh detached process, with no shared application memory.
	f.service = application.NewService(storage.NewStore(f.paths), nil, nil, nil, nil, f.settings)
	managerControl := NewController(f.paths, f.service, nil, nil)
	frame, err := control.credentialBytes()
	if err != nil {
		t.Fatal(err)
	}
	if err := managerControl.ImportCredentials(bytes.NewReader(frame)); err != nil {
		t.Fatal(err)
	}
	ready, done := f.startManager(t)
	stopped := false
	defer func() {
		if !stopped {
			stopRouteFixture(t, f, done)
		}
	}()
	proxy, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(ready.Active.Port))
	transport := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	request := func() {
		t.Helper()
		response, err := (&http.Client{Transport: transport, Timeout: 2 * time.Second}).Get(receiver.URL)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if string(data) != "SSH manager proof" {
			t.Fatal("incorrect proxied response")
		}
	}
	request()
	if server.Authenticated.Load() != 1 {
		t.Fatal("startup credentials did not reach manager")
	}
	// The next CLI invocation has no password in memory. The manager retains it.
	parent.RetainSSHSecret("")
	for _, mode := range []domain.RouteMode{domain.RouteDirect, domain.RouteProxy} {
		if _, err := parent.SetRoute(mode, control); err != nil {
			t.Fatal(err)
		}
		request()
	}
	if server.Authenticated.Load() != 1 {
		t.Fatal("route changes reconnected SSH")
	}
	active, err := control.Active()
	if err != nil || active.SSHState != "connected" || active.CredentialEndpointID != endpoint.ID {
		t.Fatal("incorrect safe SSH status", err)
	}
	if err := f.settings.MigrateRouting(); err != nil {
		t.Fatal(err)
	}
	config, err = f.settings.Read()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.settings.CreateRoutingProfile("renamed"); err != nil {
		t.Fatal(err)
	}
	before := active.StartedAt
	result, err := parent.SelectRoutingProfile("renamed", control)
	if err != nil || !result.Active.StartedAt.Equal(before) || result.Active.Profile != "renamed" {
		t.Fatal("profile rename restarted Xray or failed to update status", err)
	}
	profilePath, err := f.settings.RoutingProfilePath("renamed")
	if err != nil {
		t.Fatal(err)
	}
	profileBytes, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profilePath, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := control.Reload(); err == nil {
		t.Fatal("corrupted active profile applied")
	}
	afterInvalid, err := control.Active()
	if err != nil || !afterInvalid.StartedAt.Equal(result.Active.StartedAt) {
		t.Fatal("invalid profile interrupted runtime", err)
	}
	request()
	if err := os.WriteFile(profilePath, profileBytes, 0600); err != nil {
		t.Fatal(err)
	}
	invalidPath, err := f.settings.CreateRoutingProfile("unfinished")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(invalidPath, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := control.Reload(); err != nil {
		t.Fatal("invalid inactive profile blocked runtime", err)
	}
	request()
	// Validate a bad candidate before stopping the current Xray/SSH transaction.
	originalPath := config.XrayPath
	config.XrayPath = "/missing-test-xray"
	write()
	if _, err := control.Reload(); err == nil {
		t.Fatal("invalid candidate succeeded")
	}
	request()
	config.XrayPath = originalPath
	write()
	for _, path := range []string{f.paths.StateFile, f.paths.XrayConfig, f.paths.LogFile} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), server.Config.Password) {
			t.Fatal("transient password leaked to file", path)
		}
	}
	snapshot, err := json.Marshal(active)
	if err != nil || bytes.Contains(snapshot, []byte(server.Config.Password)) {
		t.Fatal("secret leaked to status")
	}
	if err := control.Stop(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("stop did not release manager")
	}
	stopped = true
	_, secret := f.service.SelectedSSHSecret()
	if secret.Password != "" {
		t.Fatal("manager retained secret after stop")
	}
}

func TestSSHCredentialFramesAreBoundedAndCommandScoped(t *testing.T) {
	for _, command := range []string{"status", "stop"} {
		request := controlRequest{Version: controlProtocolVersion, Command: command, Credential: &sshCredential{EndpointID: strings.Repeat("a", 32), Secret: domain.SSHSecret{Password: "private"}}}
		if err := validateControlRequest(request); err == nil {
			t.Fatal("accepted unsolicited credential frame")
		}
	}
	if err := validateCredential(&sshCredential{EndpointID: strings.Repeat("a", 32), Secret: domain.SSHSecret{Password: strings.Repeat("x", 1025)}}); err == nil {
		t.Fatal("accepted oversized secret")
	}
}
