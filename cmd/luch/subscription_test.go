package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"luch/internal/domain"
	"luch/internal/storage"
)

const mainSubscriptionLink = "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?encryption=none&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&fp=chrome&type=grpc#Before"

func TestSubscriptionHWIDCLIIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("CLI binary integration")
	}
	root := t.TempDir()
	binary := filepath.Join(root, "luch")
	if output, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %s %v", output, err)
	}

	var mu sync.Mutex
	var hwids []string
	blocked, refreshed := false, false
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		mu.Lock()
		hwid := request.Header.Get("X-HWID")
		hwids = append(hwids, hwid)
		isBlocked, isRefreshed := blocked, refreshed
		mu.Unlock()
		if len(hwid) != 64 || request.UserAgent() != "v2rayN" || request.Header.Get("Accept") == "" {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		writer.Header().Set("Announce", "fixture-raw-response")
		switch request.URL.Path {
		case "/protected":
			writer.Header().Set("X-Hwid-Active", "true")
			writer.Header().Set("X-Hwid-Limit", "true")
			if isBlocked {
				writer.Header().Set("X-Hwid-Blocked", "true")
				writer.WriteHeader(http.StatusNotFound)
				break
			}
			body := mainSubscriptionLink
			if isRefreshed {
				body = strings.Replace(body, "#Before", "#After", 1) + "\n" +
					strings.Replace(strings.Replace(mainSubscriptionLink, "example.com", "new.example", 1), "#Before", "#New", 1)
			}
			fmt.Fprintln(writer, body)
			return
		case "/ordinary":
			fmt.Fprintln(writer, strings.Replace(mainSubscriptionLink, "example.com", "ordinary.example", 1))
			return
		case "/skipped":
			fmt.Fprintln(writer, mainSubscriptionLink+"\nvmess://fixture-private-unsupported\nvless://fixture-private-invalid")
			return
		case "/not-supported":
			writer.Header().Set("X-Hwid-Active", "true")
			writer.Header().Set("X-Hwid-Not-Supported", "true")
			writer.WriteHeader(http.StatusNotFound)
		case "/blocked":
			writer.Header().Set("X-Hwid-Active", "true")
			writer.Header().Set("X-Hwid-Blocked", "true")
			writer.WriteHeader(http.StatusNotFound)
		case "/max-devices":
			writer.Header().Set("X-Hwid-Active", "true")
			writer.Header().Set("X-Hwid-Max-Devices-Reached", "true")
			writer.WriteHeader(http.StatusNotFound)
		case "/dummy-required":
			writer.Header().Set("X-Hwid-Active", "true")
			fmt.Fprintln(writer, "socks://192.0.2.1:1#HWID%20required")
			return
		case "/dummy-blocked":
			writer.Header().Set("X-Hwid-Active", "true")
			fmt.Fprintln(writer, base64.StdEncoding.EncodeToString([]byte("socks://192.0.2.1:1#Device%20blocked")))
			return
		case "/dummy-limit":
			writer.Header().Set("X-Hwid-Active", "true")
			fmt.Fprintln(writer, "socks://192.0.2.1:1#Device%20limit%20reached")
			return
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
		// Deliberately hostile response data must never become CLI diagnostics.
		fmt.Fprintln(writer, "fixture-raw-response", request.URL.String(), hwid, mainSubscriptionLink)
	}))
	defer server.Close()

	caPath := filepath.Join(root, "test-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	caDir := filepath.Join(root, "empty-ca-directory")
	if err := os.Mkdir(caDir, 0o700); err != nil {
		t.Fatal(err)
	}
	values := map[string]string{
		"HOME":            filepath.Join(root, "home"),
		"XDG_CONFIG_HOME": filepath.Join(root, "config"),
		"XDG_DATA_HOME":   filepath.Join(root, "data"),
		"XDG_STATE_HOME":  filepath.Join(root, "state"),
		"XDG_RUNTIME_DIR": filepath.Join(root, "runtime"),
		"SSL_CERT_FILE":   caPath,
		"SSL_CERT_DIR":    caDir,
		"HTTP_PROXY":      "", "HTTPS_PROXY": "", "ALL_PROXY": "", "NO_PROXY": "",
		"http_proxy": "", "https_proxy": "", "all_proxy": "", "no_proxy": "",
	}
	environment := make([]string, 0, len(os.Environ())+len(values))
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if _, overridden := values[key]; !overridden {
			environment = append(environment, entry)
		}
	}
	for key, value := range values {
		environment = append(environment, key+"="+value)
	}
	paths, err := storage.ResolvePaths(values["HOME"], func(key string) string { return values[key] })
	if err != nil {
		t.Fatal(err)
	}
	store := storage.NewStore(paths)
	var secretHex string
	run := func(input string, wantExit int, args ...string) (string, string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, binary, args...)
		command.Env = environment
		command.Stdin = strings.NewReader(input)
		command.WaitDelay = time.Second
		var out, errOut bytes.Buffer
		command.Stdout, command.Stderr = &out, &errOut
		err := command.Run()
		exitCode := 0
		if err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("run CLI %v: %v", args, err)
			}
			exitCode = exit.ExitCode()
		}
		mu.Lock()
		privateValues := append([]string(nil), hwids...)
		mu.Unlock()
		privateValues = append(privateValues, server.URL, "fixture-private", "fixture-raw-response", "123e4567", "vless://", secretHex)
		for _, private := range privateValues {
			if private != "" && strings.Contains(out.String()+errOut.String(), private) {
				t.Fatalf("CLI %v disclosed request, response or identity data", args)
			}
		}
		if exitCode != wantExit {
			t.Fatalf("CLI %v exit=%d, want %d; stdout=%q stderr=%q", args, exitCode, wantExit, out.String(), errOut.String())
		}
		return out.String(), errOut.String()
	}
	quiet := func(input string, args ...string) {
		t.Helper()
		out, errOut := run(input, 0, args...)
		if out != "" || errOut != "" {
			t.Fatalf("CLI %v was not quiet: stdout=%q stderr=%q", args, out, errOut)
		}
	}
	readFile := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	requestCount := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(hwids)
	}
	assertLazy := func() {
		t.Helper()
		if _, err := os.Lstat(paths.SubscriptionIdentityFile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("non-fetching command initialized subscription identity: %v", err)
		}
		if requestCount() != 0 {
			t.Fatal("non-fetching command contacted the subscription fixture")
		}
	}
	for _, args := range [][]string{{"--version"}, {"help"}, {"list"}} {
		run("", 0, args...)
		assertLazy()
	}
	quiet(mainSubscriptionLink+"\n", "add", "local")
	assertLazy()
	run("", 2, "sub", "add", "manual")
	assertLazy()
	run("http://127.0.0.1/fixture-private-token\n", 1, "sub", "add", "invalid-url")
	assertLazy()

	// Each command is a separate real process. HTTPS verifies the fixture CA;
	// the production composition must resolve and reuse the canonical XDG file.
	quiet(server.URL+"/protected?token=fixture-private-first\n", "sub", "add", "protected")
	identity := readFile(paths.SubscriptionIdentityFile)
	secret, err := storage.NewSubscriptionIdentityStore(paths.SubscriptionIdentityFile).LoadOrCreate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	secretHex = fmt.Sprintf("%x", secret)
	quiet(server.URL+"/ordinary?token=fixture-private-second\n", "sub", "add", "ordinary")
	quiet("", "sub", "update", "protected")
	if err := store.Update(func(catalog *domain.Catalog) error {
		_, err := catalog.Select("protected", 1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	before, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	beforeBytes := readFile(paths.StateFile)
	mu.Lock()
	blocked = true
	mu.Unlock()
	out, errOut := run("", 1, "sub", "update", "protected")
	if out != "" || !strings.Contains(errOut, "HTTP 404") || !strings.Contains(errOut, "HWID is blocked") || !strings.Contains(errOut, "provider") {
		t.Fatalf("blocked refresh streams: stdout=%q stderr=%q", out, errOut)
	}
	if !bytes.Equal(beforeBytes, readFile(paths.StateFile)) || !bytes.Equal(identity, readFile(paths.SubscriptionIdentityFile)) {
		t.Fatal("failed CLI refresh changed the snapshot or installation identity")
	}
	mu.Lock()
	blocked, refreshed = false, true
	mu.Unlock()
	quiet("", "sub", "update", "protected")
	after, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	source, exists := after.Source("protected")
	if !exists || len(source.Endpoints) != 2 || source.Endpoints[0].Name != "After" || source.Endpoints[1].Name != "New" {
		t.Fatal("successful CLI retry did not persist the refreshed snapshot")
	}
	_, selected, exists := after.SelectedEndpoint()
	if !exists || selected.Name != "After" || !reflect.DeepEqual(before.Selected, after.Selected) {
		t.Fatal("CLI refresh did not retain stable endpoint selection")
	}
	for _, name := range []string{"manual", "ordinary"} {
		first, _ := before.Source(name)
		second, _ := after.Source(name)
		if !reflect.DeepEqual(first, second) {
			t.Fatal("CLI refresh changed a neighboring source")
		}
	}
	out, errOut = run(server.URL+"/skipped?token=fixture-private-skipped\n", 0, "sub", "add", "skipped")
	if out != "Subscription skipped: skipped 2 unsupported or invalid entries.\n" || errOut != "" {
		t.Fatalf("skipped-entry streams: stdout=%q stderr=%q", out, errOut)
	}
	t.Logf("successful add/update: exit=0 stdout=%q stderr=%q; skipped entries: stdout=%q stderr=%q", "", "", out, errOut)

	for _, scenario := range []struct {
		name   string
		status int
		reason string
	}{
		{name: "not-supported", status: 404, reason: "HWID is required or was not accepted"},
		{name: "blocked", status: 404, reason: "HWID is blocked"},
		{name: "max-devices", status: 404, reason: "HWID device limit reached"},
		{name: "ordinary-404", status: 404},
		{name: "dummy-required", status: 200, reason: "HWID is required or was not accepted"},
		{name: "dummy-blocked", status: 200, reason: "HWID is blocked"},
		{name: "dummy-limit", status: 200, reason: "HWID device limit reached"},
	} {
		before := readFile(paths.StateFile)
		out, errOut := run(server.URL+"/"+scenario.name+"?token=fixture-private-rejected\n", 1, "sub", "add", scenario.name)
		if out != "" || !strings.HasPrefix(errOut, "luch: subscription server returned HTTP "+fmt.Sprint(scenario.status)) ||
			!strings.Contains(errOut, scenario.reason) {
			t.Fatalf("%s streams: stdout=%q stderr=%q", scenario.name, out, errOut)
		}
		if scenario.reason == "" && errOut != "luch: subscription server returned HTTP 404\n" {
			t.Fatalf("ordinary 404 was reclassified: %q", errOut)
		}
		if scenario.reason != "" && !strings.Contains(errOut, "provider") {
			t.Fatalf("HWID rejection lacks a useful recovery action: %q", errOut)
		}
		if !bytes.Equal(before, readFile(paths.StateFile)) {
			t.Fatal("rejected CLI add changed the catalog")
		}
		t.Logf("%s: exit=1 stdout=%q stderr=%q", scenario.name, out, errOut)
	}
	count := requestCount()
	run("", 1, "sub", "add", "protected")
	if requestCount() != count {
		t.Fatal("duplicate CLI add fetched an existing source")
	}
	if !bytes.Equal(identity, readFile(paths.SubscriptionIdentityFile)) {
		t.Fatal("separate CLI processes replaced the installation identity")
	}
	mu.Lock()
	for _, hwid := range hwids {
		if hwid != hwids[0] || hwid == secretHex {
			mu.Unlock()
			t.Fatal("restart, source/token changes or retry changed HWID or sent the secret")
		}
	}
	mu.Unlock()

	corrupt := []byte(`{"version":1,"secret":"fixture-private-corrupt-identity"}`)
	if err := os.WriteFile(paths.SubscriptionIdentityFile, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	beforeBytes = readFile(paths.StateFile)
	out, errOut = run(server.URL+"/ordinary?token=fixture-private-storage-error\n", 1, "sub", "add", "identity-error")
	if out != "" || !strings.Contains(errOut, "subscription-identity.json") {
		t.Fatalf("storage failure lacks a local recovery file: stdout=%q stderr=%q", out, errOut)
	}
	if requestCount() != count || !bytes.Equal(corrupt, readFile(paths.SubscriptionIdentityFile)) ||
		!bytes.Equal(beforeBytes, readFile(paths.StateFile)) {
		t.Fatal("identity corruption performed HTTP, regenerated identity or changed the catalog")
	}
}
