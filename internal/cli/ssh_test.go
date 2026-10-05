package cli

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"luch/internal/application"
	"luch/internal/domain"
)

func sshFixtureInput(t *testing.T, save bool) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	value := sshInput{SSHConfig: domain.SSHConfig{Host: "server.test", User: "fixture", Password: " significant spaces ", HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))}, SavePassword: save}
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestSSHStructuredInputAndSecretPersistenceOptIn(t *testing.T) {
	for _, save := range []bool{false, true} {
		app, store, out, errOut := newTestApp(t, sshFixtureInput(t, save), "")
		if err := app.Run([]string{"add", "server", "--type", "ssh"}); err != nil {
			t.Fatal(err)
		}
		catalog, err := store.Read()
		if err != nil {
			t.Fatal(err)
		}
		manual, _ := catalog.Source("manual")
		endpoint := manual.Endpoints[0]
		if endpoint.Protocol != domain.ProtocolSSH || endpoint.Address != "server.test:22" || (endpoint.SSH.Password != "") != save {
			t.Fatal("incorrect SSH endpoint persistence")
		}
		if endpoint.SSH.Secret.Password != "" {
			t.Fatal("transient secret was serialized")
		}
		if strings.Contains(out.String()+errOut.String(), "significant spaces") {
			t.Fatal("secret leaked to output")
		}
		if out.Len() != 0 {
			t.Fatal("SSH add acknowledgement", out.String())
		}
		if err := app.Run([]string{"use", "manual", "1"}); err != nil {
			t.Fatal(err)
		}
		// Selection is usable without a runtime, and does not ask for credentials.
		app.input = bufio.NewReader(strings.NewReader(" replacement spaces \n"))
		if err := app.runtimeCredentials(application.RuntimeModeNormal, "", 0); err != nil {
			t.Fatal(err)
		}
		endpoints, err := app.service.InputEndpoints("", 0)
		if err != nil {
			t.Fatal(err)
		}
		if !save && endpoints[0].SSH.Secret.Password != " replacement spaces " {
			t.Fatal("password spaces were changed")
		}
		if err := app.runtimeCredentials(application.RuntimeModeTUN, "", 0); err == nil {
			t.Fatal("accepted SSH TUN")
		}
	}
}

func TestSSHInputFailsWithoutHostTrustAndHelpIsComplete(t *testing.T) {
	app, _, out, _ := newTestApp(t, `{"host":"server.test","user":"fixture","password":"private-value"}`, "")
	if err := app.Run([]string{"add", "--type=ssh", "server"}); err == nil || strings.Contains(err.Error(), "private-value") {
		t.Fatal("missing trust or secret disclosure", err)
	}
	for _, args := range [][]string{{"add", "--help"}, {"help"}} {
		out.Reset()
		if err := app.Run(args); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "auto|vless|ssh") {
			t.Fatal("SSH missing from help")
		}
	}
}

func TestSSHInputRejectsDuplicateAndNullFields(t *testing.T) {
	for _, input := range []string{`null`, `{"host":"one.test","host":"two.test"}`, `{"save_password":null}`, `[]`} {
		if err := validateSSHInputObject([]byte(input)); err == nil {
			t.Fatal("accepted ambiguous SSH input")
		}
	}
}
