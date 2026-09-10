package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"luch/internal/application"
	"luch/internal/domain"
	"luch/internal/sshproxy"
)

type sshInput struct {
	domain.SSHConfig
	SavePassword   bool `json:"save_password,omitempty"`
	SavePassphrase bool `json:"save_passphrase,omitempty"`
}

func (a *App) addCommand(args []string) error {
	kind, name := "auto", ""
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--help" || arg == "-h" {
			_, err := fmt.Fprintln(a.out, "Usage: luch add [--type auto|vless|ssh] NAME\nDefault: detect the share-link scheme from hidden input/stdin.\nSSH: terminal form, or one JSON object on stdin; see docs/SSH.md.\nSubscriptions: luch sub add NAME.")
			return err
		}
		if arg == "--type" {
			i++
			if i == len(args) {
				return usage("--type requires auto, vless or ssh")
			}
			kind = args[i]
			continue
		}
		if strings.HasPrefix(arg, "--type=") {
			kind = strings.TrimPrefix(arg, "--type=")
			continue
		}
		if strings.HasPrefix(arg, "-") || name != "" {
			return usage("usage: luch add [--type auto|vless|ssh] NAME")
		}
		name = arg
	}
	if !domain.ValidName(name) {
		return usage("NAME must contain 1-32 ASCII letters, digits, '_' or '-'")
	}
	switch kind {
	case "auto", "vless":
		return a.add(name)
	case "ssh":
		return a.addSSH(name)
	default:
		return usage("--type must be auto, vless or ssh")
	}
}

func (a *App) isTerminal() bool {
	return a.terminalFile != nil && term.IsTerminal(int(a.terminalFile.Fd()))
}

func (a *App) sshLine(prompt string, hidden bool) (string, error) {
	started := time.Now()
	defer func() { a.promptTime += time.Since(started) }()
	if a.isTerminal() {
		if _, err := fmt.Fprint(a.errOut, prompt); err != nil {
			return "", err
		}
		if hidden {
			value, err := term.ReadPassword(int(a.terminalFile.Fd()))
			_, newlineErr := fmt.Fprintln(a.errOut)
			if len(value) > 1024 {
				clear(value)
				return "", errors.New("SSH secret exceeds 1024 bytes")
			}
			result := string(value)
			clear(value)
			return result, errors.Join(err, newlineErr)
		}
	}
	// Shared reader preserves subsequent fields. Password spaces are significant.
	value, err := a.input.ReadSlice('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", errors.New("SSH input line exceeds limit or cannot be read")
	}
	value = bytes.TrimSuffix(value, []byte("\n"))
	value = bytes.TrimSuffix(value, []byte("\r"))
	if hidden && len(value) > 1024 {
		return "", errors.New("SSH secret exceeds 1024 bytes")
	}
	if len(value) == 0 && errors.Is(err, io.EOF) {
		return "", io.EOF
	}
	return string(value), nil
}

func inputPath(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if strings.HasPrefix(value, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		value = filepath.Join(home, value[2:])
	}
	return filepath.Abs(value)
}

func (a *App) addSSH(name string) error {
	input := sshInput{}
	if a.isTerminal() {
		var err error
		input.Host, err = a.sshLine("Host: ", false)
		if err != nil {
			return err
		}
		port, err := a.sshLine("Port [22]: ", false)
		if err != nil {
			return err
		}
		input.Port = 22
		if strings.TrimSpace(port) != "" {
			input.Port, err = strconv.Atoi(port)
			if err != nil {
				return errors.New("invalid SSH port")
			}
		}
		input.User, err = a.sshLine("User: ", false)
		if err != nil {
			return err
		}
		key, err := a.sshLine("Private key path [blank: password]: ", false)
		if err != nil {
			return err
		}
		input.KeyPath, err = inputPath(key)
		if err != nil {
			return err
		}
		known, err := a.sshLine("Known hosts file [blank: inspect server key]: ", false)
		if err != nil {
			return err
		}
		input.KnownHosts, err = inputPath(known)
		if err != nil {
			return err
		}
		if input.KnownHosts == "" {
			key, fingerprint, err := sshproxy.InspectHostKey(context.Background(), input.Host, input.Port, input.User)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintf(a.errOut, "Server host key: %s\nVerify this fingerprint with the server owner.\n", fingerprint); err != nil {
				return err
			}
			answer, err := a.sshLine("Trust this host key? [y/N]: ", false)
			if err != nil {
				return err
			}
			if !yes(answer) {
				return errors.New("SSH host key was not accepted")
			}
			input.HostKey = key
		}
		if input.KeyPath == "" {
			input.Password, err = a.sshLine("Password: ", true)
			if err != nil {
				return err
			}
		}
		if err := sshproxy.Validate(input.SSHConfig); errors.Is(err, sshproxy.ErrSecretRequired) && input.KeyPath != "" {
			input.Passphrase, err = a.sshLine("Key passphrase: ", true)
			if err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if input.Password != "" {
			answer, err := a.sshLine("Save password unencrypted in owner-only Luch data? [y/N]: ", false)
			if err != nil {
				return err
			}
			input.SavePassword = yes(answer)
		}
		if input.Passphrase != "" {
			answer, err := a.sshLine("Save key passphrase unencrypted in owner-only Luch data? [y/N]: ", false)
			if err != nil {
				return err
			}
			input.SavePassphrase = yes(answer)
		}
	} else {
		data, err := io.ReadAll(io.LimitReader(a.input, (64<<10)+1))
		if err != nil || len(data) > 64<<10 {
			return errors.New("SSH input exceeds 64 KiB or cannot be read")
		}
		if err := validateSSHInputObject(data); err != nil {
			return err
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			return errors.New("SSH input must be one JSON object with supported fields")
		}
		var extra any
		if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
			return errors.New("SSH input must contain one JSON object")
		}
	}
	config, err := input.SSHConfig.Normalize()
	if err != nil {
		return err
	}
	if err := sshproxy.Validate(config); err != nil && !errors.Is(err, sshproxy.ErrSecretRequired) {
		return err
	}
	if !input.SavePassword {
		config.Password = ""
	}
	if !input.SavePassphrase {
		config.Passphrase = ""
	}
	endpoint, err := a.service.AddSSH(name, config)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.out, "Added %s to manual (ssh %s).\n", endpoint.Name, endpoint.Address)
	return err
}

func validateSSHInputObject(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return errors.New("SSH input must be a JSON object")
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] {
			return errors.New("SSH input contains a duplicate or invalid field")
		}
		seen[name] = true
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return errors.New("SSH input contains an invalid or null value")
		}
	}
	if _, err := decoder.Token(); err != nil {
		return errors.New("invalid SSH input object")
	}
	return nil
}

func yes(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	return value == "y" || value == "yes"
}

func (a *App) acquireSSH(ctx context.Context, endpoints []domain.Endpoint, active *application.ActiveRuntime, workDeadline time.Time) error {
	promptBefore := a.promptTime
	checkBudget := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !workDeadline.IsZero() && time.Now().After(workDeadline.Add(a.promptTime-promptBefore)) {
			return context.DeadlineExceeded
		}
		return nil
	}
	for _, endpoint := range endpoints {
		if err := checkBudget(); err != nil {
			return err
		}
		if endpoint.SSH == nil {
			continue
		}
		if active != nil && active.CredentialEndpointID == endpoint.ID && active.SSHState != "blocked" {
			continue
		}
		err := sshproxy.Validate(*endpoint.SSH)
		if !errors.Is(err, sshproxy.ErrSecretRequired) {
			if err != nil {
				if !workDeadline.IsZero() {
					continue
				} // The check adapter reports this row's error.
				return err
			}
			continue
		}
		label := "Password"
		if endpoint.SSH.KeyPath != "" {
			label = "Key passphrase"
		}
		value, err := a.sshLine(fmt.Sprintf("%s for %s: ", label, endpoint.Name), true)
		if err != nil {
			if !workDeadline.IsZero() {
				continue
			}
			return fmt.Errorf("SSH credentials required for %s; supply hidden terminal input or a line on stdin", endpoint.Name)
		}
		secret := domain.SSHSecret{}
		if endpoint.SSH.KeyPath == "" {
			secret.Password = value
		} else {
			secret.Passphrase = value
		}
		config := *endpoint.SSH
		config.Secret = secret
		if err := sshproxy.Validate(config); err != nil {
			if !workDeadline.IsZero() {
				continue
			}
			return err
		}
		if err := a.service.SetSSHSecret(endpoint.ID, secret); err != nil {
			return err
		}
	}
	return checkBudget()
}

func (a *App) runtimeCredentials(mode application.RuntimeMode, source string, number int) error {
	if a.service == nil {
		return nil
	}
	settings, err := a.service.Settings()
	if err != nil {
		return err
	}
	endpoints, err := a.service.InputEndpoints(source, number)
	if err != nil {
		return err
	}
	if mode == application.RuntimeModeTUN && len(endpoints) > 0 && endpoints[0].Protocol == domain.ProtocolSSH {
		return errors.New("TUN is not supported with SSH; use luch start without --tun")
	}
	if !settings.NeedsProxy() {
		return nil
	}
	var active *application.ActiveRuntime
	if a.control != nil {
		active, err = a.control.Active()
		if err != nil {
			return err
		}
	}
	return a.acquireSSH(context.Background(), endpoints, active, time.Time{})
}

func (a *App) routingCredentials(mode domain.RouteMode, profile string) error {
	settings, err := a.service.Settings()
	if err != nil {
		return err
	}
	active, err := a.control.Active()
	if err != nil {
		return err
	}
	// Stopped route commands persist intent; credentials are acquired at start.
	if active == nil || active.LegacyRouting || active.Mode == application.RuntimeModeTUN {
		return nil
	}
	if mode != "" {
		settings.Route = mode
	}
	if profile != "" {
		profiles, err := a.service.RoutingProfiles()
		if err != nil {
			return err
		}
		if profiles[profile] == nil {
			return errors.New("routing profile not found")
		}
		settings.Profile = profile
		settings.Policy = profiles[profile]
	}
	if !settings.NeedsProxy() {
		return nil
	}
	endpoints, err := a.service.InputEndpoints("", 0)
	if err != nil {
		return err
	}
	return a.acquireSSH(context.Background(), endpoints, active, time.Time{})
}
