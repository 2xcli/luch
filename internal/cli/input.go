package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"luch/internal/application"
)

// NewTerminal binds an application service to terminal-aware secret input.
func NewTerminal(service *application.Service, in *os.File, out, errOut io.Writer, version string) *App {
	app := New(service, in, out, errOut, version, func(prompt string) (string, error) {
		return readSecret(in, errOut, prompt)
	})
	app.terminalFile = in
	return app
}

func NewControlledTerminal(
	service *application.Service,
	control application.RuntimeControl,
	in *os.File,
	out, errOut io.Writer,
	version string,
) *App {
	app := NewControlled(service, control, in, out, errOut, version, func(prompt string) (string, error) {
		return readSecret(in, errOut, prompt)
	})
	app.terminalFile = in
	return app
}

func readSecret(file *os.File, promptOut io.Writer, prompt string) (string, error) {
	if term.IsTerminal(int(file.Fd())) {
		if _, err := fmt.Fprint(promptOut, prompt); err != nil {
			return "", fmt.Errorf("write prompt: %w", err)
		}
		value, err := term.ReadPassword(int(file.Fd()))
		_, newlineErr := fmt.Fprintln(promptOut)
		if err != nil {
			return "", fmt.Errorf("read hidden input: %w", err)
		}
		if newlineErr != nil {
			return "", fmt.Errorf("finish prompt: %w", newlineErr)
		}
		return strings.TrimSpace(string(value)), nil
	}

	value, err := bufio.NewReader(file).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read stdin: %w", err)
	}
	return strings.TrimSpace(value), nil
}
