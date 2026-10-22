package cli

import (
	"errors"
	"strings"
	"testing"
	"time"

	"luch/internal/application"
	"luch/internal/domain"
)

type routeTestControl struct {
	fakeControl
	apply      func(string) (*application.ActiveRuntime, error)
	inspectErr error
}

func (*routeTestControl) AcquireRouteGuard() (application.CheckGuard, error) {
	return fakeCheckGuard{}, nil
}
func (c *routeTestControl) ApplyRoute(hash string) (*application.ActiveRuntime, error) {
	return c.apply(hash)
}
func (c *routeTestControl) Active() (*application.ActiveRuntime, error) {
	return c.active, c.inspectErr
}

func TestRouteCLIStoppedUsageAndReadOnlySummary(t *testing.T) {
	a, _, out, _ := newTestApp(t, "", cliTestLink)
	a.control = &routeTestControl{}
	if err := a.Run([]string{"route", "direct"}); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatal(out.String())
	}
	out.Reset()
	if err := a.Run([]string{"route"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Configured mode: direct") || !strings.Contains(out.String(), "Active mode: stopped") {
		t.Fatal(out.String())
	}
	if err := a.Run([]string{"route", "proxy"}); err == nil || ExitCode(err) != 1 {
		t.Fatalf("proxy without selection: %v", err)
	}
	if err := a.Run([]string{"route", "rules"}); err == nil || ExitCode(err) != 1 {
		t.Fatalf("rules without policy: %v", err)
	}
	for _, args := range [][]string{{"route", "invalid"}, {"route", "DIRECT"}, {"route", "direct", "extra"}} {
		if err := a.Run(args); err == nil || ExitCode(err) != 2 {
			t.Fatalf("usage %v: %v", args, err)
		}
	}
}

func TestRouteCLIReportsSavedActiveMismatchAndReconnect(t *testing.T) {
	a, _, out, _ := newTestApp(t, "", cliTestLink)
	if err := a.Run([]string{"add", "one"}); err != nil {
		t.Fatal(err)
	}
	if err := a.Run([]string{"use", "manual", "1"}); err != nil {
		t.Fatal(err)
	}
	control := &routeTestControl{fakeControl: fakeControl{active: &application.ActiveRuntime{Mode: application.RuntimeModeNormal, Route: domain.RouteProxy, StartedAt: time.Now().UTC()}}}
	control.apply = func(string) (*application.ActiveRuntime, error) {
		return control.active, errors.New("validation failed")
	}
	a.control = control
	out.Reset()
	if err := a.Run([]string{"route", "direct"}); err == nil {
		t.Fatal("expected failure")
	}
	if !strings.Contains(out.String(), "Configured mode: direct") || !strings.Contains(out.String(), "Active mode: proxy") {
		t.Fatal(out.String())
	}
	out.Reset()
	if err := a.Run([]string{"route"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Routing: pending apply") {
		t.Fatal(out.String())
	}
	control.apply = func(hash string) (*application.ActiveRuntime, error) {
		if len(hash) != 64 {
			t.Error("missing consistency token")
		}
		control.active = &application.ActiveRuntime{Mode: application.RuntimeModeNormal, Route: domain.RouteDirect, Profile: "default", StartedAt: control.active.StartedAt.Add(time.Second)}
		return control.active, nil
	}
	out.Reset()
	if err := a.Run([]string{"route", "direct"}); err != nil {
		t.Fatal(err)
	}
	if out.String() != "Existing connections may need to reconnect.\n" {
		t.Fatal(out.String())
	}
	out.Reset()
	if err := a.Run([]string{"status"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Server: [manual] one\n") ||
		strings.Contains(out.String(), "Selected:") || strings.Contains(out.String(), "not in use") ||
		strings.Contains(out.String(), "Active server:") {
		t.Fatal(out.String())
	}
	control.inspectErr = errors.New("control unavailable")
	out.Reset()
	if err := a.Run([]string{"route"}); err == nil {
		t.Fatal("unknown reported success")
	}
	if !strings.Contains(out.String(), "Active mode: unknown") || strings.Contains(out.String(), "stopped") {
		t.Fatal(out.String())
	}
	out.Reset()
	if err := a.Run([]string{"status"}); err == nil {
		t.Fatal("unknown status reported success")
	}
	if !strings.Contains(out.String(), "Luch: unknown\n") ||
		!strings.Contains(out.String(), "Server: [manual] one\n") || strings.Contains(out.String(), "Active server:") {
		t.Fatal(out.String())
	}
}

func TestVersionSpellingsNeedNoApplication(t *testing.T) {
	a, _, out, _ := newTestApp(t, "", "")
	a.service = nil
	for _, command := range []string{"version", "--version"} {
		out.Reset()
		if err := a.Run([]string{command}); err != nil {
			t.Fatal(err)
		}
		if out.String() != "luch test\n" {
			t.Fatal(out.String())
		}
		if err := a.Run([]string{command, "extra"}); err == nil || ExitCode(err) != 2 {
			t.Fatalf("version args: %v", err)
		}
	}
}
