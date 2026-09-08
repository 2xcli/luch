package cli

import (
	"errors"
	"fmt"

	"luch/internal/application"
	"luch/internal/domain"
)

func (a *App) printRouteSummary(configured domain.RouteMode, active *application.ActiveRuntime) error {
	current, pending := "stopped", "saved for next start"
	if active != nil {
		if active.LegacyRouting {
			current, pending = "unsupported (older manager)", "upgrade required"
		} else {
			current, pending = string(active.Route.Effective()), "applied"
			if active.Route.Effective() != configured {
				pending = "pending apply"
			}
		}
	}
	_, err := fmt.Fprintf(a.out, "Configured route: %s\nActive route: %s\nRouting: %s\n", configured, current, pending)
	return err
}

func (a *App) route(args []string) error {
	if len(args) > 1 || len(args) == 1 && !domain.RouteMode(args[0]).Valid() {
		return usage("usage: luch route [direct|proxy]")
	}
	if len(args) == 0 {
		settings, err := a.service.Settings()
		if err != nil {
			return err
		}
		if a.control == nil {
			return errors.New("runtime control is not configured")
		}
		active, err := a.control.Active()
		if err != nil {
			_, writeErr := fmt.Fprintf(a.out, "Configured route: %s\nActive route: unknown\n", settings.Route.Effective())
			return errors.Join(err, writeErr)
		}
		return a.printRouteSummary(settings.Route.Effective(), active)
	}
	control, ok := a.control.(application.RouteControl)
	if !ok {
		return errors.New("route runtime control is not configured")
	}
	mode := domain.RouteMode(args[0])
	result, applyErr := a.service.SetRoute(mode, control)
	if !result.Saved {
		return applyErr
	}
	if applyErr != nil {
		if _, err := fmt.Fprintf(a.out, "Route %s was saved; apply did not complete.\n", mode); err != nil {
			return errors.Join(applyErr, err)
		}
		if settings, err := a.service.Settings(); err == nil {
			if _, err := fmt.Fprintf(a.out, "Configured route: %s\n", settings.Route); err != nil {
				return errors.Join(applyErr, err)
			}
		}
		current := "unknown"
		if result.Active != nil {
			current = string(result.Active.Route.Effective())
		}
		_, err := fmt.Fprintf(a.out, "Active route: %s\n", current)
		return errors.Join(applyErr, err)
	}
	if !result.Running {
		_, err := fmt.Fprintf(a.out, "Route %s saved for next start. Luch remains stopped.\n", mode)
		return err
	}
	settings, err := a.service.Settings()
	if err != nil {
		return fmt.Errorf("route applied, but current saved settings could not be read: %w", err)
	}
	if settings.Route.Effective() != result.Active.Route.Effective() {
		if err := a.printRouteSummary(settings.Route.Effective(), result.Active); err != nil {
			return err
		}
		_, err := fmt.Fprintln(a.out, "Saved route changed concurrently; run luch reload to apply it.")
		return err
	}
	if result.Unchanged {
		_, err := fmt.Fprintf(a.out, "Route %s is already active.\n", mode)
		return err
	}
	_, err = fmt.Fprintf(a.out, "Route %s is active. Existing connections may need to reconnect.\n", mode)
	return err
}
