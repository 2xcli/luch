package cli

import (
	"errors"
	"fmt"

	"luch/internal/application"
	"luch/internal/domain"
)

func (a *App) printRouteSummary(settings application.Settings, active *application.ActiveRuntime) error {
	configured := settings.Route.Effective()
	current, pending := "stopped", "saved for next start"
	if active != nil {
		if active.LegacyRouting {
			current, pending = "unsupported (older manager)", "upgrade required"
		} else {
			current, pending = string(active.Route.Effective()), "applied"
			if !settings.MatchesActiveRoute(active) {
				pending = "pending apply"
			}
		}
	}
	_, err := fmt.Fprintf(a.out, "Configured route: %s\nActive route: %s\nRouting: %s\n", configured, current, pending)
	if err != nil {
		return err
	}
	if settings.Policy != nil {
		if _, err := fmt.Fprintf(a.out, "Saved rules: %d (default: %s)\n", len(settings.Policy.Rules), settings.Policy.Default); err != nil {
			return err
		}
	}
	if active != nil && active.Route == domain.RouteRules && !active.LegacyRouting {
		_, err = fmt.Fprintf(a.out, "Active rules: %d (default: %s)\nMatching: supplied hostname/IP; no extra DNS for IP rules.\n", active.RuleCount, active.DefaultRoute)
	}
	return err
}

func (a *App) route(args []string) error {
	if len(args) > 1 || len(args) == 1 && !domain.RouteMode(args[0]).Valid() {
		return usage("usage: luch route [direct|proxy|rules]")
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
		return a.printRouteSummary(settings, active)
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
			if result.Active != nil {
				return errors.Join(applyErr, a.printRouteSummary(settings, result.Active))
			}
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
	if !settings.MatchesActiveRoute(result.Active) {
		if err := a.printRouteSummary(settings, result.Active); err != nil {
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
