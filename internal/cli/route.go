package cli

import (
	"errors"
	"fmt"

	"luch/internal/application"
	"luch/internal/domain"
)

func (a *App) printRouteSummary(settings application.Settings, active *application.ActiveRuntime) error {
	if active != nil && active.Mode == application.RuntimeModeTUN && !active.LegacyRouting {
		return a.printStatusRouteSummary(settings, active)
	}
	configured := settings.GlobalMode()
	current := "stopped"
	if active != nil {
		current = string(active.Route.Effective())
		if active.LegacyRouting {
			current = "unsupported (older manager)"
		}
	}
	if _, err := fmt.Fprintf(a.out, "Configured mode: %s\nActive mode: %s\nRouting profile: %s\n", configured, current, settings.Profile); err != nil {
		return err
	}
	if active == nil {
		return nil
	}
	if active.LegacyRouting {
		_, err := fmt.Fprintln(a.out, "Routing: upgrade required")
		return err
	}
	if active.Route == domain.RouteProxy && active.Profile != "" {
		if _, err := fmt.Fprintf(a.out, "Active profile: %s (%d rules, default: %s)\n", active.Profile, active.RuleCount, active.DefaultRoute); err != nil {
			return err
		}
	}
	if !settings.MatchesActiveRoute(active) {
		_, err := fmt.Fprintln(a.out, "Routing: pending apply")
		return err
	}
	return nil
}

func (a *App) route(args []string) error {
	if len(args) > 0 && (args[len(args)-1] == "--help" || args[len(args)-1] == "-h") {
		return a.routeHelp()
	}
	if len(args) > 0 && (args[0] == "add" || args[0] == "remove" || args[0] == "path") {
		return a.routeFile(args[0], args[1:])
	}
	if len(args) > 0 && args[0] == "profile" {
		return a.routeProfile(args[1:])
	}
	if len(args) > 1 || len(args) == 1 && !domain.RouteMode(args[0]).Valid() {
		return usage("usage: luch route [direct|proxy] | luch route profile [NAME]")
	}
	if len(args) == 0 {
		settings, settingsErr := a.service.Settings()
		var profileErr *application.ProfileError
		if settingsErr != nil && !errors.As(settingsErr, &profileErr) {
			return settingsErr
		}
		if a.control == nil {
			return errors.New("runtime control is not configured")
		}
		active, err := a.control.Active()
		if err != nil {
			_, writeErr := fmt.Fprintf(a.out, "Configured mode: %s\nActive mode: unknown\n", settings.Route.Effective())
			return errors.Join(err, writeErr)
		}
		if settingsErr != nil {
			label := "Routing error"
			if active != nil && active.Mode == application.RuntimeModeTUN {
				label = "Normal routing error"
			}
			if _, err := fmt.Fprintf(a.out, "%s: %v\n", label, settingsErr); err != nil {
				return err
			}
			if active != nil && active.Mode == application.RuntimeModeTUN {
				settingsErr = nil
			}
		}
		return errors.Join(settingsErr, a.printRouteSummary(settings, active))
	}
	control, ok := a.control.(application.RouteControl)
	if !ok {
		return errors.New("route runtime control is not configured")
	}
	mode := domain.RouteMode(args[0])
	if err := a.routingCredentials(mode, ""); err != nil {
		return err
	}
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
			if _, err := fmt.Fprintf(a.out, "Configured mode: %s\n", settings.Route); err != nil {
				return errors.Join(applyErr, err)
			}
		}
		current := "unknown"
		if result.Active != nil {
			current = string(result.Active.Route.Effective())
		}
		_, err := fmt.Fprintf(a.out, "Active mode: %s\n", current)
		return errors.Join(applyErr, err)
	}
	if !result.Running {
		return nil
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
		return nil
	}
	_, err = fmt.Fprintln(a.out, "Existing connections may need to reconnect.")
	return err
}
