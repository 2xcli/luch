package cli

import (
	"errors"
	"fmt"
	"sort"

	"luch/internal/application"
)

func (a *App) routeProfile(args []string) error {
	if len(args) > 1 {
		return usage("usage: luch route profile [NAME]")
	}
	if len(args) == 0 {
		profiles, err := a.service.RoutingProfiles()
		if err != nil {
			return err
		}
		settings, err := a.service.Settings()
		if err != nil {
			return err
		}
		names := make([]string, 0, len(profiles))
		for name := range profiles {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			mark := " "
			if name == settings.Profile {
				mark = "*"
			}
			if _, err := fmt.Fprintf(a.out, "%s %s (%d rules, default: %s)\n", mark, name, len(profiles[name].Rules), profiles[name].Default); err != nil {
				return err
			}
		}
		return nil
	}
	control, ok := a.control.(application.RouteControl)
	if !ok {
		return errors.New("route runtime control is not configured")
	}
	if err := a.routingCredentials("", args[0]); err != nil {
		return err
	}
	result, applyErr := a.service.SelectRoutingProfile(args[0], control)
	if !result.Saved {
		return applyErr
	}
	settings, err := a.service.Settings()
	if err != nil {
		return errors.Join(applyErr, err)
	}
	return errors.Join(applyErr, a.printRouteSummary(settings, result.Active))
}
