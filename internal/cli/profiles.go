package cli

import (
	"errors"
	"fmt"
	"strconv"
	"text/tabwriter"

	"luch/internal/application"
)

func (a *App) routeProfile(args []string) error {
	if len(args) > 1 {
		return usage("usage: luch route profile [NAME]")
	}
	if len(args) == 0 {
		profiles, err := a.service.ListRoutingProfiles()
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
		if _, err = fmt.Fprintln(w, "SELECTED\tPROFILE\tVALIDITY\tRULES\tUNMATCHED\tFILE"); err != nil {
			return err
		}
		inline := false
		for _, p := range profiles {
			mark := ""
			if p.Selected {
				mark = "*"
			}
			validity, rules, unmatched := "valid", "-", "-"
			if p.Err != nil {
				cause := p.Err
				var profileErr *application.ProfileError
				if errors.As(cause, &profileErr) {
					cause = profileErr.Err
				}
				validity = "invalid: " + cause.Error()
			} else if p.Policy != nil {
				rules = strconv.Itoa(len(p.Policy.Rules))
				unmatched = string(p.Policy.Default)
			}
			inline = inline || p.Inline
			if _, err = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", mark, displayProfileText(p.Name), displayProfileText(validity), rules, unmatched, displayProfileText(p.Path)); err != nil {
				return err
			}
		}
		if err = w.Flush(); err != nil {
			return err
		}
		if inline {
			_, err = fmt.Fprintln(a.out, "Profiles are inline; run luch config migrate to create editable profile files.")
		}
		return err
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

func displayProfileText(value string) string {
	// File errors may contain user-controlled names; keep every list row one line.
	quoted := strconv.QuoteToASCII(value)
	return quoted[1 : len(quoted)-1]
}

func (a *App) routeFile(command string, args []string) error {
	if command == "path" {
		if len(args) > 1 {
			return usage("usage: luch route path [NAME]")
		}
		name := ""
		if len(args) == 1 {
			name = args[0]
		}
		path, err := a.service.RoutingProfilePath(name)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(a.out, path)
		return err
	}
	if len(args) != 1 {
		return usage("usage: luch route %s NAME", command)
	}
	if command == "add" {
		path, err := a.service.CreateRoutingProfile(args[0])
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(a.out, "Created profile: %s\nEdit rules: %s\nValidate: luch config validate\nSelect: luch route profile %s\nProfile selection is unchanged. See luch route --help for rule examples.\n", args[0], path, args[0])
		return err
	}
	control, ok := a.control.(application.RouteControl)
	if !ok {
		return errors.New("route runtime control is not configured")
	}
	if err := a.service.RemoveRoutingProfile(args[0], control); err != nil {
		return err
	}
	_, err := fmt.Fprintf(a.out, "Removed routing profile: %s\n", args[0])
	return err
}

func (a *App) routeHelp() error {
	_, err := fmt.Fprint(a.out, `Usage:
  luch route                       show configured and active routing
  luch route direct                send local proxy traffic directly
  luch route proxy                 apply the selected routing profile
  luch route profile               list profiles, selection, paths and validity
  luch route profile NAME          select a profile, preserving the global mode
  luch route add NAME              create a template; never overwrite a file
  luch route path [NAME]           print only its absolute path; default: selected
  luch route remove NAME           delete an unused profile file

Getting started:
  luch config migrate              back up and move existing rules to files
  luch route add ru-direct         create a template without selecting it
  luch route path ru-direct        find the file to edit with your own editor
  luch config validate             validate config and all profile files
  luch route profile ru-direct     select it; normal running mode applies it
  luch route proxy                 enable the profile if currently in direct mode

If Luch reports an older manager, stop it and start the new binary when ready.
Migration does not restart it. A stopped Luch stays stopped on profile selection.

Files: $XDG_CONFIG_HOME/luch/routes/NAME.json, normally
~/.config/luch/routes/NAME.json. The filename is the profile name.
New templates contain {"default":"proxy","rules":[]}.
Creating or editing a file does not switch routes. After editing the selected
profile, run luch config validate, then luch reload to apply it.

Rules run from top to bottom. The first match wins. "default" chooses the exit
for all unmatched traffic: "proxy" or "direct". Global direct ignores the profile;
global proxy applies it, including a profile whose default is direct.

Example file: .ru domains and their subdomains directly, everything else proxied:
{
  "default": "proxy",
  "rules": [
    {
      "name": "ru",
      "match": {"domain_suffixes": ["ru"]},
      "action": "direct"
    }
  ]
}

Each rule has one matcher: domains (exact), domain_suffixes (domain/subdomains),
ips (literal IPs), or cidrs (networks). Use "ru", not "*.ru" or a URL.
The example covers .ru only, not country IP ranges, .su or .xn--p1ai (.рф).
Domain rules need a hostname from the application: use HTTP proxy or SOCKS5
with remote DNS (socks5h). A literal IP follows the matching IP rule or default.
Profiles allow 256 rules, 64 values per rule and 2048 values total; each file
is bounded to 64 KiB. Names use 1-32 ASCII letters/digits, '_' or '-', beginning
with a letter/digit. JSON comments, unknown fields and duplicate keys are errors.

Validity is configuration validity, not a connectivity test. Invalid inactive
files remain listed and do not block a valid selected profile. In proxy mode,
an invalid or missing selected profile blocks application; the running configuration stays.
Files are never regenerated on startup. Rename a file, then select its new name.
Select/apply another profile before deleting one that is selected or in use.
Selection/reload may interrupt existing TCP connections. SSH is TCP-only;
SSH TUN and mixed-exit SOCKS UDP are unsupported. No automatic direct fallback.
`)
	return err
}
