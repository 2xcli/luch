package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"luch/internal/application"
	"luch/internal/domain"
)

type usageError struct {
	message string
}

func (e usageError) Error() string { return e.message }

type secretReader func(prompt string) (string, error)

type App struct {
	terminalFile *os.File
	promptTime   time.Duration
	input        *bufio.Reader
	out          io.Writer
	errOut       io.Writer
	version      string
	readSecret   secretReader
	service      *application.Service
	control      application.RuntimeControl
}

func New(
	service *application.Service,
	input io.Reader,
	out, errOut io.Writer,
	version string,
	readSecret secretReader,
) *App {
	return NewControlled(service, nil, input, out, errOut, version, readSecret)
}

func NewControlled(
	service *application.Service,
	control application.RuntimeControl,
	input io.Reader,
	out, errOut io.Writer,
	version string,
	readSecret secretReader,
) *App {
	return &App{
		input: bufio.NewReader(input), out: out, errOut: errOut,
		version: version, readSecret: readSecret, service: service, control: control,
	}
}

func ExitCode(err error) int {
	var usage usageError
	if errors.As(err, &usage) {
		return 2
	}
	var exitCoder interface{ ExitCode() int }
	if errors.As(err, &exitCoder) {
		return exitCoder.ExitCode()
	}
	return 1
}

func (a *App) Run(args []string) error {
	if len(args) == 2 && args[0] == "help" && args[1] == "route" {
		return a.routeHelp()
	}
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		return a.help()
	}
	switch args[0] {
	case "version", "--version":
		if len(args) != 1 {
			return usage("version does not accept arguments")
		}
		_, err := fmt.Fprintf(a.out, "luch %s\n", a.version)
		return err
	case "add":
		return a.addCommand(args[1:])
	case "list":
		if len(args) > 2 {
			return usage("usage: luch list [SOURCE]")
		}
		if len(args) == 1 {
			return a.listSources()
		}
		return a.listEndpoints(args[1])
	case "use":
		if len(args) != 3 {
			return usage("usage: luch use SOURCE NUMBER")
		}
		number, err := positiveNumber(args[2])
		if err != nil {
			return err
		}
		return a.use(args[1], number)
	case "status":
		if len(args) != 1 {
			return usage("status does not accept arguments")
		}
		return a.status()
	case "route":
		return a.route(args[1:])
	case "start":
		mode := application.RuntimeModeNormal
		if len(args) == 2 && args[1] == "--tun" {
			mode = application.RuntimeModeTUN
		} else if len(args) != 1 {
			return usage("usage: luch start [--tun]")
		}
		return a.start(mode)
	case "stop":
		if len(args) != 1 {
			return usage("stop does not accept arguments")
		}
		return a.stop()
	case "reload":
		if len(args) != 1 {
			return usage("reload does not accept arguments")
		}
		return a.reload()
	case "logs":
		if len(args) != 1 {
			return usage("logs does not accept arguments")
		}
		return a.logs()
	case "config":
		return a.config(args[1:])
	case "remove":
		if len(args) != 2 {
			return usage("usage: luch remove NAME")
		}
		return a.remove(args[1])
	case "run":
		if len(args) != 1 {
			return usage("run does not accept arguments")
		}
		return a.run()
	case "sub":
		return a.sub(args[1:])
	case "check":
		return a.check(args[1:])
	default:
		return usage("unknown command %q; run luch help", args[0])
	}
}

func (a *App) add(name string) error {
	if !domain.ValidName(name) {
		return usage("NAME must contain 1-32 ASCII letters, digits, '_' or '-'")
	}
	link, err := a.readSecret("VLESS link: ")
	if err != nil {
		return err
	}
	endpoint, err := a.service.AddManual(name, link)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.out, "Added %s to %s.\n", endpoint.Name, domain.ManualSource)
	return err
}

func (a *App) listSources() error {
	sources, err := a.service.ListSources()
	if err != nil {
		return err
	}
	writer := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(writer, "SOURCE\tTYPE\tSERVERS\tSELECTED"); err != nil {
		return err
	}
	for _, source := range sources {
		kind := "subscription"
		if source.Kind == domain.SourceManual {
			kind = "manual"
		}
		selected := source.Selected
		if selected == "" {
			selected = "-"
		}
		if _, err := fmt.Fprintf(writer, "%s\t%s\t%d\t%s\n", source.Name, kind, source.EndpointCount, selected); err != nil {
			return err
		}
	}
	return writer.Flush()
}

func (a *App) listEndpoints(sourceName string) error {
	endpoints, err := a.service.ListEndpoints(sourceName)
	if err != nil {
		return err
	}
	if len(endpoints) == 0 {
		_, err := fmt.Fprintf(a.out, "No endpoints in %s.\n", sourceName)
		return err
	}
	writer := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(writer, "#\tSELECTED\tNAME\tPROTOCOL\tADDRESS"); err != nil {
		return err
	}
	for _, endpoint := range endpoints {
		selected := ""
		if endpoint.Selected {
			selected = "*"
		}
		if _, err := fmt.Fprintf(writer, "%d\t%s\t%s\t%s\t%s\n", endpoint.Number, selected, endpoint.Name, endpoint.Protocol, endpoint.Address); err != nil {
			return err
		}
	}
	return writer.Flush()
}

func (a *App) use(sourceName string, number int) error {
	result, applyErr := a.service.UseAndPrepare(sourceName, number, a.control, func(mode application.RuntimeMode) error { return a.runtimeCredentials(mode, "", 0) })
	selected := result.Selection
	if selected.EndpointID == "" {
		return applyErr
	}
	if !result.RuntimeObserved && a.control != nil {
		if _, err := fmt.Fprintf(a.out, "Selected [%s] %s, but the runtime state could not be inspected.\n", selected.Source, selected.Name); err != nil {
			return err
		}
		return applyErr
	}
	if !result.ManagerRunning {
		if settings, err := a.service.Settings(); err == nil && settings.PolicyEnabled() && !settings.NeedsProxy() {
			_, err := fmt.Fprintf(a.out, "Selected [%s] %s for proxy actions. Saved routing profile is unchanged; Luch remains stopped.\n", selected.Source, selected.Name)
			return errors.Join(applyErr, err)
		}
		if settings, err := a.service.Settings(); err == nil && settings.Route == domain.RouteDirect {
			_, err := fmt.Fprintf(a.out, "Selected [%s] %s for proxy routing. Saved route remains direct; Luch remains stopped.\n", selected.Source, selected.Name)
			return errors.Join(applyErr, err)
		}
		if _, err := fmt.Fprintf(a.out, "Selected [%s] %s. It will be used on next start.\n", selected.Source, selected.Name); err != nil {
			return err
		}
		return applyErr
	}
	if applyErr != nil {
		if _, err := fmt.Fprintf(a.out, "Selected [%s] %s, but it could not be applied to the running runtime.\n", selected.Source, selected.Name); err != nil {
			return err
		}
		if result.Active != nil {
			if result.Active.Route == domain.RouteProxy && result.Active.EndpointID == "" {
				_, err := fmt.Fprintln(a.out, "Active routing profile is unchanged; the active policy uses no proxy server.")
				return errors.Join(applyErr, err)
			}
			if result.Active.Route == domain.RouteDirect {
				_, err := fmt.Fprintln(a.out, "Active route remains direct; the selected server is saved for proxy routing.")
				return errors.Join(applyErr, err)
			}
			if _, err := fmt.Fprintf(a.out, "Active server remains [%s] %s.\n", result.Active.Source, result.Active.Server); err != nil {
				return err
			}
		}
		return applyErr
	}
	if result.Active != nil && result.Active.Route == domain.RouteDirect {
		_, err := fmt.Fprintf(a.out, "Selected [%s] %s for proxy routing. Active route remains direct.\n", selected.Source, selected.Name)
		return err
	}
	if result.Active != nil && result.Active.Profile != "" && result.Active.Route == domain.RouteProxy {
		_, err := fmt.Fprintf(a.out, "Selected [%s] %s for proxy actions. Active routing profile is unchanged.\n", selected.Source, selected.Name)
		return err
	}
	_, err := fmt.Fprintf(a.out, "Selected and applied [%s] %s.\n", selected.Source, selected.Name)
	return err
}

func (a *App) status() (retErr error) {
	configured, settingsErr := a.service.Status()
	if settingsErr != nil {
		if configured.ProxyAddress == "" {
			return settingsErr
		}
		defer func() { retErr = errors.Join(retErr, settingsErr) }()
		if _, err := fmt.Fprintf(a.out, "Routing error: %v\n", settingsErr); err != nil {
			return err
		}
	}
	var err error
	selected := "none"
	if configured.Selected != nil {
		selected = fmt.Sprintf("[%s] %s", configured.Selected.Source, configured.Selected.Name)
	}
	if a.control == nil {
		_, err = fmt.Fprintf(a.out, "Proxy: %s\nXray: %s\nSelected: %s\n", configured.ProxyAddress, configured.XrayPath, selected)
		return err
	}
	active, err := a.control.Active()
	if err != nil {
		_, writeErr := fmt.Fprintf(a.out, "Configured mode: %s\nActive mode: unknown\n", configured.Route)
		return errors.Join(err, writeErr)
	}
	if err := a.printRouteSummary(application.Settings{Route: configured.Route, Policy: configured.Policy, Profile: configured.Profile}, active); err != nil {
		return err
	}
	if active != nil && active.SSHState != "" {
		if _, err := fmt.Fprintf(a.out, "SSH: %s\n", active.SSHState); err != nil {
			return err
		}
		if active.SSHError != "" {
			if _, err := fmt.Fprintf(a.out, "SSH error: %s\n", active.SSHError); err != nil {
				return err
			}
		}
	}
	if active == nil {
		if _, err = fmt.Fprintf(a.out, "Luch: stopped\nConfigured proxy: %s\nXray: %s\nSelected server: %s\n",
			configured.ProxyAddress, configured.XrayPath, selected); err != nil {
			return err
		}
		residue, err := a.control.StoppedTUNStatus()
		if err != nil {
			return err
		}
		return a.printStoppedTUNStatus(residue)
	}
	if active.Mode == application.RuntimeModeTUN {
		return a.tunStatus(configured, selected, active)
	}
	if active.Route == domain.RouteDirect || active.Route == domain.RouteProxy && active.EndpointID == "" {
		_, err := fmt.Fprintf(a.out, "Luch: running\nActive server: none (direct)\nSelected server: %s\nActive proxy: 127.0.0.1:%d\nConfigured proxy: %s\nActive Xray: %s\nConfigured Xray: %s\n", selected, active.Port, configured.ProxyAddress, active.XrayPath, configured.XrayPath)
		return err
	}
	activeServer := fmt.Sprintf("[%s] %s", active.Source, active.Server)
	serverMatches := configured.Selected != nil &&
		configured.Selected.Source == active.Source &&
		configured.Selected.EndpointID == active.EndpointID
	activeProxy := fmt.Sprintf("127.0.0.1:%d", active.Port)
	proxyMatches := configured.ProxyAddress == activeProxy
	xrayMatches := configured.XrayPath == active.XrayPath
	if serverMatches && proxyMatches && xrayMatches {
		_, err = fmt.Fprintf(a.out, "Luch: running\nServer: %s\nProxy: 127.0.0.1:%d\nXray: %s\n",
			activeServer, active.Port, active.XrayPath)
		return err
	}
	if _, err = fmt.Fprintln(a.out, "Luch: running"); err != nil {
		return err
	}
	if serverMatches {
		if _, err = fmt.Fprintf(a.out, "Server: %s\n", activeServer); err != nil {
			return err
		}
	} else if _, err = fmt.Fprintf(a.out, "Active server: %s\nSelected server: %s (reload required)\n", activeServer, selected); err != nil {
		return err
	}
	if proxyMatches {
		if _, err = fmt.Fprintf(a.out, "Proxy: %s\n", activeProxy); err != nil {
			return err
		}
	} else if _, err = fmt.Fprintf(a.out, "Active proxy: %s\nConfigured proxy: %s (reload required)\n", activeProxy, configured.ProxyAddress); err != nil {
		return err
	}
	if xrayMatches {
		_, err = fmt.Fprintf(a.out, "Xray: %s\n", active.XrayPath)
	} else {
		_, err = fmt.Fprintf(a.out, "Active Xray: %s\nConfigured Xray: %s (reload required)\n", active.XrayPath, configured.XrayPath)
	}
	return err
}

func (a *App) printStoppedTUNStatus(status application.StoppedTUNStatus) error {
	var message string
	switch status.Kind {
	case application.TUNResidueNone:
		return nil
	case application.TUNResidueStaleRecord:
		message = "TUN recovery: stale record; no live Luch network state found."
	case application.TUNResidueOwned:
		message = "TUN recovery: verified Luch-owned residue detected; manual review required."
	case application.TUNResidueSuspicious:
		message = "TUN recovery: suspicious unknown state detected; no cleanup attempted."
	case application.TUNResidueInspectionFailed:
		message = "TUN recovery: inspection failed; no cleanup attempted."
	default:
		return errors.New("unknown stopped TUN recovery state")
	}
	if _, err := fmt.Fprintln(a.out, message); err != nil {
		return err
	}
	if status.InterfacePresent {
		if _, err := fmt.Fprintln(a.out, "TUN interface: luch0 present"); err != nil {
			return err
		}
	}
	if status.IPv4Routes > 0 {
		if _, err := fmt.Fprintf(a.out, "IPv4 TUN routes (main table): %d present\n", status.IPv4Routes); err != nil {
			return err
		}
	}
	if status.IPv6Routes > 0 {
		if _, err := fmt.Fprintf(a.out, "IPv6 TUN routes (main table): %d present\n", status.IPv6Routes); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) run() error {
	if err := a.runtimeCredentials(application.RuntimeModeNormal, "", 0); err != nil {
		return err
	}
	if a.control != nil {
		return a.control.RunForeground()
	}
	settings, err := a.service.Settings()
	if err != nil {
		return err
	}
	if !settings.NeedsProxy() {
		if _, err := fmt.Fprintf(a.out, "Route: %s.\n", settings.Route); err != nil {
			return err
		}
		return a.service.Run(nil)
	}
	return a.service.Run(func(selected application.Selection) error {
		if selected.EndpointID == "" {
			return nil
		}
		_, err := fmt.Fprintf(a.out, "Selected [%s] %s.\n", selected.Source, selected.Name)
		return err
	})
}

func (a *App) start(mode application.RuntimeMode) error {
	if a.control == nil {
		return errors.New("background runtime control is not configured")
	}
	if err := a.runtimeCredentials(mode, "", 0); err != nil {
		return err
	}
	active, err := a.control.Start(mode)
	if err != nil {
		return err
	}
	if active.Mode == application.RuntimeModeTUN {
		dns, err := formatDNSPolicy(active.DNSPolicy)
		if err != nil {
			return err
		}
		ipv4, err := formatRoutingState(active.IPv4Routing)
		if err != nil {
			return err
		}
		ipv6, err := formatRoutingState(active.IPv6Routing)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(a.out,
			"Luch: running\nMode: TUN\nActive server: [%s] %s\nLocal proxy: 127.0.0.1:%d\nTUN interface: %s\nIPv4 TUN routes (main table): %s\nIPv6 TUN routes (main table): %s\nSystem DNS: %s\n",
			active.Source, active.Server, active.Port, active.TUNInterface,
			ipv4, ipv6, dns)
		return err
	}
	if active.Profile != "" && active.Route == domain.RouteProxy {
		_, err := fmt.Fprintf(a.out, "Started proxy on 127.0.0.1:%d (%d rules, default: %s).\n", active.Port, active.RuleCount, active.DefaultRoute)
		return err
	}
	if active.Route == domain.RouteDirect {
		_, err = fmt.Fprintf(a.out, "Started direct on 127.0.0.1:%d.\n", active.Port)
		return err
	}
	_, err = fmt.Fprintf(a.out, "Started [%s] %s on 127.0.0.1:%d.\n", active.Source, active.Server, active.Port)
	return err
}

func (a *App) tunStatus(configured application.Status, selected string, active *application.ActiveRuntime) error {
	dns, err := formatDNSPolicy(active.DNSPolicy)
	if err != nil {
		return err
	}
	ipv4, err := formatRoutingState(active.IPv4Routing)
	if err != nil {
		return err
	}
	ipv6, err := formatRoutingState(active.IPv6Routing)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(a.out, "Luch: running\nMode: TUN\nHealth: %s\n", active.Health); err != nil {
		return err
	}
	activeServer := fmt.Sprintf("[%s] %s", active.Source, active.Server)
	serverMatches := configured.Selected != nil &&
		configured.Selected.Source == active.Source &&
		configured.Selected.EndpointID == active.EndpointID
	if serverMatches {
		if _, err := fmt.Fprintf(a.out, "Server: %s\n", activeServer); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintf(a.out, "Active server: %s\nSelected server: %s (reload required)\n", activeServer, selected); err != nil {
		return err
	}
	activeProxy := fmt.Sprintf("127.0.0.1:%d", active.Port)
	if configured.ProxyAddress == activeProxy {
		if _, err := fmt.Fprintf(a.out, "Local proxy: %s\n", activeProxy); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintf(a.out, "Active local proxy: %s\nConfigured local proxy: %s (reload required)\n", activeProxy, configured.ProxyAddress); err != nil {
		return err
	}
	if configured.XrayPath == active.XrayPath {
		if _, err := fmt.Fprintf(a.out, "Xray: %s\n", active.XrayPath); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintf(a.out, "Active Xray: %s\nConfigured Xray: %s (reload required)\n", active.XrayPath, configured.XrayPath); err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.out,
		"TUN interface: %s\nIPv4 TUN routes (main table): %s\nIPv6 TUN routes (main table): %s\nSystem DNS: %s\n",
		active.TUNInterface, ipv4, ipv6, dns)
	return err
}

func formatDNSPolicy(policy application.DNSPolicy) (string, error) {
	if policy != application.DNSPolicyUnchangedSystem {
		return "", fmt.Errorf("unknown runtime DNS policy %q", policy)
	}
	return "unchanged by Luch", nil
}

func formatRoutingState(state application.RoutingState) (string, error) {
	switch state {
	case application.RoutingInactive, application.RoutingReady, application.RoutingUnavailable,
		application.RoutingDirectByPolicy, application.RoutingFailed:
		return string(state), nil
	default:
		return "", fmt.Errorf("unknown runtime routing state %q", state)
	}
}

func (a *App) stop() error {
	if a.control == nil {
		return errors.New("background runtime control is not configured")
	}
	if err := a.control.Stop(); err != nil {
		return err
	}
	_, err := fmt.Fprintln(a.out, "Stopped.")
	return err
}

func (a *App) reload() error {
	if err := a.runtimeCredentials(application.RuntimeModeNormal, "", 0); err != nil {
		return err
	}
	if a.control == nil {
		return errors.New("background runtime control is not configured")
	}
	active, err := a.control.Reload()
	if err != nil {
		return err
	}
	if active.Profile != "" && active.Route == domain.RouteProxy {
		_, err := fmt.Fprintf(a.out, "Reloaded proxy on 127.0.0.1:%d (%d rules, default: %s).\n", active.Port, active.RuleCount, active.DefaultRoute)
		return err
	}
	if active.Route == domain.RouteDirect {
		_, err := fmt.Fprintf(a.out, "Reloaded direct on 127.0.0.1:%d.\n", active.Port)
		return err
	}
	_, err = fmt.Fprintf(a.out, "Reloaded [%s] %s on 127.0.0.1:%d.\n", active.Source, active.Server, active.Port)
	return err
}

func (a *App) logs() error {
	if a.control == nil {
		return errors.New("background runtime control is not configured")
	}
	value, err := a.control.Logs()
	if err != nil {
		return err
	}
	if value == "" {
		_, err = fmt.Fprintln(a.out, "No logs.")
		return err
	}
	_, err = fmt.Fprint(a.out, value)
	return err
}

func (a *App) config(args []string) error {
	if len(args) == 1 && args[0] == "validate" {
		if err := a.service.ValidateConfiguration(); err != nil {
			return err
		}
		_, err := fmt.Fprintln(a.out, "Configuration is valid.")
		return err
	}
	if len(args) == 1 && args[0] == "migrate" {
		if err := a.service.MigrateRouting(); err != nil {
			return err
		}
		_, err := fmt.Fprintln(a.out, "Routing profile files are ready. Run luch route profile to see paths and validity. No runtime changes were applied.")
		return err
	}
	if len(args) == 1 && args[0] == "show" {
		settings, err := a.service.BaseSettings()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(a.out, "Port: %d\nXray: %s\nCheck target: %s\n", settings.Port, settings.XrayPath, settings.CheckURL)
		return err
	}
	if len(args) == 3 && args[0] == "set" && args[1] == "port" {
		port, err := positiveNumber(args[2])
		if err != nil {
			return err
		}
		if err := a.service.SetPort(port); err != nil {
			return err
		}
		_, err = fmt.Fprintf(a.out, "Set proxy port to %d. Run luch reload if Luch is running.\n", port)
		return err
	}
	return usage("usage: luch config show|validate|migrate | luch config set port NUMBER")
}

func (a *App) check(args []string) error {
	var (
		summary application.CheckSummary
		err     error
	)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(args) > 2 {
		return usage("usage: luch check [SOURCE [NUMBER]]")
	}
	source, number := "", 0
	if len(args) > 0 {
		source = args[0]
	}
	if len(args) > 1 {
		number, err = positiveNumber(args[1])
		if err != nil {
			return err
		}
	}
	started, promptBefore := time.Now(), a.promptTime
	inputCtx, inputCancel := context.WithTimeout(ctx, application.CheckWorkBudget)
	if a.control != nil {
		var active *application.ActiveRuntime
		var inspectErr error
		if control, ok := a.control.(interface {
			ActiveContext(context.Context) (*application.ActiveRuntime, error)
		}); ok {
			active, inspectErr = control.ActiveContext(inputCtx)
		} else {
			active, inspectErr = a.control.Active()
		}
		if inspectErr != nil {
			inputCancel()
			return inspectErr
		}
		if active != nil && active.Mode == application.RuntimeModeTUN {
			inputCancel()
			return errors.New("luch check is unavailable while TUN mode is active; stop Luch and retry")
		}
	}
	endpoints, inputErr := a.service.InputEndpointsContext(inputCtx, source, number)
	inputCancel()
	if inputErr != nil {
		return inputErr
	}
	if err := a.acquireSSH(ctx, endpoints, nil, started.Add(application.CheckWorkBudget)); err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, started.Add(application.CheckWorkBudget+a.promptTime-promptBefore))
	defer cancel()
	switch len(args) {
	case 0:
		summary, err = a.service.CheckSelected(ctx, a.control)
	case 1:
		summary, err = a.service.CheckSource(ctx, args[0], a.control)
	case 2:
		number, numberErr := positiveNumber(args[1])
		if numberErr != nil {
			return numberErr
		}
		summary, err = a.service.CheckEndpoint(ctx, args[0], number, a.control)
	default:
		return usage("usage: luch check [SOURCE [NUMBER]]")
	}
	if len(summary.Results) == 0 {
		return err
	}
	if printErr := a.printCheckSummary(summary); printErr != nil {
		return printErr
	}
	return err
}

func (a *App) printCheckSummary(summary application.CheckSummary) error {
	if _, err := fmt.Fprintf(a.out, "Target: %s\n", summary.TargetHost); err != nil {
		return err
	}
	writer := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(writer, "#\tSERVER\tSTATUS\tLATENCY/FAILURE"); err != nil {
		return err
	}
	for _, result := range summary.Results {
		detail := string(result.Failure)
		if result.Status == application.ProbeStatusReady {
			latency := result.Latency.Round(time.Millisecond)
			if result.Latency > 0 && latency == 0 {
				latency = time.Millisecond
			}
			detail = latency.String()
		}
		if _, err := fmt.Fprintf(writer, "%d\t[%s] %s\t%s\t%s\n", result.Number, result.Source, result.Name, result.Status, detail); err != nil {
			return err
		}
	}
	if err := writer.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(a.out, "Ready: %d; failed: %d.\n", summary.Succeeded, summary.Failed)
	return err
}

func (a *App) remove(name string) error {
	if !domain.ValidName(name) {
		return usage("NAME must contain 1-32 ASCII letters, digits, '_' or '-'")
	}
	if err := a.service.RequireManual(name); err != nil {
		return err
	}
	confirmed, err := a.confirm(fmt.Sprintf("Remove %s? [y/N]: ", name))
	if err != nil {
		return err
	}
	if !confirmed {
		_, err := fmt.Fprintln(a.out, "Cancelled.")
		return err
	}
	if err := a.service.RemoveManual(name); err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.out, "Removed %s.\n", name)
	return err
}

func (a *App) sub(args []string) error {
	if len(args) == 0 {
		return usage("usage: luch sub <add|update|remove> NAME")
	}
	switch args[0] {
	case "add":
		if len(args) != 2 {
			return usage("usage: luch sub add NAME")
		}
		return a.subAdd(args[1])
	case "update":
		if len(args) != 2 {
			return usage("usage: luch sub update NAME")
		}
		return a.subUpdate(args[1])
	case "remove":
		if len(args) != 2 {
			return usage("usage: luch sub remove NAME")
		}
		return a.subRemove(args[1])
	default:
		return usage("unknown subcommand %q; use add, update, or remove", args[0])
	}
}

func (a *App) subAdd(name string) error {
	if !domain.ValidName(name) || name == domain.ManualSource {
		return usage("NAME must contain 1-32 ASCII letters, digits, '_' or '-' and must not be manual")
	}
	if err := a.service.CanAddSubscription(name); err != nil {
		return err
	}
	rawURL, err := a.readSecret("Subscription URL: ")
	if err != nil {
		return err
	}
	result, err := a.service.AddSubscription(context.Background(), name, rawURL)
	if err != nil {
		return err
	}
	return a.printSubscriptionResult("Added", result)
}

func (a *App) subUpdate(name string) error {
	if !domain.ValidName(name) || name == domain.ManualSource {
		return usage("NAME must identify a subscription source")
	}
	result, err := a.service.UpdateSubscription(context.Background(), name)
	if err != nil {
		return err
	}
	return a.printSubscriptionResult("Updated", result)
}

func (a *App) subRemove(name string) error {
	if !domain.ValidName(name) || name == domain.ManualSource {
		return usage("NAME must identify a subscription source")
	}
	if err := a.service.RequireSubscription(name); err != nil {
		return err
	}
	confirmed, err := a.confirm(fmt.Sprintf("Remove subscription %s? [y/N]: ", name))
	if err != nil {
		return err
	}
	if !confirmed {
		_, err := fmt.Fprintln(a.out, "Cancelled.")
		return err
	}
	if err := a.service.RemoveSubscription(name); err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.out, "Removed subscription %s.\n", name)
	return err
}

func (a *App) printSubscriptionResult(action string, result application.SubscriptionResult) error {
	if result.Skipped == 0 {
		_, err := fmt.Fprintf(a.out, "%s %s: %d VLESS endpoints.\n", action, result.Name, result.Endpoints)
		return err
	}
	_, err := fmt.Fprintf(a.out, "%s %s: %d VLESS endpoints; skipped %d unsupported or invalid entries.\n", action, result.Name, result.Endpoints, result.Skipped)
	return err
}

func (a *App) confirm(prompt string) (bool, error) {
	if _, err := fmt.Fprint(a.errOut, prompt); err != nil {
		return false, err
	}
	line, err := a.input.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("read confirmation: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	default:
		return false, nil
	}
}

func (a *App) help() error {
	_, err := fmt.Fprint(a.out, `luch — a small Xray proxy manager

Available commands:
  luch add [--type auto|vless|ssh] NAME
                            add a standalone server to manual
                            auto (default): parse the share link from stdin
                            ssh: terminal form or JSON stdin (docs/SSH.md)
  luch list                 list sources and endpoint counts
  luch list SOURCE          list endpoints from one source
  luch use SOURCE NUMBER    select an endpoint
  luch status               show effective proxy settings and selection
  luch start                start Luch in the background
  luch start --tun          start explicit TUN mode in the background
  luch stop                 stop the running Luch manager
  luch reload               apply selected server and runtime settings
  luch route [direct|proxy]  show or switch the global mode
  luch route profile [NAME] list profiles, paths and validity; or select one
                            proxy mode applies the selected profile
  luch route add NAME       create an editable profile template, never overwrite
  luch route path [NAME]    print the profile file path (default: selected)
  luch route remove NAME    delete an unused profile file
  luch route --help         routing instructions and a complete .ru example
  luch logs                 show bounded lifecycle diagnostics
  luch check                test the selected server through Xray and HTTPS
  luch check SOURCE         test every server in a source
  luch check SOURCE NUMBER  test one server without selecting it
  luch run                  run Xray in the foreground
  luch config show          show effective runtime configuration
  luch config validate      validate config and all profile files, without changes
  luch config migrate       back up and migrate routing to separate profile files
  luch config set port N    set the local proxy port
  luch remove NAME          remove a manual endpoint
  luch sub add NAME         add a named subscription
  luch sub update NAME      refresh a subscription
  luch sub remove NAME      remove a subscription
  luch version              show the build version

`)
	return err
}

func usage(format string, args ...any) error {
	return usageError{message: fmt.Sprintf(format, args...)}
}

func positiveNumber(value string) (int, error) {
	number, err := strconv.Atoi(value)
	if err != nil || number < 1 {
		return 0, usage("NUMBER must be a positive integer")
	}
	return number, nil
}
