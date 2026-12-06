package cli

import (
	"bufio"
	"context"
	"encoding/json"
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
	_, err = a.service.AddManual(name, link)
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
		if applyErr == nil {
			return nil
		}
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
	return a.printTUNWarning(result.Active)
}

func (a *App) status() (retErr error) {
	configured, settingsErr := a.service.Status()
	var active *application.ActiveRuntime
	var err error
	if configured.ProxyAddress == "" && settingsErr != nil {
		return settingsErr
	}
	if a.control != nil {
		active, err = a.control.Active()
		if err != nil {
			_, writeErr := fmt.Fprintf(a.out, "Luch: unknown\nConfigured route: %s\n", configured.Route)
			if writeErr == nil {
				writeErr = a.printServerStatus(configured, nil)
			}
			return errors.Join(err, writeErr, settingsErr)
		}
	}
	if settingsErr != nil {
		label := "Routing error"
		if active != nil && active.Mode == application.RuntimeModeTUN {
			label = "Normal routing error"
		} else {
			defer func() { retErr = errors.Join(retErr, settingsErr) }()
		}
		if _, err := fmt.Fprintf(a.out, "%s: %v\n", label, settingsErr); err != nil {
			return err
		}
	}
	if a.control == nil {
		if _, err = fmt.Fprintf(a.out, "Route: %s\n", configured.Route); err != nil {
			return err
		}
		if configured.Route == domain.RouteProxy && configured.Profile != "" {
			if _, err = fmt.Fprintf(a.out, "Profile: %s\n", configuredProfileSummary(application.Settings{Route: configured.Route, Policy: configured.Policy, Profile: configured.Profile})); err != nil {
				return err
			}
		}
		if err := a.printServerStatus(configured, nil); err != nil {
			return err
		}
		_, err = fmt.Fprintf(a.out, "Listen: %s\n", configured.ProxyAddress)
		return err
	}
	settings := application.Settings{Route: configured.Route, Policy: configured.Policy, Profile: configured.Profile}
	if active == nil {
		if _, err = fmt.Fprintln(a.out, "Luch: stopped"); err != nil {
			return err
		}
		if err := a.printStatusRouteSummary(settings, nil); err != nil {
			return err
		}
		if err := a.printServerStatus(configured, nil); err != nil {
			return err
		}
		if _, err = fmt.Fprintf(a.out, "Listen: %s (on start)\n", configured.ProxyAddress); err != nil {
			return err
		}
		residue, err := a.control.StoppedTUNStatus()
		if err != nil {
			return err
		}
		return a.printStoppedTUNStatus(residue)
	}
	if _, err = fmt.Fprintln(a.out, "Luch: running"); err != nil {
		return err
	}
	if active.Mode == application.RuntimeModeTUN {
		if _, err = fmt.Fprintln(a.out, "Mode: TUN"); err != nil {
			return err
		}
	}
	if err := a.printStatusRouteSummary(settings, active); err != nil {
		return err
	}
	if active.Mode == application.RuntimeModeTUN {
		return a.tunStatus(configured, active)
	}
	if err := a.printServerStatus(configured, active); err != nil {
		return err
	}
	if err := a.printListenerStatus(configured.ProxyAddress, active.Port); err != nil {
		return err
	}
	if err := a.printXrayDifference(configured.XrayPath, active.XrayPath); err != nil {
		return err
	}
	return a.printSSHStatus(active)
}

func (a *App) printServerStatus(configured application.Status, active *application.ActiveRuntime) error {
	selected := "none"
	if configured.Selected != nil {
		selected = fmt.Sprintf("[%s] %s", configured.Selected.Source, configured.Selected.Name)
	}
	if _, err := fmt.Fprintf(a.out, "Server: %s\n", selected); err != nil {
		return err
	}
	if active == nil || active.EndpointID == "" || active.Route == domain.RouteDirect {
		return nil
	}
	if configured.Selected != nil && configured.Selected.Source == active.Source &&
		configured.Selected.EndpointID == active.EndpointID {
		return nil
	}
	_, err := fmt.Fprintf(a.out, "Active server: [%s] %s (reload required)\n", active.Source, active.Server)
	return err
}

func (a *App) printStatusRouteSummary(settings application.Settings, active *application.ActiveRuntime) error {
	configured := settings.GlobalMode()
	if active == nil {
		if _, err := fmt.Fprintf(a.out, "Next route: %s\n", configured); err != nil {
			return err
		}
		if configured == domain.RouteProxy && settings.Profile != "" {
			_, err := fmt.Fprintf(a.out, "Next profile: %s\n", configuredProfileSummary(settings))
			return err
		}
		return nil
	}
	if active.LegacyRouting {
		_, err := fmt.Fprintf(a.out, "Route: unknown (older manager)\nPending route: %s (upgrade required)\n", configured)
		return err
	}
	if active.Mode == application.RuntimeModeTUN {
		if _, err := fmt.Fprintf(a.out, "Route: proxy (all TUN traffic)\nNormal route: %s\n", configured); err != nil {
			return err
		}
		if settings.Profile != "" {
			_, err := fmt.Fprintf(a.out, "Normal profile: %s\n", configuredProfileSummary(settings))
			return err
		}
		return nil
	}
	current := active.Route.Effective()
	if _, err := fmt.Fprintf(a.out, "Route: %s\n", current); err != nil {
		return err
	}
	if current == domain.RouteProxy && active.Profile != "" {
		if _, err := fmt.Fprintf(a.out, "Profile: %s\n", profileSummary(active.Profile, active.RuleCount, active.DefaultRoute)); err != nil {
			return err
		}
	}
	if settings.MatchesActiveRoute(active) {
		return nil
	}
	if configured != current {
		if _, err := fmt.Fprintf(a.out, "Pending route: %s (reload required)\n", configured); err != nil {
			return err
		}
	}
	if configured == domain.RouteProxy && (configured != current || settings.Profile != active.Profile || settings.PolicyEnabled() && settings.Policy.Fingerprint() != active.PolicyFingerprint) {
		_, err := fmt.Fprintf(a.out, "Pending profile: %s (reload required)\n", configuredProfileSummary(settings))
		return err
	}
	return nil
}

func configuredProfileSummary(settings application.Settings) string {
	if settings.Policy == nil {
		return settings.Profile
	}
	return profileSummary(settings.Profile, len(settings.Policy.Rules), settings.Policy.Default)
}

func profileSummary(name string, ruleCount int, defaultRoute domain.RouteMode) string {
	if !defaultRoute.ActionValid() {
		return name
	}
	ruleLabel := "rules"
	if ruleCount == 1 {
		ruleLabel = "rule"
	}
	return fmt.Sprintf("%s (%d %s, default: %s)", name, ruleCount, ruleLabel, defaultRoute)
}

func (a *App) printListenerStatus(configured string, activePort int) error {
	active := fmt.Sprintf("127.0.0.1:%d", activePort)
	if configured == active {
		_, err := fmt.Fprintf(a.out, "Listen: %s\n", active)
		return err
	}
	_, err := fmt.Fprintf(a.out, "Listen: %s\nPending listen: %s (reload required)\n", active, configured)
	return err
}

func (a *App) printXrayDifference(configured, active string) error {
	if configured == active {
		return nil
	}
	_, err := fmt.Fprintf(a.out, "Active Xray: %s\nPending Xray: %s (reload required)\n", active, configured)
	return err
}

func (a *App) printSSHStatus(active *application.ActiveRuntime) error {
	if active.SSHState == "" {
		return nil
	}
	if _, err := fmt.Fprintf(a.out, "SSH: %s\n", active.SSHState); err != nil {
		return err
	}
	if active.SSHError == "" {
		return nil
	}
	_, err := fmt.Fprintf(a.out, "SSH error: %s\n", active.SSHError)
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
		if _, err := formatDNSPolicy(active.DNSPolicy); err != nil {
			return err
		}
		if _, err := formatRoutingState(active.IPv4Routing); err != nil {
			return err
		}
		if _, err := formatRoutingState(active.IPv6Routing); err != nil {
			return err
		}
	}
	return a.printTUNWarning(&active)
}

func (a *App) printTUNWarning(active *application.ActiveRuntime) error {
	if active == nil || active.Mode != application.RuntimeModeTUN || active.Health != application.RuntimeHealthDegraded {
		return nil
	}
	message := "TUN is running with degraded health; inspect luch status and luch logs."
	if active.IPv4Routing != application.RoutingFailed && active.IPv6Routing != application.RoutingFailed {
		message = "Startup HTTPS check timed out; TUN remains running. See luch logs."
	}
	_, err := fmt.Fprintln(a.errOut, message)
	return err
}

func (a *App) tunStatus(configured application.Status, active *application.ActiveRuntime) error {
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
	if _, err := fmt.Fprintf(a.out, "Health: %s\n", active.Health); err != nil {
		return err
	}
	if active.Health == application.RuntimeHealthDegraded &&
		active.IPv4Routing != application.RoutingFailed && active.IPv6Routing != application.RoutingFailed {
		if _, err := fmt.Fprintln(a.out, "Startup HTTPS check: timed out; TUN remains running (see luch logs)"); err != nil {
			return err
		}
	}
	if err := a.printServerStatus(configured, active); err != nil {
		return err
	}
	if err := a.printListenerStatus(configured.ProxyAddress, active.Port); err != nil {
		return err
	}
	if err := a.printXrayDifference(configured.XrayPath, active.XrayPath); err != nil {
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
	return a.control.Stop()
}

func (a *App) reload() error {
	if a.control == nil {
		return errors.New("background runtime control is not configured")
	}
	active, err := a.control.Active()
	if err != nil {
		return err
	}
	if active == nil {
		return errors.New("Luch is not running")
	}
	if err := a.runtimeCredentials(active.Mode, "", 0); err != nil {
		return err
	}
	result, err := a.control.Reload()
	if err != nil {
		return err
	}
	return a.printTUNWarning(&result)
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
		return a.service.ValidateConfiguration()
	}
	if len(args) == 1 && args[0] == "migrate" {
		return a.service.MigrateRouting()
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
		_, err = fmt.Fprintln(a.out, "Run luch reload if Luch is running.")
		return err
	}
	return usage("usage: luch config show|validate|migrate | luch config set port NUMBER")
}

func (a *App) check(args []string) error {
	var (
		summary application.CheckSummary
		err     error
	)
	const checkUsage = "usage: luch check [--json] [SOURCE [NUMBER]]"
	jsonOutput := false
	positional := make([]string, 0, len(args))
	for _, arg := range args {
		if arg == "--json" && !jsonOutput {
			jsonOutput = true
		} else if strings.HasPrefix(arg, "-") {
			return usage(checkUsage)
		} else {
			positional = append(positional, arg)
		}
	}
	args = positional
	if len(args) > 2 {
		return usage(checkUsage)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Let broken stdout return EPIPE so its writer error can cancel and clean up.
	// SIGPIPE itself may come from an unrelated pipe and must not cancel probes.
	brokenPipe := make(chan os.Signal, 1)
	signal.Notify(brokenPipe, syscall.SIGPIPE)
	defer signal.Stop(brokenPipe)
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
	output := checkOutput{out: a.out}
	var observer *application.CheckObserver
	if !jsonOutput {
		observer = &application.CheckObserver{Start: output.start, Result: output.result}
	}
	switch len(args) {
	case 0:
		summary, err = a.service.CheckSelected(ctx, a.control, observer)
	case 1:
		summary, err = a.service.CheckSource(ctx, args[0], a.control, observer)
	case 2:
		number, numberErr := positiveNumber(args[1])
		if numberErr != nil {
			return numberErr
		}
		summary, err = a.service.CheckEndpoint(ctx, args[0], number, a.control, observer)
	default:
		return usage(checkUsage)
	}
	if jsonOutput && len(summary.Results) > 0 {
		return errors.Join(err, a.printCheckJSON(summary))
	}
	if len(summary.Results) == 0 || output.err != nil {
		return err
	}
	return errors.Join(err, output.write("Ready: %d; failed: %d.\n", summary.Succeeded, summary.Failed))
}

type checkOutput struct {
	out         io.Writer
	err         error
	numberWidth int
	serverWidth int
}

func (o *checkOutput) start(targetHost string, rows []application.ProbeResult) error {
	o.numberWidth, o.serverWidth = 1, len("SERVER")
	for _, row := range rows {
		o.numberWidth = max(o.numberWidth, len(strconv.Itoa(row.Number)))
		// Match tabwriter's existing rune-count convention, not byte lengths.
		o.serverWidth = max(o.serverWidth, len([]rune(checkServer(row))))
	}
	if err := o.write("Target: %s\n", targetHost); err != nil {
		return err
	}
	return o.write("%-*s  %-*s  %-6s  %s\n", o.numberWidth, "#", o.serverWidth, "SERVER", "STATUS", "LATENCY/FAILURE")
}

func (o *checkOutput) result(result application.ProbeResult) error {
	detail := string(result.Failure)
	if result.Status == application.ProbeStatusReady {
		detail = checkLatency(result.Latency).String()
	}
	return o.write("%-*d  %-*s  %-6s  %s\n", o.numberWidth, result.Number, o.serverWidth, checkServer(result), result.Status, detail)
}

func (o *checkOutput) write(format string, args ...any) error {
	if o.err != nil {
		return o.err
	}
	line := fmt.Sprintf(format, args...)
	n, err := io.WriteString(o.out, line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	o.err = err
	return o.err
}

func checkServer(result application.ProbeResult) string {
	return fmt.Sprintf("[%s] %s", result.Source, result.Name)
}

func checkLatency(latency time.Duration) time.Duration {
	rounded := latency.Round(time.Millisecond)
	if latency > 0 && rounded == 0 {
		return time.Millisecond
	}
	return rounded
}

const checkJSONSchemaVersion = 1

type checkJSONResult struct {
	Source    string                    `json:"source"`
	Number    int                       `json:"number"`
	Name      string                    `json:"name"`
	Status    application.ProbeStatus   `json:"status"`
	LatencyMS *int64                    `json:"latency_ms"`
	Failure   *application.ProbeFailure `json:"failure"`
}

func (a *App) printCheckJSON(summary application.CheckSummary) error {
	output := struct {
		SchemaVersion int               `json:"schema_version"`
		TargetHost    string            `json:"target_host"`
		Results       []checkJSONResult `json:"results"`
		Succeeded     int               `json:"succeeded"`
		Failed        int               `json:"failed"`
	}{
		SchemaVersion: checkJSONSchemaVersion, TargetHost: summary.TargetHost,
		Results:   make([]checkJSONResult, 0, len(summary.Results)),
		Succeeded: summary.Succeeded, Failed: summary.Failed,
	}
	for _, result := range summary.Results {
		row := checkJSONResult{Source: result.Source, Number: result.Number, Name: result.Name, Status: result.Status}
		if result.Status == application.ProbeStatusReady {
			latency := checkLatency(result.Latency).Milliseconds()
			row.LatencyMS = &latency
		} else {
			failure := result.Failure
			row.Failure = &failure
		}
		output.Results = append(output.Results, row)
	}
	data, err := json.Marshal(output)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	n, err := a.out.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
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
	return a.service.RemoveManual(name)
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
	return a.printSubscriptionWarnings(result)
}

func (a *App) subUpdate(name string) error {
	if !domain.ValidName(name) || name == domain.ManualSource {
		return usage("NAME must identify a subscription source")
	}
	result, err := a.service.UpdateSubscription(context.Background(), name)
	if err != nil {
		return err
	}
	return a.printSubscriptionWarnings(result)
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
	return a.service.RemoveSubscription(name)
}

func (a *App) printSubscriptionWarnings(result application.SubscriptionResult) error {
	if result.Skipped == 0 {
		return nil
	}
	_, err := fmt.Fprintf(a.out, "Subscription %s: skipped %d unsupported or invalid entries.\n", result.Name, result.Skipped)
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
  luch status               show runtime, routing and selected server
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
  luch route --help         setup and examples for domains, zones, IPs and networks
  luch logs                 show bounded lifecycle diagnostics
  luch check                test the selected server through Xray and HTTPS
  luch check SOURCE         test every server in a source
  luch check SOURCE NUMBER  test one server without selecting it
  luch check --json [SOURCE [NUMBER]]
                            print one final schema-versioned JSON result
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
