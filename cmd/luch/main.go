package main

import (
	"fmt"
	"os"

	"luch/internal/application"
	"luch/internal/background"
	"luch/internal/cli"
	"luch/internal/protocol/vless"
	"luch/internal/storage"
	"luch/internal/subscription"
	"luch/internal/xray"
)

var version = "dev"

type program struct {
	app     *cli.App
	control *background.Controller
}

func main() {
	routeHelp := len(os.Args) >= 3 && os.Args[1] == "route" && (os.Args[len(os.Args)-1] == "--help" || os.Args[len(os.Args)-1] == "-h")
	if routeHelp || len(os.Args) == 1 || len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version" || os.Args[1] == "help" || os.Args[1] == "--help" || os.Args[1] == "-h") {
		app := cli.New(nil, os.Stdin, os.Stdout, os.Stderr, buildVersion(), nil)
		if err := app.Run(os.Args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "luch: %v\n", err)
			os.Exit(cli.ExitCode(err))
		}
		return
	}
	program, err := buildProgram()
	if err != nil {
		fmt.Fprintf(os.Stderr, "luch: %v\n", err)
		os.Exit(1)
	}
	if mode, ok := background.BackgroundEntrypointMode(os.Args[1:]); ok {
		ready := os.NewFile(uintptr(3), "luch-readiness")
		if ready == nil {
			fmt.Fprintln(os.Stderr, "luch: background readiness descriptor is missing")
			os.Exit(1)
		}
		defer ready.Close()
		credentials := os.NewFile(uintptr(4), "luch-credentials")
		if credentials == nil {
			fmt.Fprintln(os.Stderr, "luch: missing private credential pipe")
			os.Exit(1)
		}
		if err := program.control.ImportCredentials(credentials); err != nil {
			credentials.Close()
			fmt.Fprintf(os.Stderr, "luch: %v\n", err)
			os.Exit(1)
		}
		credentials.Close()
		if err := program.control.ServeBackground(ready, mode); err != nil {
			fmt.Fprintf(os.Stderr, "luch: %v\n", err)
			os.Exit(cli.ExitCode(err))
		}
		return
	}
	if err := program.app.Run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "luch: %v\n", err)
		os.Exit(cli.ExitCode(err))
	}
}

func buildProgram() (*program, error) {
	paths, err := storage.DefaultPaths()
	if err != nil {
		return nil, err
	}
	settings := storage.NewConfigStore(paths.ConfigFile)
	runtime := xray.NewRuntime(paths.RuntimeDir, paths.XrayConfig, os.Stdout, os.Stderr)
	service := application.NewService(
		storage.NewStore(paths),
		application.EndpointParserFunc(vless.Parse),
		subscription.NewLoader(storage.NewSubscriptionIdentityStore(paths.SubscriptionIdentityFile)),
		runtime,
		runtime,
		settings,
	)
	control := background.NewController(paths, service, os.Stdout, os.Stderr)
	control.SetVersion(buildVersion())
	return &program{
		app:     cli.NewControlledTerminal(service, control, os.Stdin, os.Stdout, os.Stderr, buildVersion()),
		control: control,
	}, nil
}
