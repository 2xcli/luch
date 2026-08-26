# Luch

Luch is a small Linux CLI that turns VLESS share links into a local Xray proxy. It keeps endpoint selection and Xray process management simple, runs in the foreground, and does not modify services, shell files, routing, or desktop settings.

Current status: direct VLESS links, named subscriptions, source-first listing, selection, removal, local runtime checks, Xray rendering, and `luch run` work. Hot switching, fallback, and additional protocols are planned.

## Requirements and build

- Go 1.26 to build Luch.
- A separately installed `xray` executable at runtime. Luch does not install or update Xray.

```sh
go build -trimpath -o ./luch ./cmd/luch
install -Dm755 ./luch ~/.local/bin/luch
```

The Go module name is intentionally `luch`. It is not tied to a GitHub username or repository URL, so moving the repository does not require rewriting internal imports.

## Quick start

```sh
luch add home
luch sub add main
luch list
luch list main
luch use main 1
luch status
luch check
luch run
```

`luch add NAME` asks for one VLESS link through hidden terminal input. The link does not appear in command arguments or normal output. Manually added endpoints belong to the reserved `manual` source.

`luch list` shows only source summaries. `luch list SOURCE` shows endpoints from that source, and `luch use SOURCE NUMBER` selects one by its current displayed number. Durable selection uses endpoint identity, not that number.

`luch sub add NAME` asks for an HTTPS subscription URL through hidden terminal input. It accepts plain-text and base64 share-link lists, imports supported VLESS endpoints, and reports only how many unsupported or invalid entries were skipped. The URL is stored in the same private state as endpoint credentials and is never printed by normal commands.

```sh
luch sub update main
luch sub remove main
```

Updating atomically replaces only that subscription and retains the selected endpoint when its stable identity is still present. Removal asks for confirmation. The downloader uses bounded redirects, an in-memory cookie jar, strict size and entry limits, and a v2rayN-compatible link-list request for subscription panels that negotiate their response by client.

`luch run` validates a private generated configuration with Xray, then keeps Xray in the foreground. Stop it with `Ctrl+C` or a supervisor signal. A `luch use` made while it is running takes effect after `luch run` is restarted; hot switching is not implemented yet.

`luch check` validates the selected endpoint, finds the configured Xray executable, runs Xray's short `run -test` configuration check, and checks that the configured loopback TCP/UDP port is available. `luch check SOURCE NUMBER` checks another displayed endpoint without selecting it. Check does not launch the proxy, download subscriptions, or change durable state; it fails if `luch run` already owns the runtime or port.

## Configuration and files

Configuration is optional. Without it, Luch listens on `127.0.0.1:10808` and discovers `xray` through `PATH`.

`~/.config/luch/config.json`:

```json
{
  "port": 10808,
  "xray_path": "xray"
}
```

Only `port` and `xray_path` are accepted. The listen address is intentionally fixed to loopback.

- Durable catalog and private subscription URLs: `~/.local/share/luch/state.json`.
- Runtime files: `$XDG_RUNTIME_DIR/luch/`, or `~/.local/state/luch/runtime/` when `XDG_RUNTIME_DIR` is absent.
- Secret-bearing directories and files use owner-only permissions. The generated `xray.json` is removed after Xray exits or a check finishes.

## Connect applications

Xray accepts SOCKS5 and HTTP proxy clients on the same default endpoint:

```text
127.0.0.1:10808
```

- Telegram Desktop: custom SOCKS5 proxy, host `127.0.0.1`, port `10808`.
- Chromium: `chromium --proxy-server="socks5://127.0.0.1:10808"`.
- Firefox and Zen: manual SOCKS v5 proxy at `127.0.0.1:10808`; enable DNS through SOCKS v5.
- Other GUI programs: configure either SOCKS5 or HTTP proxy at the same address when the program supports it.

For proxy-aware terminal programs, create an optional file such as `~/.config/luch/proxy.env`:

```sh
export http_proxy=http://127.0.0.1:10808
export https_proxy=http://127.0.0.1:10808
export all_proxy=socks5h://127.0.0.1:10808
export HTTP_PROXY=http://127.0.0.1:10808
export HTTPS_PROXY=http://127.0.0.1:10808
export ALL_PROXY=socks5h://127.0.0.1:10808
```

Load it in the current Bash or Zsh session:

```sh
. ~/.config/luch/proxy.env
```

Adding that line to `.bashrc` or `.zshrc` enables it for every interactive shell, but proxy-aware commands will lose network access whenever nothing is listening on port `10808`. Per-session loading is safer while experimenting. These variables do not configure Telegram or browsers.

## Supervisors

Luch does not daemonize. A supervisor only needs to execute:

```sh
exec /home/USER/.local/bin/luch run
```

Run it as the unprivileged user who owns the Luch configuration and state. In runit, `chpst -u USER:USER` means “switch to this user and group before starting Luch”; systemd provides the equivalent through `User=USER`. Luch itself never calls either service manager.

## VLESS compatibility

The current renderer supports RAW/TCP, WebSocket, gRPC `gun` and `multi`, HTTPUpgrade, XHTTP, and mKCP, with `none`, TLS, or compatible REALITY security. Every launch runs `xray run -test` before starting the child. Generated configurations are tested with Xray 26.3.27; this is a compatibility fact, not a recommendation to skip Xray security updates.

Unsupported or unknown link fields are rejected instead of silently discarded. In particular, current Xray removed the old `type=http` transport. Luch supports basic mKCP `mtu`/`tti`, but currently rejects old `seed`/`headerType` and arbitrary JSON-bearing `fm`/`extra` fields.

## Development checks

```sh
go test ./...
go test -race ./...
go vet ./...
go build -trimpath -o ./luch ./cmd/luch
LUCH_XRAY_INTEGRATION=1 go test ./internal/xray -run TestGeneratedConfigsAcceptedByInstalledXray
```

Never commit real VLESS links, subscription URLs, UUIDs, private keys, generated Xray configs, logs, PID files, or subscription caches.

## License

Luch is licensed under the [MIT License](LICENSE). Xray remains a separate program under its own license.
