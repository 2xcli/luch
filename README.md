# Luch

Luch is a small Linux CLI that turns VLESS share links into a local Xray proxy. It supports a foreground Xray process, a detached per-user manager, transactional server switching, and an explicit Linux TUN mode. Normal mode listens only on loopback and does not change routes, DNS, services, shell files, or desktop settings.

Current protocol support is VLESS. Xray is a separate runtime dependency: Luch discovers and validates it but does not install or update it.

## Requirements

- Go 1.26 to build Luch.
- A separately installed `xray` executable available through `PATH` or `xray_path`.
- Linux 5.10 or newer on x86_64 for the initial TUN runtime baseline.
- Xray 26.6.22 or newer for TUN. Older Xray versions can still be used in normal mode when their generated configuration passes validation.

## Build and install

Build both repository binaries from the project root:

```sh
go build -trimpath -o ./luch ./cmd/luch
go build -trimpath -o ./luch-tun-helper ./cmd/luch-tun-helper
```

Install the ordinary unprivileged CLI for the current user:

```sh
install -Dm755 ./luch ~/.local/bin/luch
luch version
```

Building `luch-tun-helper` does not install or authorize it. The helper is a separate privileged deployment artifact, not a second command for ordinary use.

### Current TUN installation gate

The repository does not yet provide the reviewed install, upgrade, and uninstall procedure for the helper. The target contract is a protected `/usr/libexec/luch/luch-tun-helper`, owned by `root:luch`, mode `0750`, with exactly `cap_net_admin=ep`; the exact atomic installer and group-management commands are still an open release gate.

Until that installer is implemented and used, a source build is sufficient for normal mode but not for host TUN mode. This failure is expected and occurs before Xray or routing is changed:

```text
luch: prepare TUN transaction: TUN helper group "luch" is unavailable
```

Do not work around the gate by running all of Luch or Xray as root, adding capabilities to either main binary, or copying the helper into place with an unreviewed command sequence.

## Quick start

Add and select a manual VLESS endpoint, then start the background manager:

```sh
luch add home
luch list manual
luch use manual 1
luch check
luch start
luch status
```

`luch add NAME` asks for one VLESS link through hidden terminal input. The link does not appear in command arguments or normal output. Manually added endpoints belong to the reserved `manual` source.

The normal background lifecycle is:

```sh
luch start
luch status
luch logs
luch reload
luch stop
```

- `start` returns only after the detached manager and Xray proxy are ready.
- `reload` applies the selected server and current runtime settings transactionally.
- `stop` waits for the managed Xray process to exit before returning success.
- `logs` shows bounded lifecycle diagnostics without credentials or generated configuration.

For foreground operation instead, use:

```sh
luch run
```

`run` keeps Xray attached to the terminal. Stop it with `Ctrl+C` or a supervisor signal. Foreground TUN is not implemented.

## Sources, selection, and checks

`luch list` shows source summaries. `luch list SOURCE` shows endpoints from one source. Display numbers belong to the current source listing; durable selection uses the endpoint's stable identity.

```sh
luch list
luch list main
luch use main 1
```

When Luch is stopped, `use` only stores the selection for the next start. When a foreground or background manager is running, `use` also applies the selected endpoint through the existing mode-preserving transactional reload. If application fails, the command returns nonzero and reports the desired selection separately from the active server that remained or was restored.

Named HTTPS subscriptions use hidden URL input:

```sh
luch sub add main
luch sub update main
luch sub remove main
```

Updating atomically replaces only that subscription and retains the selected endpoint when its stable identity is still present. Updating a subscription does not implicitly reload a running manager; use `luch reload` after the update when needed.

The currently implemented checks are local compatibility checks, not remote latency or bandwidth tests:

```sh
luch check
luch check main 3
```

`check` validates the selected or named endpoint, locates Xray, validates the generated configuration, and checks that the configured loopback TCP/UDP port is available. It does not launch a test proxy, contact the VLESS server, update a subscription, or change selection. It requires the main runtime to be stopped because it validates the same owned runtime paths and port.

## TUN mode

TUN is explicit and background-only:

```sh
luch start --tun
luch status
luch stop
```

It never activates through plain `luch start`, `luch run`, or a user supervisor merely because the helper exists. A successful TUN start keeps the loopback proxy available and additionally creates `luch0` with verified IPv4 and, when usable, IPv6 split-default routes in the main routing table.

Before any route mutation, Luch validates the Xray version and privilege state, the physical outbound interface, and the exact helper installation. A missing, unsafe, or unauthorized helper causes startup to fail without changing the host network.

While TUN is active, `luch status` reports:

- runtime mode and health;
- active and selected server state;
- the `luch0` interface;
- verified IPv4 and IPv6 TUN routes in the main table;
- `System DNS: unchanged by Luch`.

For an additional read-only kernel view while TUN is running:

```sh
ip link show dev luch0
ip -4 route show table main dev luch0
ip -6 route show table main dev luch0
```

After `luch stop`, `luch status` must say stopped, `luch0` must be absent, and the route commands must show no routes through it. `stop` does not return success until Xray has exited and Luch has verified cleanup; ownership-checked helper cleanup is attempted only for verified Luch residue.

TUN safety boundaries:

- Luch and Xray remain unprivileged; only the short-lived fixed-purpose helper receives `CAP_NET_ADMIN`.
- The interface is non-persistent. If the manager dies, Linux kills its TUN Xray child; closing the last TUN descriptor removes the temporary interface and interface-bound routes.
- The first TUN mode is fail-open, not a kill switch. If TUN disappears, the host's previous direct routing becomes effective again.
- System DNS configuration is not rewritten. Public DNS traffic can follow TUN routing, but local, LAN, loopback-stub, policy-routed, or otherwise more-specific paths can remain direct. Luch does not claim leak-free DNS.
- Status proves Luch's exact main-table routes. More-specific routes, policy routing, local networks, and another VPN can intentionally use different paths.
- TUN reload preserves TUN mode but can have a short direct-routing window under the fail-open policy.

## Configuration and files

Configuration is optional. Without it, Luch listens on `127.0.0.1:10808` and discovers `xray` through `PATH`.

`~/.config/luch/config.json`:

```json
{
  "port": 10808,
  "xray_path": "xray"
}
```

Only `port` and `xray_path` are accepted. The listen address is fixed to loopback. The port can also be changed with:

```sh
luch config show
luch config set port 10900
luch reload
```

- Durable catalog and private subscription URLs: `~/.local/share/luch/state.json`.
- Persistent bounded runtime log: `~/.local/state/luch/luch.log`.
- Runtime files: `$XDG_RUNTIME_DIR/luch/`, or `~/.local/state/luch/runtime/` when `XDG_RUNTIME_DIR` is absent.
- Secret-bearing directories and files use owner-only permissions. Generated Xray configuration is removed after its owned process or check exits.

## Connect applications in normal mode

Xray accepts SOCKS5 and HTTP proxy clients on the same default endpoint:

```text
127.0.0.1:10808
```

- Telegram Desktop: custom SOCKS5 proxy, host `127.0.0.1`, port `10808`.
- Chromium: `chromium --proxy-server="socks5://127.0.0.1:10808"`.
- Firefox and Zen: manual SOCKS v5 proxy at `127.0.0.1:10808`; enable DNS through SOCKS v5.
- Other GUI programs: configure either SOCKS5 or HTTP proxy at the same address when supported.

For proxy-aware terminal programs, create an optional file such as `~/.config/luch/proxy.env`:

```sh
export http_proxy=http://127.0.0.1:10808
export https_proxy=http://127.0.0.1:10808
export all_proxy=socks5h://127.0.0.1:10808
export HTTP_PROXY=http://127.0.0.1:10808
export HTTPS_PROXY=http://127.0.0.1:10808
export ALL_PROXY=socks5h://127.0.0.1:10808
```

Load it only in the current shell with `. ~/.config/luch/proxy.env`. Putting it in shell startup files makes proxy-aware commands depend on Luch always listening; Luch never edits those files itself. These variables do not configure Telegram or browsers.

## Supervisors

Luch is supervisor-neutral. A user supervisor can own the foreground normal-mode process:

```sh
exec /home/USER/.local/bin/luch run
```

Run it as the unprivileged user who owns the Luch configuration and state. A user runit service does not gain `CAP_NET_ADMIN`, so it cannot make TUN implicit. Luch never installs, enables, rewrites, starts, or stops a runit, systemd, OpenRC, or desktop-session service.

Use `luch start` or `luch start --tun` for Luch's detached per-user manager. Do not wrap the whole Luch process in a root supervisor to obtain TUN privileges.

## VLESS and Xray compatibility

The renderer supports RAW/TCP, WebSocket, gRPC `gun` and `multi`, HTTPUpgrade, XHTTP, and mKCP, with `none`, TLS, or compatible REALITY security. Normal generated configurations have been tested with Xray 26.3.27. Linux external-descriptor TUN requires Xray 26.6.22 or newer and is rejected before helper preparation when the version is too old.

Unsupported or unknown link fields are rejected instead of silently discarded. Current Xray removed the old `type=http` transport. Luch supports basic mKCP `mtu`/`tti`, but rejects old `seed`/`headerType` and arbitrary JSON-bearing `fm`/`extra` fields.

## Development checks

```sh
go test ./...
go test -race ./...
go vet ./...
go build -trimpath -o ./luch ./cmd/luch
go build -trimpath -o ./luch-tun-helper ./cmd/luch-tun-helper
LUCH_XRAY_INTEGRATION=1 go test ./internal/xray -run TestGeneratedConfigsAcceptedByInstalledXray
```

Never commit real VLESS links, subscription URLs, UUIDs, private keys, generated Xray configs, logs, PID files, recovery records, or subscription caches.

## License

Luch is licensed under the [MIT License](LICENSE). Xray remains a separate program under its own license.
