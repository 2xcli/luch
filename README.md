# Luch

Luch is a small Linux CLI for using VLESS and SSH servers through a local HTTP/SOCKS proxy. It supports a foreground Xray process, a detached per-user manager, transactional server switching, and an explicit Linux TUN mode. Normal mode listens only on loopback and does not change routes, DNS, services, shell files, or desktop settings.

VLESS uses external Xray; SSH uses an embedded Go client, with Xray providing the same local listener and routing. Xray is a separate runtime dependency: Luch discovers and validates it but does not install or update it.

## Requirements

- Go 1.26.7 or newer compatible with the module to build Luch.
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

For a paired static Linux amd64 candidate with checksums and build metadata:

```sh
./scripts/build-release
```

The clean release build refuses tracked or untracked workspace changes. Its
artifacts are written under ignored `dist/tun-release/`. The release script
injects the Git version; ordinary Go builds report `dev-<revision>[-dirty]`.
After building a tagged revision, install its CLI with:

```sh
install -Dm755 ./dist/tun-release/luch ~/.local/bin/luch
luch version
```

### TUN helper installation

Install or atomically upgrade the helper from the clean paired build:

```sh
sudo ./scripts/install-tun-helper
```

The installer creates or verifies the dedicated `luch` group, authorizes only
the invoking non-root user, and installs
`/usr/libexec/luch/luch-tun-helper` as `root:luch`, mode `0750`, with exactly
`cap_net_admin=ep`. Start a fresh login session if group membership changed.

Remove only the verified fixed helper with:

```sh
sudo ./scripts/uninstall-tun-helper
```

The installer and uninstaller refuse active TUN state. They do not install
Xray, remove the shared group, edit services, or change persistent network
configuration. Do not work around their checks by running all of Luch or Xray
as root or granting capabilities to either main binary.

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

For an SSH server instead of a VLESS link:

```sh
luch add --type ssh my-server
luch list manual
```

`my-server` is a display name you choose. The form asks for the host, port
(default 22), user, password or existing key, and server-key trust. Verify the
shown fingerprint before accepting it. Saving a password is optional; saved
secrets are owner-only but not encrypted. Select the SSH row using its actual
number from `list`, then use the same `check` and `start` commands above.
VLESS and SSH entries share the `manual` source. `--type auto` remains the
share-link default; `--type vless` is also accepted. See [SSH setup](docs/SSH.md)
for existing keys, JSON stdin input, credentials and reconnection behavior.

The normal background lifecycle is:

```sh
luch start
luch status
luch logs
luch reload
luch stop
```

- `start` returns after the detached manager and local Xray proxy are ready. SSH connects on first proxied traffic; `check` tests remote reachability separately.
- `reload` applies the selected server and current runtime settings transactionally.
- `stop` closes owned SSH connections/retries and waits for managed Xray to exit before returning success.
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

Checks measure endpoint reachability and latency through one isolated batch
Xray with a separate outbound and HTTPS request for each endpoint:

```sh
luch check
luch check main
luch check main 3
```

With no arguments, `check` tests the selected server. `check SOURCE` tests
that source concurrently; `check SOURCE NUMBER` tests one displayed server
without selecting it. All forms share a 14-second work budget plus one second
for cleanup/output. Actual secret-input waits are excluded. A successful row
means a proxied HTTPS response passed TLS verification; measured latency
excludes Xray startup and is not ICMP latency or bandwidth. Successful rows
survive other rows failing or timing out; the command succeeds only if every
requested row and cleanup succeed. SSH probes own separate connections.
Checks leave selection and a running normal manager unchanged and reject active
TUN. They test the requested server independently of the main routing profile.

## Routing modes and profiles

```sh
luch route direct
luch route proxy
luch route profile
luch route profile custom
luch status
```

`direct` sends traffic entering the local proxy through the host network.
`proxy` applies the selected routing profile. That profile may send everything
through the selected server, everything directly, or split destinations using
ordered domain/IP rules. Mode and profile are separate settings; names have
no special lifecycle meaning. Status shows both configured and active state.
Stopped commands save intent without starting Luch. Runtime changes can interrupt
existing TCP connections; failed changes retain or restore the previous target.
There is no automatic direct fallback after a proxy failure.

Profiles are JSON in `config.json`; no region policy is enabled by default.
`luch config validate` checks all profiles. File edits require explicit reload;
`route` mode/profile commands apply directly when a normal manager is running.
See [routing configuration and migration](docs/ROUTING.md) for complete examples.

## TUN mode

TUN is explicit and background-only. It sends captured traffic through the
selected VLESS server. Saved normal direct/proxy mode and profile rules do not
block TUN or apply to it; they are preserved for normal mode. SSH TUN is rejected
before helper/network operations:

```sh
luch start --tun
luch status
luch stop
```

It never activates through plain `luch start`, `luch run`, or a user supervisor merely because the helper exists. A successful TUN start keeps the loopback proxy available and additionally creates `luch0` with verified IPv4 and, when usable, IPv6 split-default routes in the main routing table.

Before any route mutation, Luch validates the Xray version and privilege state, the physical outbound interface, and the exact helper installation. A missing, unsafe, or unauthorized helper causes startup to fail without changing the host network.

For a domain-form VLESS server, Luch resolves the server before route
activation, keeps the hostname for TLS/REALITY and transport identity, and pins
the bounded answer only inside the generated TUN Xray configuration. This
prevents the proxy's bootstrap lookup from entering its own TUN. After route
activation, Luch performs a bounded HTTPS check through the retained loopback
proxy. A timeout leaves a live TUN with verified owned routes running, prints a
warning and reports `degraded` health. Xray exit, cancellation, broken routes
and other startup failures still trigger cleanup or rollback. The HTTPS check
is not continuous health monitoring or proof of game connectivity; its startup
result remains visible in status and logs until a new successful transaction.

While TUN is active, `luch status` reports:

- runtime mode and health;
- saved normal route/profile separately from the all-proxy TUN route;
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

Normal mode supports destination routing through Xray. SOCKS UDP is rejected
when a profile can select different exits or its proxy exit is SSH; single-exit
direct/VLESS retains UDP. HTTP and SOCKS TCP continue to work. SSH is TCP-only.
Block mode, TUN rules and SSH UDP/TUN remain deferred.

## Configuration and files

Configuration is optional. Without it, Luch listens on `127.0.0.1:10808` and discovers `xray` through `PATH`.

`~/.config/luch/config.json`:

```json
{
  "port": 10808,
  "xray_path": "xray",
  "check_url": "https://www.gstatic.com/generate_204"
}
```

`port`, `xray_path`, optional `check_url`, and versioned `routing` are accepted. `check_url`
must be an absolute HTTPS URL without user information or a fragment. The
default is omitted from disk when `config set port` writes the file, which
preserves downgrade readability for default-only configuration. Remove a
custom `check_url` before using an older strict binary that does not know that
key. The listen address is fixed to loopback. The port can also be changed with:

```sh
luch config show
luch config set port 10900
luch reload
```

Routing version 3 keeps `mode`, selected `profile` and named `profiles`.
Versions 1/2 remain readable; `luch config migrate` explicitly converts them
and backs up an existing config to `config.json.pre-profiles`, without
changing effective traffic behavior or overwriting a backup. Adding SSH writes
catalog version 2; VLESS-only catalogs remain version 1. Older binaries cannot
read an SSH catalog. Read the [migration notes](docs/ROUTING.md#migration-and-recovery)
before downgrading. Protocol 3/4/5 managers allow new-CLI status/stop only;
stop the old manager and start the new binary to upgrade it.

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
./scripts/test-tun-lab
```

The Stage 6 laboratory command uses disposable user/network namespaces and
synthetic VLESS traffic. It does not use owner catalog credentials or change
host routes. Build clean paired release artifacts with `./scripts/build-release`.
The separate owner-host smoke changes real host routes temporarily; schedule
it only when Internet-dependent work can be interrupted:

```sh
./scripts/build-release
./scripts/smoke-tun-host
```

Run the host smoke as the authorized ordinary user, never with sudo. It requires
Luch to be stopped and temporarily starts TUN, verifies connectivity and
unprivileged processes, stops it, and requires no interface, split-route, helper,
or resolver residue.

For v0.3.0, regular/race tests, vet, real-Xray SSH/HTTP/SOCKS integration and the
complete disposable TUN laboratory pass. An external VLESS host-smoke attempt
timed out during HTTPS readiness. No known-working external VLESS endpoint was
available; the exact cause is unconfirmed. After failure, stopped state and
absence of TUN interface/routes were verified. The owner explicitly waived
repeating this host smoke for v0.3.0. It is an incomplete verification, not a pass.

Never commit real VLESS links, subscription URLs, UUIDs, private keys, generated Xray configs, logs, PID files, recovery records, or subscription caches.

## License

Luch is licensed under the [MIT License](LICENSE). Embedded Go dependencies retain their licenses; see [third-party notices](docs/THIRD_PARTY_NOTICES.md). Xray remains a separate program under its own license.
