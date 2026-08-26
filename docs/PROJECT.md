# Luch Project Profile

Last updated: 2026-08-23

## Status And Authority

- This file is the active source of truth for owner-approved Luch product and architecture decisions.
- The redesign and clean repository reset were approved on 2026-08-23. The source tree contains only Luch; standalone and subscription-backed VLESS workflows, application-layer orchestration, local runtime checks, Xray rendering, and foreground execution are implemented.
- `docs/03-luch-redesign.md` is the active implementation plan.
- The owner will create the new repository. Its URL is publication metadata and may remain open; the stable Go module identity is `luch` and is not tied to a hosting account.

## Product Purpose

Luch is a lightweight, understandable Linux CLI for using Xray as a local proxy. VLESS is the primary protocol. The internal model must allow later support for other Xray protocols without turning the CLI into an Xray configuration editor.

The main experience is:

1. Add a VLESS link or named subscription.
2. See a short source summary, then list endpoints from one source.
3. Select an endpoint by source and displayed number.
4. Run a local proxy in the foreground.
5. Let any existing supervisor keep that process alive.

## Confirmed Product Decisions

- Product and binary name: `luch`.
- Primary platform: Linux.
- Primary protocol: VLESS through external Xray-core.
- Direct VLESS links and subscription sources are both first-class inputs.
- Manually added links live in the reserved `manual` source. Every subscription uses its user-defined source name.
- `luch list` shows source summaries and endpoint counts; `luch list SOURCE` shows endpoints from only one source.
- `luch use SOURCE NUMBER` selects from that source's current display, while durable selection uses stable endpoint identity rather than the displayed number.
- The initial CLI has no built-in pager. Per-source listing prevents the normal multi-subscription workflow from producing one global endpoint wall.
- Luch has one proxy endpoint contract: Xray exposes SOCKS5 and HTTP on loopback `127.0.0.1:10808` by default.
- The listen address is fixed in the initial release. Only the port may be overridden, preventing accidental LAN exposure.
- Human configuration is optional JSON at `~/.config/luch/config.json`; supported initial keys are `port` and `xray_path`.
- Xray is discovered from `PATH` unless `xray_path` is configured. Luch does not install or update Xray in the initial release.
- Direct links are read from stdin, with terminal echo disabled for interactive input. Credentials never belong in command arguments.
- Subscription URLs are read through the same hidden-input boundary. The downloader requests a v2rayN-compatible link list, retains cookies only in memory across bounded redirects, and accepts plain-text or base64 snapshots under strict limits.
- The initial protocol boundary accepts validated share links, starting with `vless://`; arbitrary complete Xray JSON profiles are not accepted.
- A running Luch process will later expose a private owner-only Unix control socket for transactional endpoint switching without calling a service manager.
- `luch run` is a foreground process. Luch does not daemonize and does not control systemd, runit, Turnstile, OpenRC, desktop autostart, or login sessions.
- No TUN mode, firewall mutation, route mutation, system-proxy mutation, GUI control, or non-loopback listener is in the initial scope.
- No shell `eval` contract is required. Static shell exports may be sourced normally.
- Go module identity: `module luch`. Moving or renaming the repository must not force internal import rewrites for this binary-first project.

## User Experience Contract

The target CLI vocabulary is small and task-oriented:

```text
luch add <name>
luch list
luch list <source>
luch use <source> <number>
luch status
luch run
luch check [<source> <number>]
luch remove <name>
luch sub add <name>
luch sub update <name>
luch sub remove <name>
```

`luch sub list` is intentionally absent because the source summary already shows subscription names and endpoint counts. Exact optional flags and machine-readable output remain implementation details. Commands must have useful errors, predictable exit codes, and no hidden changes to external services or desktop configuration.

`luch check` validates the selected endpoint and local Xray prerequisites. `luch check SOURCE NUMBER` validates that endpoint without changing the durable selection. It renders and tests only an owned transient configuration, checks loopback TCP/UDP port availability, never launches the proxy, and never downloads or refreshes a subscription.

## Technical Stack

- Language: Go 1.26 for the current module; revisit only through an explicit compatibility decision.
- Runtime engine: external Xray-core binary, executed as a child process.
- Initial implementation uses the Go standard library plus `golang.org/x/term` for safe hidden terminal input. Additional dependencies require a concrete need and review.
- Build target: a single Luch binary; Xray is installed separately and is not bundled.
- No database server, container runtime, GUI toolkit, C compiler, or privileged helper is required by the current design.

## Target Architecture

Keep product state independent from Xray JSON and process management:

```text
CLI
 ├─ application services
 │   ├─ import and subscription update
 │   ├─ endpoint selection
 │   ├─ run and local runtime checks
 │   └─ storage, parser, subscription, and runtime ports
 ├─ domain
 │   ├─ Source
 │   ├─ Endpoint
 │   └─ Selection
 └─ infrastructure
     ├─ XDG-backed stores
     ├─ subscription fetcher/parser
     ├─ Xray config renderer
     └─ Xray child-process runner
```

Rules:

- The domain model must not store raw Xray JSON as its primary representation.
- Protocol-specific parsing and rendering belong behind adapters.
- Importing, selecting, rendering, and running must be independently testable.
- Generated runtime files are disposable outputs, not user-authored configuration.
- Luch must never infer permission to modify or control an external service.
- CLI code owns argument parsing, hidden input, confirmation, human output, and exit-code mapping. Application services own catalog workflows and depend on small storage, parser, subscription, and runtime ports implemented by infrastructure packages.

## Configuration And Storage

Use XDG locations, with standard environment-variable overrides:

| Purpose | Default path | Contents |
| --- | --- | --- |
| User configuration | `~/.config/luch/config.json` | Optional JSON with `port` and `xray_path` |
| Durable data | `~/.local/share/luch/` | Versioned source, endpoint, and selection data |
| Persistent state | `~/.local/state/luch/` | Non-secret operational state and diagnostics |
| Managed runtime assets | `~/.local/lib/luch/` | Optional Luch-managed assets if that feature is approved later |
| Per-run files | `$XDG_RUNTIME_DIR/luch/` | Generated Xray config, sockets, transient metadata |

If the configuration file does not exist, Luch uses port `10808` and discovers `xray` from `PATH`. Unknown JSON fields and invalid ports are errors rather than silently ignored configuration. Secrets and subscription URLs require restrictive file permissions. Runtime directories and files must not be world-readable.

## Source And Endpoint Model

- A `Source` is either a named subscription or the reserved `manual` source for standalone links.
- An `Endpoint` has stable local identity, display name, protocol, normalized connection fields, source identity, and availability metadata.
- Endpoint numbers are presentation-only and scoped to one `luch list SOURCE` result. They must never become durable identity.
- Updating a subscription replaces that source's remote snapshot without mixing endpoints from other sources.
- User selection must survive harmless subscription renames or reordering when a stable endpoint identity can be derived safely.
- Subscription downloads are untrusted input: enforce timeouts, size limits, URL validation, parser limits, and non-secret error messages.
- VLESS support comes first. Later protocols must be added through explicit adapters and tests, not scattered conditionals.

## Runtime Contract

`luch run` must:

1. Resolve the selected endpoint from durable state.
2. Validate the requested loopback listener and fail clearly if the port is occupied.
3. Render a minimal Xray config into a private runtime directory.
4. Start Xray in the foreground as a child process.
5. Forward termination signals and return a meaningful exit status.
6. Clean up only its own transient files.

It must not fork into the background, write a global PID file, stop unrelated processes, call a service manager, or silently fall back to a different endpoint. Automatic fallback is a possible later feature and needs an explicit policy.

`luch check` shares the runtime lock and preflight path with `luch run`, but stops after `xray run -test`. It removes its private generated configuration before returning and treats an active runtime or occupied port as an error rather than disturbing it.

## Network Contract

- Xray listens only on `127.0.0.1:10808`.
- SOCKS5 clients connect directly to that port.
- HTTP-aware clients may use the HTTP proxy exposed by the generated Xray inbound on the same port.
- DNS-capable SOCKS clients should use remote resolution, for example the `socks5h` URL scheme where supported.

## Security Boundaries

- Loopback-only listeners are the secure default.
- Never log or print full credentials, UUIDs, subscription URLs, private keys, or generated configuration containing secrets.
- Persisted secret-bearing files use owner-only permissions.
- Never execute content received from subscriptions.
- Child-process arguments and files must be constructed without shell evaluation.
- Any LAN listener, TUN mode, privileged networking, automatic service installation, or remote control requires a separate security design and owner approval.

## Build And Distribution

For the current tree:

```sh
go build -trimpath -o ./luch ./cmd/luch
```

Go is the only build tool currently required. Xray is a separate runtime dependency whose discovery and version-check policy must be implemented explicitly.

The project uses the MIT License. External programs retain their own licenses and must not be described as part of the MIT-licensed binary unless they are actually bundled and license-reviewed.

## Repository Hygiene

Track source, tests, `go.mod`, `go.sum`, `README.md`, `LICENSE`, safe examples, public documentation, and CI configuration.

Recommended ignore entries:

```gitignore
/luch
/dist/
/coverage.out
*.test
*.prof
.env
```

Never commit real configuration, VLESS links, subscription URLs, UUIDs, private keys, Xray/geodata runtime assets, generated Xray configs, logs, PID files, or subscription caches. The repository `.gitignore` enforces the local artifact baseline without replacing secret scanning or review.

## Current Implementation Status

- The source tree, command, and stable local Go module identity are named `luch`; repository hosting is independent from internal imports.
- The command implements manual VLESS management, named subscription add/update/remove, source-first list/use/status, non-mutating endpoint/runtime checks, and foreground `luch run` with the approved `10808` default.
- XDG configuration, path resolution, durable catalog storage, private generated Xray configuration, single-run locking, port preflight, Xray validation, signal forwarding, and child exit propagation are implemented.
- CLI presentation is separated from application workflows through explicit storage, parser, subscription-loader, and runtime ports.
- A selection change made while `luch run` is active applies after restart. Transactional switching through the private control socket, automatic fallback, and additional protocols remain pending.
- Subscription downloads accept HTTPS only, follow at most five validated redirects with an ephemeral cookie jar, use a 20-second total timeout, and enforce 4 MiB, 5,000-entry, and 2,000-supported-endpoint limits. Refresh is atomic and preserves a stable selection when possible.
- Generated configurations for RAW/TCP, WebSocket, gRPC, HTTPUpgrade, XHTTP, and mKCP were accepted by the locally installed Xray 26.3.27 integration test.
- Unknown share-link fields and arbitrary JSON-bearing `extra`/`fm` fields are rejected rather than silently discarded or passed into Xray.
- Legacy source and Git history were intentionally removed for the new repository. Existing user files outside this source tree are not read, migrated, or deleted.

## Verification Expectations

- Unit tests for parsing, normalization, identity, selection, and Xray rendering.
- Integration tests with a fake Xray executable for arguments, signal forwarding, exit status, occupied ports, and cleanup.
- Race-enabled tests for concurrent state access.
- Tests must use temporary XDG directories and must never inspect or change real user services or configuration.
- Documentation commands must be checked against the implemented CLI before a release is tagged.

## Open Questions

- Repository URL for publication; it does not determine the Go module identity.
- Whether Luch only discovers a system Xray binary or may optionally install/update one later.
- Minimum supported Xray version; every launch validates generated configuration with `xray run -test`, and compatibility is currently tested with Xray 26.3.27.
- Whether active network health probes and automatic fallback belong in the first stable release; if so, the ordering and retry policy. The implemented `luch check` validates local runtime prerequisites, not remote reachability.

## Checklist

- [x] Product purpose and initial boundaries approved.
- [x] Name `luch` approved.
- [x] Single default proxy endpoint `127.0.0.1:10808` approved.
- [x] Source-first `list` and `use SOURCE NUMBER` CLI contract approved.
- [x] Optional JSON configuration with `port` and `xray_path` approved.
- [x] Loopback-only address and share-link-only initial protocol boundary approved.
- [x] Supervisor-neutral foreground model approved.
- [x] MIT license approved.
- [x] Stable `module luch` identity approved independently from repository hosting.
- [x] Human configuration format approved.
- [x] Standalone VLESS catalog slice implemented and verified without touching Xray or external services.
- [x] Legacy prototype source removed and repository reset approved for a clean Luch history.
- [x] Fresh local Git repository initialized on `main` without a remote or commit.
- [x] Standalone VLESS rendering and foreground run path implemented and tested.
- [x] Named VLESS subscription add/update/remove, grouping, selection preservation, and live execution implemented and verified.
- [x] Application workflows separated from CLI presentation through explicit ports.
- [x] Non-mutating `luch check [SOURCE NUMBER]` implemented and tested.
- [x] Approved core redesign implemented and verified; deferred features remain explicitly out of the first repository milestone.
- [x] README status warning removed after the documented standalone run target was verified.
