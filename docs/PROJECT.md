# Luch Project Profile

Last updated: 2026-12-06

## Status And Authority

- This file is the active source of truth for owner-approved Luch product and architecture decisions.
- The redesign and clean repository reset were approved on 2026-08-23. The source tree contains only Luch; standalone and subscription-backed VLESS workflows, application-layer orchestration, local runtime checks, Xray rendering, and foreground execution are implemented.
- `docs/03-luch-redesign.md` records the implemented core redesign,
  `docs/04-background-runtime.md` records the implemented background manager,
  `docs/05-xray-tun-background-mode.md` records the staged TUN implementation,
  `docs/06-compatibility-check-and-runtime-hardening.md` records the current
  compatibility baseline; its check scheduling is superseded by
  `docs/11-bounded-source-check.md`. `docs/07-tun-host-connectivity-incident.md`
  is the TUN incident record, and `docs/09-v0.2.0-release-gate.md` records the
  completed smoke and verified Git-tag publication. The broader configurable
  routing direction is in `docs/10-configurable-routing.md`; the detailed
  two-stage plan and Stage 1 implementation evidence are in
  `docs/12-direct-and-routing.md`.
- The release prerequisite for routing is complete: the published annotated
  `v0.2.0` tag resolves to the exact smoke-tested release commit
  `210d4f5b97fd183471b15d9de6373c10f7cd1ccf`, verified on `origin` again on
  2026-09-08. The pushed annotated tag is the canonical release marker.
  After plan review/context compaction, the owner explicitly started Stage 1.
  Direct/Proxy, version fallback and destination rules were subsequently
  implemented. On 2026-09-10, the owner confirmed synchronizing this profile
  and README with embedded SSH, separate routing profiles and compatibility,
  then committing and releasing v0.3.0. Implementation is committed as
  `36ffe106d1dfa125e5c1d0aae3c07e4dfe9262d6`; documents 13/14 record the
  current release decisions and checks, superseding earlier proposed behavior.
  The owner explicitly waived another external VLESS host smoke after a
  readiness timeout and reporting no working VLESS endpoint. Its cause remains
  unconfirmed. No more disruptive owner-host tests are authorized now.
- The owner will create the new repository. Its URL is publication metadata and may remain open; the stable Go module identity is `luch` and is not tied to a hosting account.

## Product Purpose

Luch is a lightweight Linux CLI providing a local HTTP/SOCKS proxy through VLESS or SSH. VLESS uses external Xray; SSH uses an embedded Go client, while Xray retains local listeners and destination routing. The internal model allows later protocol adapters without making the CLI an Xray configuration editor.

The main experience is:

1. Add a VLESS link, named subscription or standalone SSH server.
2. See a short source summary, then list endpoints from one source.
3. Select an endpoint by source and displayed number.
4. Run a local proxy in the foreground.
5. Let any existing supervisor keep that process alive.

## Confirmed Product Decisions

- Product and binary name: `luch`.
- Primary platform: Linux.
- Primary protocol: VLESS through external Xray-core.
- Direct VLESS links, subscriptions and standalone SSH servers are supported inputs.
- Standalone VLESS and SSH connections live in reserved source `manual`. Every subscription uses its user-defined source name.
- `luch list` shows source summaries and endpoint counts; `luch list SOURCE` shows endpoints from only one source.
- `luch use SOURCE NUMBER` selects from that source's current display, while
  durable selection uses stable endpoint identity rather than the displayed
  number. It never starts a stopped Luch. When a normal or TUN manager is
  running, it applies the expected stable selection through the existing
  mode-preserving transactional reload path.
- The initial CLI has no built-in pager. Per-source listing prevents the normal multi-subscription workflow from producing one global endpoint wall.
- Luch has one proxy endpoint contract: Xray exposes SOCKS5 and HTTP on loopback `127.0.0.1:10808` by default.
- The listen address is fixed in the initial release. Only the port may be overridden, preventing accidental LAN exposure.
- Human configuration is optional JSON at `~/.config/luch/config.json`;
  supported keys are `port`, `xray_path`, optional `check_url`, and optional
  versioned `routing`. Version 3 separates mode `direct|proxy`, selected profile
  and named policies. Versions 1/2 remain readable. Absent routing means all-proxy.
- Xray is discovered from `PATH` unless `xray_path` is configured. Luch does not install or update Xray in the initial release.
- Direct links are read from stdin, with terminal echo disabled for interactive input. Credentials never belong in command arguments.
- `luch check` performs real HTTPS requests through one isolated batch Xray:
  no arguments checks the selected server, `SOURCE` checks that source's
  current servers concurrently, and `SOURCE NUMBER` checks one server without
  selecting it. Every form has one 15-second collection budget: 14 seconds for
  preparation and probes, with one second reserved for cleanup and output.
  It is not ICMP, TCP-open-only, or a bandwidth test.
- The default check target is
  `https://www.gstatic.com/generate_204`; `check_url` may override it with an
  absolute HTTPS URL. Output names the contacted host, and Luch sends no
  endpoint credentials, cookies, or subscription data to that HTTP target.
- Subscription URLs are read through the same hidden-input boundary. The downloader requests a v2rayN-compatible link list, retains cookies only in memory across bounded redirects, and accepts plain-text or base64 snapshots under strict limits.
- Subscription requests carry an opaque `X-HWID` derived from a persistent
  random installation secret and the destination HTTPS origin. Hardware
  identifiers are not collected. The identity and redirect contract is specified
  under Subscription Identity And HWID below.
- The initial protocol boundary accepts validated share links, starting with `vless://`; arbitrary complete Xray JSON profiles are not accepted.
- A running Luch manager exposes a private owner-only Unix control socket for
  status, stop, and transactional reload without calling a service manager.
  Protocol 6 carries bounded private SSH credentials and retains expected
  target fingerprints for apply/route requests. Protocol 3/4/5 managers support
  new-CLI status and explicit stop only; mutation requires an explicit upgrade.
- `luch run` is a foreground process and does not daemonize. Luch does not control systemd, runit, Turnstile, OpenRC, desktop autostart, or login sessions.
- `luch start` is an implemented detached per-user background mode controlled
  through a private owner-only Unix socket. `stop`, `reload`, `status`, and
  `logs` communicate with that manager without controlling a service manager.
- The separately approved TUN slice adds only explicit `luch start --tun`.
  Normal `start` and foreground `run` retain the loopback-proxy behavior; TUN
  never becomes implicit because Luch is run by a supervisor.
- The first TUN slice is fail-open, keeps existing more-specific LAN,
  link-local, and other-VPN routes direct, covers every usable public IP family
  or fails startup, and leaves system DNS unchanged. It does not claim a
  firewall kill switch or leak-free DNS.
- TUN privilege is isolated in a separately installed short-lived
  `luch-tun-helper`; the Luch manager and Xray remain unprivileged. Luch never
  stores or pipes a sudo password and never runs a shell for TUN operations.
- Firewall mutation, system-proxy mutation, GUI control, LAN gateway behavior,
  and non-loopback listeners remain out of scope.
- Normal mode has independent global direct/proxy mode and named routing
  profiles. Direct ignores the selected profile and uses Freedom; proxy applies
  that profile, including an all-direct, all-proxy or destination-split policy.
  Missing routing preserves all-proxy behavior. Profile/rule names are metadata.
  TUN always proxies captured traffic through the selected VLESS endpoint,
  independently of saved normal mode/profile. It preserves those settings for
  normal use; SSH TUN is rejected before helper work. No regional policy or
  automatic fallback is enabled.
- SSH uses password or an existing private key, explicit host-key trust and
  optional saved secrets. It needs no external ssh process, agent or service.
  The manager owns SSH lifetime independently of mode/profile names. Network
  failures reconnect; authentication/host-key failures block until correction.
  Idle traffic is not failure. See the SSH runtime section below.
- The first approved post-`v0.2.0` routing scenario keeps proxy-aware clients
  permanently configured for the loopback endpoint and lets the owner switch
  the global egress explicitly between the selected proxy and direct host
  access. Direct is a routing action, not a catalog endpoint or a third runtime
  mode beside normal and TUN. The selected VLESS endpoint remains stored while
  direct egress is active, and a proxy failure must never cause an automatic
  direct fallback.
- No shell `eval` contract is required. Static shell exports may be sourced normally.
- Go module identity: `module luch`. Moving or renaming the repository must not force internal import rewrites for this binary-first project.

## User Experience Contract

The target CLI vocabulary is small and task-oriented:

```text
luch add <name>
luch add --type auto|vless|ssh <name>
luch list
luch list <source>
luch use <source> <number>
luch status
luch route
luch route direct
luch route proxy
luch route profile
luch route profile <name>
luch config validate
luch config migrate
luch start
luch start --tun
luch stop
luch reload
luch logs
luch run
luch check
luch check <source>
luch check <source> <number>
luch check --json [<source> [<number>]]
luch remove <name>
luch sub add <name>
luch sub update <name>
luch sub remove <name>
```

`luch sub list` is intentionally absent because the source summary already shows subscription names and endpoint counts. The check JSON contract is specified below; other optional flags and machine-readable formats remain implementation details. Commands must have useful errors, predictable exit codes, and no hidden changes to external services or desktop configuration.

`luch use SOURCE NUMBER` stores the desired selection first. With no running
manager, it saves selection for later proxy use. With a running normal or TUN
manager, it applies the selected target while preserving capture mode and
saved egress. In normal direct, changing only the unused server does not restart
Xray. A failed apply returns nonzero and reports the stored selection separately
from the active server kept or restored by rollback.

`luch check` tests the selected server. `luch check SOURCE` tests the current
servers in one source concurrently, without worker waves. `luch check SOURCE
NUMBER` tests one displayed server. None of these forms changes durable
selection, refreshes a subscription, uses the configured main proxy port, or
mutates a running normal manager. One isolated Xray serves the whole check,
with a separate loopback inbound mapped to each row's own proxy outbound.
Each successful row requires an accepted proxied HTTPS response. Human output
appends each final row once in completion order, retaining the original source
number; it does not rank rows by latency or repeat a final table. Target and the
four existing columns are preserved, with final Ready/failed counts only after
cleanup. The same complete-line stdout stream is used for terminals and pipes,
without ANSI controls. The measurement starts with the
HTTPS request and ends at accepted response headers, so Xray validation and
startup are excluded from latency but included in the common work deadline.
Completed successes survive other rows timing out; unfinished rows report
`timeout`, not proof of permanent server unavailability. Exit status is zero
only when every requested server and cleanup succeed, one on failure, and two
for invalid command usage. The table columns and source numbers are unchanged.

`luch check --json [SOURCE [NUMBER]]` writes one final JSON object plus newline
after all probes and cleanup, with no intermediate human stdout. One `--json`
is accepted anywhere among check arguments; duplicate/unknown flags are usage
errors. Schema version 1 has `schema_version` (integer 1), `target_host` (string),
`results` (array), `succeeded` and `failed` (integer probe counts). Every result
has `source` (string), `number` (original source integer), `name` (string),
`status` (`ready|failed`), `latency_ms` (integer for ready, null for failed), and
`failure` (null for ready, `canceled|timeout|xray|network|tls|http` for failed).
Milliseconds use the same rounding as human output: positive sub-millisecond
measurements show at least 1; an actual zero stays 0. No credentials, endpoint
configuration or raw errors are included.

JSON retains application-summary ordering: ready rows by measured latency,
then failures in source order. Human completion order is not a fastest-first
contract; scripts needing structured results should use the versioned JSON.
Identify a row by source and original number within that request's snapshot;
numbers are not durable identities across subscription refreshes. When a summary
exists, failed/canceled/timed-out checks still write JSON and return nonzero.
Operational/usage errors before a summary produce no JSON stdout. SSH prompts
and command diagnostics remain on stderr. Counts describe probes, not overall
command success: a cleanup or output failure still returns one even when all
probe rows are ready. Output errors do not bypass cleanup.

Checking while a normal manager is active is allowed because probes own
separate ports, files, and processes. Checking while TUN mode is active is
rejected until the Stage 6 physical-route isolation proof is complete; this
prevents a probe from accidentally measuring a path through the active TUN.

## Direct, Routing, SSH, And Version Status

On 2026-09-08 the owner accepted Stage 1 defaults and explicitly started its
implementation after planning/context compaction. Stage 1 is implemented and
verified against source baseline `581a558`; evidence is in document 12.
The owner subsequently authorized committing Stage 1 and updating this profile.
The later SSH/profile implementation and v0.3.0 release are now separately
approved; live installation and host-network changes remain separately scoped.

`luch route direct` and `luch route proxy` persist the desired action. Stopped
commands save without starting Luch. With a normal foreground/detached manager,
they validate and apply the saved target through transactional reload. Failed
validation retains the current process; failed candidate startup restores the
exact previous target; failure of both terminates the manager with cleanup.
Configured and active routes remain separate in `status` and bare `route`.
Switching can interrupt existing connections; there is no automatic fallback.

Direct requires Xray but no selected endpoint. It preserves the saved server,
and `use` while direct changes selection without restarting solely for that
unused endpoint. Normal direct follows host routing, including other VPNs;
it does not force physical-interface bypass. Starting or active Luch TUN rejects
route commands before saving. TUN startup/reload uses an all-proxy target and
preserves dormant normal direct/profile settings. Checks continue testing their
requested VLESS servers through isolated batch outbounds, independently of normal
routing. SSH checks use their own transports and preserve the same independence.

Ordinary builds now derive `dev-<revision>[-dirty]` from embedded Go metadata,
with `unknown` when unavailable. An explicitly injected build version wins.
`version` and `--version` need no application configuration or Xray.

Ordered domain/IP routing and separate profiles are implemented. Version 3
stores mode, selected profile and named policies with an ordered rule list and
explicit final direct/proxy action. Xray alone matches destinations and chooses
an exit; Luch validates and renders the policy. Matchers are exact domains,
domain suffixes, literal IPs and canonical CIDRs. `AsIs` avoids resolution solely
for rule matching; normal connection DNS still works. No sniffing is enabled.
Status separates configured/active mode and selected/applied profile.

The old `route rules` command is only version-2 read/write compatibility;
version 3 uses separate mode/profile commands. Renaming a profile or rule alone
does not restart Xray or change SSH lifetime. Complete syntax, limits and
migration examples are in `docs/ROUTING.md`; SSH inputs are in `docs/SSH.md`.

## Technical Stack

- Language: Go 1.26 for the current module; revisit only through an explicit compatibility decision.
- Runtime engine: external Xray-core binary, executed as a child process.
- Normal proxy mode remains compatible with the separately installed Xray
  versions covered by its `run -test` checks. Linux TUN mode requires Xray
  v26.6.22 or newer because that is the first official release with external
  `XRAY_TUN_FD` support; Luch checks this before helper preparation.
- Normal operation uses the Go standard library, `golang.org/x/term` v0.46.0
  for hidden terminal input and `golang.org/x/crypto/ssh` v0.57.0 for embedded
  SSH. The reviewed SSH dependency requires `x/sys` v0.48.0. Xray remains separate.
  Go supplementary-library BSD notices are in `docs/THIRD_PARTY_NOTICES.md`.
- Subscription identity normalization uses `golang.org/x/net/idna` v0.60.0
  and indirect `golang.org/x/text` v0.42.0 to give Unicode/Punycode domain
  equivalents the same scope without upgrading the existing SSH dependencies.
- The approved TUN distribution adds a second first-party executable,
  `luch-tun-helper`. Its fixed target path is
  `/usr/libexec/luch/luch-tun-helper`; it is installed separately as
  `root:luch`, mode `0750`, with exactly `cap_net_admin=ep`.
- The helper uses `golang.org/x/sys/unix` and the reviewed pinned
  `github.com/vishvananda/netlink` v1.3.1 adapter. Additional dependencies
  still require a concrete need and review.
- No database server, container runtime, GUI toolkit, or C compiler is required
  at runtime.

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
     ├─ background manager and Xray child-process runner
     ├─ embedded SSH forwarding and liveness adapter
     └─ unprivileged TUN client -> short-lived capability helper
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
| User configuration | `~/.config/luch/config.json` | Optional JSON with `port`, `xray_path`, `check_url`, and versioned `routing` |
| Durable data | `~/.local/share/luch/` | Versioned source, endpoint, selection, and private subscription installation identity |
| Persistent state | `~/.local/state/luch/` | Non-secret operational state and diagnostics |
| Managed runtime assets | `~/.local/lib/luch/` | Optional Luch-managed assets if that feature is approved later |
| Per-run files | `$XDG_RUNTIME_DIR/luch/` | Generated Xray config, sockets, transient metadata |

If the configuration file does not exist, Luch uses port `10808`, discovers
`xray` from `PATH`, and checks against
`https://www.gstatic.com/generate_204`. `check_url` must be an absolute HTTPS
URL without user information or a fragment. Unknown JSON fields, invalid
ports, and invalid check targets are errors rather than silently ignored
configuration. `luch config set port` keeps the default `check_url` absent on
disk so older strict binaries can still read a default-only config; a custom
`check_url` must be removed before downgrading to a version that does not know
that key. Secrets and subscription URLs require restrictive file permissions.
Runtime directories and files must not be world-readable.

Routing versions 1/2 remain readable; version 3 contains `mode`, `profile`
and `profiles`. Null, unknown or duplicate fields, invalid modes/policies and
unknown versions fail validation. The complete config is bounded to 64 KiB.
There are 1-64 profiles; each has at most 256 rules, 64 values per rule and
2048 values total. Names contain 1-32 ASCII letters/digits, underscore or hyphen
and begin with a letter/digit. Each rule has one nonempty matcher array.

Route/port writes use owner-only atomic replacement under a shared config lock.
`config migrate` explicitly backs up an existing config to
`config.json.pre-profiles` without overwriting a backup, then preserves effective
traffic behavior and dormant rules in version 3. A version-3 migration is a
no-op. Reads and unrelated port writes do not migrate config. `config validate`
checks all profiles, including inactive ones, without checking connectivity.
Stop a newer manager before downgrading and restore a compatible config backup.

Routing does not change catalog schema. The first SSH entry writes catalog
version 2; VLESS-only catalogs remain version 1. Older binaries cannot read an
SSH catalog. Stable VLESS identities and subscription refresh are preserved.

### Subscription Identity And HWID

The owner approved HWID-protected subscription support and v0.4.1 on 2026-12-06.
`docs/21-subscription-hwid.md` records the implementation, checked server/client
references, test evidence, and separate live-verification boundary.

The loader lazily creates one cryptographically random 32-byte installation
secret in `$XDG_DATA_HOME/luch/subscription-identity.json`, default
`~/.local/share/luch/subscription-identity.json`. It is durable private data,
not runtime/cache state. The file is versioned, bounded and owner-only (`0600`);
its private directory is `0700`. Initialization is interprocess-locked and must
persist successfully before any HWID-bearing request. Corruption, unsafe file
objects/permissions and persistence errors stop loading rather than replacing
the identity. Restoring the original private file preserves the identity;
deleting it is not an HTTP troubleshooting step.

Only newly created objects receive exact private permissions; existing unsafe
objects are not automatically repaired. A bounded secret-free recovery record
in the dedicated lock protects directory creation interrupted after publication.
Existing caller-provisioned directories do not require reading or syncing their
entire ancestor hierarchy. The identity file and its final directory are synced
before use; recovery does not generate a substitute device identifier.

Every subscription load sends `X-HWID`: 64 lowercase hex characters from
HMAC-SHA256 with the stored secret as key and the versioned domain separator
`luch/subscription-hwid/v1` plus a zero byte and canonical HTTPS origin as input.
The secret itself, machine-id, MAC, computer hostname and hardware metadata are
never sent. Scope excludes source name, URL path and token. Host case,
Unicode/Punycode equivalents, the terminal DNS root dot, canonical IP spelling,
and numeric/default-443 ports are normalized without DNS lookup or rewriting
the outgoing URL. Distinct subdomains and nondefault ports remain distinct.
Changes to this formula are identity migrations, not transparent refactors.

Each HTTPS redirect receives the destination origin's derived HWID, never the
previous origin's value. Existing TLS validation, transport/proxy behavior,
in-memory cookies, Referer removal, five-redirect maximum and response/parser
limits remain. Identity acquisition shares the loader's 20-second deadline and
honors shorter caller cancellation/deadlines; this is not a new whole-CLI or
uninterruptible-filesystem-I/O duration guarantee.

This identifies an installation, not physical hardware. Keeping the data file
through a binary upgrade/reinstall preserves it; losing it, changing XDG data
locations, or changing origin may consume another provider device slot. Copying
it clones the installation identity. Separate origins receive different IDs,
but providers sharing one origin see the same ID. A backend applying HWID gates
at two redirect origins may register two identities. Even an unlimited
subscription server may record a supplied HWID.

HWID errors retain the real HTTP status and explain only supported response
signals for missing/unaccepted identity, a blocked device, or no free device
slots. An ordinary 404 stays an ordinary HTTP error. Active/limit headers alone
are not rejection evidence. The checked 3x-ui HTTP-200 dummy link-list rejection
is recognized narrowly, without accepting arbitrary full JSON/YAML profiles or
printing raw response content. Failed add/update preserves an existing working
snapshot; there is no automatic retry without HWID or with a replacement ID.

No catalog/config schema migration, new CLI syntax, endpoint selection change,
runtime reload, helper upgrade, or server change is required. Non-fetching
commands do not initialize the identity. Older Luch binaries ignore the
separate file and retain their previous lack of HWID support. Live HWID-bearing
verification needs separate owner approval because GET/HEAD can register a
device before later parsing or cancellation fails.

## Source And Endpoint Model

- A `Source` is either a named subscription or the reserved `manual` source for standalone VLESS/SSH connections.
- An `Endpoint` has stable local identity, display name, protocol, normalized connection fields, source identity, and availability metadata.
- Endpoint numbers are presentation-only and scoped to one `luch list SOURCE` result. They must never become durable identity.
- Updating a subscription replaces that source's remote snapshot without mixing endpoints from other sources.
- User selection must survive harmless subscription renames or reordering when a stable endpoint identity can be derived safely.
- Subscription downloads are untrusted input: enforce timeouts, size limits, URL validation, parser limits, and non-secret error messages.
- VLESS and SSH have explicit input/runtime adapters. Additional protocols require explicit adapters and tests.

## Runtime Contract

`luch run` must:

1. Resolve the saved route and, when proxy is required, the selected endpoint.
2. Validate the requested loopback listener and fail clearly if the port is occupied.
3. Render a minimal Xray config into a private runtime directory.
4. Start Xray in the foreground as a child process.
5. Forward termination signals and return a meaningful exit status.
6. Clean up only its own transient files.

It must not fork into the background, write a global PID file, stop unrelated processes, call a service manager, or silently fall back to a different endpoint. Automatic fallback is a possible later feature and needs an explicit policy.

`luch start` runs the same lifecycle through the implemented detached per-user
manager. The manager owns the runtime lock and private control socket and does
not imply boot startup or service-manager integration.

When a manager is running, `luch use` applies an expected stable endpoint ID
and runtime-target fingerprint through transactional reload without changing
normal/TUN capture or saved egress. Concurrent target changes reject stale
applies. In direct, changing only the unused endpoint is a no-op for Xray.
With no manager, `use` only stores selection. Route commands save/apply their
own action; other config/subscription changes require explicit reload or restart.

`luch start --tun` must validate Xray and the helper before route activation,
create one non-persistent `luch0`, pass its descriptor to unprivileged Xray,
activate only the exact owned routes after readiness, and return success only
after independent link and route verification. `stop` returns success only
after Xray exits and the owned TUN state is confirmed absent. Manager death
must cause Xray death through a verified Linux parent-death safeguard so the
last TUN descriptor closes without relying on dead-manager cleanup code.
TUN reload validates the candidate before stopping the current transaction,
restores the previous target after a candidate failure, and terminates the
manager after best-effort verified cleanup if both candidate and restoration
fail. Status reports network-interface or usable-family changes as degraded
and requires manual reload rather than mutating routes automatically.

After route activation, startup performs a bounded HTTPS check through the
retained loopback proxy. A typed external timeout leaves a live TUN with verified
owned interface/routes running, warns the owner and reports degraded health.
Cancellation, core exit, invalid network state and other startup failures retain
cleanup/rollback. Status and no-op reload preserve the startup warning; a new
successful transaction clears it. This check does not directly prove captured
TUN traffic, continuous connectivity or game stability. The owner approved this
behavior and normal-profile independence on 2026-10-21; document 18 records the
implementation and isolated verification.

`luch check` never uses the configured proxy port, main runtime files, or main
runtime lock. The collector holds a separate shared mode guard for the whole
operation; TUN startup requires the exclusive side of that guard before any
network preparation. This permits checks beside a normal manager while making
a concurrent TUN start fail safely. The application layer snapshots the
requested endpoints and schedules all immutable probe requests concurrently.
An optional per-call observer receives final results through a serialized
collector while other rows continue; writer failure cancels remaining work and
joins workers before cleanup. Application summaries retain latency sorting,
while human CLI rows follow completion order and JSON uses the final summary.
The adapter validates one owner-only generated collection configuration, then
starts one Xray child with unique reserved ephemeral loopback ports and explicit
inbound-to-outbound mappings. These mappings exist only in temporary check JSON;
they do not implement configurable routing for user traffic. Each probe requires
a SOCKS5 handshake and sends bounded HTTPS through its own outbound with normal
certificate verification. Redirects remain HTTPS and are capped at three;
response headers and body are bounded, and the body is not used for latency.
One shared 14-second work deadline starts before catalog lock acquisition and
covers read-only manager inspection, preparation, validation and all probes.
Shorter caller deadlines and cancellation apply throughout those waits.
Cancellation or completion terminates and reaps the owned process group, with
SIGKILL escalation after 500 ms, and removes only the batch's private directory
and port reservations. One second of the 15-second budget is reserved for
cleanup and output. This userspace budget cannot bound OS suspension,
uninterruptible kernel I/O or a blocked output consumer.
Parse/render failures are row-local; shared core validation/startup failures
produce safe `xray` failures for the remaining rows without serial retries.
Runtime diagnostics are discarded; validation diagnostics are bounded and
redacted. The workflow never writes catalog state or invokes runtime control
other than read-only active-mode inspection.

## SSH Runtime Contract

The CLI accepts `add [--type auto|vless|ssh] NAME`; existing subscription commands
remain unchanged. Terminal SSH setup collects host, default port 22, user,
password or private-key path, and either a known_hosts file or explicitly
accepted host-key fingerprint. Inspection happens before authentication. JSON
stdin accepts strict bounded structured input with an explicit trusted host
key or known_hosts path. OpenSSH aliases, ProxyJump and an SSH agent are deferred.

Xray routes proxied TCP into the embedded SSH bridge on an ephemeral loopback
listener. SSH forwards destinations without knowing routing policy. Transport
opens on demand and is shared; mode/profile changes retain it. Committed endpoint
replacement and stop close old resources; failed apply retains the previous
transport. Existing TCP streams cannot survive a disconnected SSH transport.

Keepalive is every 15 seconds with a 5-second response timeout; any SSH reply
confirms liveness. Network failures retry with 1-second exponential backoff,
capped at 30 seconds. Authentication and host-key errors block retries. Explicit
reload retries corrected credentials or rereads key/known_hosts files.

Saving a password/passphrase is opt-in and unencrypted, in owner-only files.
Unsaved secrets cross an inherited private pipe or owner-only Unix socket;
never argv, environment, public status/logs or generated Xray config. Secrets
are bounded to 1024 bytes, private control frames to 4 KiB, key files to 1 MiB
and structured SSH input to 64 KiB. The bridge bounds accepted connections to
128 and outstanding SSH channel opens to 64, including canceled pending opens.
Independent check transports share the existing 14+1-second budget; actual
secret-input time is excluded, while other preparation remains inside it.

## Network Contract

- Xray listens only on `127.0.0.1:10808`.
- SOCKS5 clients connect directly to that port.
- HTTP-aware clients may use the HTTP proxy exposed by the generated Xray inbound on the same port.
- DNS-capable SOCKS clients should use remote resolution, for example the `socks5h` URL scheme where supported.
- Check probes send the target hostname through the temporary SOCKS5 inbound,
  perform ordinary end-to-end HTTPS verification, and accept only 2xx final
  responses. The target can observe the tested server's public egress address.
  Luch does not change host routes, DNS, firewall, proxy environment, or system
  proxy settings for a check.
- Explicit TUN mode keeps loopback and existing more-specific LAN, link-local,
  and other-VPN routes direct. It uses owned split-default routes for each
  usable public address family and binds Xray outbound sockets to the physical
  interface selected before TUN activation.
- TUN route capture and Xray traffic routing are separate layers. TUN retains
  one selected proxy outbound, so captured public traffic is proxied unless a
  more-specific host route kept it outside TUN. Normal mode can explicitly use
  direct or profile-based exits for traffic entering its local listener. TUN
  direct/rules and SSH TUN remain deferred. SOCKS UDP is rejected for mixed-exit
  policies or any active SSH proxy exit; single-exit direct/VLESS retains UDP.
- System resolver configuration is unchanged in the first TUN slice. Public
  resolver traffic follows normal route selection, while a loopback or LAN DNS
  service can remain local/direct; status must not describe this as leak-free
  DNS.

## Security Boundaries

- Loopback-only listeners are the secure default.
- Never log or print full credentials, UUIDs, subscription URLs, private keys, or generated configuration containing secrets.
- Persisted secret-bearing files use owner-only permissions.
- Never execute content received from subscriptions.
- Child-process arguments and files must be constructed without shell evaluation.
- TUN networking follows the approved narrow-helper design: no capability on
  `luch` or Xray, no setuid binary, no persistent privileged daemon, no
  user-selected privileged command/path/route, and ownership-checked cleanup.
- The helper accepts one bounded inherited-socket request, verifies exact
  capability and peer state, reapplies a parent-death signal after capability
  exec, enables no-new-privileges, and exits after the operation.
- Any LAN listener, firewall kill switch, resolver mutation, automatic service
  installation, or remote control still requires a separate security design
  and owner approval.

## Build And Distribution

For the current tree:

```sh
go build -trimpath -o ./luch ./cmd/luch
```

The TUN helper is a separate approved artifact:

```sh
go build -trimpath -o ./luch-tun-helper ./cmd/luch-tun-helper
```

Building it does not install it or grant capabilities. Installation, group
membership, capability assignment, upgrade, uninstall, and an owner-host
network smoke are separate privileged deployment steps.

Repository-owned release and deployment entrypoints are implemented:

```sh
./scripts/build-release
sudo ./scripts/install-tun-helper
./scripts/smoke-tun-host
sudo ./scripts/uninstall-tun-helper
```

The build produces one paired clean-revision Linux amd64 artifact set under
ignored `dist/`. The privileged scripts use only the fixed helper path and do
not install Xray or change a service manager. Host smoke remains a separate
explicit route-mutation gate.

Published Git tag `v0.2.0` identifies commit `210d4f5`, not current `main` or
the later bounded-check change. Its tagged build reports `luch v0.2.0`.
Ordinary builds use the embedded revision fallback; build-release injects the
Git description with precedence. The owner approved v0.3.0 for SSH and routing
profiles. Its pushed annotated Git tag is the canonical publication marker;
paired build metadata and checksums identify its artifacts. A separate GitHub
Release page/asset upload requires independent publication evidence.

Go is the only build tool currently required. Xray is a separate runtime
dependency. Its discovery is implemented; TUN mode enforces v26.6.22 or newer
before invoking the capability helper.

The project uses the MIT License. External programs retain their own licenses and must not be described as part of the MIT-licensed binary unless they are actually bundled and license-reviewed.

## Repository Hygiene

Track source, tests, `go.mod`, `go.sum`, `README.md`, `LICENSE`, safe examples, public documentation, and CI configuration.

Recommended ignore entries:

```gitignore
/luch
/luch-tun-helper
/dist/
/coverage.out
*.test
*.prof
.env
```

Never commit real configuration, VLESS links, subscription URLs, UUIDs, private keys, Xray/geodata runtime assets, generated Xray configs, logs, PID files, or subscription caches. The repository `.gitignore` enforces the local artifact baseline without replacing secret scanning or review.

## Current Implementation Status

- The source tree, command, and stable local Go module identity are named `luch`; repository hosting is independent from internal imports.
- The command implements manual VLESS/SSH management, named subscription
  add/update/remove, source-first list/use/status, three-form non-mutating real
  endpoint checks, and foreground `luch run` with the approved `10808` default.
- XDG configuration, path resolution, durable catalog storage, private generated Xray configuration, single-run locking, port preflight, Xray validation, signal forwarding, and child exit propagation are implemented.
- CLI presentation is separated from application workflows through explicit storage, parser, subscription-loader, and runtime ports.
- Real endpoint checks use an application-owned concurrent collector and a
  prepared Xray batch port. They validate and run one isolated Xray for the
  collection, with one mapped inbound/outbound and bounded HTTPS request per
  renderable endpoint under a shared 14-second work deadline plus a one-second
  cleanup/output reserve. They report safe failure categories, preserve
  selection and active normal runtime, and reject active TUN until physical
  route binding is proven. A shared check/exclusive-TUN mode guard prevents a
  TUN start from racing that inspection. Synthetic SOCKS5/TLS/HTTP tests and a
  real Xray v26.6.22 VLESS+HTTPS test cover success, invalid credentials, TLS
  and HTTP failures, TCP-open without SOCKS readiness, deadlines, redaction,
  and cleanup. The 23-row all-hanging HTTPS test completes below 15 seconds
  including SIGKILL/reaping when SIGTERM is ignored. Real-Xray mixed results
  prove row mapping; 2000-row rendering and core validation pass. Catalog-lock
  contention and control-socket waits honor the caller's check deadline.
  Human results stream once per completed row; `check --json` emits a versioned
  final summary only after cleanup. Both retain original source numbers and
  existing failure exit classes; no check timeout is changed.
- Global direct/proxy mode, separate named profiles, ordered destination
  routing, explicit version-3 migration, config validation and profile-aware
  status are implemented. Real Xray v26.6.22 verifies TCP/HTTP routing and
  no direct fallback. Mixed-exit SOCKS UDP is explicitly rejected because Xray
  can retain one outbound for an entire UDP association. Single-exit VLESS and
  direct UDP still work. Legacy schemas and protocol 3/4/5 status/stop are covered.
- Embedded SSH password/encrypted-key authentication, trust, private credential
  handoff, liveness/reconnect, rollback, profile independence and stop are tested.
  Real Xray HTTP/SOCKS, HTTPS checks and a compiled detached CLI scenario pass.
  Full regular/race suites, vet, module verification and CLI/helper builds pass.
  The complete disposable TUN laboratory passes on source commit `36ffe10`.
  An owner-host HTTPS readiness attempt timed out; the owner reports no working
  external VLESS endpoint and explicitly waived repeating it for v0.3.0.
  The cause remains unconfirmed; this smoke is incomplete, not successful.
  Read-only inspection confirmed stopped state and no TUN interface/split routes.
  No more owner-host tests or network changes are authorized now.
- Detached `start`, private control status, manual reload with rollback, stop,
  and bounded lifecycle logs are implemented as recorded in
  `docs/04-background-runtime.md`. `use` stores a stable desired selection and
  applies it through an expected-ID/target guarded transactional reload when
  a manager is running, preserving capture mode and saved egress. Direct does
  not restart solely for an unused server change. Neither use nor route starts
  a stopped manager. Route commands save/apply their own action; other config
  and subscription changes require explicit reload or restart.
- TUN implementation through helper, external-FD Xray lifecycle, verified
  stop/crash cleanup, reload/rollback, status, and the controlled Void Linux
  6.18 x86_64 namespace traffic matrix is complete. The reviewed helper is
  installed on the owner host and its capability boundary, link lifecycle, and
  cleanup were verified. The first end-to-end host traffic smoke exposed an
  outbound/bootstrap loop and was rolled back. Explicit stream binding,
  post-route HTTPS readiness, and pre-route hostname resolution with a
  TUN-only Xray DNS pin are implemented in release commit `210d4f5`. Exact
  final untagged and locally tagged `v0.2.0` artifacts passed the bounded
  owner-host traffic, privilege, cleanup, and unchanged-resolver-content smoke.
  Its annotated Git tag is published on `origin`, with the exact tag object and
  peeled revision verified on 2026-09-08. The publication prerequisite is closed;
  later check/routing changes require their own verification and release scope.
- Paired release build, fixed-path helper install/upgrade/uninstall, disposable
  Stage 6 laboratory, and bounded owner-host smoke scripts are implemented and
  tested within their documented non-host or preflight scopes.
- Subscription downloads accept HTTPS only, follow at most five validated redirects with an ephemeral cookie jar, use a 20-second total timeout, and enforce 4 MiB, 5,000-entry, and 2,000-supported-endpoint limits. Refresh is atomic and preserves a stable selection when possible.
- Generated configurations for RAW/TCP, WebSocket, gRPC, HTTPUpgrade, XHTTP,
  and mKCP were accepted by the earlier Xray 26.3.27 integration gate.
- The currently discovered Xray is v26.6.22. It passed normal generated-config,
  real VLESS+HTTPS check, and external-FD TUN lifecycle tests. The earlier
  v26.3.27 gate remains evidence for normal-mode compatibility and intentional
  pre-helper TUN rejection; current-source v26.7.28 also passed the external-FD
  lifecycle in a disposable IPv4/IPv6 network namespace.
- Unknown share-link fields and arbitrary JSON-bearing `extra`/`fm` fields are rejected rather than silently discarded or passed into Xray.
- Legacy source and Git history were intentionally removed for the new repository. Existing user files outside this source tree are not read, migrated, or deleted.

## Verification Expectations

- Unit tests for parsing, normalization, identity, selection, and Xray rendering.
- Integration tests with a fake Xray executable for arguments, signal forwarding, exit status, occupied ports, and cleanup.
- TUN tests cover strict helper protocol and capabilities, descriptor transfer,
  real namespace link/routes, SOCKS5 readiness, stop escalation, Xray and
  manager `SIGKILL`, reload/rollback, and external-FD Xray lifecycle without
  changing the host network.
- Race-enabled tests for concurrent state access.
- Tests must use temporary XDG directories and must never inspect or change real user services or configuration.
- Documentation commands must be checked against the implemented CLI before a release is tagged.

## Open Questions

- Repository URL for publication; it does not determine the Go module identity.
- Whether Luch only discovers a system Xray binary or may optionally install/update one later.
- Wider kernel/distribution TUN rows beyond the passing Void Linux 6.18 x86_64
  controlled matrix. The external-FD lifecycle baseline is Xray v26.6.22 or
  newer.
- Whether a later explicit bandwidth command such as `luch bench` is useful;
  it is intentionally not part of latency-oriented `luch check`.
- Whether automatic health monitoring or fallback should ever use check
  results; no automatic switching policy is currently approved.
- Active-TUN checks remain deferred until Stage 6 proves that every probe's
  server connection is bound to the pre-TUN physical path.
- Category-asset lifecycle, TUN domain visibility, SSH UDP/TUN, block mode,
  OpenSSH aliases/ProxyJump, agent integration and profile editing UI remain
  deferred. No regional default is approved.
- Exact cause of the v0.3.0 owner-host HTTPS readiness timeout is unconfirmed;
  further external VLESS verification needs a working endpoint and an explicitly
  agreed time that does not disrupt the owner's parallel Internet work.
- Whether TUN support expands beyond the initial Linux 5.10+ x86_64 baseline
  after portable code and cross-build checks pass. Normal proxy-mode platform
  support is unchanged.

## Checklist

- [x] Product purpose and initial boundaries approved.
- [x] Name `luch` approved.
- [x] Single default proxy endpoint `127.0.0.1:10808` approved.
- [x] Source-first `list` and `use SOURCE NUMBER` CLI contract approved.
- [x] Stopped `use` remains selection-only; running `use` applies the exact
  stable selection through mode-preserving transactional reload and rollback.
- [x] Optional JSON configuration with `port`, `xray_path`, and `check_url`
  approved.
- [x] Loopback-only address and share-link-only initial protocol boundary approved.
- [x] Supervisor-neutral foreground model approved.
- [x] Detached per-user background manager and private control model approved and implemented.
- [x] Explicit `luch start --tun` target architecture approved.
- [x] TUN preserves dormant normal routing settings and retains a live verified
  runtime with degraded health after a startup HTTPS timeout.
- [x] Separate short-lived `luch-tun-helper` artifact and exact privilege boundary approved.
- [x] First TUN routing, IP-family, LAN, DNS, fail-open, dependency, and platform policies approved.
- [x] TUN implementation stages and the current-host controlled namespace
  verification complete.
- [x] TUN core implementation, capability boundary, crash lifecycle,
  reload/rollback, truthful status, and disposable namespace gates complete.
- [x] Capability helper installation and helper lifecycle smoke separately approved and complete.
- [x] Corrected end-to-end owner-host TUN traffic smoke succeeds with no
  interface, route, helper-process, or resolver-content residue.
- [x] MIT license approved.
- [x] Stable `module luch` identity approved independently from repository hosting.
- [x] Human configuration format approved.
- [x] Standalone VLESS catalog slice implemented and verified without touching Xray or external services.
- [x] Legacy prototype source removed and repository reset approved for a clean Luch history.
- [x] Fresh local Git repository initialized on `main` without a remote or commit.
- [x] Standalone VLESS rendering and foreground run path implemented and tested.
- [x] Named VLESS subscription add/update/remove, grouping, selection preservation, and live execution implemented and verified.
- [x] Persistent per-origin subscription HWID, safe initialization/redirects,
  supported rejection diagnostics and isolated regression checks complete.
- [x] Application workflows separated from CLI presentation through explicit ports.
- [x] Non-mutating `luch check`, `luch check SOURCE`, and `luch check SOURCE
  NUMBER` implemented with bounded real Xray+HTTPS probes and tested.
- [x] One 15-second collection budget and concurrent batch-Xray checks replace
  four-worker/per-endpoint deadlines; mixed results, hanging probes, cleanup,
  and 2000-row render/core validation are verified.
- [x] Future routing direction approved as explicit user configuration with no
  built-in Russian or other regional default.
- [x] The published annotated `v0.2.0` tag fulfills the release prerequisite
  for separately approved routing implementation.
- [x] Stable loopback `direct`/`proxy` egress switching is approved as the first
  routing scenario, separate from endpoint selection and normal/TUN mode.
- [x] Configurable traffic routing separately designed, approved, and implemented.
- [x] v0.2.0 release gate passes and its published Git tag is verified.
- [x] Detailed Direct/Proxy, version and ordered-routing draft prepared for
  discussion in document 12 under planning-only authorization.
- [x] Owner accepts the Stage 1 plan and explicitly starts implementation.
- [x] Direct/Proxy and build-version fallback implemented and verified.
- [x] Owner authorizes committing Stage 1 and updating the project profile.
- [x] Ordered routing and separate mode/profile model approved and implemented.
- [x] Embedded SSH, trust, credentials, reconnect and independent checks implemented.
- [x] Owner authorizes README/profile reconciliation and v0.3.0 release.
- [x] Owner waives further v0.3.0 host smoke; incomplete external verification recorded.
- [x] Approved core redesign implemented and verified; deferred features remain explicitly out of the first repository milestone.
- [x] README status warning removed after the documented standalone run target was verified.
