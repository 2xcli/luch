# SSH Servers

Luch uses the embedded Go SSH client to forward TCP through an ordinary SSH
server. Xray still provides the local HTTP/SOCKS endpoint and evaluates routing
profiles. No external `ssh`, SSH agent, service manager or distribution-specific
SSH service is required on the client. Xray remains a separately installed
runtime dependency. The server must allow TCP forwarding for the selected user.

## First Connection

```sh
luch add --type ssh my-server
luch list manual
luch use manual 1
luch start
luch status
```

`my-server` is an example display name. Use the actual number shown by `list`.
`manual` groups standalone connections by origin; its rows may be VLESS or SSH.
Subscriptions remain under `luch sub add NAME`. Default `luch add NAME` detects
the supported share-link scheme; `--type vless` makes that choice explicit.

In a terminal, SSH addition asks for:

1. Host, port (default 22) and user.
2. An existing private-key path, or password authentication when left blank.
3. An existing `known_hosts` file, or inspection of the server's public key.
4. Explicit acceptance of the displayed SHA256 fingerprint when inspecting a
   new key. Verify it with the server owner through a trusted channel.
5. Password or encrypted-key passphrase, with terminal echo disabled.
6. Whether to save that secret. The default is **no**.

Key inspection does not authenticate. Accepting a key records trust, not proof
that the password or forwarding permission works. `start` prepares the local
proxy; the SSH connection opens when traffic first needs it. Use `luch check`
for an end-to-end HTTPS check.

## Scripts And Existing Keys

Without a terminal, `add --type ssh NAME` reads one JSON object from stdin.
Supply a trusted public host key or an absolute `known_hosts` path. It never
accepts an unknown key automatically. This example uses existing files:

```json
{
  "host": "server.example",
  "port": 22,
  "user": "alice",
  "key_path": "/home/alice/.ssh/id_ed25519",
  "known_hosts": "/home/alice/.ssh/known_hosts"
}
```

```sh
luch add --type ssh my-server < ssh-input.json
```

Alternatively, use `host_key` containing one OpenSSH public host-key line.
Choose exactly one of `host_key` and `known_hosts`. Luch reads `known_hosts`
using Go's standard SSH helper, including hashed hosts and non-default ports.
It does not modify that file. OpenSSH `Host` aliases and `ProxyJump` are not
parsed; provide the actual host, user, port and key path explicitly.

Omit `key_path` for password authentication. JSON fields `password` and
`passphrase` provide input secrets; `save_password: true` or
`save_passphrase: true` explicitly permits persistence of the corresponding
secret. Without those flags, the secret is discarded after adding the server.
Existing unencrypted keys need no passphrase. Private keys must be regular,
owner-only files, at most 1 MiB; JSON paths must be absolute. The terminal form
also expands `~/` and resolves relative paths when adding the connection.

An unsaved secret is requested by `start`, `run`, a running server selection,
or a route change that first requires that server. Nonterminal commands read
one line per required secret from stdin. Password spaces are significant.
Secrets are limited to 1024 bytes, SSH input to 64 KiB, and private runtime
control frames to 4 KiB. Unknown, duplicate and null SSH input fields are errors. Do not put secrets in command arguments.

## Routing And Lifetime

```sh
luch route direct
luch route proxy
luch route profile custom
luch check
luch check manual
luch stop
```

Mode and profile behavior is described in [ROUTING.md](ROUTING.md). Xray alone
chooses each traffic destination's direct or proxy exit. SSH receives only TCP
forwarding requests and knows nothing about profiles. Use `luch route --help`
for offline instructions, including the complete `.ru` direct example.
`luch route profile` lists profile paths and validity. Initialize editable
files with `luch config migrate`, then create a template with
`luch route add NAME`. File creation does not switch routes. When updating from
v0.3.0, explicitly stop/start with the new binary before applying
route changes; migration does not restart a manager.

The transport opens on first use and is shared by proxied TCP connections.
Switching a mode or profile keeps it available. Selecting a different server
closes the old transport after a successful apply. Failed changes retain or
restore the previous target. `stop` closes the transport and cancels retries.

Every 15 seconds, an established connection receives an SSH keepalive request.
Any reply confirms liveness; no user traffic is required. A missing reply for
5 seconds closes the connection. Network failures retry with an exponential
delay capped at 30 seconds. Authentication and host-key failures stop retries
and appear as `SSH: blocked` with a safe error in `status`. Correct the saved
connection or secret and explicitly reload/restart. A changed server key must
be verified again before replacing trust; there is no ignore-key option.

SSH status is `idle` before first use, `connecting` during initial connection
or retries, and `connected` after the handshake. It does not mean every remote
destination is reachable. A refused destination does not restart the transport.
Old TCP streams cannot be restored after an SSH disconnection; applications
must reconnect. There is no automatic direct fallback.

## Checks, UDP And TUN

Checks use real HTTPS through their own Xray listeners and SSH transports.
They do not change selection, main routing, saved trust or a running normal
manager. Unsaved check secrets are collected separately in source order; the
manager never returns its in-memory password to another command. The
existing 14-second work budget plus one-second cleanup reserve applies, with
interactive input time excluded. Failed rows remain independent of successful
rows. Active TUN still prevents checks.

The usual loopback address remains `127.0.0.1:10808`, configurable with
`luch config set port N`. HTTP, HTTPS CONNECT and SOCKS TCP work through SSH.
SOCKS UDP is rejected whenever a proxy exit uses SSH. `luch start --tun` with
an SSH selection fails before helper or network operations.

## Storage And Security

Saved passwords/passphrases are **not encrypted**. Luch's data directory is
owner-only (0700), with state files at 0600. Unsaved secrets stay in process
memory and cross a bounded inherited pipe or owner-only Unix control socket.
They are never placed in argv, environment, generated Xray configuration,
status or logs. Go process memory is not advertised as a hardware secret store.

Adding the first SSH endpoint writes catalog version 2. VLESS-only catalogs keep
version 1. Old binaries cannot read an SSH catalog; use a compatible binary to
remove SSH entries or restore a private backup before downgrading. Existing
VLESS stable IDs and subscription workflows are unchanged.

SSH uses `golang.org/x/crypto/ssh` v0.57.0 (BSD-3-Clause), reviewed against the
project's Go 1.26 baseline. See [third-party notices](THIRD_PARTY_NOTICES.md).

## Checklist

- [x] Terminal/JSON input, optional persistence and key trust implemented.
- [x] Password and encrypted-key authentication exercised with local SSH servers.
- [x] Real Xray HTTP/SOCKS, isolated HTTPS checks and detached CLI exercised.
- [x] Reconnect, permanent failure, rollback, profile independence and stop tested.
