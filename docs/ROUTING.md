# Routing

Normal `luch run` and `luch start` expose HTTP and SOCKS on the same loopback
address, `127.0.0.1:10808` by default. Routing changes the outgoing path for
traffic already entering Luch. It does not change system proxy settings or
capture applications that do not use this listener. Full offline instructions
are available through `luch route --help` or `luch help route`.

## Mode And Profile

Two independent settings control outgoing traffic:

- `direct` mode sends traffic through the host's ordinary network, including
  other VPNs. It retains the selected profile without applying its rules.
- `proxy` mode applies the selected profile. A profile may send everything
  through the selected server, everything directly, or split by destination.
  Proxy failures never fall back to direct.

Inside a profile, `default` is the action for traffic that matches no rule.
It is required and can be `proxy` or `direct`. For example, `default: proxy`
with a direct `.ru` rule proxies everything else. Conversely, `default: direct`
with one proxy rule proxies only matching destinations. An empty rule list
sends everything through its default action.

Mode, profile names and server selection are separate. A profile named `direct`
or `proxy` has no special behavior. SSH receives forwarding requests and knows
nothing about profile names or rules.

`luch status` keeps these facts separate: `Luch` is the local process state,
`Route` is the active routing mode, and `Server` is the saved server selected
for proxy actions. Direct mode keeps that server visible; it does not send
traffic through it. `Server: none` means no server is selected. `running` alone
does not establish remote connectivity. If the active proxy endpoint differs
from selection after an unapplied change, status adds `Active server` with a
reload instruction. A matching selection is shown only once.

## First Profile: .ru Direct, Everything Else Proxy

With an older running manager, such as v0.3.0, choose a suitable time to stop it
and start the newly installed binary. The new CLI can inspect and stop the old
manager; it refuses route mutations until that upgrade. This interrupts existing
connections and is separate from creating profile files.

```sh
luch config migrate
luch route add ru-direct
luch route path ru-direct
```

Migration preserves the current behavior and any existing policies. It also
initializes profile files for a fresh installation. `route add` prints the exact
file path to edit, plus validation and selection commands. It creates this
neutral template, regardless of the name:

```json
{
  "default": "proxy",
  "rules": []
}
```

Edit the printed file with any text editor. For `.ru` direct and everything else
through your selected server, replace its contents with:

```json
{
  "default": "proxy",
  "rules": [
    {
      "name": "ru-direct",
      "match": {"domain_suffixes": ["ru"]},
      "action": "direct"
    }
  ]
}
```

This matches `.ru` domains and subdomains, not all Russian services or IPs.
It does not include `.su` or `.рф` automatically. If needed, add `su` and
`xn--p1ai` to the same suffix array explicitly. Applications must send the
hostname to Luch; use HTTP proxying or remote-resolution SOCKS (`socks5h`).

```sh
luch config validate
luch route profile ru-direct
luch route proxy
luch status
```

Validation reports errors across all files. Selection validates the chosen
profile; an unrelated invalid file does not prevent selecting a valid one.
Selecting a profile keeps the current global mode, so `route proxy` explicitly
enables its rules. A stopped Luch remains stopped: use `luch start` when ready.
A running normal manager applies the requested target. Switching effective
routes can interrupt existing TCP connections.

Creating or editing a file does not change the running manager. After later
edits to the selected profile, validate and explicitly apply them:

```sh
luch config validate
luch reload
```

## Domains, Zones, IPs And Networks

Create a profile and find its editable file:

```sh
luch route add custom
luch route path custom
```

If Luch requests migration, first run `luch config migrate` as described above.
Replace the printed file's contents with the following JSON. It sends the
specified destinations directly and everything else through the selected server.
Replace the example names and addresses with the destinations you need.

```json
{
  "default": "proxy",
  "rules": [
    {
      "name": "exact-domain",
      "match": {"domains": ["example.com"]},
      "action": "direct"
    },
    {
      "name": "domains-and-zones",
      "match": {"domain_suffixes": ["example.org", "ru", "su", "xn--p1ai"]},
      "action": "direct"
    },
    {
      "name": "individual-ips",
      "match": {"ips": ["203.0.113.10", "2001:db8::10"]},
      "action": "direct"
    },
    {
      "name": "local-networks",
      "match": {"cidrs": ["192.168.0.0/16", "fd00::/8"]},
      "action": "direct"
    }
  ]
}
```

| Destination supplied by the application | Result in this example |
| --- | --- |
| `example.com` | Direct: exact domain |
| `api.example.com` | Proxy: no matching rule |
| `example.org` or `api.example.org` | Direct: domain suffix |
| `example.ru`, `example.su`, or a `.рф` name in ASCII form | Direct: domain zone |
| `203.0.113.10` or `2001:db8::10` | Direct: individual IP |
| `192.168.1.20` or `fd00::20` | Direct: network prefix |
| Any other unmatched destination | Proxy: default action |

`xn--p1ai` is the ASCII spelling of `.рф`. Zone rules describe domain names,
not all services or IPs in a country. A rule has exactly one matcher kind;
use separate rules for domains and IPs. Put a specific exception before a
broader matching rule because the first match wins.

Validate, select the profile and enable it:

```sh
luch config validate
luch route profile custom
luch route proxy
luch status
```

If Luch is stopped, these commands save settings; run `luch start` when ready.
For later edits to the selected file, run `luch config validate`, then
`luch reload`. Domain rules need HTTP proxying or SOCKS with remote DNS
(`socks5h`). An IP/CIDR rule does not match a hostname merely because that
hostname resolves into its range; see Matching And DNS below.

## Proxy Only Specified Destinations

For the inverse policy, use this complete file in place of the previous one:

```json
{
  "default": "direct",
  "rules": [
    {
      "name": "proxy-domain",
      "match": {"domain_suffixes": ["example.org"]},
      "action": "proxy"
    }
  ]
}
```

This proxies `example.org` and all of its subdomains. Every unmatched
destination goes direct. Use the same validation, selection and application
commands above. Keep global mode `proxy`: global `direct` bypasses all profile
rules, including this proxy exception. To proxy an individual IP or network,
add an `ips` or `cidrs` rule with `action: proxy` before any broader exception.

## Files And Commands

Profiles live beside config.json in `~/.config/luch/routes/NAME.json`, or
`$XDG_CONFIG_HOME/luch/routes/NAME.json` when overridden. The filename without
`.json` is the profile name. Luch creates files exclusively and never overwrites
an existing path, including an empty file or symlink. Selection, mode changes,
port changes, reload and repeated migration never rewrite a version-4 profile.
There is no built-in region policy or automatic file watcher.

Version 4 keeps only mode and selection in the main config. Preserve your
existing `port`, `xray_path` and `check_url` settings:

```json
{
  "routing": {
    "version": 4,
    "mode": "proxy",
    "profile": "ru-direct"
  }
}
```

| Command | Result |
| --- | --- |
| `luch route` | Show configured and active mode/profile |
| `luch route direct` | Use direct globally; retain selected profile |
| `luch route proxy` | Apply selected profile |
| `luch route profile` | List names, selection, paths and validity |
| `luch route profile NAME` | Select and apply a profile, preserving mode |
| `luch route add NAME` | Create an all-proxy template; keep selection and runtime |
| `luch route path [NAME]` | Print only the absolute path; default to selected name |
| `luch route remove NAME` | Delete a profile that is neither selected nor applied |
| `luch config validate` | Validate main config and every profile file |
| `luch config migrate` | Explicitly migrate inline settings to profile files |
| `luch route --help` | Show offline setup, domain/zone/IP/network and proxy-only examples |

`route profile` marks the selected name with `*`. Valid rows show rule count and
unmatched action; invalid rows show an error and path. Validity checks JSON and
policy rules, not remote connectivity. Listing succeeds when it can enumerate
profiles, even if some rows are invalid. `config validate` exits nonzero for any
invalid profile. Neither command needs a running manager.

`route path` prints a path even when the file is missing, to help repair it.
To rename a file, rename it with your ordinary file manager/editor, then select
the new name. A missing old selection does not prevent choosing a valid new
one. To delete through Luch, first select and apply another profile. Removal
refuses the selected or currently applied profile and refuses to guess when
manager status cannot be established. It never chooses a replacement for you.

In proxy mode, a missing or invalid selected file rejects startup/reload and
keeps any existing running target. Status still shows the active manager and
the file error. Global direct ignores profile contents. Independent `luch check`
probes the requested server without requiring the main selected profile to be
valid. All-direct operation requires Xray but no selected server; a policy with
any proxy exit requires a server selected through `luch use SOURCE NUMBER`.

## Matching And DNS

Rules run from top to bottom; the first match chooses the action. Otherwise
`default` applies. An empty `rules: []` is valid and always uses that default.

| Match field | Meaning |
| --- | --- |
| `domains` | Exact hostname |
| `domain_suffixes` | Named domain and its subdomains; `example.test` never matches `notexample.test` |
| `ips` | Literal IPv4 or IPv6 address |
| `cidrs` | IPv4 or IPv6 prefix with no host bits set |

Each rule has one nonempty matcher array. Values within it are alternatives.
Rule names are unique, start with an ASCII letter/digit and contain 1–32 ASCII
letters, digits, `_` or `-`. Actions and `default` are only `direct` or `proxy`.

Configured DNS names are normalized to lowercase with one final dot removed.
Use ASCII names, including ASCII-encoded international names; labels are at
most 63 characters, the complete name at most 253. Wildcards, URLs, ports and
IP addresses in domain fields are rejected. IP zones, IPv4-mapped IPv6
selectors, duplicate normalized values and mixed matcher kinds are rejected.

Hostname rules require the application to send a hostname to the proxy.
An application that supplies only an IP provides no original hostname for
these rules. Luch enables no sniffing to recover one.

Xray uses `AsIs`: it makes no additional DNS lookup just to evaluate IP rules.
A hostname therefore does not match a CIDR because it could resolve there.
DNS needed for the connection still works: direct uses ordinary host resolution;
proxy forwards the hostname through the selected VLESS or SSH server. This does
not change system resolver files or promise leak-free DNS. See the official
[Xray routing documentation](https://xtls.github.io/en/config/routing.html) and
[Freedom documentation](https://xtls.github.io/en/config/outbounds/freedom.html).

## UDP And TUN

Xray 26.6.22 can retain one outbound for an entire SOCKS UDP association. Luch
therefore rejects SOCKS UDP when the active profile can choose different exits.
TCP and HTTP continue using ordered destination rules. Single-exit direct or
VLESS profiles retain UDP. Any active SSH proxy exit disables UDP because SSH
forwards TCP only. These decisions depend on policy content and protocol, never
on a profile's name. An application may need to fall back from QUIC to TCP.

`luch start --tun` sends captured traffic through the selected VLESS server.
Saved normal direct/proxy mode and profile rules do not apply to TUN and do not
block its startup, reload or server selection. They are preserved for the next
normal start. The loopback HTTP/SOCKS listener remains available in TUN mode.
Status labels these dormant settings as `Normal route` and `Normal profile`.
SSH TUN is rejected before helper/network operations. Route mutations reject
an active or starting TUN. Checks reject active TUN.

After activation, Luch verifies the owned interface/routes and performs a bounded
HTTPS check through the loopback proxy. A timeout of this external check leaves
a live, structurally verified TUN running with a warning and `degraded` health.
Status and logs retain that startup result; it is not continuous health
monitoring or proof of usable traffic. Xray exit, cancellation, invalid owned
network state and other startup failures still clean up or roll back. A dead
upstream remains unusable; Luch never switches traffic to direct automatically.

## Migration And Recovery

`luch config migrate` explicitly writes version 4 and profile files. It backs up
an existing config to `config.json.pre-route-files` with owner-only permissions,
without overwriting a backup. An older `config.json.pre-profiles` is preserved.
Profile files are written and synced before atomically switching the main config.
Existing conflicting filenames make migration fail instead of replacing them.

- Absent routing and version 1 retain their global mode and use an all-proxy
  profile named `default`.
- Version 2 global proxy maps to mode `proxy`, profile `default`.
- Version 2 rules mode maps to mode `proxy`, profile `rules`.
- Version 2 direct mode stays `direct` and remembers profile `rules`.
- Version 2's saved policy is retained in `rules` in every case.
- Version 3 retains its mode, selected name and all policies, including inactive
  ones. Each policy moves to a file; inline copies are removed from config.

Running migration again on version 4 is a no-op. It never recreates missing or
invalid files. Reads, startup and unrelated config writes never migrate.
Versions 1–3 remain readable before explicit migration. File add/path/remove
require migration; old version-3 profile selection still works. The old
`route rules` spelling works only with version 2. Missing routing still means
all-proxy until migration materializes that default.

A crash or storage error during migration may leave a backup or unreferenced
staged files. Inspect the reported paths and main config before retrying; move
conflicting files aside explicitly if appropriate. Luch does not overwrite or
guess ownership of leftovers. Ordinary failed migration rolls back only unchanged
files it created; uncertain config commit status retains them for recovery.
Before downgrading, stop with a compatible CLI and restore the private config
backup or explicitly choose a schema supported by the older binary.

Invalid candidates keep the active process. A failed candidate startup restores
the previous complete target; failed restoration terminates the manager with
owned-resource cleanup. Saved configuration can differ from active state after
an error; `status` shows that difference. Control protocol 7 supports profile
files. Old protocol 3/4/5/6 managers support status and explicit stop only;
upgrade them by stopping and starting the new binary when ready.

## Limits And Deferred Features

- Main config: 64 KiB on read and write, including formatting.
- At most 64 profile files, each at most 64 KiB; directory scans reject more
  than 4096 total entries. Startup reads only the selected profile in proxy mode.
- Names use 1–32 ASCII letters/digits, `_` or `-` and begin with a letter/digit.
- Each profile: at most 256 rules, 64 values per rule and 2048 values total.
- Unknown fields/versions, null values and duplicate nested keys fail.
- Profile files and their directory must not be symlinks; special files such as
  FIFOs are rejected without waiting on them.
- Block mode, category downloads, ports/processes, regex, DNS-assisted matching,
  TUN rules, a rule editor and configuration watching remain deferred.

## Checklist

- [x] File commands, validity output and version-4 examples match implementation.
- [x] Migration preserves prior behavior and dormant rules with a private backup.
- [x] TCP/HTTP ordering and explicit mixed-policy UDP rejection tested in Xray.
- [x] DNS visibility, TUN exclusion, recovery and independent checks documented.
- [x] Complete domain/zone/IP/network and proxy-only recipes explain creation and application.
- [x] Status keeps server selection separate from routing and exceptional active differences.
