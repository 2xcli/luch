# Routing

Normal `luch run` and `luch start` expose HTTP and SOCKS on the same loopback
address, `127.0.0.1:10808` by default. Routing changes the outgoing path for
traffic already entering Luch. It does not change the operating system's proxy
settings or capture traffic from applications that do not use this listener.

## Mode And Profile

Two independent settings control outgoing traffic:

- `direct` mode sends traffic through the host's ordinary network, including
  other VPNs. It retains the selected routing profile without applying it.
- `proxy` mode applies the selected routing profile. The profile may send all
  traffic through the selected server, send everything directly, or split it
  by destination. Proxy failures never fall back to direct.

```sh
luch route direct
luch route proxy
luch route profile
luch route profile custom
luch route
```

Mode and profile commands save intent. A stopped manager remains stopped. A
running normal manager validates and applies the requested target. Status shows
configured and active mode, the selected profile and the active profile when
applicable. A failed apply leaves a visible pending change. Switching effective
routes can interrupt existing TCP connections. Renaming a profile or rule alone
does not restart Xray. An SSH connection's lifetime is independent of profiles.

## Configure Profiles

Edit the optional `~/.config/luch/config.json`, or
`$XDG_CONFIG_HOME/luch/config.json` when overridden. Preserve existing port,
Xray path and check target. No region or exception is enabled by default.

```json
{
  "routing": {
    "version": 3,
    "mode": "proxy",
    "profile": "custom",
    "profiles": {
      "default": {"default": "proxy", "rules": []},
      "custom": {
        "default": "proxy",
        "rules": [
          {
            "name": "proxy-exception",
            "match": {"domains": ["login.example.test"]},
            "action": "proxy"
          },
          {
            "name": "direct-domain",
            "match": {"domain_suffixes": ["example.test"]},
            "action": "direct"
          },
          {
            "name": "direct-network",
            "match": {"cidrs": ["192.0.2.0/24", "2001:db8:1234::/48"]},
            "action": "direct"
          }
        ]
      },
      "local": {"default": "direct", "rules": []}
    }
  }
}
```

`default`, `custom` and `local` are editable names with no special runtime
meaning. `mode` is separate from `profile`, even when a profile happens to be
named `direct` or `proxy`. A profile contains a final action and an ordered list
of rules. It is not a server or a subscription.

```sh
luch config validate
luch reload
```

Validation checks configuration syntax and all profiles, including inactive
ones. It does not test remote connectivity. File edits alone do not change the
running manager. Select a server with `luch use SOURCE NUMBER` whenever an
active rule or final action can use proxy. All-direct operation requires Xray
but no selected server. `luch check` tests the requested server independently
of the selected main routing profile.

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
Use remote-resolution SOCKS (often called `socks5h`) where supported. An
application that supplies only an IP provides no original hostname for these
rules. Luch enables no sniffing to recover one.

Xray uses `AsIs`: it makes no additional DNS lookup just to evaluate IP rules.
A hostname therefore does not match a CIDR because it could resolve there.
DNS needed for the selected connection still works: direct uses ordinary host
resolution; proxy forwards the hostname through the selected VLESS or SSH server. This does not change
system resolver files or promise leak-free DNS. See the official
[Xray routing documentation](https://xtls.github.io/en/config/routing.html) and
[Freedom documentation](https://xtls.github.io/en/config/outbounds/freedom.html).

## UDP And TUN

Xray 26.6.22 can retain one outbound for an entire SOCKS UDP association. Luch
therefore rejects SOCKS UDP when the active profile can choose different exits.
TCP and HTTP continue using ordered destination rules. Single-exit direct or
VLESS profiles retain UDP. Any active SSH proxy exit disables UDP because SSH
forwards TCP only. These decisions depend on policy content and protocol, never
on a profile's name. An application may need to fall back from QUIC to TCP.

TUN accepts only global proxy with an empty all-proxy profile and a supported
VLESS endpoint. SSH TUN is rejected before helper/network operations. Route
mutations reject an active or starting TUN. Checks reject active TUN.

## Migration And Recovery

```sh
luch config migrate
```

Migration writes version 3 explicitly and backs up an existing config to
`config.json.pre-profiles` with owner-only permissions. It never overwrites an
existing backup. Running it again on version 3 is a no-op. Reads and unrelated
port writes never migrate a config.

- Absent routing and version 1 retain their global mode and use an all-proxy
  profile named `default`.
- Version 2's global proxy maps to mode `proxy`, profile `default`.
- Version 2's rules mode maps to mode `proxy`, profile `rules`.
- Version 2's direct mode stays `direct` and remembers profile `rules`.
- Version 2's saved policy is retained in `rules` in every case. Migration
  preserves effective traffic behavior, including dormant rules.

Versions 1 and 2 remain readable. The old `route rules` spelling works only
with version 2; migrate and use independent mode/profile commands going forward.
A missing routing section still uses all-proxy behavior. Before downgrading,
stop with a compatible CLI and restore the private backup or explicitly choose
a config schema supported by the older binary.

Invalid candidates keep the active process. A failed candidate startup restores
the previous complete target; failed restoration terminates the manager with
owned-resource cleanup. Saved configuration can differ from active state after
an error; `status` shows that difference. Control protocol 6 supports SSH and
separate profiles. Old protocol 3/4/5 managers support status and explicit stop
only; upgrading a running manager requires stopping it and starting the new
binary.

## Limits And Deferred Features

- Complete config: 64 KiB on read and write, including formatting.
- 1–64 named profiles; names use 1–32 ASCII letters/digits, `_` or `-` and
  begin with a letter/digit. The selected name must exist.
- Each profile: at most 256 rules, 64 values per rule and 2048 values total.
- Unknown fields/versions, null routing fields and duplicate nested keys fail.
- Block mode, category downloads, ports/processes, regex, DNS-assisted matching,
  TUN rules, a rule editor and configuration watching remain deferred.

## Checklist

- [x] Separate mode/profile commands and version-3 examples match implementation.
- [x] Migration preserves prior behavior and retained rules with a private backup.
- [x] TCP/HTTP ordering and explicit mixed-policy UDP rejection tested in Xray.
- [x] DNS visibility, TUN exclusion and independent checks documented.
