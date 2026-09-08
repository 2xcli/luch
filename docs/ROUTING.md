# Routing

Implementation candidate: the UDP contract is awaiting an owner decision before
commit. Xray 26.6.22 reuses the first outbound for later destinations within one
SOCKS UDP association; per-destination UDP rules are not currently guaranteed.

Normal `luch run` and `luch start` expose the same loopback proxy. Applications
keep using that proxy while you choose its outgoing path:

```sh
luch route direct
luch route proxy
luch route rules
luch route
```

Direct follows the host's ordinary network, including other VPNs. Proxy uses
the selected server. Rules choose direct or proxy for each destination through
Xray's built-in ordered matcher. A proxy failure never switches to direct.

Commands persist the requested mode. If Luch is stopped, they leave it stopped.
If a normal manager is running, they validate and apply the requested target.
Switching can interrupt existing connections. `luch route` and `luch status`
show saved versus active mode and policy counts, including pending changes.

## Configure Rules

Edit the optional `~/.config/luch/config.json`, or
`$XDG_CONFIG_HOME/luch/config.json` when overridden. Preserve your existing
port, Xray path and check target. This example activates no regional policy:

```json
{
  "routing": {
    "version": 2,
    "mode": "rules",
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
  }
}
```

Select a server with `luch use SOURCE NUMBER` if any active rule or the default
can choose proxy. An entirely direct policy needs no selected server. After
editing, run `luch route rules` to activate the saved policy, or `luch reload`
to apply settings while retaining the saved mode. File edits alone do not
change a running process. `route direct` and `route proxy` preserve all saved
rules; `route rules` activates them again. Invalid dormant rules must also be
fixed before a mode change.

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
resolution; proxy forwards the hostname through VLESS. This does not change
system resolver files or promise leak-free DNS. See the official
[Xray routing documentation](https://xtls.github.io/en/config/routing.html) and
[Freedom documentation](https://xtls.github.io/en/config/outbounds/freedom.html).

## Limits, Failures And Compatibility

- Complete config: 64 KiB on both read and write; up to 256 rules, 64 values
  per rule and 2048 values total. Formatting on a command write must also fit.
- Version 2 requires `mode`, `default` and `rules`, even under an override.
  Unknown fields/versions, null routing fields and duplicate nested keys fail.
- Invalid candidates keep the active process. Failed candidate startup
  restores the previous complete policy. Failed restoration terminates the
  manager after cleanup. Saved intent remains separate from active state.
- No routing section still means proxy. Version 1 direct/proxy remains valid;
  reads never upgrade it, and global switches do not create version 2.
- Control protocol 5 handles policy status. New CLIs can inspect and explicitly
  stop protocol-3/4 managers; route changes require stopping the old manager
  and starting the new binary. No manager is upgraded automatically.
- Stage-1 binaries reject version 2. Before downgrading, explicitly stop with
  a compatible CLI and privately back up the config. Replace routing with
  `{"version":1,"mode":"direct"}` to retain global direct on Stage 1, or
  remove routing to return to proxy with a selected server. Pre-routing
  binaries require removing the routing section altogether.
- TUN accepts only the global proxy mode. Route mutations reject active or
  starting TUN; starting/reloading TUN rejects direct/rules before new helper
  operations. Endpoint checks always use their isolated selected-proxy paths.
- Categories, downloads, block, ports/processes, regex, DNS-assisted matching
  and TUN rules are deferred. No default region or automatic fallback exists.

## Checklist

- [x] Commands and version-2 example checked against the implemented CLI.
- [x] Ordered rules, overrides, limits and recovery documented.
- [x] DNS visibility, TUN and endpoint-check boundaries documented.
- [ ] Final real-Xray UDP semantics and full post-fix verification accepted.
