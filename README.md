# Proxy Guard

Transparent SOCKS5/HTTP proxy routing with automatic failover, a fail-closed
kill switch and a live connection dashboard.

Proxy Guard routes outgoing TCP traffic through a proxy using
[redsocks](https://github.com/darkk/redsocks) and iptables. A background
monitor probes the upstream endpoint, checks that redsocks and the redirect
rule are alive, and switches to a backup proxy when the primary stops
responding. When no endpoint is usable, new connections fail closed instead of
leaking through the real interface.

Version 2.0.0 is packaged for Debian and Kali Linux as `proxy-guard`.

## Features

- SOCKS5, SOCKS4 and HTTP CONNECT/relay upstreams
- Primary and fallback endpoints with automatic failover
- Live dashboard: `CONNECTED`, `UNSTABLE`, `FAILOVER`, `DISCONNECTED`,
  `RECOVERED`
- Persistent statistics: checks, disconnects, reconnects, uptime, downtime,
  longest connection, last disconnection
- Event log and one-line terminal ticker
- Desktop notifications for connection, instability, failover, disconnection
  and recovery
- Fail-closed kill switch, IPv6 blocking, tunneled DNS (DoT or TCP/53)
- No credentials in process arguments; profiles are mode 0600
- Debian package with a systemd unit and a man page

## Installation

### From the Kali repository (after the package is accepted)

```bash
sudo apt update
sudo apt install proxy-guard
```

### From a locally built package

```bash
sudo apt install devscripts debhelper lintian
dpkg-buildpackage -us -uc -b
sudo apt install ../proxy-guard_2.0.0_all.deb
```

### From a source checkout (without packaging)

```bash
sudo ./proxy.sh install
```

`proxy install` symlinks the script to `/usr/local/bin/proxy` and enables a
generated unit, but only after you have configured an endpoint.

## Quick start

```bash
sudo proxy
```

The setup asks for a primary endpoint, an optional fallback endpoint and
whether to arm total stealth. It writes the profiles, starts redsocks, installs
the redirect rules and enables the monitor at boot.

Then, in a second terminal:

```bash
proxy watch          # one-line live ticker (no root needed)
sudo proxy monitor   # full-screen dashboard
```

## Commands

| Command | Description |
|---|---|
| `proxy` | Interactive setup and start |
| `proxy off` | Tear down routing, stealth and the monitor |
| `proxy status` | Routing, monitor, endpoint, latency and counters |
| `proxy stats` | Health and uptime statistics |
| `proxy stats reset` | Reset the persisted statistics |
| `proxy monitor` | Full-screen live dashboard |
| `proxy watch` | One-line live ticker |
| `proxy test` | Probe both endpoints immediately |
| `proxy profiles` | Show endpoints with passwords masked |
| `proxy logs [-f]` | Event log, optionally followed |
| `proxy stealth on\|off\|status` | Kill switch, IPv6 block, tunneled DNS |
| `proxy leak` | DNS/UDP/ICMP/IPv6 leak check |
| `proxy version` | Print the version |
| `proxy service install\|remove\|status\|restart` | Manage the unit |

Run `man proxy` for the full manual.

## Connection states

| State | Meaning |
|---|---|
| `CONNECTED` | Health probe, redsocks and the redirect rule all pass |
| `UNSTABLE` | A probe failed but the threshold has not been reached |
| `FAILOVER` | The backup endpoint is carrying traffic |
| `DISCONNECTED` | Neither endpoint is usable (fail closed if stealth is on) |
| `RECOVERED` | The primary just came back; shown briefly before `CONNECTED` |

The probe interval is 3 seconds and two consecutive failures are required
before failover. This deliberately avoids reporting a single lost packet as a
disconnection. Tune it with `PROXY_CHECK_INTERVAL` and `PROXY_FAIL_THRESHOLD`.

## Files

| Path | Purpose |
|---|---|
| `/usr/bin/proxy` | Executable |
| `/etc/proxy-guard/profiles.conf` | Endpoint store, mode 0600, root only |
| `/etc/proxy-guard/redsocks.conf` | Generated redsocks config, mode 0600 |
| `/var/lib/proxy-monitor/status` | Live state consumed by the dashboard |
| `/var/lib/proxy-monitor/events.log` | Connection event log |
| `/var/lib/proxy-monitor/stats` | Persistent health counters |
| `/lib/systemd/system/proxy-guard.service` | Monitor unit (not enabled at install) |

Proxy Guard manages its own redsocks instance and never modifies
`/etc/redsocks.conf`, which belongs to the `redsocks` package.

## Security model

- Direct UDP, ICMP and IPv6 egress is dropped when stealth is armed; DNS is
  carried over DoT or TCP/53 through the tunnel.
- The upstream proxy addresses are the only unicast destinations exempted.
- Pre-existing direct TCP sessions are cut in strict mode
  (`PROXY_ALLOW_ESTABLISHED=0`, the default).
- Credentials are passed to curl through stdin, never on the command line.
- Removing the package runs a teardown first, so dpkg removal cannot leave the
  host fail-closed.

Do not arm stealth over SSH without reading `proxy leak` and keeping a local
console or a LAN exemption (`PROXY_ALLOW_LAN=1` is the default).

## Building and testing

```bash
make test          # unit + packaging tests
make build         # dpkg-buildpackage -us -uc -b
make lint          # lintian (if installed)
```

The test suite runs without root and exercises the state machine, profile
round-trip, statistics, dashboard formatting and packaging invariants.

## Repository layout

```text
proxy-guard/
├── proxy.sh                 # the executable (installed as /usr/bin/proxy)
├── README.md
├── LICENSE
├── Makefile
├── man/proxy.1
├── debian/
│   ├── control
│   ├── changelog
│   ├── rules
│   ├── copyright
│   ├── proxy-guard.service
│   ├── proxy-guard.docs
│   ├── proxy-guard.manpages
│   ├── postinst
│   ├── prerm
│   ├── postrm
│   └── source/format
├── docs/KALI-SUBMISSION.md
└── tests/test-proxy.sh
```

## Kali submission

`docs/KALI-SUBMISSION.md` contains the checklist and a ready-to-fill New Tool
Request. The short version:

1. Confirm the maintainer, homepage and repository URL in `debian/control`.
2. Tag a release (`v2.0.0`) and push it.
3. Build with `dpkg-buildpackage -us -uc` and run `lintian`.
4. File a **New Tool Request** on the Kali bug tracker.

## Package metadata

- Maintainer: `KINKYLANG <kinkytit@proton.me>`
- Homepage / source: <https://github.com/KINKYLANG/proxy-guard>
- License: MIT, copyright 2026 KINKYLANG

## License

MIT. See `LICENSE`.
