# Submitting Proxy Guard to Kali Linux

This document is the working checklist for a **New Tool Request**. It follows
the official Kali process:

- <https://www.kali.org/docs/tools/submitting-tools/>
- <https://www.kali.org/docs/development/intro-to-packaging-example/>
- <https://www.kali.org/docs/development/setting-up-packaging-system/>

Kali reviews every request by hand. A built `.deb` is necessary but not
sufficient; the source repository and packaging are what get reviewed.

## 1. Before you file

### Confirm the metadata

The package is currently configured with:

| Field | Value |
|---|---|
| Maintainer | `KINKYLANG <kinkytit@proton.me>` |
| Homepage / Source | <https://github.com/KINKYLANG/proxy-guard> |
| Copyright | 2026 KINKYLANG |
| License | MIT |

Update `debian/control`, `debian/changelog`, `debian/copyright`, `LICENSE`
and this document if the repository or contact address changes before the
request is filed.

### Publish the source

```bash
git init
git add .
git commit -m "proxy-guard 2.0.0"
git tag -a v2.0.0 -m "proxy-guard 2.0.0"
git remote add origin https://github.com/KINKYLANG/proxy-guard.git
git push -u origin main --tags
```

The repository must be public and contain the full `debian/` directory.

### Build and check

```bash
sudo apt install devscripts debhelper lintian
dpkg-buildpackage -us -uc -b
lintian ../proxy-guard_2.0.0_all.deb
```

Fix every `E:` tag. Warnings that are specific to Kali (`kali-dev` in the
changelog) are expected when running a plain Debian lintian.

Optionally test the install in a disposable VM or container:

```bash
sudo apt install ./proxy-guard_2.0.0_all.deb
sudo proxy
proxy status
sudo proxy leak
```

## 2. New Tool Request

File the request on the Kali bug tracker (<https://bugs.kali.org/>) using the
current "new tool" form. The following template matches what the reviewers
ask for; fill it in and attach or link the source package.

```text
Title: [New Tool] proxy-guard - transparent proxy routing with automatic failover

Name
  proxy-guard

Version
  2.0.0

Homepage
  https://github.com/KINKYLANG/proxy-guard

Source repository
  https://github.com/KINKYLANG/proxy-guard  (tag v2.0.0)

License
  MIT

Description
  Transparent SOCKS5/HTTP proxy routing through redsocks with a background
  liveness monitor, primary/fallback failover, a fail-closed kill switch,
  IPv6 blocking, tunneled DNS and a live connection dashboard.

  The monitor probes the upstream proxy directly, verifies that redsocks is
  running and that the iptables redirect rule is still installed, and switches
  to the backup after two consecutive failures. It reports CONNECTED, UNSTABLE,
  FAILOVER, DISCONNECTED and RECOVERED states, keeps uptime/downtime
  statistics and sends desktop notifications on state changes.

Dependencies
  Runtime: bash, redsocks, curl, ca-certificates, iptables, iproute2, procps
  Recommends: dnsmasq (TCP/53 DNS fallback)
  Suggests: libnotify-bin, iputils-ping, dnsutils

Similar tools and why this is different
  proxychains-ng: LD_PRELOAD hook for individual programs; no system-wide
    redirection, no failover and no monitor.
  redsocks: the transparent redirector itself; proxy-guard configures and
    supervises it but adds endpoint management, failover and monitoring.
  tor: anonymity network, not a generic SOCKS5/HTTP failover front end.
  proxy-guard is aimed at operators who already have one or two upstream
    proxies and want system-wide routing with an auditable failover path.

Packaging
  Native Debian source package, debhelper-compat 13, Architecture: all,
  systemd unit, man page. debian/ is in the repository.

How to test
  sudo apt install ./proxy-guard_2.0.0_all.deb
  sudo proxy                 # enter a SOCKS5 endpoint and optional fallback
  proxy status
  proxy monitor
  sudo proxy leak
  # stop the primary upstream and watch the dashboard reach FAILOVER
```

## 3. What the reviewer will look for

- [ ] Public repository with a tagged release
- [ ] `debian/` directory that builds cleanly with `dpkg-buildpackage`
- [ ] Real maintainer name, email, homepage and license
- [ ] No placeholder text anywhere in the package
- [ ] `Architecture: all` and the correct runtime dependencies
- [ ] A man page (`man proxy`)
- [ ] The systemd unit does not start before configuration
- [ ] No writes to another package's conffile (`/etc/redsocks.conf`)
- [ ] Install, upgrade and purge leave the network in a working state
- [ ] `lintian` free of errors
- [ ] A short explanation of similar tools and the difference

## 4. After the request

Kali may ask for changes, a different dependency set or a repository move.
Keep the `debian/changelog` distribution at `kali-dev` for Kali uploads and
bump the version for every review round:

```bash
dch -i   # or edit debian/changelog and add a new entry
```

The package is only in Kali after a sponsor uploads and builds it; a successful
local `.deb` does not add it to the archive.
