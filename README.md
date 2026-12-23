# siteblock

A multi-layer website blocker for Linux with **permanent 24/7** blocks (always
on, every day), **time-limited** blocks (with optional non-cancelable
`--lock`), and **recurring scheduled** blocks for any non-permanent website.

Permanent blocks are append-only and cannot be removed, time-limited, or
scheduled through the CLI.

> This is a self-control tool, not a tamper-proof parental control. Root/sudo
> can always undo local config. Use a non-`sudo` account day to day.

## Layers

`siteblock` enforces the same domain list at five layers:

| Layer | What it does |
|---|---|
| Browser policies | Merges DoH + ECH disable settings into existing JSON policies, and **additively persists permanent blocks** (surviving uninstall, locked with `chattr +i`, capped at 1,000 entries per browser policy limit) via `siteblock-permanent.json` (`URLBlocklist`) for Chrome, Chromium, Brave, Edge, Vivaldi, Snap Chromium, and Flatpak Chromium-based browsers, plus `WebsiteFilter.Block` inside `policies.json` for Firefox, LibreWolf, Snap Firefox, and Flatpak Firefox |
| `/etc/hosts` | Splits into two immutable sections (`chattr +i`): `# BEGIN siteblock-permanent` (permanent 24/7 domains, additively persisted and kept on uninstall) and `# BEGIN siteblock` (temporary/scheduled domains, removed on uninstall) |
| NextDNS (required) | Cloud DNS filtering via a NextDNS profile |
| iptables / ip6tables | Forces DNS through the local resolver, blocks DoT (853) and QUIC (UDP/443), blocks public DoH IPs from `/etc/siteblock/doh-ips.txt`, and inspects TLS SNI / HTTP `Host` in the first 3 outbound packets (`connbytes 0:3`). Tears down live TCP sockets on new blocks via `ss -K` (best effort) |
| Event-driven systemd | `siteblock.path` reacts immediately to file changes, `siteblock-expiry.timer` fires at the exact next expiry/schedule boundary, and `siteblock.timer` runs every 15 minutes as a drift/tamper fallback |

See [HOW_IT_WORKS.md](HOW_IT_WORKS.md) for a deep dive into every layer, packet rule, caching mechanism, and trade-off.

## Three kinds of blocks

| Kind | Stored in | Always on? | Can it be removed via CLI? |
|---|---|---|---|
| **Permanent** | `/etc/siteblock/blocklist.txt` | **Yes — 24/7, every day** | No — append-only (`chattr +a`) |
| **Temporary** | `/etc/siteblock/timed.txt` | Until expiry | Yes, unless created with `--lock` |
| **Scheduled** | `/etc/siteblock/schedules.txt` | During configured days/hours | Yes (`schedule rm`) |

## Requirements

- Linux with `bash`, `iptables`, `ip6tables`, `systemd`
- Root access (`sudo`)
- A [NextDNS](https://nextdns.io) profile ID (free tier available)
- `python3` or `jq` (optional, used to merge into existing browser policy JSON files)

## Install

```bash
# Guided install (works interactively even when piped)
curl -fsSL https://raw.githubusercontent.com/shubh2207/siteblock/main/siteblock-install.sh | sudo bash

# Non-interactive install
curl -fsSL https://raw.githubusercontent.com/shubh2207/siteblock/main/siteblock-install.sh | sudo bash -s -- -y --nextdns <profile>

# Local clone
git clone https://github.com/shubh2207/siteblock.git && cd siteblock
chmod +x siteblock-install.sh
sudo ./siteblock-install.sh --nextdns <profile>

# Update an existing install (primary — keeps lists, config & NextDNS)
sudo siteblock update
sudo siteblock update --refresh-doh   # also refresh /etc/siteblock/doh-ips.txt
sudo siteblock update --force         # reinstall even if already on the latest version

# Fallback for older installs that don't have 'siteblock update' yet:
sudo ./siteblock-install.sh --upgrade
# or:
sudo ./siteblock-timed-upgrade.sh
```

After installing, restart your browser so DoH/ECH policies take effect.

## Usage

```bash
# Permanent 24/7 blocks (always active every day, cannot be removed via CLI)
sudo siteblock add pornhub.com xham.live

# Temporary blocks (any non-permanent site)
sudo siteblock block youtube.com 6h
sudo siteblock block --lock youtube.com 6h     # cannot unblock or shorten until expiry
sudo siteblock block --extend youtube.com 2h   # add time to an active block
sudo siteblock block --force youtube.com 30m   # shorten an unlocked block
sudo siteblock unblock youtube.com             # remove an unlocked temporary block

# Recurring scheduled blocks (local time; supports overnight windows)
sudo siteblock schedule add youtube.com mon-fri 09:00-17:00
sudo siteblock schedule add reddit.com daily 22:00-06:00
sudo siteblock schedule rm youtube.com
siteblock schedule list

# Inspect & maintain
siteblock timed            # active temporary blocks, time left & lock status
siteblock list             # permanent 24/7 blocklist
siteblock status           # watcher, timers, NextDNS, /etc/hosts, firewall (v4/v6)
sudo siteblock update      # update siteblock (alias: upgrade; flags: --refresh-doh, --force)
siteblock version          # show installed siteblock version
siteblock help             # full usage and examples
```

Durations accept `30m`, `6h`, `2d`, `1h30m`, `6 hours` (quoted or unquoted), or
raw seconds. URLs like `https://www.youtube.com/watch?v=123` are normalized to
`youtube.com`.

## Configuration

| File | Lock | Purpose |
|---|---|---|
| `/etc/siteblock/blocklist.txt` | `chattr +a` | Permanent 24/7 blocks |
| `/etc/siteblock/timed.txt` | `0644` | Active timed blocks (`domain <epoch> [locked]`) |
| `/etc/siteblock/schedules.txt` | `0644` | Recurring schedules (`domain <days> <HH:MM-HH:MM>`) |
| `/etc/siteblock/sni-skip.txt` | `0644` | Extra domains using exact RFC 6066 SNI + `.$d` matching |
| `/etc/siteblock/doh-ips.txt` | `0644` | Public DoH/DoT IPv4/IPv6 blocklist (Cloudflare, Google, Quad9, AdGuard, OpenDNS, CleanBrowsing, Control D) |
| `/etc/siteblock/siteblock.conf` | `chattr +i` | `BLOCK_IPS=0`, `RESOLVER=1.1.1.1`, `DNS_UID=0` |

To edit `siteblock.conf` (e.g. to set `BLOCK_IPS=1` or narrow `DNS_UID` to a
dedicated numeric UID for your DNS forwarder — when doing so, also set
`RESOLVER=127.0.0.53` on `systemd-resolved` hosts or `127.0.0.1` for a local
stub, otherwise `dig` omits `@server` and uses `/etc/resolv.conf`):

```bash
sudo chattr -i /etc/siteblock/siteblock.conf
sudo nano /etc/siteblock/siteblock.conf
sudo /usr/local/sbin/siteblock-enforce --force
sudo chattr +i /etc/siteblock/siteblock.conf
```

To genuinely remove a permanent entry from `blocklist.txt` (note: already-persisted
permanent blocks stay in `/etc/hosts`'s `# BEGIN siteblock-permanent` section and
browser policy files until manually unlocked and edited; see [Uninstall](#uninstall)):

```bash
sudo chattr -a /etc/siteblock/blocklist.txt
sudo nano /etc/siteblock/blocklist.txt
sudo /usr/local/sbin/siteblock-enforce --force
sudo chattr +a /etc/siteblock/blocklist.txt
```

## Tests

```bash
chmod +x tests/test.sh
./tests/test.sh
```

Runs `bash -n`, `shellcheck` (when installed), installer/policy-merge smoke
tests, and unit tests for the extracted CLI and enforcer functions (including
persistent `/etc/hosts` splitting, anchored uninstall safety, and browser policy
persistence under both `python3` and `jq`).

## Uninstall

The commands below remove `siteblock`, its firewall rules, systemd units, and
**temporary/scheduled** `/etc/hosts` entries. Permanent blocks in
`# BEGIN siteblock-permanent` (`/etc/hosts`) and browser policy files
(`siteblock-permanent.json` and Firefox `WebsiteFilter.Block`) are **intentionally
kept and remain locked with `chattr +i`** so they continue blocking forever after
`siteblock` is removed (browser policy persistence is capped at 1,000 entries by
Chromium/Firefox; firewall rule persistence is planned for a later version):

```bash
sudo systemctl disable --now siteblock.path siteblock.timer siteblock-expiry.timer 2>/dev/null || true
sudo systemctl disable --now siteblock.service 2>/dev/null || true

sudo chattr -i /usr/local/sbin/siteblock-enforce /usr/local/sbin/siteblock /etc/siteblock/siteblock.conf /etc/systemd/system/siteblock.service /etc/systemd/system/siteblock.timer /etc/systemd/system/siteblock.path 2>/dev/null || true
sudo chattr -a /etc/siteblock/blocklist.txt 2>/dev/null || true
sudo chattr -i /etc/hosts 2>/dev/null || true
sudo sed -i '/^# BEGIN siteblock$/,/^# END siteblock$/d' /etc/hosts
sudo chattr +i /etc/hosts 2>/dev/null || true

sudo iptables  -D OUTPUT -j SITEBLOCK 2>/dev/null || true
sudo iptables  -F SITEBLOCK 2>/dev/null || true
sudo iptables  -X SITEBLOCK 2>/dev/null || true
sudo ip6tables -D OUTPUT -j SITEBLOCK 2>/dev/null || true
sudo ip6tables -F SITEBLOCK 2>/dev/null || true
sudo ip6tables -X SITEBLOCK 2>/dev/null || true

sudo rm -f /etc/systemd/system/siteblock.service /etc/systemd/system/siteblock.timer /etc/systemd/system/siteblock.path
sudo rm -f /usr/local/sbin/siteblock /usr/local/sbin/siteblock-enforce
sudo rm -rf /etc/siteblock /run/siteblock.state /run/siteblock.domains /run/siteblock.lock
sudo systemctl daemon-reload
```

If you installed NextDNS through this script, remove it with `sudo nextdns uninstall`.

Only if you also want to manually erase permanent blocks that outlived uninstall:
- `/etc/hosts`: `sudo chattr -i /etc/hosts && sudo sed -i '/^# BEGIN siteblock-permanent$/,/^# END siteblock-permanent$/d' /etc/hosts`
- Chromium-based: unlock and remove `siteblock-permanent.json` under `/etc/opt/chrome/policies/managed/`, `/etc/chromium/policies/managed/`, `/etc/brave/policies/managed/` (and Edge/Vivaldi/Snap Chromium if present)
- Firefox / LibreWolf / Flatpak Firefox: unlock and edit `policies.WebsiteFilter.Block` inside `policies.json` under `/etc/firefox/policies/` (and LibreWolf / Flatpak Firefox extension dirs if present)

## License

MIT. See [LICENSE](LICENSE).
