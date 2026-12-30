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
| Browser policies | Merges DoH + ECH off (plus Chromium `BuiltInDnsClientEnabled: false`) into JSON policies for Firefox (Stable/ESR/Beta/Dev/Nightly), LibreWolf, Zen Browser, Floorp, Waterfox, Mullvad Browser, IceCat, Chrome (Stable/Dev/Testing), Chromium (incl. Ubuntu `chromium-browser`, Ungoogled Chromium, Helium, Thorium), Brave (all channels + Origin), Edge, Vivaldi, Yandex Browser, Snap Chromium/Brave, and Flatpak browsers — preserving fork `distribution/policies.json` defaults (best effort) |
| `/etc/hosts` | Blocked names resolve to `0.0.0.0` / `::`; locked with `chattr +i` |
| NextDNS (required) | Cloud DNS filtering via a NextDNS profile |
| iptables / ip6tables | Forces DNS through the local resolver, blocks DoT (853) and QUIC (UDP/443), blocks public DoH IPs from `/etc/siteblock/doh-ips.txt` (incl. `mozilla.cloudflare-dns.com` / `chrome.cloudflare-dns.com` and secondary tiers), and inspects TLS SNI / HTTP `Host` in the first 10 outbound packets (`connbytes 0:10`, covering post-quantum fragmented TLS ClientHellos). Tears down live TCP sockets on new blocks via `ss -K` (best effort). Covers browsers without enterprise policies (e.g. Opera, Epiphany, Falkon, qutebrowser, AppImages, portable tarballs) |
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
sudo siteblock update --refresh-doh       # also refresh /etc/siteblock/doh-ips.txt
sudo siteblock update --refresh-browsers  # also re-apply policies across all supported browsers
sudo siteblock update --force             # reinstall even if already on the latest version

# Fallback for older installs that don't have 'siteblock update' yet:
sudo ./siteblock-install.sh --upgrade
# or:
sudo ./siteblock-timed-upgrade.sh
```

After installing, restart your browser(s) so DoH/ECH/built-in-DNS policies take effect.

> **Browsers without enterprise policies / proxy browsers:** Browsers that don't read Linux policy files (such as standard Opera, GNOME Web/Epiphany, Falkon, qutebrowser, AppImages, and portable tarballs) are still enforced at the system/network layers (`/etc/hosts`, NextDNS, `iptables`/`ip6tables` port 53/853/UDP 443/DoH IPs/TLS SNI). Browsers that tunnel traffic through an encrypted overlay or built-in VPN/Tor (e.g. Tor Browser, Brave Private Window with Tor, or Opera's built-in VPN) bypass local DNS and SNI inspection.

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
sudo siteblock update      # update siteblock (alias: upgrade; flags: --refresh-doh, --refresh-browsers, --force)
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

To genuinely remove a permanent entry:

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
tests, and unit tests for the extracted CLI and enforcer functions.

## Uninstall

```bash
sudo systemctl disable --now siteblock.path siteblock.timer siteblock-expiry.timer 2>/dev/null || true
sudo systemctl disable --now siteblock.service 2>/dev/null || true

sudo chattr -i /usr/local/sbin/siteblock-enforce /usr/local/sbin/siteblock /etc/siteblock/siteblock.conf /etc/systemd/system/siteblock.service /etc/systemd/system/siteblock.timer /etc/systemd/system/siteblock.path 2>/dev/null || true
sudo chattr -a /etc/siteblock/blocklist.txt 2>/dev/null || true
sudo chattr -i /etc/hosts 2>/dev/null || true
sudo sed -i '/# BEGIN siteblock/,/# END siteblock/d' /etc/hosts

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

## License

MIT. See [LICENSE](LICENSE).
