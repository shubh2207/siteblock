# siteblock

A multi-layer website blocker for Linux with **permanent** blocks (e.g. adult
sites) and **time-limited** blocks for social media.

Permanent blocks are append-only and cannot be removed through the CLI.
Temporary blocks apply only to domains you list as social sites, and they lift
automatically when their timer expires.

> This is a self-control tool, not a tamper-proof parental control. Anything
> running as root can undo it.

## Layers

`siteblock` enforces the same list at several layers so it is annoying to
bypass:

| Layer | What it does |
|-------|--------------|
| NextDNS (optional) | Cloud DNS filtering via a NextDNS profile |
| `/etc/hosts` | Blocked names resolve to `0.0.0.0` / `::`; the file is made immutable |
| iptables / ip6tables | Forces DNS through the local resolver, blocks DoT (853) and QUIC (UDP/443), blocks known public DoH resolvers, and matches blocked names in the TLS SNI / HTTP `Host` header |
| systemd timer | Re-applies everything every 30 seconds |
| Browser policies | Disables DNS-over-HTTPS in Firefox and Chromium-based browsers (best effort) |

## Two kinds of blocks

| Kind | Stored in | Can it be removed? | Intended for |
|------|-----------|--------------------|--------------|
| Permanent | `/etc/siteblock/blocklist.txt` | No — append-only (`chattr +a`) | Adult sites |
| Temporary | `/etc/siteblock/timed.txt` | Yes — expires automatically or via `unblock` | Social media |

Temporary blocks are restricted to the domains in
`/etc/siteblock/social.txt`. Attempting to time-limit or unblock a permanent
domain is refused.

## Requirements

- Linux with `bash`, `iptables`, `ip6tables`, `systemd`
- Root access (`sudo`)
- Optional: a [NextDNS](https://nextdns.io) profile ID

## Install

```bash
chmod +x siteblock-install.sh
sudo ./siteblock-install.sh            # without NextDNS
sudo ./siteblock-install.sh <profile>  # with a NextDNS profile ID
```

The installer:

1. installs `iptables`, `dig`, `curl` and `e2fsprogs` with your package manager,
2. creates `/etc/siteblock/`,
3. installs `/usr/local/sbin/siteblock-enforce` and `/usr/local/sbin/siteblock`,
4. installs and starts `siteblock.timer`,
5. writes browser DoH policies,
6. optionally installs the NextDNS client,
7. locks its own files with `chattr +i` and makes the permanent blocklist
   append-only.

Re-running the installer is safe. It keeps your existing blocklist, social list
and temporary blocks.

### Upgrading an existing install

If you installed an older version that had no temporary blocks, run:

```bash
sudo ./siteblock-timed-upgrade.sh
```

This updates the enforcer and CLI, creates `social.txt` / `sni-skip.txt` /
`timed.txt` if missing, and leaves your permanent blocklist untouched.

## Usage

```bash
# Permanent blocks (cannot be removed with the CLI)
sudo siteblock add pornhub.com xham.live

# Time-limited blocks (social sites only)
sudo siteblock block youtube.com 6h
sudo siteblock block reddit.com 30m
sudo siteblock block instagram.com "2 days"
sudo siteblock block x.com 1h30m

# Inspect and manage
siteblock timed            # active temporary blocks + time left
siteblock social           # domains eligible for temp blocks
siteblock list             # permanent blocklist
siteblock status           # timer status, temp blocks, firewall rules
sudo siteblock unblock youtube.com
```

Durations accept `30m`, `6h`, `2d`, `1h30m`, `6 hours`, or a raw number of
seconds. They are stored as an absolute expiry time, so they survive reboots.

Subdomains map to their base: `block m.youtube.com 6h` blocks `youtube.com`.

## Configuration

### `/etc/siteblock/social.txt`

The only domains that may be time-limited. Default:

```
x.com
twitter.com
instagram.com
youtube.com
reddit.com
facebook.com
tiktok.com
snapchat.com
threads.net
linkedin.com
```

Edit it with `sudo nano /etc/siteblock/social.txt`. Add one base domain per
line. Subdomains are covered automatically.

### `/etc/siteblock/blocklist.txt`

Permanent blocks, one domain per line. This file is append-only at the
filesystem level. Use `sudo siteblock add <domain>` rather than editing it
directly.

To genuinely remove a permanent entry you must unlock the file first:

```bash
sudo chattr -a /etc/siteblock/blocklist.txt
sudo nano /etc/siteblock/blocklist.txt
sudo /usr/local/sbin/siteblock-enforce
sudo chattr +a /etc/siteblock/blocklist.txt
```

### `/etc/siteblock/sni-skip.txt`

Names that must be matched exactly instead of as a loose substring. This exists
because a substring match for `x.com` would also match `netflix.com` and
`fedex.com`. Names here are matched against the exact TLS SNI bytes. Default:

```
x.com
```

### `/etc/siteblock/siteblock.conf`

```bash
BLOCK_IPS=0        # 1 also blocks the IPs the domains resolve to
RESOLVER=1.1.1.1   # resolver used when BLOCK_IPS=1
```

Leave `BLOCK_IPS=0` for sites behind shared CDNs, otherwise you will break
unrelated websites.

## How temporary blocks expire

Every 30 seconds the timer runs the enforcer, which:

1. drops expired entries from `timed.txt`,
2. merges the remaining temporary domains with the permanent list,
3. rebuilds the `SITEBLOCK` firewall chain and the `/etc/hosts` section.

A temporary block disappears within about 30 seconds of its expiry, or
immediately after `siteblock unblock`.

## Limitations

- All firewall rules exempt uid 0 so the NextDNS client can work. Any process
  run with `sudo` bypasses the blocker.
- Most domains are matched as plaintext substrings in the TLS handshake. Very
  short names can cause false positives; use `sni-skip.txt` for those.
- Blocking QUIC (UDP/443) forces some apps onto TCP and can affect video or
  voice quality.
- The configuration lives on the local machine. A root user can always change
  it.

## Uninstall

```bash
sudo systemctl disable --now siteblock.timer
sudo systemctl disable --now siteblock.service 2>/dev/null || true

sudo chattr -i /usr/local/sbin/siteblock-enforce /usr/local/sbin/siteblock 2>/dev/null || true
sudo chattr -a /etc/siteblock/blocklist.txt 2>/dev/null || true
sudo chattr -i /etc/hosts 2>/dev/null || true
sudo sed -i '/# BEGIN siteblock/,/# END siteblock/d' /etc/hosts

sudo iptables  -D OUTPUT -j SITEBLOCK 2>/dev/null || true
sudo iptables  -F SITEBLOCK 2>/dev/null || true
sudo iptables  -X SITEBLOCK 2>/dev/null || true
sudo ip6tables -D OUTPUT -j SITEBLOCK 2>/dev/null || true
sudo ip6tables -F SITEBLOCK 2>/dev/null || true
sudo ip6tables -X SITEBLOCK 2>/dev/null || true

sudo rm -f /etc/systemd/system/siteblock.service /etc/systemd/system/siteblock.timer
sudo rm -f /usr/local/sbin/siteblock /usr/local/sbin/siteblock-enforce
sudo rm -rf /etc/siteblock
sudo systemctl daemon-reload
```

Browser policies are only written if the files did not already exist:

```bash
sudo rm -f /etc/firefox/policies/policies.json
sudo rm -f /etc/opt/chrome/policies/managed/siteblock.json
sudo rm -f /etc/chromium/policies/managed/siteblock.json
sudo rm -f /etc/brave/policies/managed/siteblock.json
```

If you installed NextDNS through this script, remove it with:

```bash
sudo nextdns uninstall
```

## License

MIT. See [LICENSE](LICENSE).
