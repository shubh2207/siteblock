# siteblock

A multi-layer website blocker for Linux with **permanent** blocks (e.g. adult
sites) and **time-limited** blocks for any website.

Permanent blocks are append-only and cannot be removed through the CLI.
Temporary blocks work on any non-permanent domain and lift automatically when
their timer expires.

> This is a self-control tool, not a tamper-proof parental control. Anything
> running as root can undo it.

## Layers

`siteblock` enforces the same list at several layers so it is annoying to
bypass:

| Layer | What it does |
|-------|--------------|
| NextDNS (required) | Cloud DNS filtering via a NextDNS profile |
| `/etc/hosts` | Blocked names resolve to `0.0.0.0` / `::`; the file is made immutable |
| iptables / ip6tables | Forces DNS through the local resolver, blocks DoT (853) and QUIC (UDP/443), blocks known public DoH resolvers, and matches blocked names in the TLS SNI / HTTP `Host` header |
| systemd timer | Re-applies everything every 30 seconds |
| Browser policies | Disables DNS-over-HTTPS and TLS Encrypted ClientHello (ECH) in Firefox and Chromium-based browsers (best effort) |

See [HOW_IT_WORKS.md](HOW_IT_WORKS.md) for a deep dive into every layer, packet rule, caching mechanism, and file lock.

## Two kinds of blocks

| Kind | Stored in | Can it be removed? | Intended for |
|------|-----------|--------------------|--------------|
| Permanent | `/etc/siteblock/blocklist.txt` | No — append-only (`chattr +a`) | Adult sites |
| Temporary | `/etc/siteblock/timed.txt` | Yes — expires automatically or via `unblock` | Any distraction (social media, news, etc.) |

Attempting to time-limit or unblock a permanent domain is refused.

## Requirements

- Linux with `bash`, `iptables`, `ip6tables`, `systemd`
- Root access (`sudo`)
- A [NextDNS](https://nextdns.io) profile ID (free tier available)

## Install

### One-line install (recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/shubh2207/siteblock/main/siteblock-install.sh | sudo bash
```

With options:

```bash
# Quick non-interactive install (NextDNS profile ID is required)
curl -fsSL https://raw.githubusercontent.com/shubh2207/siteblock/main/siteblock-install.sh | sudo bash -s -- -y --nextdns <profile>

# Install with a NextDNS profile ID (guided)
curl -fsSL https://raw.githubusercontent.com/shubh2207/siteblock/main/siteblock-install.sh | sudo bash -s -- --nextdns <profile>

# Show all installer options
curl -fsSL https://raw.githubusercontent.com/shubh2207/siteblock/main/siteblock-install.sh | bash -s -- --help
```

The guided installer still works interactively when piped through `curl | sudo bash` (it reads your answers from `/dev/tty`).

### Alternative: clone and run locally

1. Download this repository (or clone it) and enter the folder:

   ```bash
   git clone https://github.com/shubh2207/siteblock.git
   cd siteblock
   ```

2. Make the installer executable and run it:

   ```bash
   chmod +x siteblock-install.sh
   sudo ./siteblock-install.sh
   ```

The guided installer will:

- explain what changes it will make and ask for confirmation before touching your system,
- check that you have root access and `systemd`,
- prompt for your required [NextDNS](https://nextdns.io) profile ID (if not passed as a flag/argument),
- install required packages (`iptables`, `dig`, `curl`, `e2fsprogs`),
- create `/etc/siteblock/`, install `siteblock` and `siteblock-enforce`, and start `siteblock.timer`,
- write browser DoH policies (best effort),
- install and configure the NextDNS client,
- lock its own files with `chattr +i` and make the permanent blocklist append-only,
- verify that the timer, firewall chain, and `/etc/hosts` entries are active,
- optionally offer to add your first permanent block or temporary block.

### Local flag options

```bash
sudo ./siteblock-install.sh --help                        # show all options
sudo ./siteblock-install.sh -y --nextdns <profile>        # non-interactive install
sudo ./siteblock-install.sh --nextdns <profile>           # install with NextDNS profile ID
sudo ./siteblock-install.sh <profile>                     # shorthand for --nextdns <profile>
sudo ./siteblock-install.sh --upgrade                     # update enforcer & CLI on an existing install
```

Re-running the installer is safe. It keeps your existing blocklist, temporary
blocks, and `siteblock.conf`.

After installing, restart your browser so the DNS-over-HTTPS policies take
effect, and run `siteblock status` anytime to check that everything is running.

### Upgrading an existing install

If you installed an older version that had no temporary blocks, run:

```bash
sudo ./siteblock-timed-upgrade.sh
```

This delegates to `siteblock-install.sh --upgrade` to update the enforcer and
CLI, create `sni-skip.txt` / `timed.txt` if missing, and leave your permanent
blocklist and config untouched.

## Usage

```bash
# Time-limited blocks (works for ANY non-permanent website)
sudo siteblock block youtube.com 6h
sudo siteblock block --extend youtube.com 2h   # add time to an active block
sudo siteblock block --force youtube.com 30m   # allow shortening an active block
sudo siteblock block example.com 30m
sudo siteblock block reddit.com "2 days"
sudo siteblock block x.com 1h30m

# Interactive guided prompts (just omit the arguments)
sudo siteblock block
sudo siteblock unblock
sudo siteblock add

# Permanent blocks (cannot be removed with the CLI)
sudo siteblock add pornhub.com xham.live

# Inspect and manage
siteblock timed            # active temporary blocks + time left
siteblock list             # permanent blocklist
siteblock status           # timer, NextDNS, /etc/hosts, firewall (v4/v6), temp blocks
siteblock help             # full usage and examples
sudo siteblock unblock youtube.com
```

Durations accept `30m`, `6h`, `2d`, `1h30m`, `6 hours`, or a raw number of
seconds. They are stored as an absolute expiry time, so they survive reboots.

URLs like `https://www.youtube.com/watch?v=123` are automatically normalized to
`youtube.com`.

## Configuration

### `/etc/siteblock/blocklist.txt`

Permanent blocks, one domain per line. This file is append-only at the
filesystem level. Use `sudo siteblock add <domain>` rather than editing it
directly.

To genuinely remove a permanent entry you must unlock the file first:

```bash
sudo chattr -a /etc/siteblock/blocklist.txt
sudo nano /etc/siteblock/blocklist.txt
sudo /usr/local/sbin/siteblock-enforce --force
sudo chattr +a /etc/siteblock/blocklist.txt
```

### `/etc/siteblock/sni-skip.txt`

Names that must be matched exactly instead of as a loose substring. This exists
because a substring match for `x.com` would also match `netflix.com` and
`fedex.com`. Domains whose first label is 2 characters or shorter (like `x.com`,
`fb.com`, or `t.co`) are handled automatically; list longer short-name domains
here. Entries use exact RFC 6066 TLS SNI + leading-dot subdomain matching.
Default:

```
x.com
```

### `/etc/siteblock/siteblock.conf`

```bash
BLOCK_IPS=0        # 1 also blocks the IPs the domains resolve to
RESOLVER=1.1.1.1   # resolver used when BLOCK_IPS=1
```

This file is locked with `chattr +i` by the installer. To edit it:

```bash
sudo chattr -i /etc/siteblock/siteblock.conf
sudo nano /etc/siteblock/siteblock.conf
sudo /usr/local/sbin/siteblock-enforce --force
sudo chattr +i /etc/siteblock/siteblock.conf
```

Leave `BLOCK_IPS=0` for sites behind shared CDNs, otherwise you will break
unrelated websites.

## How temporary blocks expire

Every 30 seconds the timer runs the enforcer, which:

1. drops expired entries from `timed.txt`,
2. skips firewall/`/etc/hosts` rebuilds if the active domain list, config, and
   rules are unchanged,
3. otherwise rebuilds the `SITEBLOCK` firewall chain (scanning only the first
   3 outbound packets per connection via `connbytes` when supported) and the
   `/etc/hosts` section.

A temporary block disappears within about 30 seconds of its expiry, or
immediately after `siteblock unblock`.

## Tests

```bash
chmod +x tests/test.sh
./tests/test.sh
```

Runs `bash -n`, `shellcheck` (if installed), installer smoke tests, and unit
tests for the extracted CLI and enforcer functions.

## Limitations

- All firewall rules exempt uid 0 so the NextDNS client can work. Any process
  run with `sudo` bypasses the blocker.
- Most domains are matched as plaintext substrings in the TLS handshake. Very
  short names can cause false positives; 1–2 char labels are auto-protected and
  longer short names can be added to `sni-skip.txt`.
- Browsers or apps not covered by the managed policy files may still use TLS
  Encrypted ClientHello (ECH), which hides the SNI from `xt_string`. NextDNS
  still filters DNS lookups in that case.
- Blocking QUIC (UDP/443) forces some apps onto TCP and can affect video or
  voice quality.
- The configuration lives on the local machine. A root user can always change
  it.

## Uninstall

```bash
sudo systemctl disable --now siteblock.timer
sudo systemctl disable --now siteblock.service 2>/dev/null || true

sudo chattr -i /usr/local/sbin/siteblock-enforce /usr/local/sbin/siteblock /etc/siteblock/siteblock.conf /etc/systemd/system/siteblock.service /etc/systemd/system/siteblock.timer 2>/dev/null || true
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
