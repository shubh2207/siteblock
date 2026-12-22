# How `siteblock` Works

This document explains the architecture, blocking layers, packet-level rules, event-driven scheduling, safety guards, and design trade-offs behind `siteblock`.

> **Threat model:** `siteblock` is a **self-control tool**, not a tamper-proof parental control. By default, firewall rules exempt `DNS_UID=0` (`root`) so NextDNS works out of the box. Use a non-`sudo` account day to day; anyone with `root` access can undo local rules.

---

## Update in This Commit

**Latest code changes (`a57c29a`):**
- **Permanent 24/7 precedence:** Guaranteed `/etc/siteblock/blocklist.txt` entries (and subdomains) are always active every day and rejected from `block`, `unblock`, and `schedule`.
- **Non-cancelable `--lock` mode:** Extended `timed.txt` format to `<domain> <expiry-epoch> [locked]`. Locked blocks cannot be unblocked early or shortened even with `--force`, and `--extend` preserves the lock.
- **Recurring schedules:** Added `/etc/siteblock/schedules.txt`, `siteblock schedule add|rm|list`, and enforcer support for `daily`, day ranges (`mon-fri`, `fri-sun`), comma lists, and overnight windows (`22:00-06:00`).
- **Kill live connections (`ss -K`):** Added `kill_conns` in `siteblock add`/`block` to tear down already-open TCP sockets for newly blocked domains (best effort via `dig` + `ss -K`).
- **Browser policy merging & expanded coverage:** Replaced write-only-if-missing with JSON merging (`python3` or `jq` fallback) and added LibreWolf, Edge, Vivaldi, Snap Chromium, Flatpak Firefox (`org.mozilla.firefox.systemconfig`), and read-only `flatpak override` mounts for Flatpak Chromium-based browsers.
- **External DoH IP list & `DNS_UID`:** Moved public DoH IPv4/IPv6 addresses (including Control D) into `/etc/siteblock/doh-ips.txt` and added configurable `DNS_UID` (default `0`) in `siteblock.conf`.
- **Event-driven systemd scheduling:** Added `siteblock.path` (instant reload on config/list edits) and transient `siteblock-expiry.timer` (exact next expiry/schedule boundary), replacing 30s polling with a 15-minute fallback `siteblock.timer`.
- **Bug fix:** Fixed bash arithmetic comparison bug in `cmd_block` (`(( ... && existing_lock == "locked" ))` → `(( ... )) && [[ $existing_lock == "locked" ]]`).
- **Docs & tests:** Updated `README.md` (including `siteblock.path` / `siteblock-expiry.timer` in Uninstall), `HOW_IT_WORKS.md`, and expanded `tests/test.sh`.

---

## 1. High-Level Architecture

`siteblock` enforces the same merged domain list across five layers:

```mermaid
flowchart TD
  App["User App / Browser"] --> Pol["Layer 1: Browser Policies (DoH + ECH merged)"]
  Pol --> Hosts["Layer 2: /etc/hosts (0.0.0.0 / ::, chattr +i)"]
  Hosts -->|"Unlisted name"| DNS["Layer 3: NextDNS Daemon (DNS_UID)"]
  Hosts -->|"Blocked name"| Sink["Connection fails immediately"]
  DNS -->|"Resolved IP"| FW["Layer 4: iptables / ip6tables SITEBLOCK chain"]
  FW -->|"DNS_UID or loopback"| Allow["RETURN (allow)"]
  FW -->|"Port 53 / 853 / UDP 443 / doh-ips.txt"| Reject["REJECT / TCP RST"]
  FW -->|"TCP 80/443, first 3 outbound packets"| Match{"TLS SNI / HTTP Host match?"}
  Match -->|"Yes"| Reject
  Match -->|"No"| Net["Internet"]

  Path["Layer 5a: siteblock.path (instant)"] --> Enforce["/usr/local/sbin/siteblock-enforce"]
  Expiry["Layer 5b: siteblock-expiry.timer (exact next event)"] --> Enforce
  Fallback["Layer 5c: siteblock.timer (15m fallback)"] --> Enforce
  CLI["/usr/local/sbin/siteblock"] -->|"add / block / unblock / schedule"| Enforce
  CLI -->|"ss -K on new blocks"| Kill["Close open TCP sockets"]
  Enforce --> Hosts
  Enforce --> FW
```

---

## 2. Three Kinds of Blocks

| Type | File | Lock | When Active | Removable via CLI? |
|---|---|---|---|---|
| **Permanent** | `/etc/siteblock/blocklist.txt` | `chattr +a` (append-only) | **Always — 24/7, every day** | No (must run `chattr -a` as root) |
| **Temporary** | `/etc/siteblock/timed.txt` | `0644` (`flock` on writes) | Until expiry epoch | Yes, **unless** created with `--lock` |
| **Scheduled** | `/etc/siteblock/schedules.txt` | `0644` (`flock` on writes) | During configured days/hours | Yes (`schedule rm`) |

### Permanent 24/7 Precedence
- `blocklist.txt` is merged unconditionally into `DOMAINS` on every enforcer run — it is never affected by timers, `--lock`, or schedule windows.
- `is_permanent` treats a domain as permanent if it equals a `blocklist.txt` entry **or is any subdomain** of one (`$d == "$p" || $d == *".$p"`).
- The CLI refuses to `block` (time-limit), `unblock`, or `schedule` any permanent domain, and `siteblock-enforce` skips any permanent domain found in `timed.txt` or `schedules.txt`.

### Non-Cancelable `--lock` Mode
- `timed.txt` stores `<domain> <expiry-epoch> [locked]`.
- Entries with `locked` **cannot** be removed by `siteblock unblock` or shortened even with `siteblock block --force` until their expiry epoch passes.
- Extending a locked block with `--extend` automatically preserves the `locked` flag.

---

## 3. Blocking Layers in Detail

### Layer 1: Merged Browser Policies (Best Effort)

`merge_policy_json` uses `python3` (or `jq` fallback) to **merge** DoH and ECH disable keys into existing JSON policy files without clobbering unrelated user/distro keys (atomic write via `mktemp` + `chmod 644` + `mv -f`).

| Target | Path / Mechanism |
|---|---|
| Firefox | `/etc/firefox/policies/policies.json` (also read by Snap Firefox) |
| LibreWolf | `/etc/librewolf/policies/policies.json` (when installed or dir exists) |
| Chrome / Chromium / Brave | `/etc/opt/chrome/policies/managed/siteblock.json`, `/etc/chromium/...`, `/etc/brave/...` |
| Edge / Vivaldi | `/etc/opt/edge/policies/managed/siteblock.json`, `/etc/vivaldi/...` (when installed or dir exists) |
| Snap Chromium | `/var/snap/chromium/current/policies/managed/siteblock.json` (when present) |
| Flatpak Firefox | `/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/<arch>/<branch>/policies/policies.json` |
| Flatpak Chromium-based | `flatpak override --system --filesystem=<host-policy-dir>:ro <app-id>` |

Keys merged:
- **Firefox-family:** `policies.DNSOverHTTPS = {"Enabled": false, "Locked": true}` and `policies.DisableEncryptedClientHello = true`.
- **Chromium-family:** `DnsOverHttpsMode = "off"` and `EncryptedClientHelloEnabled = false`.

---

### Layer 2: `/etc/hosts` Blackholing

For every active domain, `update_hosts` writes `0.0.0.0` and `::` entries for the apex domain and `www.` subdomain between `# BEGIN siteblock` and `# END siteblock`:
- Uses an `awk` state machine that buffers lines between markers so a missing `# END siteblock` never deletes the rest of `/etc/hosts`.
- Skips rewriting when `cmp -s` shows no change.
- Unlocks with `chattr -i`, writes in place via `cat "$new" > /etc/hosts` (preserving bind-mount inode in containers/WSL), and re-locks with `chattr +i`.

---

### Layer 3: NextDNS Cloud Filtering

A NextDNS profile ID is **required** on fresh installs (validated against `^[a-zA-Z0-9-]+$`). The installer downloads `https://nextdns.io/install` to a temp file first (preventing `sh -c ""` from masking `curl` errors), installs the client if absent, and activates the profile.

---

### Layer 4: `iptables` / `ip6tables` (`SITEBLOCK` Chain)

Both IPv4 and IPv6 insert `SITEBLOCK` at position 1 of `OUTPUT` and update atomically via `iptables-restore --noflush` / `ip6tables-restore --noflush`.

Rule order:
1. **Exemptions:**
   - `-m owner --uid-owner $DNS_UID -j RETURN` (defaults to `0` for NextDNS; can be narrowed to a dedicated numeric UID in `/etc/siteblock/siteblock.conf`).
   - `-o lo -j RETURN` (allows local resolver loopback traffic).
2. **Block DNS bypass:** Rejects outbound UDP/TCP `53`, UDP/TCP `853` (DoT), and UDP `443` (QUIC/HTTP3, forcing TCP TLS fallback so SNI is visible).
3. **Block public DoH IPs (TCP `443`):** Loaded dynamically from `/etc/siteblock/doh-ips.txt` (Cloudflare, Google, Quad9, AdGuard, OpenDNS, CleanBrowsing Security, Control D — IPv4 and IPv6), with built-in fallback defaults if the file is missing.
4. **Domain inspection (`xt_string`, Boyer-Moore `--algo bm`):**
   - Prefixed with `-m connbytes --connbytes 0:3 --connbytes-dir original --connbytes-mode packets` when `xt_connbytes` is available (with automatic in-memory fallback if rejected by the kernel).
   - `--icase` on all `--string` rules (never paired with `--hex-string`).
   - Normal domains match as a substring on TCP `443` and `80`.
   - Short domains (first label ≤ 2 chars, e.g. `x.com`, `fb.com`, `t.co`) and `sni-skip.txt` entries emit exact **RFC 6066 TLS SNI `HostName`** hex bytes (`00 <len_hi> <len_lo> <ascii>`) + leading-dot `.$d` on port `443`, and `"Host: $d"` + `.$d` on port `80` — blocking subdomains without false positives like `netflix.com` or `fedex.com`.
5. **Optional resolved IP blocking (`BLOCK_IPS=0` default):** Queries `A`/`AAAA` records via `dig` when `BLOCK_IPS=1`.
6. **Live socket teardown on new blocks (`kill_conns`):** After `siteblock add` or `siteblock block`, the CLI resolves the domain's IPs and runs `ss -K dst "$ip"` (best effort) so already-open tabs, video streams, and WebSockets drop immediately instead of surviving past packet 3.

---

### Layer 5: Event-Driven Scheduling & State Caching

Instead of polling every 30 seconds (2,880 wakes/day), `siteblock` uses three lightweight systemd triggers:
1. **`siteblock.path`**: Watches `blocklist.txt`, `timed.txt`, `schedules.txt`, `sni-skip.txt`, `doh-ips.txt`, and `siteblock.conf` (`PathChanged=`) and triggers `siteblock.service` immediately on any change.
2. **`siteblock-expiry.timer`** (transient via `systemd-run`): Scheduled for the **exact** nearest upcoming timestamp across `timed.txt` expiries and `schedules.txt` window transitions (`start`/`end`, including overnight windows like `22:00-06:00`).
3. **`siteblock.timer`**: Runs every `15min` purely as a fallback check for drift or tampering.

**State hash caching (`/run/siteblock.state`):**
Computes a hash over `DNS_UID`, `BLOCK_IPS`, `RESOLVER`, `CONNBYTES_OPT`, `DOH_V4`, `DOH_V6`, `SNI_SKIP`, and effective `DOMAINS`. When unchanged and firewall jumps + `/etc/hosts` marker are intact, `siteblock-enforce` skips DNS lookups, `iptables-restore`, and `/etc/hosts` writes entirely. CLI mutations call `siteblock-enforce --force`.

---

## 4. Design Trade-offs & Why Certain Alternatives Were Not Forced

- **Why `iptables` instead of pure `nftables`:** `nftables` still has no variable-offset substring matcher equivalent to `xt_string` (raw payload matching only checks fixed offsets, which fails on TLS SNI). Modern Linux distros run `iptables-nft` under the hood, preserving `xt_string` cleanly without adding a compiled daemon.
- **Why no Go/Rust NFQUEUE or eBPF binary:** Keeps `siteblock` as a zero-dependency, auditable, single-file pure-Bash installer (`curl | sudo bash`).
- **Why no bundled `dnsmasq` wildcard sinkhole:** Running a second DNS daemon alongside NextDNS/`systemd-resolved` risks port-53 conflicts and broken resolution on diverse distros.
- **Why `DNS_UID` defaults to `0`:** `nextdns install` configures NextDNS to run as root by default. Power users running a dedicated non-root DNS forwarder can set `DNS_UID=<uid>` in `/etc/siteblock/siteblock.conf` to drop the blanket root exemption.
- **Root / `sudo` & unmanaged ECH:** As a self-control tool, root can always undo local rules, and unmanaged apps with their own TLS stack can use ECH (still filtered at DNS level by NextDNS).
