# How `siteblock` Works

This document explains the architecture, blocking layers, packet-level rules, state management, and performance optimizations behind `siteblock`.

> **Threat model:** `siteblock` is a **self-control tool**, not a tamper-proof parental control. Firewall rules intentionally exempt `uid 0` (`root`) so the NextDNS daemon and system resolver keep working. Use a non-`sudo` account day to day; anyone with `root` access can undo these rules.

---

## 1. High-Level Architecture

`siteblock` enforces the same domain list across five independent layers so bypassing any single layer is annoying and usually fails automatically.

```mermaid
flowchart TD
  App["User App / Browser"] --> Pol["Layer 1: Browser Policies (DoH + ECH off)"]
  Pol --> Hosts["Layer 2: /etc/hosts (0.0.0.0 / ::, chattr +i)"]
  Hosts -->|"Unlisted name"| DNS["Layer 3: NextDNS Daemon (uid 0)"]
  Hosts -->|"Blocked name"| Sink["Connection fails immediately"]
  DNS -->|"Allowed / resolved"| FW["Layer 4: iptables / ip6tables SITEBLOCK chain"]
  FW -->|"uid 0 or loopback"| Allow["RETURN (allow)"]
  FW -->|"Port 53 / 853 / UDP 443 / DoH IP"| Reject["REJECT / TCP RST"]
  FW -->|"TCP 80/443, first 3 outbound packets"| Match{"TLS SNI / HTTP Host match?"}
  Match -->|"Yes"| Reject
  Match -->|"No"| Net["Internet"]

  Timer["Layer 5: siteblock.timer (every 30s)"] --> Enforce["/usr/local/sbin/siteblock-enforce"]
  CLI["/usr/local/sbin/siteblock"] -->|"add / block / unblock"| Enforce
  Enforce --> Hosts
  Enforce --> FW
```

---

## 2. Two Kinds of Blocks

| Type | File | Filesystem Lock | Lifetime | Removable via CLI? |
|---|---|---|---|---|
| **Permanent** | `/etc/siteblock/blocklist.txt` | Append-only (`chattr +a`) | Forever | No (must unlock with `chattr -a` as root) |
| **Temporary** | `/etc/siteblock/timed.txt` | Writable (`0644`, locked via `flock` on writes) | Until Unix epoch expiry | Yes (`unblock`, or auto-pruned on expiry) |

- Each line in `timed.txt` has the format `<domain> <expiry-epoch>` (absolute UTC epoch timestamp, so active timers survive reboots).
- **Permanent precedence:** `is_permanent` treats a domain as permanent if it equals a `blocklist.txt` entry **or is any subdomain** of one (`$d == "$p" || $d == *".$p"`). Trying to `block` (time-limit) or `unblock` a permanent domain is refused by the CLI, and the enforcer strips any permanent domain found in `timed.txt`.

---

## 3. Blocking Layers in Detail

### Layer 1: Browser Managed Policies (Best Effort)

Written during installation (only if the target file does not already exist, so existing admin policies are never overwritten):

| Browser | Policy Path | JSON Written |
|---|---|---|
| Firefox | `/etc/firefox/policies/policies.json` | `{"policies":{"DNSOverHTTPS":{"Enabled":false,"Locked":true},"DisableEncryptedClientHello":true}}` |
| Chrome | `/etc/opt/chrome/policies/managed/siteblock.json` | `{"DnsOverHttpsMode":"off","EncryptedClientHelloEnabled":false}` |
| Chromium | `/etc/chromium/policies/managed/siteblock.json` | `{"DnsOverHttpsMode":"off","EncryptedClientHelloEnabled":false}` |
| Brave | `/etc/brave/policies/managed/siteblock.json` | `{"DnsOverHttpsMode":"off","EncryptedClientHelloEnabled":false}` |

Why both settings matter:
- **Disabling DoH** stops the browser from resolving blocked domains over HTTPS directly to a remote DNS server, bypassing `/etc/hosts` and NextDNS.
- **Disabling ECH (Encrypted ClientHello)** keeps the TLS SNI hostname readable in the ClientHello so the firewall's `xt_string` rules can still inspect it.

---

### Layer 2: `/etc/hosts` Blackholing

For every active domain (permanent + unexpired temporary), `update_hosts` writes both IPv4 and IPv6 sinkhole entries for the apex domain and `www.` subdomain:

```text
# BEGIN siteblock
0.0.0.0 example.com
0.0.0.0 www.example.com
:: example.com
:: www.example.com
# END siteblock
```

Implementation details:
- Uses an `awk` state machine that buffers lines between `# BEGIN siteblock` and `# END siteblock`. If `# END siteblock` is ever missing (e.g., manual corruption), buffered lines are printed back instead of deleting to EOF.
- Only touches `/etc/hosts` when `cmp -s` detects an actual change.
- Unlocks with `chattr -i`, overwrites in place via `cat "$new" > /etc/hosts` (preserving the inode and bind-mounts in containers/WSL), and immediately re-locks with `chattr +i`.

---

### Layer 3: NextDNS Cloud Filtering

A NextDNS profile ID is **required** on fresh installs (and validated against `^[a-zA-Z0-9-]+$` for both interactive and CLI input).

- The installer downloads `https://nextdns.io/install` to a temporary file first (so `curl` failures are never masked by `sh -c ""`), installs the client if missing, and runs:
  ```bash
  nextdns install -profile "$PROFILE" -report-client-info -auto-activate
  ```
- Because the `SITEBLOCK` firewall chain exempts `uid 0`, NextDNS can still talk to its upstream encrypted servers while non-root apps are forced to use the local resolver.

---

### Layer 4: `iptables` / `ip6tables` (`SITEBLOCK` Chain)

Both IPv4 (`iptables`) and IPv6 (`ip6tables`) run the same custom chain inserted at the top of `OUTPUT` (`-I OUTPUT 1 -j SITEBLOCK`). Rules are applied atomically with `iptables-restore --noflush` / `ip6tables-restore --noflush`, resetting only `:SITEBLOCK - [0:0]` so unrelated firewall chains are untouched.

#### Rule Evaluation Order

1. **Exemptions**
   - `-m owner --uid-owner 0 -j RETURN` — lets root services (including NextDNS and `dig`) work.
   - `-o lo -j RETURN` — allows local loopback traffic (including queries to the local DNS stub/NextDNS listener).
2. **Prevent DNS bypass**
   - Rejects outbound UDP/TCP port `53` (forces DNS through loopback/local resolver).
   - Rejects outbound UDP/TCP port `853` (blocks DNS-over-TLS).
   - Rejects outbound UDP port `443` (blocks QUIC/HTTP3, which encrypts the SNI and hides it from `xt_string`, forcing browsers to fall back to TCP TLS).
3. **Block known public DoH servers (TCP port `443`)**
   - **IPv4 (`DOH_V4`):** Cloudflare (`1.1.1.1`, `1.0.0.1`), Google (`8.8.8.8`, `8.8.4.4`), Quad9 (`9.9.9.9`, `149.112.112.112`), AdGuard (`94.140.14.14`, `94.140.15.15`), OpenDNS (`208.67.222.222`, `208.67.220.220`), CleanBrowsing Security (`185.228.168.9`, `185.228.169.9`).
   - **IPv6 (`DOH_V6`):** Cloudflare (`2606:4700:4700::1111`, `2606:4700:4700::1001`), Google (`2001:4860:4860::8888`, `2001:4860:4860::8844`), Quad9 (`2620:fe::fe`, `2620:fe::9`), AdGuard (`2a10:50c0::ad1:ff`, `2a10:50c0::ad2:ff`), OpenDNS (`2620:119:35::35`, `2620:119:53::53`), CleanBrowsing Security (`2a0d:2a00:1::2`, `2a0d:2a00:2::2`).
4. **Domain inspection inside TLS SNI / HTTP `Host` (`xt_string`, Boyer-Moore `--algo bm`)**
   - **Low-CPU packet limit (`connbytes`):** When `xt_connbytes` is available, every string rule is prefixed with:
     ```text
     -m connbytes --connbytes 0:3 --connbytes-dir original --connbytes-mode packets
     ```
     This scans only the **first 3 outbound packets** of a connection (where the TLS ClientHello or HTTP request headers live), avoiding wasted CPU scanning encrypted video streams, uploads, or downloads.
   - **Kernel fallback:** If `iptables-restore` rejects `connbytes`, `apply_fw` strips `$CONNBYTES_OPT` from the generated ruleset in memory and retries without re-running DNS resolution.
   - **Case-insensitive matching:** All `--string` rules include `--icase` (never combined with `--hex-string`, which netfilter does not support with `--icase`).
   - **Normal domains** (e.g. `youtube.com`): matched as a substring on TCP ports `443` and `80`, catching the apex domain and all subdomains (`www.`, `m.`, `music.`, etc.).
   - **Short domains & `sni-skip.txt` entries** (auto-enabled whenever the first DNS label is **≤ 2 characters**, e.g. `x.com`, `fb.com`, `t.co`, or listed in `/etc/siteblock/sni-skip.txt`):
     Loose substring matching would break unrelated sites (`x.com` appears inside `netflix.com` and `fedex.com`). Instead, `siteblock` emits four targeted rules:
     1. Port `443`: exact **RFC 6066 TLS SNI `HostName`** hex bytes (`00 <len_hi> <len_lo> <ascii>`). For `x.com`, `sni_hex` generates `00 00 05 78 2e 63 6f 6d`.
     2. Port `443`: leading-dot substring `".x.com"` (blocks `www.x.com`, `m.x.com`, `api.x.com` without matching `netflix.com`).
     3. Port `80`: `"Host: x.com"` (case-insensitive).
     4. Port `80`: leading-dot substring `".x.com"` (case-insensitive).
5. **Optional resolved IP blocking (`BLOCK_IPS=0` by default)**
   - When `BLOCK_IPS=1` in `/etc/siteblock/siteblock.conf`, `resolve` queries `A` / `AAAA` records via `dig` against `$RESOLVER` for each domain and its `www.` subdomain and adds `-d <ip> -j REJECT`.
   - Kept `0` by default because blocking shared CDN IPs (e.g. Cloudflare) breaks unrelated websites.

All blocked TCP connections are rejected with `--reject-with tcp-reset` so browsers fail immediately instead of hanging until timeout.

---

### Layer 5: `systemd` Timer & State Caching

`siteblock.timer` triggers `siteblock.service` (`Type=oneshot`, running `/usr/local/sbin/siteblock-enforce`) at `OnBootSec=10s` and every `OnUnitActiveSec=30s` (`AccuracySec=1s`).

On every run, `siteblock-enforce`:
1. Loads `sni-skip.txt` and `blocklist.txt` once into memory via `read_list` (lowercased, comments/whitespace stripped, validated against `DOMAIN_RE`).
2. If `timed.txt` exists, acquires `flock -w 5` on `/run/siteblock.lock`, strips CRLF (`\r`), drops invalid/expired/permanent entries, and atomically replaces `timed.txt` only if `cmp -s` detects a change. If the lock times out, it reads without modifying `timed.txt` to prevent races with the CLI.
3. Merges permanent + active timed domains into a sorted unique list `DOMAINS`.
4. Computes a state hash (`sha256sum`, falling back to `cksum`) over:
   - `BLOCK_IPS`, `RESOLVER`, and `CONNBYTES_OPT`
   - `SNI_SKIP`
   - `DOMAINS`
5. **Fast exit when unchanged:** Unless `--force` was passed, if `/run/siteblock.state` matches the computed hash **and** IPv4 `OUTPUT` jumps to `SITEBLOCK` **and** IPv6 `OUTPUT` jumps to `SITEBLOCK` (when active) **and** `/etc/hosts` contains `# BEGIN siteblock`, the enforcer exits `0` immediately — skipping `dig`, `iptables-restore`, and `/etc/hosts` writes.
6. Writes `/run/siteblock.state` only when firewall rules and `/etc/hosts` succeed without fallback.

CLI mutations (`add`, `block`, `unblock`) invoke `/usr/local/sbin/siteblock-enforce --force` so changes take effect immediately.

---

## 4. CLI Design & Safety Guards

`/usr/local/sbin/siteblock` handles user commands and shares the same `DOMAIN_RE` validation as the enforcer:

- **URL normalization (`normalize`):** Lowercases input, strips whitespace, protocol schemes (`https://`), userinfo (`user:pass@`), paths/queries/fragments (`/`, `?`, `#`), ports (`:443`), leading `www.`, and trailing dots.
- **Strict domain validation (`valid_domain`):** Requires at least two valid DNS labels (rejects single-label strings like `x` or `com`, double dots like `foo..com`, or leading/trailing hyphens).
- **Duration parsing (`parse_duration`):** Accepts `30m`, `6h`, `2d`, `1h30m`, `"6 hours"` (quoted or unquoted), or raw seconds. Uses `10#$num` in bash arithmetic so leading zeros (`08m`, `09h`) are never misread as invalid octal.
- **Atomic timed-list updates (`timed_update`):** Both `block` and `unblock` write through a single `flock -w 5` locked helper using `mktemp` + `awk` (case-insensitive matching) + `chmod 644` + atomic `mv -f`. Multi-domain `unblock` runs in a single lock acquisition and a single `awk` pass.
- **Shorten guard & `--extend`:** `siteblock block` refuses to silently shorten an active longer block (asks interactively, or exits non-zero non-interactively telling you to use `--extend` or `--force`). `--extend` adds the new duration onto the remaining expiry time.
- **Short-domain warnings (`warn_short_domain`):** Informs users when a ≤2-char label is auto-protected by exact SNI + `.$d`, and warns when a short 3-char label (≤7 chars total) may match unrelated sites unless added to `sni-skip.txt`.
- **Diagnostics (`siteblock status`):** Reports `siteblock.timer` status, permanent block count, `nextdns status`, `/etc/hosts` marker presence, IPv4/IPv6 `SITEBLOCK` chain status (when run as root), and active temporary blocks.

---

## 5. File & Immutability Map

| Path | Mode / Attr | Purpose |
|---|---|---|
| `/etc/siteblock/blocklist.txt` | `chattr +a` | Permanent append-only blocklist |
| `/etc/siteblock/timed.txt` | `0644` | Active timed blocks (`domain <expiry-epoch>`) |
| `/etc/siteblock/sni-skip.txt` | `0644` | Extra domains forced to exact SNI + `.$d` matching |
| `/etc/siteblock/siteblock.conf` | `chattr +i` | Optional `BLOCK_IPS` and `RESOLVER` settings |
| `/usr/local/sbin/siteblock` | `0755`, `chattr +i` | User-facing CLI |
| `/usr/local/sbin/siteblock-enforce` | `0755`, `chattr +i` | Multi-layer enforcer script |
| `/etc/systemd/system/siteblock.service` | `chattr +i` | Oneshot systemd service calling the enforcer |
| `/etc/systemd/system/siteblock.timer` | `chattr +i` | 30-second timer driving `siteblock.service` |
| `/run/siteblock.lock` | runtime | `flock` lock coordinating CLI and enforcer writes to `timed.txt` |
| `/run/siteblock.state` | runtime | Cached hash of effective config and domain list |
| `/etc/hosts` | `chattr +i` | Hosts sinkhole entries between `# BEGIN siteblock` / `# END siteblock` |

---

## 6. Repository Structure & Tests

- **`siteblock-install.sh`**: Self-contained single-file installer embedding both `siteblock-enforce` and `siteblock` so `curl -fsSL ... | sudo bash` works without cloning. Supports `--upgrade` to update the enforcer, CLI, and missing systemd units on an existing install while preserving lists, config, and NextDNS.
- **`siteblock-timed-upgrade.sh`**: Thin wrapper delegating to `siteblock-install.sh --upgrade` (uses the local installer if present, or downloads to a temporary file cleaned up on exit).
- **`tests/test.sh`**: Runs `bash -n`, `shellcheck` (when installed), installer smoke tests, and unit tests against the extracted CLI and enforcer functions.
- **`.github/workflows/ci.yml`**: Runs `./tests/test.sh` on every push and pull request.

---

## 7. Known Limitations

- **Root / `sudo` bypass:** `uid 0` is exempted so NextDNS and system DNS work. Any command run with `sudo` bypasses the firewall rules and can unlock `chattr` attributes.
- **Encrypted ClientHello (ECH):** Managed browser policies disable ECH in Firefox, Chrome, Chromium, and Brave, but unmanaged browsers, portable builds, or desktop apps with their own TLS stack can still encrypt the SNI. NextDNS DNS filtering still applies in those cases.
- **Substring false positives:** Normal domains use case-insensitive substring matching on TCP 80/443. Short 1–2 char labels are auto-protected; add any other ambiguous short names to `/etc/siteblock/sni-skip.txt`.
- **QUIC (UDP/443) rejection:** Forcing HTTP/3 traffic back to TCP TLS ensures SNI inspection works, at the possible cost of slightly higher latency or reduced quality in some video/voice apps.
