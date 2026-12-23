# How `siteblock` Works

This document explains the architecture, blocking layers, packet-level rules, event-driven scheduling, safety guards, and design trade-offs behind `siteblock`.

> **Threat model:** `siteblock` is a **self-control tool**, not a tamper-proof parental control. By default, firewall rules exempt `DNS_UID=0` (`root`) so NextDNS works out of the box. Use a non-`sudo` account day to day; anyone with `root` access can undo local rules.

---

## Update in This Commit

Granular details of every change made in this commit (`SITEBLOCK_VERSION` remains `"1.1.0"` on unmerged PR #2) so **only** domains explicitly assigned via the new `sudo siteblock adult <domain>` subcommand (stored in `/etc/siteblock/adult.txt`) persist forever after uninstall in `# BEGIN siteblock-permanent` and browser enterprise policies. Regular `sudo siteblock add` (`/etc/siteblock/blocklist.txt`), `block` (`timed.txt`), and `schedule` (`schedules.txt`) never enter `# BEGIN siteblock-permanent` or permanent browser policies. **Firewall rules (`build_rules`, `apply_fw`, `DOH_V4`/`DOH_V6`, `connbytes`, `DNS_UID`, `kill_conns`, `resolve`, `dig_resolver`, `is_routable_ip`) remain completely untouched.**

### 1. Dedicated Append-Only Adult List (`siteblock-install.sh`)
- Added `ADULT_LIST=$CONF_DIR/adult.txt` (installer, line 204), `ADULT_FILE=/etc/siteblock/adult.txt` (enforcer, line 457), and `ADULT=/etc/siteblock/adult.txt` (CLI, line 1116).
- Unlocks `chattr -a "$BLOCKLIST" "$ADULT_LIST" "$TIMED"` before writes, creates `/etc/siteblock/adult.txt` with explanatory header comments if absent, sets `chmod 644 "$BLOCKLIST" "$ADULT_LIST"`, and locks both with `chattr +a "$BLOCKLIST" "$ADULT_LIST"` in step `[7/7]`.
- Added `PathChanged=/etc/siteblock/adult.txt` to `siteblock.path` so direct edits to `adult.txt` trigger immediate enforcement.
- Updated `blocklist.txt` header comments, optional guided quick-start prompt (now asks about adult forever bans via `"$CLI" adult`), and installer summary (`Quick start commands` + `Files & tips`) to clearly distinguish `add` vs `adult`.

### 2. Adult-Only Post-Uninstall Persistence in Enforcer (`siteblock-install.sh`)
- Updated enforcer comment header to list all four block sources (`blocklist.txt`, `adult.txt`, `timed.txt`, `schedules.txt`).
- Loads `mapfile -t ADULT_DOMAINS < <(read_list "$ADULT_FILE")` separately, and defines `PERM_DOMAINS` as the sorted unique union of `read_list "$BLOCKLIST"` and `ADULT_DOMAINS` (so **both** lists stay enforced 24/7 by `iptables`/`ip6tables` and rejected by `is_permanent()` in `timed.txt`/`schedules.txt`).
- **State cache (`state_key`):** Bumped prefix `v5|` → `v6|`, added `printf 'ADULT:%s\n' "${ADULT_DOMAINS[*]-}"` alongside `PERM:`, and changed fast-path check variable `perm_hosts_ok` → `adult_hosts_ok` (checks `grep -q '^# BEGIN siteblock-permanent$' /etc/hosts 2>/dev/null` only when `((${#ADULT_DOMAINS[@]}))` is non-zero).
- **`update_hosts()`:** Reads `ADULT_DOMAINS` (instead of `PERM_DOMAINS`) when building `perm_all` (unioned additively with validated `$DOMAIN_RE` entries already inside `# BEGIN siteblock-permanent`). Regular `blocklist.txt` domains now go into the removable `# BEGIN siteblock` section alongside active `timed.txt`/`schedules.txt` domains (excluding any already in `perm_all`), so uninstalling removes regular `add` entries while keeping only `adult.txt` entries forever.
- **`update_browser_policies()`:** Changed guard to `((${#ADULT_DOMAINS[@]})) || return 0` and passed `"${ADULT_DOMAINS[@]}"` (instead of `"${PERM_DOMAINS[@]}"`) to every `merge_perm_policy_json` call across Firefox, LibreWolf, Chrome, Chromium, Brave, Edge, Vivaldi, Snap Chromium, and Flatpak Firefox.

### 3. New `siteblock adult` CLI Subcommand & Bug Fix (`siteblock-install.sh`)
- **Added `cmd_adult()`** (wired to `adult)` in `case "${1:-help}"`):
  - `siteblock adult list` / `siteblock adult ls` lists `/etc/siteblock/adult.txt` entries without requiring root.
  - `sudo siteblock adult <domain>...` normalizes domains, checks duplicates against `$ADULT` only (so a domain previously added via `siteblock add` into `blocklist.txt` **can be upgraded** into `adult.txt`), appends new entries to `$ADULT`, calls `warn_short_domain`, and runs `"$ENFORCE" --force`.
  - Interactive mode (no args on TTY) displays a clear warning that adult blocks persist forever after uninstall and requires `ask_yes_no ... "n"` confirmation.
- **Updated `is_permanent()`:** Iterates over `for f in "$BL" "${ADULT:-}"` so domains (and subdomains) in either `blocklist.txt` or `adult.txt` are refused by `siteblock block`, `siteblock unblock`, and `siteblock schedule add`.
- **Updated `cmd_add()`:** Checks `$ADULT` first and prints `Already permanently blocked (adult, persists after uninstall): $d` instead of duplicating an adult domain into `blocklist.txt`.
- **Bug fix in `cmd_add()` & `cmd_adult()`:** Replaced trailing `((${#added[@]})) && "$ENFORCE" --force` (which returned exit status `1` under `set -e` whenever all passed domains were already present) with `if ((${#added[@]})); then "$ENFORCE" --force; fi` so idempotent calls return `0`.
- **Updated `cmd_list()`:** Displays both `blocklist.txt` and, when non-empty, an `Adult (persists after uninstall):` section from `adult.txt`.
- **Updated `cmd_status()`:** Shows separate `Permanent blocks:` (`blocklist.txt`, removed on uninstall) and `Adult blocks:` (`adult.txt`, persists after uninstall) counts alongside `Hosts+:` and `Policies:`.
- **Updated `cmd_help()`:** Documented `sudo siteblock adult [domain]...` and `siteblock adult list`, updated `add` wording (`removed on uninstall`), and clarified the note.

### 4. Tests & Documentation (`tests/test.sh`, `README.md`, `HOW_IT_WORKS.md`)
- **`tests/test.sh`:**
  - CLI tests: set `ADULT="$2/adult.txt"`, verify `is_permanent` matches both `$BL` and `$ADULT` (including subdomains), `cmd_block` and `cmd_schedule add` refuse `adultonly.com`, `cmd_adult` normalizes and adds to `$ADULT` (including upgrading `badsite.com` from `$BL`), duplicate `cmd_adult` returns `0` cleanly without duplicating lines, `cmd_add` skips domains already in `$ADULT`, `cmd_adult list` and `cmd_list` output accurately, and `cmd_help` mentions `siteblock adult`.
  - Enforcer tests: assert `PathChanged=/etc/siteblock/adult.txt` in `siteblock-install.sh`; verify `update_hosts` omits `# BEGIN siteblock-permanent` when `ADULT_DOMAINS` is empty even if `PERM_DOMAINS=("regular.com")` is non-empty, puts `regular.com` + `youtube.com` into `# BEGIN siteblock` and only `adult1.com` into `# BEGIN siteblock-permanent`, anchored uninstall `sed` removes `regular.com` + `reddit.com` while preserving `adult1.com` + `adult2.com`; and verify `update_browser_policies` references `ADULT_DOMAINS` and never `PERM_DOMAINS`.
- **`README.md`:** Updated intro (explicitly noting no built-in adult list), Layers table, `Four kinds of blocks` table, Usage (`sudo siteblock adult`, `siteblock adult list`), Configuration table, Tests description, and Uninstall (`chattr -a` both `blocklist.txt` and `adult.txt`, noting regular `add` entries are removed while only `adult` entries persist).
- **`HOW_IT_WORKS.md`:** Added this commit section, wrapped previous commit `f149a25` in `<details>`, and updated Mermaid diagram, Section 2 (`Four Kinds of Blocks`), Layer 1, Layer 2, and Layer 5.

---

<details>
<summary>Previous commit details (<code>f149a25</code>)</summary>

Granular details of every change made in this commit (`SITEBLOCK_VERSION="1.0.0"` → `"1.1.0"`) so permanent blocks in `/etc/siteblock/blocklist.txt` remain enforced **forever** via browser enterprise policies and `/etc/hosts` even after `siteblock` is uninstalled. **Firewall rules (`build_rules`, `apply_fw`, `DOH_V4`/`DOH_V6`, `connbytes`, `DNS_UID`, `kill_conns`, `resolve`, `dig_resolver`, `is_routable_ip`) were intentionally left unchanged** (deferred to a later version).

### 1. Version Bump (`siteblock-install.sh`)
- Bumped `SITEBLOCK_VERSION="1.0.0"` → `"1.1.0"` in **both** the top-level installer constant (`siteblock-install.sh`, line 31) and the embedded `/usr/local/sbin/siteblock` CLI heredoc (`siteblock-install.sh`, line 1101) so `sudo siteblock update` automatically detects and applies this release without `--force`.

### 2. Persistent Split `/etc/hosts` (`siteblock-install.sh`: `update_hosts()`)
- Added optional parameter `local hosts_file=${1:-/etc/hosts}` so `tests/test.sh` tests the real extracted `update_hosts()` function directly against temp files (zero runtime change on Linux when called with no args).
- **Additive permanent extraction:** Reads any complete `# BEGIN siteblock-permanent` … `# END siteblock-permanent` block in `$hosts_file`, extracts entries whose column 1 is `0.0.0.0` or `::`, lowercases column 2, strips leading `^www\.`, validates against `$DOMAIN_RE` (rejecting injected/malformed entries like `bad..domain`), and unions them with `PERM_DOMAINS` (`sort -u`) into `perm_all`. Already-persisted permanent entries therefore survive even if `/etc/siteblock/blocklist.txt` is later cleared or `siteblock` is uninstalled.
- **Strict section separation:** Uses associative array `perm_seen` (`[[ -z ${perm_seen["$d"]+x} ]]`, `set -u`-safe) to build `temp_only` = `DOMAINS` minus `perm_all`, eliminating duplicate entries across sections.
- **Dual-block safe `awk` state machine:** Strips only **complete** `# BEGIN siteblock-permanent` … `# END siteblock-permanent` and `# BEGIN siteblock` … `# END siteblock` blocks using `inblk` and `end_re`:
  - Matches `/^# BEGIN siteblock-permanent$/ && !inblk` with `end_re="^# END siteblock-permanent$"`
  - Matches `/^# BEGIN siteblock$/ && !inblk` with `end_re="^# END siteblock$"`
  - Buffers all lines inside `inblk` and flushes `buf` unchanged in `END { if (inblk) printf "%s", buf }` if the matching `# END` marker is missing, preventing accidental truncation of `/etc/hosts` (including protecting a closed permanent block that appears after an unclosed temporary block).
- **Output rules:** Emits `# BEGIN siteblock-permanent` … `# END siteblock-permanent` (`0.0.0.0 <d>`, `0.0.0.0 www.<d>`, `:: <d>`, `:: www.<d>`) only when `((${#perm_all[@]}))` is non-zero (avoids cluttering `/etc/hosts` when no permanent blocks exist). Always emits `# BEGIN siteblock` … `# END siteblock` containing `temp_only`.
- **Immutable write:** Compares with `cmp -s "$new" "$hosts_file"`, unlocks with `chattr -i "$hosts_file" 2>/dev/null || true`, writes in place with `cat "$new" > "$hosts_file"` (preserving bind-mount inode), and always re-locks with `chattr +i "$hosts_file" 2>/dev/null || true`.

### 3. Additive Browser Enterprise Policy Persistence (`siteblock-install.sh`: `merge_perm_policy_json()`, `update_browser_policies()`)
- **Added `merge_perm_policy_json <file> <firefox|chromium> [domains...]`** in `/usr/local/sbin/siteblock-enforce`:
  - Returns `0` immediately with no file creation when `new_doms` is empty.
  - **Chromium schema (`siteblock-permanent.json`, separate from DoH/ECH `siteblock.json`):** `{"URLBlocklist": ["example.com", ...]}` (bare domains match apex, all subdomains, HTTP/HTTPS/all schemes).
  - **Firefox schema (`policies.json`, single-file policy):** Merges `*://*.<d>/*` WebExtension Match Patterns into `policies.WebsiteFilter.Block` while preserving `DNSOverHTTPS`, `DisableEncryptedClientHello`, and all unrelated keys.
  - **Additive union + 1,000-entry browser cap:** Preserves existing valid non-empty string entries **first** (in order), deduplicates case-insensitively (`key = item.lower()`), appends only new sorted entries up to `CAP = 1000` (so existing adult-site blocks are never evicted when crossing 1,000), and emits a warning to `stderr` (`siteblock-enforce: warning: ... reached 1000-entry limit; <N> entries omitted`) when entries are omitted.
  - **Dual engine support:** Prefers `python3` (handles corrupt existing JSON by falling back to `{}`; removed `2>/dev/null` so cap warnings reach `stderr`) and falls back to `jq` (`dedup_cap` helper with `[:1000]`, plus separate `jq` count calculation to emit the 1,000-entry warning to `stderr`). If neither `python3` nor `jq` is installed, warns to `stderr` and returns `0` so the enforcer does not retry endlessly.
  - **Atomic idempotent write + immutability:** Writes to `mktemp "$file.XXXXXX"` in the same directory; if `[[ -f $file ]] && cmp -s "$tmp" "$file"`, removes `$tmp` without touching mtime or unlocking. Otherwise sets `chmod 644 "$tmp"`, unlocks with `chattr -i "$file" 2>/dev/null || true`, atomically moves with `mv -f "$tmp" "$file"` (re-locking and returning `1` on failure), and always locks with `chattr +i "$file" 2>/dev/null || true`.
- **Added `update_browser_policies()`** in `/usr/local/sbin/siteblock-enforce`:
  - Short-circuits immediately (`((${#PERM_DOMAINS[@]})) || return 0`) when there are no permanent domains (zero `python3`/`jq` overhead).
  - Targets:
    - Firefox: `/etc/firefox/policies/policies.json` (also read by Snap Firefox)
    - LibreWolf: `/etc/librewolf/policies/policies.json` (if `librewolf` installed or `/etc/librewolf` exists)
    - Chrome: `/etc/opt/chrome/policies/managed/siteblock-permanent.json`
    - Chromium: `/etc/chromium/policies/managed/siteblock-permanent.json`
    - Brave: `/etc/brave/policies/managed/siteblock-permanent.json`
    - Edge: `/etc/opt/edge/policies/managed/siteblock-permanent.json` (if `microsoft-edge` installed or `/etc/opt/edge` exists)
    - Vivaldi: `/etc/vivaldi/policies/managed/siteblock-permanent.json` (if `vivaldi` installed or `/etc/vivaldi` exists)
    - Snap Chromium: `/var/snap/chromium/current/policies/managed/siteblock-permanent.json` (if `/var/snap/chromium/current` exists)
    - Flatpak Firefox: `/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/$arch/$branch/policies/policies.json` (if `flatpak` lists `org.mozilla.firefox`)
    - Flatpak Chromium-based browsers inherit `siteblock-permanent.json` automatically via the existing `flatpak override --system --filesystem=<host-dir>:ro` on their `managed/` directory.
- **Enforcer execution tracking:** Calls `update_browser_policies || bpol_ok=0` alongside `apply_fw` and `update_hosts`; writes `/run/siteblock.state` only when `(( ! connbytes_fallback && bpol_ok ))` so a transient policy write error is retried on the next run without blocking firewall/`/etc/hosts`/`kill_conns`.

### 4. Enforcer State Cache & Installer Fixes (`siteblock-install.sh`)
- **Bumped `state_key` prefix** from `v4|` → `v5|` and added `printf 'PERM:%s\n' "${PERM_DOMAINS[*]-}"` so moving a domain from `timed.txt`/`schedules.txt` into `blocklist.txt` always invalidates `/run/siteblock.state` and persists it immediately.
- **Fast-path guard:** When `((${#PERM_DOMAINS[@]}))` is non-zero, fast-path exit now also requires `grep -q '^# BEGIN siteblock-permanent$' /etc/hosts 2>/dev/null` (`perm_hosts_ok`).
- **Installer `merge_policy_json()` unlock/re-lock fix:** Previously `mv -f "$tmp" "$file"` would fail with `Permission denied` on re-installs after `siteblock-enforce` locked `policies.json` with `chattr +i`. Now checks `lsattr -d "$file" 2>/dev/null | awk '{print $1}' | grep -q 'i'` (`was_locked`), runs `chattr -i "$file" 2>/dev/null || true` before `mv -f "$tmp" "$file"` in both `python3` and `jq` paths, and re-applies `chattr +i "$file"` when `was_locked` is `1`.
- **Installer verification anchor:** Changed `grep -q '# BEGIN siteblock' /etc/hosts` → `grep -q '^# BEGIN siteblock$' /etc/hosts` so `# BEGIN siteblock-permanent` cannot falsely satisfy the temporary section check.

### 5. CLI Status Output (`siteblock-install.sh`: `cmd_status()`)
- Added `Hosts+:` status line reporting persisted domain count inside `# BEGIN siteblock-permanent` (counts `0.0.0.0` lines excluding `www.`) when present.
- Added `Policies:` status line counting existing Chromium `siteblock-permanent.json` files (Chrome, Chromium, Brave, Edge, Vivaldi, Snap Chromium) and checking `"WebsiteFilter"` in `/etc/firefox/policies/policies.json`, noting both are kept on uninstall.

### 6. Tests (`tests/test.sh`)
- Asserted `SITEBLOCK_VERSION` equals `"1.1.0"` and matches between installer and extracted `cli.sh`.
- Replaced the duplicated `hosts_awk` snippet test with tests invoking the **actual** extracted `update_hosts()` function:
  - Empty `PERM_DOMAINS` omits `# BEGIN siteblock-permanent` while keeping `# BEGIN siteblock`.
  - Permanent (`adult1.com`) and temporary (`youtube.com`) domains are strictly segregated into their respective sections.
  - Previously persisted `adult1.com` survives after removal from `PERM_DOMAINS` when `adult2.com` is added.
  - **Anchored uninstall `sed -i '/^# BEGIN siteblock$/,/^# END siteblock$/d'`** deletes only `# BEGIN siteblock` and leaves `# BEGIN siteblock-permanent` (`adult1.com`, `adult2.com`) intact.
  - Missing `# END siteblock` and missing `# END siteblock-permanent` both preserve trailing lines.
  - Invalid injected entry `0.0.0.0 bad..domain` inside `# BEGIN siteblock-permanent` is ignored while `kept.org` is preserved.
- Added comprehensive tests for extracted `merge_perm_policy_json()`:
  - Empty domain list does not create a file.
  - Chromium `siteblock-permanent.json` additive union, case-insensitive deduplication, and byte-level idempotency.
  - Firefox `policies.json` merges `policies.WebsiteFilter.Block` (`*://*.<d>/*`) while preserving `DNSOverHTTPS`, `DisableEncryptedClientHello`, and custom keys.
  - 1,000-entry cap on both Chromium and Firefox: preserves all 999 existing entries first, appends `z1.com`, drops `z2.com`/`z3.com`, and emits warning mentioning `1000` and `2` on `stderr`.
  - Isolated `jq`-only `PATH` test (symlinked `jq`, `awk`, `cat`, `chattr`, `chmod`, `cmp`, `dirname`, `mkdir`, `mktemp`, `mv`, `rm`, `sort`, `tr`; no `python3`) verifying Chromium union, Firefox merge preserving custom keys and existing `WebsiteFilter.Block`, and 1,000-entry cap + warning.

### 7. Documentation (`README.md`, `HOW_IT_WORKS.md`)
- **`README.md`:** Updated Layers table for persistent permanent browser policies (with 1,000-entry cap) and split `/etc/hosts` sections; updated permanent-entry note and Tests description; changed Uninstall `sed` command to **anchored** `sudo sed -i '/^# BEGIN siteblock$/,/^# END siteblock$/d' /etc/hosts` followed immediately by `sudo chattr +i /etc/hosts 2>/dev/null || true` (preventing unanchored `sed` from accidentally deleting `# BEGIN siteblock-permanent`); documented that permanent blocks survive uninstall and added optional manual removal instructions.
- **`HOW_IT_WORKS.md`:** Added this commit section, wrapped previous commit entry in `<details>`, and updated Section 1 diagram, Layer 1, Layer 2, Layer 5 state cache, and Section 4 notes.

</details>

---

<details>
<summary>Previous commit details (<code>AGENTS.md</code> release versioning rule)</summary>

Granular details of the change made before merging `beginner-friendly-installer` into `main`:

### 1. Release Versioning Rule (`AGENTS.md`)
- Added a third core constraint to [`AGENTS.md`](AGENTS.md): bump `SITEBLOCK_VERSION` in **both** the top-level `siteblock-install.sh` constant and the embedded `/usr/local/sbin/siteblock` heredoc whenever pushing a user-facing change to `main`, so `sudo siteblock update` detects the new version and upgrades automatically without requiring `--force` (parity between both constants is enforced by `tests/test.sh`).
- Kept `SITEBLOCK_VERSION="1.0.0"` unchanged for this docs-only commit as the initial release landing on `main`.

### 2. Documentation (`HOW_IT_WORKS.md`)
- Updated `## Update in This Commit` and wrapped previous commit `21808d0` inside `<details>`.

</details>

---

<details>
<summary>Previous commit details (<code>21808d0</code>)</summary>

Granular details of everything added, modified, fixed, and tested in `21808d0`:

### 1. Version Tracking & `--refresh-doh` in Installer (`siteblock-install.sh`)
- **Added `SITEBLOCK_VERSION="1.0.0"`** at top of `siteblock-install.sh` alongside `INSTALL_URL`.
- **Added `-v|--version` flag** to `show_help` and the argument parser: prints `siteblock installer v$SITEBLOCK_VERSION` and exits `0`.
- **Added `v$SITEBLOCK_VERSION`** to the `show_help` title line.
- **Added `--refresh-doh` flag** (`REFRESH_DOH=0` default) to `show_help` and the argument parser.
- **Atomic `/etc/siteblock/doh-ips.txt` refresh:** Changed `[[ -f $DOH_IPS ]] || cat > "$DOH_IPS"` to `if [[ ! -f $DOH_IPS || $REFRESH_DOH -eq 1 ]]; then ... fi` writing via `mktemp "$DOH_IPS.XXXXXX"`, `chmod 644`, and `mv -f` (avoiding partial reads by `siteblock.path`). Prints `Refreshed $DOH_IPS.` when `--refresh-doh` is passed. Because step `[7/7]` invokes `"$ENFORCER" --force`, refreshed DoH CIDRs take effect immediately. Permanent blocks in `/etc/siteblock/blocklist.txt` remain untouched 24/7.

### 2. Self-Updating CLI (`sudo siteblock update` / `upgrade`) & `version` (`siteblock-install.sh`)
- **Added constants to embedded `/usr/local/sbin/siteblock`:** `SITEBLOCK_VERSION="1.0.0"` and `UPDATE_URL="https://raw.githubusercontent.com/shubh2207/siteblock/main/siteblock-install.sh"` (kept as literals so extracted `cli.sh` works standalone without `sed`; parity enforced by `tests/test.sh`).
- **Added `validate_installer()`:** Verifies downloaded script before root execution with three checks:
  1. First line matches `^#!/usr/bin/env bash$` (blocks HTML captive portals or non-bash payloads).
  2. File contains marker `^# siteblock-install\.sh$` (blocks unrelated bash scripts).
  3. Passes `bash -n "$1"` (blocks truncated or syntax-broken downloads).
- **Added `cmd_version()`:** Prints `siteblock v$SITEBLOCK_VERSION`. Wired to `version|-v|--version)`.
- **Added `cmd_update()`:** Wired to `update|upgrade)`.
  - Parses `-f|--force`, `--refresh-doh`, and `-h|--help` (prints usage before `require_root` so non-root users can inspect flags), and rejects unknown options with exit `1`.
  - Builds the `require_root` hint conditionally using `(( refresh_doh ))` / `(( force ))` (avoids `${force:+ --force}` triggering when `force=0`).
  - Requires `curl` and downloads `UPDATE_URL` to `tmp=$(mktemp)` with defensive `trap 'rm -f "${tmp:-}"' EXIT`.
  - Runs `validate_installer "$tmp"` before executing anything as root.
  - Parses `new_ver` via `sed -n 's/^SITEBLOCK_VERSION="\([^"]*\)"$/\1/p' "$tmp" | head -n 1`:
    - Same version with neither `--force` nor `--refresh-doh`: prints `Already up to date (v$SITEBLOCK_VERSION). Use --force to reinstall.` and exits `0` without running the installer.
    - Same version with `--force` or `--refresh-doh`: prints `Reinstalling siteblock v$SITEBLOCK_VERSION...` and proceeds.
    - Different version: prints `Updating siteblock: v$SITEBLOCK_VERSION -> v$new_ver...` and proceeds.
    - Missing version header: prints `Updating siteblock (current: v$SITEBLOCK_VERSION)...` and proceeds.
  - Invokes `bash "$tmp" --upgrade [--refresh-doh]`, removes `$tmp`, clears `trap - EXIT`, and immediately calls `exit "$rc"` so Bash never reads further lines from the overwritten `/usr/local/sbin/siteblock` script on disk.
- **Updated `cmd_help()`:** Documented `sudo siteblock update [--refresh-doh|--force]` and `siteblock version`.

### 3. Tests (`tests/test.sh`)
- Installer smoke tests: verified `--help` includes `--refresh-doh`, `--version` matches `^siteblock installer v[0-9]+\.[0-9]+\.[0-9]+$`, and `SITEBLOCK_VERSION`/`INSTALL_URL` match the embedded CLI's `SITEBLOCK_VERSION`/`UPDATE_URL`.
- CLI unit tests:
  - `cmd_version` output and `cmd_help` entries for `siteblock update` and `siteblock version`.
  - `validate_installer` accepts real `siteblock-install.sh` and rejects fake HTML captive portal, bash script missing `# siteblock-install.sh`, and syntax-broken script.
  - `cmd_update` with a stubbed `curl` in a temp `PATH` (zero network calls): rejects HTML and syntax-broken scripts without executing them; short-circuits same-version downloads with `Already up to date` and creates no execution log; passes `--upgrade --refresh-doh` when `--refresh-doh` is used on same version; passes `--upgrade` when `--force` is used on same version; prints `v1.0.0 -> v9.9.9` and runs `--upgrade` for newer versions; rejects `--bogus`; and checks `--help` prints `--refresh-doh`.

### 4. Documentation (`README.md`, `HOW_IT_WORKS.md`)
- **`README.md`:** Made `sudo siteblock update` (with `--refresh-doh` and `--force`) the primary upgrade method, kept `siteblock-install.sh --upgrade` and `siteblock-timed-upgrade.sh` as fallbacks for older installs lacking `update`, and added `siteblock update` / `siteblock version` to Usage.
- **`HOW_IT_WORKS.md`:** Added this commit breakdown and wrapped previous commit `f352851` inside `<details>`.

---

</details>

<details>
<summary>Previous commit details (<code>f352851</code>)</summary>

Granular details of the 2 fixes applied in `f352851`:

### 1. Mermaid Flowchart Sync (`HOW_IT_WORKS.md`)
- **Section 1 diagram:** Re-pointed `CLI -->|"ss -K on new blocks"| Kill["Close open TCP sockets"]` to `Enforce -->|"ss -K on newly active domains"| Kill["Close open TCP sockets"]` so the flowchart matches the actual implementation where `kill_conns()` lives inside `/usr/local/sbin/siteblock-enforce` (and triggers on `schedules.txt` window starts, direct file edits via `siteblock.path`, and CLI `add`/`block`).

### 2. System-Resolver Fallback in `dig_resolver()` for `systemd-resolved` (`siteblock-install.sh`, `tests/test.sh`, `README.md`, `HOW_IT_WORKS.md`)
- **`dig_resolver()` in `/usr/local/sbin/siteblock-enforce`:** Previously returned hardcoded `127.0.0.1` whenever `DNS_UID != 0` and `$RESOLVER` was non-loopback (`127.*` or `::1`), which failed to connect on distros where `systemd-resolved` listens only on `127.0.0.53:53`. It now returns an empty string (`return 0`), omitting `@server` so `dig` queries `/etc/resolv.conf` directly (works on both `127.0.0.53` and `127.0.0.1`). Explicit loopback values (`127.*`, `::1`) and `DNS_UID=0` continue to pass `@$RESOLVER`.
- **`resolve()` and `kill_conns()`:** Switched from unconditionally passing `@"$target"` to building `local -a dig_args=(+short +time=2 +tries=1)` and appending `"@$target"` only when `[[ -n $target ]]`.
- **`siteblock.conf` template & `README.md`:** Documented setting `RESOLVER=127.0.0.53` (for `systemd-resolved`) or `127.0.0.1` when narrowing `DNS_UID` to a non-root UID.
- **`HOW_IT_WORKS.md` Layer 4:** Updated bullet 5 to reflect omitting `@server` (using `/etc/resolv.conf`) when `DNS_UID != 0` and `$RESOLVER` is non-loopback.
- **`tests/test.sh`:** Updated `dig_resolver` test for `DNS_UID=999 RESOLVER=1.1.1.1` from `== "127.0.0.1"` to `-z $(dig_resolver)` while preserving checks for `DNS_UID=0`, `127.0.0.53`, and `::1`.

</details>

---

<details>
<summary>Previous commit details (<code>a87d267</code>)</summary>

Granular details of the 4 edge-case fixes applied in `a87d267`:

### 1. Control D DoH CIDR Coverage (`siteblock-install.sh`)
- **File `/etc/siteblock/doh-ips.txt` template** (created on install/upgrade if absent): updated header comments to mention CIDR ranges (`One IPv4/IPv6 address or CIDR range per line`) and replaced single Control D host IPs (`76.76.2.0`, `76.76.10.0`, `2606:1a40::`, `2606:1a40:1::`) with full official CIDR ranges covering `p0`, `p1`, `p2`, `freedns.controld.com`, and `dns.controld.com`:
  - `76.76.2.0/24`
  - `76.76.10.0/24`
  - `2606:1a40::/48`
  - `2606:1a40:1::/48`
- **Enforcer built-in fallback arrays (`DOH_V4` / `DOH_V6`)**: updated identically to use `76.76.2.0/24`, `76.76.10.0/24`, `2606:1a40::/48`, and `2606:1a40:1::/48` (passed natively to `iptables -d` / `ip6tables -d`).

### 2. Centralized Live-Socket Teardown on Newly Activated Domains (`siteblock-install.sh`)
- **Added `PREV_DOMAINS=/run/siteblock.domains`** in `/usr/local/sbin/siteblock-enforce`.
- **Moved `kill_conns()` out of `/usr/local/sbin/siteblock` into `siteblock-enforce`**, removing the duplicated function, unused `CONF`/`RESOLVER` loading in the CLI, and duplicate `kill_conns` calls inside `cmd_add` and `cmd_block` (both already run `"$ENFORCE" --force`).
- **Diffing newly activated domains:** After `apply_fw` (v4 & v6) and `update_hosts` both succeed (`fw_ok && hosts_ok`), if `$PREV_DOMAINS` is readable and `DOMAINS` is non-empty, computes `new_domains` via `comm -13 <(sort -u "$PREV_DOMAINS") <(printf '%s\n' "${DOMAINS[@]}")` and runs `kill_conns "${new_domains[@]}"`.
  - Immediately drops open tabs, video streams, and WebSockets not only for `siteblock add`/`block`, but also when a `schedules.txt` window transitions to active or when `blocklist.txt`/`timed.txt` is edited directly (via `siteblock.path`).
  - Skips `kill_conns` on cold boot when `/run/siteblock.domains` does not exist yet.
  - Updates `$PREV_DOMAINS` with the active `DOMAINS` list (or truncates to empty via `: > "$PREV_DOMAINS"` when `DOMAINS` is empty) even when `connbytes_fallback=1` so kernels without `xt_connbytes` don't repeatedly kill connections.
- **`README.md` Uninstall:** Added `/run/siteblock.domains` to the cleanup `rm -rf` line.

### 3. Non-Root `DNS_UID` Loopback Resolution & Sinkhole IP Filtering (`siteblock-install.sh`)
- **Added `dig_resolver()`** in `siteblock-enforce`: returns `127.0.0.1` whenever `DNS_UID != 0` and `$RESOLVER` is not already loopback (`127.*` or `::1`), otherwise returns `$RESOLVER`. Prevents `SITEBLOCK` from rejecting `uid 0` `dig` queries to port 53 when a power user sets a dedicated non-root `DNS_UID`.
- **Added `is_routable_ip()`** in `siteblock-enforce`: rejects empty strings, `0.0.0.0`, `127.*`, `::`, and `::1`.
- **Updated both `resolve()` and `kill_conns()`** to query `@"$(dig_resolver)"` and filter every returned IP through `is_routable_ip`, preventing `BLOCK_IPS=1` or `ss -K dst` from ever targeting unspecified/loopback addresses (e.g. if NextDNS already sinkholes a blocked domain to `0.0.0.0`).

### 4. Verified Transient `siteblock-expiry.timer` Reboot Recovery (`siteblock-install.sh`, `tests/test.sh`)
- Verified `siteblock.timer` retains `OnBootSec=10s` alongside `OnUnitActiveSec=15min` and `AccuracySec=5s`, ensuring `siteblock-enforce` runs 10 seconds after boot to rebuild rules and recreate the transient `/run/systemd/transient/siteblock-expiry.timer`.
- Added explicit assertions for both `OnBootSec=10s` and `OnUnitActiveSec=15min` in `tests/test.sh`.

### 5. Tests & Documentation (`tests/test.sh`, `README.md`, `HOW_IT_WORKS.md`)
- **`tests/test.sh`:** Added assertions for Control D CIDR ranges in `siteblock-install.sh`, fallback `DOH_V4`/`DOH_V6` arrays, and `build_rules` (`-d 76.76.2.0/24`, `-d 76.76.10.0/24`, `-d 2606:1a40::/48`, `-d 2606:1a40:1::/48`); `OnBootSec=10s` and `OnUnitActiveSec=15min`; `dig_resolver` (`DNS_UID=0` vs `999` with external, `127.0.0.53`, and `::1`); `is_routable_ip` (public IPv4/IPv6 accepted, `0.0.0.0`, `127.0.0.1`, `127.0.0.53`, `::`, `::1`, `""` rejected); and `comm -13` newly-active domain diffing.
- **`README.md`:** Added `/run/siteblock.domains` to the Uninstall cleanup command.
- **`HOW_IT_WORKS.md`:** Updated Layer 4 (bullets 3, 5, 6), Layer 5 (bullets 2, 3), and this section.

---

</details>

<details>
<summary>Previous update series details (<code>60548d1..aff8ea4</code>)</summary>

### A. Permanent Repository Rule (`AGENTS.md`)
- Created [`AGENTS.md`](AGENTS.md) at the repository root (auto-loaded in future sessions in this repo) requiring:
  1. Updating this `## Update in This Commit` section with exhaustive, granular details on every change (exact files, functions, flags, config paths, regexes, edge cases, bug fixes, removed code, tests, CI, and docs), and keeping the rest of `HOW_IT_WORKS.md` accurate.
  2. Keeping permanent blocks in `/etc/siteblock/blocklist.txt` enforced **24/7, every day**, never affected by timers, `--lock`, or `schedules.txt`.
  3. Running `./tests/test.sh` after editing scripts and verifying all checks pass.

### B. Installer & Upgrade Wrapper (`siteblock-install.sh`, `siteblock-timed-upgrade.sh`)
- **Deduplicated `siteblock-timed-upgrade.sh` (640 → 20 lines):** Replaced the verbatim copy of `siteblock-enforce` and `siteblock` with a thin wrapper that checks for local `siteblock-install.sh` (`exec bash "$INSTALLER" --upgrade "$@"`) and otherwise downloads from `INSTALL_URL` into a temp file and runs `bash "$tmp" --upgrade "$@"` (intentionally without `exec` so `trap 'rm -f "$tmp"' EXIT` actually runs and cleans up the temp file).
- **Added `--upgrade` flag:** Requires an existing installation (`IS_REINSTALL -eq 1`); skips package installation, browser policy updates, and NextDNS setup/prompting, while updating the enforcer, CLI, systemd units, and ensuring missing config files exist.
- **Fixed NextDNS download error masking:** Replaced `sh -c "$(curl -fsSL https://nextdns.io/install)"` (where a failed `curl` produced `""` and `sh -c ""` exited `0`) with downloading to `nd_script=$(mktemp)`, checking `curl` directly, running `sh "$nd_script"`, and cleaning up on both success and failure. Skips downloading when `nextdns` is already installed.
- **Unified NextDNS profile validation:** Stripped whitespace (`PROFILE=${PROFILE//[[:space:]]/}`) and validated `^[a-zA-Z0-9-]+$` for **both** interactive prompts and `--nextdns` / `--profile` / positional CLI arguments (previously only interactive mode validated).
- **Fixed `--` option terminator parsing:** After `--`, rejects >1 extra positional argument, assigns the single remaining argument to `PROFILE` if present, and `break`s out of the option loop instead of re-parsing flags.
- **Improved TTY detection when piped:** Replaced `-r /dev/tty` with `( : </dev/tty ) 2>/dev/null` in both `INTERACTIVE` detection and `prompt_read` so non-interactive containers/CI don't misdetect `/dev/tty` as readable.
- **Added `rerun_cmd()` helper:** Deduplicated the `curl ... | sudo bash` vs `sudo $0` rerun message used in both the root check and missing-profile error.
- **Fixed quick-start multi-word duration parsing:** Changed `read -r temp_dom temp_dur _ <<< "$temp_input"` to `read -r temp_dom temp_dur <<< "$temp_input"` so entering `youtube.com 6 hours` no longer drops `hours` and blocks for 6 seconds.
- **Tool checks:** Added warning when `dig` is missing (`BLOCK_IPS=1` IP resolution skipped) alongside existing `chattr` warning; kept hard checks for `iptables`, `iptables-restore`, `curl`, and `systemctl`.
- **Unlock & re-lock paths:** Added `$PATH_UNIT` (`/etc/systemd/system/siteblock.path`) to both `chattr -i` on re-run and `chattr +i` after activation; added `$TIMED` to `chattr -a` unlock on re-run for compatibility with older installs.
- **Step labels & text:** Updated installer step numbering to `[1/7]`–`[7/7]` (making NextDNS its own `[6/7]` step), updated header comments, `show_help`, and `INTRO_EOF` to reflect any-site temporary blocking, event-driven systemd units, and merged DoH+ECH browser policies.

### C. Configuration & Data Files (`/etc/siteblock/`)
- **`/etc/siteblock/blocklist.txt` (`chattr +a`):** Updated header comment to clarify 24/7 permanent enforcement and automatic exact-SNI matching for ≤2-char first labels.
- **`/etc/siteblock/timed.txt` (`0644`):** Extended format backwards-compatibly from `<domain> <expiry-epoch>` to `<domain> <expiry-epoch> [locked]`.
- **`/etc/siteblock/schedules.txt` (`0644`, new):** Stores recurring non-permanent block rules as `<domain> <days> <HH:MM-HH:MM>` in local time, with usage examples and comment noting permanent blocks stay active 24/7.
- **`/etc/siteblock/doh-ips.txt` (`0644`, new):** External refreshable list of public DoH/DoT IPv4 and IPv6 addresses (comments with `#`, one IP per line):
  - Cloudflare: `1.1.1.1`, `1.0.0.1`, `2606:4700:4700::1111`, `2606:4700:4700::1001`
  - Google: `8.8.8.8`, `8.8.4.4`, `2001:4860:4860::8888`, `2001:4860:4860::8844`
  - Quad9: `9.9.9.9`, `149.112.112.112`, `2620:fe::fe`, `2620:fe::9`
  - AdGuard: `94.140.14.14`, `94.140.15.15`, `2a10:50c0::ad1:ff`, `2a10:50c0::ad2:ff`
  - OpenDNS: `208.67.222.222`, `208.67.220.220`, `2620:119:35::35`, `2620:119:53::53`
  - CleanBrowsing Security: `185.228.168.9`, `185.228.169.9`, `2a0d:2a00:1::2`, `2a0d:2a00:2::2`
  - Control D: `76.76.2.0`, `76.76.10.0`, `2606:1a40::`, `2606:1a40:1::`
  - *(Mullvad omitted because its public encrypted DNS was discontinued Nov 2, 2026.)*
- **`/etc/siteblock/sni-skip.txt` (`0644`):** Updated comment to reflect exact TLS-SNI + subdomain matching; still defaults to `x.com`.
- **`/etc/siteblock/siteblock.conf` (`chattr +i`):** Added `DNS_UID=0` setting (numeric UID exempted from `SITEBLOCK` rules; defaults to `0` for NextDNS and can be narrowed to a dedicated non-root resolver UID).

### D. Enforcer (`/usr/local/sbin/siteblock-enforce`)
- **Strict domain regex:** `DOMAIN_RE='^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'` — requires at least two valid DNS labels (rejects single-label strings like `x`/`com`, double dots `foo..com`, and leading/trailing hyphens).
- **`--force` flag:** Forces rebuilding firewall rules and `/etc/hosts` even when `/run/siteblock.state` matches.
- **Dynamic DoH IP loading:** Reads IPv4 (no `:`) and IPv6 (contains `:`) lines from `/etc/siteblock/doh-ips.txt`, stripping `#` comments and whitespace, with built-in fallback arrays matching the full provider list (including Control D) if the file is missing/empty.
- **Configurable `DNS_UID`:** Validated against `^[0-9]+$` (falls back to `0`) and emitted as `-A SITEBLOCK -m owner --uid-owner $DNS_UID -j RETURN`.
- **Single-read list caching:** `read_list()` adds `|| true` so empty files never return exit code `1`; loads `SNI_SKIP` and `PERM_DOMAINS` once per run instead of re-reading `blocklist.txt` for every `timed.txt` line. `DOMAINS` reuses `PERM_DOMAINS` directly instead of re-reading `$BLOCKLIST` without a readability guard.
- **Auto short-domain protection (`is_sni_skip`):** Matches explicit `sni-skip.txt` entries **or** any domain whose first DNS label is `<= 2` characters (e.g. `x.com`, `fb.com`, `t.co`, `vk.com`).
- **Pure-bash RFC 6066 `sni_hex`:** Replaced `od | tr | sed` (3 subprocesses) with pure-bash `printf -v` emitting `name_type` byte `00` + 2-byte big-endian length + ASCII bytes (e.g. `x.com` → `00 00 05 78 2e 63 6f 6d`, `fb.com` → `00 00 06 66 62 2e 63 6f 6d`).
- **Subdomain coverage + `--icase` in `build_rules`:**
  - Short / `sni-skip.txt` domains emit 4 rules: TCP `443` exact `--hex-string` (no `--icase`), TCP `443` `.$d` `--algo bm --icase`, TCP `80` `"Host: $d"` `--algo bm --icase`, and TCP `80` `.$d` `--algo bm --icase` — blocking `www.x.com`, `m.x.com`, `api.x.com` without hitting `netflix.com` or `fedex.com`.
  - Normal domains emit TCP `443` and `80` `--string $d --algo bm --icase`.
  - Checks `((${#ips[@]}))` cleanly instead of `"${ips[@]:-}"`.
- **Low-CPU `connbytes` matching + safe fallback:** Checks `modprobe xt_connbytes` or `grep -qw connbytes /proc/net/ip_tables_matches`, prefixing string rules with `-m connbytes --connbytes 0:3 --connbytes-dir original --connbytes-mode packets `. If `iptables-restore`/`ip6tables-restore` fails with `connbytes`, `apply_fw` strips `$CONNBYTES_OPT` in memory (no extra `dig` calls), sets `connbytes_fallback=1` (skips writing stale `$STATE`), and retries; prints a clear error mentioning `xt_string` if restore still fails. Gracefully skips `ip6tables` when IPv6 is disabled (`! -N && ! -S`).
- **Safe `timed.txt` pruning:** Acquires `flock -w 5 9` on `/run/siteblock.lock`; if locked, prunes expired/invalid/permanent entries and writes changes atomically via `mktemp` + `cmp -s` + `chmod 644` + `mv -f` while preserving the `locked` 3rd field. If lock acquisition times out, reads entries without modifying `timed.txt`. Strips trailing `\r` from `dom`, `exp`, and `lock_flag`.
- **Recurring schedule engine:** Added `day_num`, `day_matches` (`daily`/`everyday`/`all`/`*`, `mon-fri`, wrap-around `fri-sun`, comma lists like `mon,wed,fri`, numeric `1..7`), `hhmm_to_int` (uses `10#` to prevent octal errors on `08:05`/`09:09`), `schedule_active_now` (handles normal `09:00-17:00` and overnight `22:00-06:00` windows via previous day-of-week), and `next_schedule_ts` (scans day offsets `0..7` for earliest future start/end epoch). Strips `\r`, skips permanent domains via `is_permanent`, and merges active scheduled domains into `DOMAINS`.
- **Exact event-driven scheduling (`schedule_next_event` / `track_event`):** Tracks earliest upcoming epoch across unexpired `timed.txt` entries and `schedules.txt` start/end boundaries, then schedules transient `siteblock-expiry.timer` via `systemd-run --unit=siteblock-expiry --on-calendar="@$ts" --timer-property=AccuracySec=1s --replace --quiet /usr/local/sbin/siteblock-enforce` (or stops it when `ts == 0`). Guarded by `systemd-run` and systemd runtime checks so containers/tests never fail.
- **State hash caching (`/run/siteblock.state`):** Computes `state_key` (`sha256sum` with `cksum` fallback) over `v4|$DNS_UID|$BLOCK_IPS|$RESOLVER|$CONNBYTES_OPT`, `DOH_V4`, `DOH_V6`, `SNI_SKIP`, and `DOMAINS`. When `FORCE == 0`, hash matches, IPv4 `OUTPUT` jumps to `SITEBLOCK`, IPv6 `OUTPUT` jumps to `SITEBLOCK` (when loaded), and `/etc/hosts` contains `^# BEGIN siteblock$`, updates next event timer and exits `0` without calling `dig`, `iptables-restore`, or `/etc/hosts` writes.
- **Safer `resolve` & `update_hosts`:** `resolve` guards with `command -v dig >/dev/null 2>&1 || return 0` and adds `|| true`. `update_hosts` checks `[[ -r /etc/hosts ]]`, uses an `awk` state machine that buffers lines between `# BEGIN siteblock` and `# END siteblock` so a missing `# END siteblock` never deletes the rest of `/etc/hosts`, keeps inode-preserving `cat "$new" > /etc/hosts`, and re-locks with `chattr +i`.

### E. CLI (`/usr/local/sbin/siteblock`)
- **Domain normalization (`normalize`):** Pure-bash `${1,,}` + whitespace removal + `sed -E` stripping scheme, userinfo (`user:pass@`), paths/query strings/fragments (`[/?#].*`), ports (`:[0-9]*`), leading `www.`, and trailing dots (fixes `?foo=bar` and trailing-dot failures).
- **Strict validation:** Shares `DOMAIN_RE` with enforcer; added `valid_days` and `valid_window` (`00:00-23:59` 24h regex).
- **Consistent `is_permanent`:** Strips inline `#comment` (even without preceding space), whitespace, and `\r` via `${p%%#*}` / `${p//[[:space:]]/}` before exact or `*.$p` matching.
- **Fixed octal bug in `parse_duration`:** Uses `10#$num` and `10#$s` so `08m`, `09h`, and `08` no longer crash bash arithmetic.
- **Pure-bash `fmt_secs` & `require_root`:** Removed `sed` pipe in `fmt_secs` (`${out% }`); trimmed trailing space from `require_root` hint.
- **Live socket teardown (`kill_conns`):** Sources `RESOLVER` from `$CONF`, resolves A/AAAA for `$d` and `www.$d` via `dig`, and runs `ss -K dst "$ip"` (best effort when both `ss` and `dig` exist) after `cmd_add` and `cmd_block`.
- **Atomic single-lock `timed_update`:** Shared by `cmd_block` and `cmd_unblock`. Aborts cleanly if `flock -w 5 9` fails instead of racing; uses case-insensitive `tolower($1)` matching; supports optional 3rd `locked` column; in `rm` mode checks `locked && exp > now` inside the lock and emits `LOCKED:<domain>` instead of removing. Eliminates the old race condition and per-domain `awk`/`mktemp`/`flock` loop in `cmd_unblock`.
- **`cmd_add`:** Scoped `local input`; normalized case-/comment-/CRLF-insensitive duplicate detection against `$BL`; prints 24/7 message; calls `warn_short_domain`, `"$ENFORCE" --force`, and `kill_conns`.
- **`cmd_block`:**
  - Added `--lock`, `--extend`, `--force`, and `--` flag parsing.
  - Fixed unquoted multi-word durations (`sudo siteblock block youtube.com 6 hours` via `shift; raw_dur="$*"` instead of reading only `$2`).
  - Reads existing expiry & lock flag (case-insensitive, stripping `\r`).
  - **Bug fix:** Fixed `(( existing_exp > now && existing_lock == "locked" ))` (which treated `locked` as an unbound arithmetic variable) → `(( existing_exp > now )) && [[ $existing_lock == "locked" ]]`.
  - Preserves `locked` flag when extending an already-locked block (`--extend` cannot downgrade a lock).
  - Refuses to shorten a locked block even with `--force`; for unlocked blocks, warns showing remaining time, asks interactively, or exits `1` non-interactively telling user to pass `--extend` or `--force`.
  - Calls `warn_short_domain`, `"$ENFORCE" --force`, and `kill_conns`.
- **`cmd_unblock`:** Scoped `local input`; rejects permanent domains and prints clear error for `LOCKED:<domain>` returned by `timed_update rm`; runs `"$ENFORCE" --force` when at least one domain changed.
- **`cmd_schedule` (new, alias `sched`):** Supports `list` (`ls`), `add <domain> <days> <HH:MM-HH:MM>`, and `rm <domain>...` (`remove`/`del`). Refuses permanent domains (already blocked 24/7), validates days/window, writes atomically under `flock -w 5 9`, calls `warn_short_domain` on `add`, and runs `"$ENFORCE" --force`.
- **`cmd_timed`:** Strips `\r` from `dom`, `exp`, `lock_flag`; displays 4th `LOCKED` column (`yes`/`no`).
- **`cmd_status`:** Checks `siteblock.path` (instant watcher), `siteblock.timer` (15m fallback), `siteblock-expiry.timer` (`NextElapseUSecRealtime`), permanent block count, schedule count, `nextdns status`, `/etc/hosts` `# BEGIN siteblock` marker, and both IPv4 `iptables` and IPv6 `ip6tables` `SITEBLOCK` chains (distinguishing root with missing chain vs non-root).
- **`warn_short_domain` (new):** Prints info for `<= 2`-char first labels (auto-protected with exact SNI + `.$d`) and warns for 3-char first labels with total length `<= 7` suggesting `/etc/siteblock/sni-skip.txt`.

### F. Event-Driven Systemd Units & Browser Policy Merging
- **`siteblock.path` (new):** Watches `PathChanged=` on `/etc/siteblock/blocklist.txt`, `timed.txt`, `schedules.txt`, `sni-skip.txt`, `doh-ips.txt`, and `siteblock.conf`, triggering `siteblock.service`.
- **`siteblock.timer`:** Changed from `OnUnitActiveSec=30s`, `AccuracySec=1s` to `OnUnitActiveSec=15min`, `AccuracySec=5s` (drift/tamper fallback only).
- **Activation & verification:** Runs `systemctl enable --now siteblock.path siteblock.timer`, executes `"$ENFORCER" --force`, locks `$PATH_UNIT` with `chattr +i`, and verifies both `siteblock.path` and `siteblock.timer` after install/upgrade.
- **`merge_policy_json` (replaces write-only-if-missing):** Uses `python3` (preferred) or `jq` (fallback) to merge DoH+ECH disable keys into existing JSON policy files while preserving unrelated keys, writing atomically via `mktemp` + `chmod 644` + `mv -f`. Falls back safely (leaves existing file untouched with warning) if neither tool is installed.
  - Firefox-family keys: `policies.DNSOverHTTPS = {"Enabled": false, "Locked": true}`, `policies.DisableEncryptedClientHello = true`.
  - Chromium-family keys: `DnsOverHttpsMode = "off"`, `EncryptedClientHelloEnabled = false`.
  - Paths covered: `/etc/firefox/policies/policies.json` (also read by Snap Firefox), `/etc/librewolf/policies/policies.json` (when installed/dir exists), `/etc/opt/chrome/policies/managed/siteblock.json`, `/etc/chromium/policies/managed/siteblock.json`, `/etc/brave/policies/managed/siteblock.json`, `/etc/opt/edge/policies/managed/siteblock.json` & `/etc/vivaldi/policies/managed/siteblock.json` (when installed/dir exists), Snap Chromium `/var/snap/chromium/current/policies/managed/siteblock.json`, Flatpak Firefox `/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/$arch/$branch/policies/policies.json`, and `flatpak override --system --filesystem=<host-dir>:ro` for `com.google.Chrome`, `org.chromium.Chromium`, `com.brave.Browser`, `com.microsoft.Edge`, and `com.vivaldi.Vivaldi`.

### G. Removed Dead / Redundant Code
- Removed `/etc/siteblock/social.txt` creation, `SOCIAL` variable, `social)` CLI subcommand, and outdated "social sites only" comments in scripts and `README.md`.
- Removed unused `C_DIM`, redundant `PROFILE_SET`, single-use `in_array` wrapper, `hexbytes` (`od | tr | sed`) helper, `sed` pipe in `fmt_secs`, duplicate `DOMAINS` read pipeline, and 620 lines of duplicated enforcer/CLI code in `siteblock-timed-upgrade.sh`.
- Scoped `local input` in `cmd_add` and `cmd_unblock` (previously leaked globally).

### H. Tests, CI & Documentation (`tests/test.sh`, `.github/workflows/ci.yml`, `README.md`, `HOW_IT_WORKS.md`)
- **Added `tests/test.sh` (266 lines, executable):**
  - `bash -n` on `siteblock-install.sh`, `siteblock-timed-upgrade.sh`, `tests/test.sh`, and extracted `enforce.sh` / `cli.sh`.
  - `shellcheck -S warning -e SC1090,SC2059` (runs automatically when installed, e.g. on CI).
  - Installer smoke tests (`--help`, `-- -bad`, `siteblock-timed-upgrade.sh --unknown`) and `merge_policy_json` verification for both Firefox and Chromium preserving existing keys.
  - CLI unit tests: `normalize`, `valid_domain`, `valid_days`, `valid_window`, `parse_duration` (incl. `08m`, `09h`, `08`), `fmt_secs`, `is_permanent` (CRLF + inline `#`), `timed_update add`/`rm`, shorten guard, `--extend`, `--force`, `--lock` enforcement (unblock refused, `--force` shorten refused, `--extend` preserves lock), and `cmd_schedule` (refuses permanent domain, adds & removes rule).
  - Enforcer unit tests: RFC 6066 `sni_hex`, `day_matches` (incl. `fri-sun`, `daily`), `schedule_active_now` (normal, overnight, leading zeros `08:05-09:09`), `next_schedule_ts`, `is_sni_skip` (explicit + auto ≤2-char label), `build_rules` (`DNS_UID=0` & `999`, `DOH_V4`/`DOH_V6` incl. Control D, `connbytes 0:3`, `--icase` never paired with `--hex-string`, `.$d`), and `update_hosts` `awk` block removal (normal & missing `# END siteblock`).
- **Added `.github/workflows/ci.yml`:** Runs `./tests/test.sh` on `ubuntu-latest` on every `push` and `pull_request`.
- **Updated `README.md`:** Documented permanent 24/7 vs `--lock` vs schedules, `doh-ips.txt`, `DNS_UID`, `siteblock.conf` & `blocklist.txt` unlock steps, `siteblock-enforce --force`, ECH & browser policy coverage, `./tests/test.sh`, and fixed Uninstall to stop/disable `siteblock.path`, `siteblock.timer`, `siteblock-expiry.timer`, unlock `siteblock.conf`/`siteblock.service`/`siteblock.timer`/`siteblock.path`, and remove `/run/siteblock.state` and `/run/siteblock.lock`.
- **Verification:** `./tests/test.sh` passes completely (`bash -n OK`, installer & policy merge tests OK, CLI unit tests OK, enforcer unit tests OK, `ALL TESTS PASSED`; `shellcheck` skipped locally because it is not installed in this VM).

</details>

---

## 1. High-Level Architecture

`siteblock` enforces the same merged domain list across five layers:

```mermaid
flowchart TD
  App["User App / Browser"] --> Pol["Layer 1: Browser Policies (DoH/ECH + adult-only forever blocks)"]
  Pol --> Hosts["Layer 2: /etc/hosts (adult-permanent + removable block, chattr +i)"]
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
  CLI["/usr/local/sbin/siteblock"] -->|"adult / add / block / unblock / schedule"| Enforce
  Enforce -->|"ss -K on newly active domains"| Kill["Close open TCP sockets"]
  Enforce --> Pol
  Enforce --> Hosts
  Enforce --> FW
```

---

## 2. Four Kinds of Blocks

| Type | File | Lock | When Active | Survives Uninstall? | Removable via CLI? |
|---|---|---|---|---|---|
| **Adult (forever)** | `/etc/siteblock/adult.txt` | `chattr +a` (append-only) | **Always — 24/7, every day** | **Yes** (`# BEGIN siteblock-permanent` + browser policies) | No (must run `chattr -a` as root; persisted copies also require manual unlock) |
| **Permanent** | `/etc/siteblock/blocklist.txt` | `chattr +a` (append-only) | **Always — 24/7, every day** | No (removed on uninstall) | No (must run `chattr -a` as root) |
| **Temporary** | `/etc/siteblock/timed.txt` | `0644` (`flock` on writes) | Until expiry epoch | No | Yes, **unless** created with `--lock` |
| **Scheduled** | `/etc/siteblock/schedules.txt` | `0644` (`flock` on writes) | During configured days/hours | No | Yes (`schedule rm`) |

### Permanent 24/7 Precedence
- Both `adult.txt` (`ADULT_DOMAINS`) and `blocklist.txt` are unioned unconditionally into `PERM_DOMAINS` and `DOMAINS` on every enforcer run — never affected by timers, `--lock`, or schedule windows.
- `is_permanent` treats a domain as permanent if it equals an entry in **either** `blocklist.txt` or `adult.txt`, **or is any subdomain** of one (`$d == "$p" || $d == *".$p"`).
- The CLI refuses to `block` (time-limit), `unblock`, or `schedule` any domain in either list, and `siteblock-enforce` skips any permanent domain found in `timed.txt` or `schedules.txt`.
- **Adult-only post-uninstall persistence:** There is **no built-in adult domain list**. Only domains explicitly assigned via `sudo siteblock adult <domain>` (`adult.txt`) enter `# BEGIN siteblock-permanent` and permanent browser policies. Running `sudo siteblock adult` on a domain already in `blocklist.txt` upgrades it into `adult.txt`.

### Non-Cancelable `--lock` Mode
- `timed.txt` stores `<domain> <expiry-epoch> [locked]`.
- Entries with `locked` **cannot** be removed by `siteblock unblock` or shortened even with `siteblock block --force` until their expiry epoch passes.
- Extending a locked block with `--extend` automatically preserves the `locked` flag.

---

## 3. Blocking Layers in Detail

### Layer 1: Merged Browser Policies & Adult-Only Forever Blocks

`merge_policy_json` (installer) and `merge_perm_policy_json` (enforcer) use `python3` (or `jq` fallback) to **merge** settings into browser JSON policy files without clobbering unrelated user/distro keys (atomic write via `mktemp` + `chmod 644` + `mv -f`; installer unlocks `chattr -i` and preserves the immutable flag if previously locked).

| Target | DoH/ECH File | Adult-Only Blocklist File / Key |
|---|---|---|
| Firefox | `/etc/firefox/policies/policies.json` (also read by Snap Firefox) | Same file → `policies.WebsiteFilter.Block` (`*://*.<d>/*`) |
| LibreWolf | `/etc/librewolf/policies/policies.json` (when installed or dir exists) | Same file → `policies.WebsiteFilter.Block` (`*://*.<d>/*`) |
| Chrome / Chromium / Brave | `/etc/opt/chrome/policies/managed/siteblock.json`, `/etc/chromium/...`, `/etc/brave/...` | Separate `siteblock-permanent.json` → `URLBlocklist` (`<d>`) |
| Edge / Vivaldi | `/etc/opt/edge/policies/managed/siteblock.json`, `/etc/vivaldi/...` (when installed or dir exists) | Separate `siteblock-permanent.json` → `URLBlocklist` (`<d>`) |
| Snap Chromium | `/var/snap/chromium/current/policies/managed/siteblock.json` (when present) | Separate `siteblock-permanent.json` → `URLBlocklist` (`<d>`) |
| Flatpak Firefox | `/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/<arch>/<branch>/policies/policies.json` | Same file → `policies.WebsiteFilter.Block` (`*://*.<d>/*`) |
| Flatpak Chromium-based | `flatpak override --system --filesystem=<host-policy-dir>:ro <app-id>` | Exposes `siteblock-permanent.json` from the same `managed/` dir |

Keys merged:
- **Firefox-family:** `policies.DNSOverHTTPS = {"Enabled": false, "Locked": true}`, `policies.DisableEncryptedClientHello = true`, and additive `policies.WebsiteFilter.Block` (`*://*.<d>/*`, **only `ADULT_DOMAINS`**).
- **Chromium-family:** `DnsOverHttpsMode = "off"` and `EncryptedClientHelloEnabled = false` in `siteblock.json`; additive `URLBlocklist` (`<d>`, **only `ADULT_DOMAINS`**) in `siteblock-permanent.json`.
- **Persistence & cap:** Adult browser policy entries are unioned additively (preserving existing entries first, capped at the **1,000-entry** Chromium/Firefox policy limit with a `stderr` warning if omitted), locked with `chattr +i`, and intentionally **kept on uninstall**. Regular `siteblock add`, `block`, and `schedule` domains are **never** written to permanent browser policies.

---

### Layer 2: `/etc/hosts` Blackholing (Split Adult-Permanent + Removable)

`update_hosts` writes `0.0.0.0` and `::` entries for the apex domain and `www.` subdomain into two separate sections:
- **`# BEGIN siteblock-permanent` / `# END siteblock-permanent`:** Contains **only** adult domains (`ADULT_DOMAINS` unioned additively with valid `$DOMAIN_RE` entries already inside the section), emitted whenever non-empty. Intentionally **kept on uninstall**.
- **`# BEGIN siteblock` / `# END siteblock`:** Contains all other active domains (regular `blocklist.txt` + `timed.txt` + `schedules.txt`, minus anything already in the permanent section). Removed cleanly on uninstall via anchored `sed -i '/^# BEGIN siteblock$/,/^# END siteblock$/d' /etc/hosts`.
- Uses a dual-block `awk` state machine that buffers lines between matching markers so a missing `# END` never deletes the rest of `/etc/hosts`.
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
3. **Block public DoH IPs/CIDRs (TCP `443`):** Loaded dynamically from `/etc/siteblock/doh-ips.txt` (Cloudflare, Google, Quad9, AdGuard, OpenDNS, CleanBrowsing Security, and Control D `/24` + `/48` CIDR ranges — IPv4 and IPv6), with built-in fallback defaults if the file is missing.
4. **Domain inspection (`xt_string`, Boyer-Moore `--algo bm`):**
   - Prefixed with `-m connbytes --connbytes 0:3 --connbytes-dir original --connbytes-mode packets` when `xt_connbytes` is available (with automatic in-memory fallback if rejected by the kernel).
   - `--icase` on all `--string` rules (never paired with `--hex-string`).
   - Normal domains match as a substring on TCP `443` and `80`.
   - Short domains (first label ≤ 2 chars, e.g. `x.com`, `fb.com`, `t.co`) and `sni-skip.txt` entries emit exact **RFC 6066 TLS SNI `HostName`** hex bytes (`00 <len_hi> <len_lo> <ascii>`) + leading-dot `.$d` on port `443`, and `"Host: $d"` + `.$d` on port `80` — blocking subdomains without false positives like `netflix.com` or `fedex.com`.
5. **Optional resolved IP blocking (`BLOCK_IPS=0` default):** Queries `A`/`AAAA` records via `dig` when `BLOCK_IPS=1` (via `dig_resolver`, which omits `@server` to use `/etc/resolv.conf` when `DNS_UID != 0` and `$RESOLVER` is non-loopback — supporting both `127.0.0.53` and `127.0.0.1` — and filters out `0.0.0.0`, `127.*`, `::`, `::1` via `is_routable_ip`).
6. **Live socket teardown on newly activated domains (`kill_conns`):** Runs centrally inside `siteblock-enforce` (never duplicated in the CLI) by diffing `DOMAINS` against `/run/siteblock.domains` via `comm -13`. This catches `siteblock adult`, `siteblock add`, `siteblock block`, direct edits via `siteblock.path`, **and** `schedules.txt` window starts. Uses `dig_resolver` + `is_routable_ip` and runs `ss -K dst "$ip"` (best effort) so already-open tabs, video streams, and WebSockets drop immediately instead of surviving past packet 3. Skipped on cold boot when `/run/siteblock.domains` does not exist yet.

---

### Layer 5: Event-Driven Scheduling & State Caching

Instead of polling every 30 seconds (2,880 wakes/day), `siteblock` uses three lightweight systemd triggers:
1. **`siteblock.path`**: Watches `blocklist.txt`, `adult.txt`, `timed.txt`, `schedules.txt`, `sni-skip.txt`, `doh-ips.txt`, and `siteblock.conf` (`PathChanged=`) and triggers `siteblock.service` immediately on any change.
2. **`siteblock-expiry.timer`** (transient via `systemd-run`): Scheduled for the **exact** nearest upcoming timestamp across `timed.txt` expiries and `schedules.txt` window transitions (`start`/`end`, including overnight windows like `22:00-06:00`). Because transient units live in `/run/systemd/transient` and clear on reboot, `siteblock.timer` recreates it on startup.
3. **`siteblock.timer`**: Runs `OnBootSec=10s` (rebuilding rules and recreating `siteblock-expiry.timer` right after boot) and every `OnUnitActiveSec=15min` (`AccuracySec=5s`) purely as a fallback check for drift or tampering.

**State hash caching (`/run/siteblock.state`):**
Computes a `v6|` hash over `DNS_UID`, `BLOCK_IPS`, `RESOLVER`, `CONNBYTES_OPT`, `DOH_V4`, `DOH_V6`, `SNI_SKIP`, `PERM_DOMAINS`, `ADULT_DOMAINS`, and effective `DOMAINS`. When unchanged and firewall jumps, `/etc/hosts` `# BEGIN siteblock` marker, and (when `ADULT_DOMAINS` is non-empty) `# BEGIN siteblock-permanent` marker are all intact, `siteblock-enforce` skips DNS lookups, `iptables-restore`, `/etc/hosts` writes, and browser policy updates entirely. On full runs, the hash is saved only when `! connbytes_fallback && bpol_ok`. CLI mutations call `siteblock-enforce --force`.

---

## 4. Design Trade-offs & Why Certain Alternatives Were Not Forced

- **Why `iptables` instead of pure `nftables`:** `nftables` still has no variable-offset substring matcher equivalent to `xt_string` (raw payload matching only checks fixed offsets, which fails on TLS SNI). Modern Linux distros run `iptables-nft` under the hood, preserving `xt_string` cleanly without adding a compiled daemon.
- **Why firewall persistence after uninstall is deferred:** Permanent adult-site persistence currently uses browser enterprise policies (Chromium `URLBlocklist` in `siteblock-permanent.json`, Firefox `WebsiteFilter.Block` in `policies.json`) and `/etc/hosts` (`# BEGIN siteblock-permanent`), both locked with `chattr +i`. Firewall-level persistence after uninstall is intentionally left for a future version.
- **Browser policy 1,000-entry cap:** Both Chromium `URLBlocklist` and Firefox `WebsiteFilter.Block` enforce a hard limit of 1,000 entries. `merge_perm_policy_json` preserves existing entries first and warns on `stderr` if new entries exceed 1,000; `/etc/hosts` has no such cap.
- **Why no Go/Rust NFQUEUE or eBPF binary:** Keeps `siteblock` as a zero-dependency, auditable, single-file pure-Bash installer (`curl | sudo bash`).
- **Why no bundled `dnsmasq` wildcard sinkhole:** Running a second DNS daemon alongside NextDNS/`systemd-resolved` risks port-53 conflicts and broken resolution on diverse distros.
- **Why `DNS_UID` defaults to `0`:** `nextdns install` configures NextDNS to run as root by default. Power users running a dedicated non-root DNS forwarder can set `DNS_UID=<uid>` in `/etc/siteblock/siteblock.conf` to drop the blanket root exemption.
- **Root / `sudo` & unmanaged ECH:** As a self-control tool, root can always undo local rules, and unmanaged apps with their own TLS stack can use ECH (still filtered at DNS level by NextDNS).
