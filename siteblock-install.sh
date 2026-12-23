#!/usr/bin/env bash
# siteblock-install.sh
# Multi-layer website blocker for Linux.
#
# Two kinds of blocks:
#   - Permanent:  /etc/siteblock/blocklist.txt (append-only, never removable via CLI)
#   - Temporary:  any non-permanent website, time-limited (/etc/siteblock/timed.txt)
#
# Layers:
#   - NextDNS client (required on fresh install, cloud denylist)
#   - /etc/hosts entries (immutable)
#   - iptables / ip6tables: force DNS to local resolver, block DoT/DoH/QUIC,
#     block domains by TLS SNI / HTTP Host header
#   - event-driven systemd.path + expiry timer + 15m fallback timer
#
# Usage:  sudo ./siteblock-install.sh [OPTIONS] <NEXTDNS_PROFILE_ID>
#   -h, --help                 Show this help message and exit
#   -y, --yes                  Non-interactive mode (requires --nextdns or positional profile ID)
#   --nextdns <profile-id>     NextDNS profile ID (required for new installs)
#   --upgrade                  Update enforcer & CLI on an existing install (skips NextDNS/packages)
#
# Then:   sudo siteblock add example.com          # permanent block
#         sudo siteblock block youtube.com 6h     # temporary block (any non-permanent site)
#
# NOTE: Rules exempt root (uid 0) so the NextDNS service can work. Use a
# NON-sudo account day to day, or root can always undo this.

set -euo pipefail

INSTALL_URL="https://raw.githubusercontent.com/shubh2207/siteblock/main/siteblock-install.sh"
SITEBLOCK_VERSION="1.1.0"

main() {
# ---------- formatting helpers (disabled if not a TTY or NO_COLOR is set) ----------
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_RED=$'\033[31m'
  C_CYAN=$'\033[36m'
else
  C_RESET="" C_BOLD="" C_GREEN="" C_YELLOW="" C_RED="" C_CYAN=""
fi

info() { printf '%s[i]%s %s\n' "$C_CYAN" "$C_RESET" "$*"; }
ok()   { printf '%s[OK]%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn() { printf '%s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$*"; }
err()  { printf '%s[ERROR]%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; }
step() { printf '\n%s%s%s\n' "$C_BOLD" "$*" "$C_RESET"; }

rerun_cmd() {  # $1 = optional extra args
  local extra=${1:-}
  if [[ ${0:-} == "bash" || ${0:-} == "-bash" || ${0:-} == "sh" ]]; then
    echo "curl -fsSL $INSTALL_URL | sudo bash${extra:+ -s -- $extra}"
  else
    echo "sudo $0${extra:+ $extra}"
  fi
}

show_help() {
  cat <<HELP_EOF
siteblock installer v$SITEBLOCK_VERSION — multi-layer website blocker for Linux

Usage:
  curl -fsSL $INSTALL_URL | sudo bash
  curl -fsSL $INSTALL_URL | sudo bash -s -- [OPTIONS] <NEXTDNS_PROFILE_ID>
  sudo ./siteblock-install.sh [OPTIONS] <NEXTDNS_PROFILE_ID>

Options:
  -h, --help                Show this help message and exit
  -v, --version             Show installer version and exit
  -y, --yes                 Run without interactive prompts (requires NextDNS profile ID)
  --nextdns <profile-id>    NextDNS profile ID (required; get one at https://nextdns.io)
  --upgrade                 Update enforcer and CLI on an existing install (keeps NextDNS)
  --refresh-doh             Overwrite /etc/siteblock/doh-ips.txt with the latest built-in list

Examples:
  curl -fsSL $INSTALL_URL | sudo bash
  curl -fsSL $INSTALL_URL | sudo bash -s -- -y --nextdns abc123
  sudo ./siteblock-install.sh --upgrade
  sudo ./siteblock-install.sh --upgrade --refresh-doh

What this installs:
  - Permanent blocklist:  /etc/siteblock/blocklist.txt (append-only)
  - Timed blocklist:      /etc/siteblock/timed.txt (any non-permanent site)
  - Commands:             /usr/local/sbin/siteblock (CLI)
                          /usr/local/sbin/siteblock-enforce (enforcer)
  - Systemd units:        siteblock.path (instant) + expiry timer + 15m fallback
  - Firewall & hosts:     SITEBLOCK iptables/ip6tables chain + /etc/hosts entries
  - Browser policies:     merges DoH & ECH off in Firefox/LibreWolf/Chrome/Chromium/Brave/Edge/Vivaldi

Re-running this installer is safe and keeps your existing lists and config.
HELP_EOF
}

# ---------- parse arguments ----------
ASSUME_YES=0
UPGRADE=0
REFRESH_DOH=0
PROFILE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      show_help
      exit 0
      ;;
    -v|--version)
      echo "siteblock installer v$SITEBLOCK_VERSION"
      exit 0
      ;;
    -y|--yes|--non-interactive)
      ASSUME_YES=1
      shift
      ;;
    --upgrade)
      UPGRADE=1
      shift
      ;;
    --refresh-doh)
      REFRESH_DOH=1
      shift
      ;;
    --nextdns|--profile)
      if [[ $# -lt 2 || -z ${2:-} ]]; then
        err "Missing profile ID after $1."
        exit 1
      fi
      PROFILE="$2"
      shift 2
      ;;
    --)
      shift
      if [[ $# -gt 1 ]]; then
        err "Unexpected extra argument: $2"
        echo "Run '$0 --help' for usage." >&2
        exit 1
      fi
      [[ $# -eq 1 ]] && PROFILE="$1"
      break
      ;;
    -*)
      err "Unknown option: $1"
      echo "Run '$0 --help' for usage." >&2
      exit 1
      ;;
    *)
      if [[ -z $PROFILE ]]; then
        PROFILE="$1"
        shift
      else
        err "Unexpected extra argument: $1"
        echo "Run '$0 --help' for usage." >&2
        exit 1
      fi
      ;;
  esac
done

INTERACTIVE=0
if [[ $ASSUME_YES -eq 0 && -t 1 ]] && { [[ -t 0 ]] || ( : </dev/tty ) 2>/dev/null; }; then
  INTERACTIVE=1
fi

prompt_read() {  # $1 = var name, $2 = prompt string (reads from /dev/tty when piped)
  local _var=$1 _prompt=$2 _val=""
  if [[ -t 0 ]]; then
    read -r -p "$_prompt" _val || return 1
  elif ( : </dev/tty ) 2>/dev/null; then
    read -r -p "$_prompt" _val < /dev/tty || return 1
  else
    return 1
  fi
  printf -v "$_var" '%s' "$_val"
}

ask_yes_no() {  # $1 = prompt, $2 = default (y|n)
  local prompt=$1 default=${2:-n} hint reply
  [[ $default == "y" ]] && hint="[Y/n]" || hint="[y/N]"
  while true; do
    prompt_read reply "$prompt $hint " || return 1
    reply=${reply,,}
    [[ -z $reply ]] && { [[ $default == "y" ]]; return; }
    case "$reply" in
      y|yes) return 0 ;;
      n|no)  return 1 ;;
      *)     echo "Please type y or n." ;;
    esac
  done
}

# ---------- pre-flight checks ----------
if [[ $EUID -ne 0 ]]; then
  err "Administrator (root) privileges are required to install firewall rules and system services."
  echo
  echo "Please re-run with sudo:"
  echo "  $(rerun_cmd "${PROFILE:+--nextdns $PROFILE}")"
  exit 1
fi

CONF_DIR=/etc/siteblock
BLOCKLIST=$CONF_DIR/blocklist.txt
ADULT_LIST=$CONF_DIR/adult.txt
TIMED=$CONF_DIR/timed.txt
SCHEDULES=$CONF_DIR/schedules.txt
SNI_SKIP=$CONF_DIR/sni-skip.txt
DOH_IPS=$CONF_DIR/doh-ips.txt
CONF=$CONF_DIR/siteblock.conf
ENFORCER=/usr/local/sbin/siteblock-enforce
CLI=/usr/local/sbin/siteblock
SVC=/etc/systemd/system/siteblock.service
TMR=/etc/systemd/system/siteblock.timer
PATH_UNIT=/etc/systemd/system/siteblock.path

if ! command -v systemctl >/dev/null 2>&1; then
  err "systemctl was not found."
  echo "siteblock needs systemd for event-driven enforcement and expiry timers."
  echo "If you are using WSL, make sure systemd is enabled in /etc/wsl.conf."
  exit 1
fi

IS_REINSTALL=0
[[ -f $CLI || -f $BLOCKLIST ]] && IS_REINSTALL=1

if [[ $UPGRADE -eq 1 && $IS_REINSTALL -eq 0 ]]; then
  err "No existing siteblock installation found to upgrade."
  echo "Run the full installer with a NextDNS profile ID:" >&2
  echo "  $(rerun_cmd "--nextdns <profile-id>")" >&2
  exit 1
fi

# ---------- welcome & confirmation ----------
printf '\n%s========================================%s\n' "$C_CYAN" "$C_RESET"
if [[ $UPGRADE -eq 1 ]]; then
  printf '%s   siteblock — Upgrade%s\n' "$C_BOLD" "$C_RESET"
else
  printf '%s   siteblock — Guided Installer%s\n' "$C_BOLD" "$C_RESET"
fi
printf '%s========================================%s\n\n' "$C_CYAN" "$C_RESET"

if [[ $UPGRADE -eq 0 ]]; then
  if [[ $IS_REINSTALL -eq 1 ]]; then
    info "Existing siteblock installation detected."
    info "Re-running is safe — your blocklist, timed blocks, and config will be kept."
    echo
  fi

  cat <<'INTRO_EOF'
This tool sets up two kinds of website blocking:
  1. Permanent blocks   (cannot be removed with the CLI — for adult sites)
  2. Temporary blocks   (any website, auto-expires after a timer)

During setup, this installer will:
  - Install needed packages (iptables, dig, curl, e2fsprogs)
  - Create config files in /etc/siteblock/
  - Add 'siteblock' and 'siteblock-enforce' to /usr/local/sbin/
  - Enable event-driven systemd watcher + expiry timer + 15m fallback check
  - Update /etc/hosts and firewall rules (SITEBLOCK chain)
  - Merge DoH & ECH disable policies across installed browsers (best effort)
  - Install and configure NextDNS
INTRO_EOF
  echo

  if [[ $INTERACTIVE -eq 1 ]]; then
    if ! ask_yes_no "Ready to continue with installation?" "y"; then
      echo "Installation cancelled. No changes were made."
      exit 0
    fi

    if [[ -z $PROFILE ]]; then
      echo
      info "A NextDNS profile ID is required (create a free account at https://nextdns.io)."
      while true; do
        prompt_read PROFILE "Enter your NextDNS profile ID: " || {
          err "Installation cancelled — a NextDNS profile ID is required."
          exit 1
        }
        PROFILE=${PROFILE//[[:space:]]/}
        if [[ -z $PROFILE ]]; then
          warn "NextDNS profile ID cannot be empty. Get one free at https://nextdns.io."
        elif [[ $PROFILE =~ ^[a-zA-Z0-9-]+$ ]]; then
          break
        else
          warn "Profile IDs should contain only letters, numbers, and hyphens (e.g. abc123)."
        fi
      done
    fi
  fi

  # Normalize and validate NextDNS profile for both interactive and CLI modes
  PROFILE=${PROFILE//[[:space:]]/}
  if [[ -z $PROFILE ]]; then
    err "A NextDNS profile ID is required."
    echo "Get a free profile ID at https://nextdns.io, then re-run with:" >&2
    echo "  $(rerun_cmd "--nextdns <profile-id>")" >&2
    exit 1
  fi
  if [[ ! $PROFILE =~ ^[a-zA-Z0-9-]+$ ]]; then
    err "Invalid NextDNS profile ID: $PROFILE"
    echo "Profile IDs should contain only letters, numbers, and hyphens (e.g. abc123)." >&2
    exit 1
  fi
fi

# ---------- 1. dependencies ----------
if [[ $UPGRADE -eq 0 ]]; then
  step "[1/7] Installing required packages..."
  if command -v apt-get >/dev/null; then
    apt-get update -qq && apt-get install -y iptables dnsutils curl e2fsprogs
    ok "Packages installed via apt."
  elif command -v dnf >/dev/null; then
    dnf install -y iptables bind-utils curl e2fsprogs
    ok "Packages installed via dnf."
  elif command -v pacman >/dev/null; then
    pacman -Sy --noconfirm --needed iptables bind curl e2fsprogs
    ok "Packages installed via pacman."
  else
    warn "Unknown package manager. Please make sure these tools are installed:"
    warn "  iptables, iptables-restore, dig, curl, chattr"
  fi
fi

missing_tools=()
for tool in iptables iptables-restore curl; do
  command -v "$tool" >/dev/null 2>&1 || missing_tools+=("$tool")
done
if ((${#missing_tools[@]})); then
  err "Missing required command(s): ${missing_tools[*]}"
  echo "Install them with your package manager and re-run this script."
  exit 1
fi
command -v chattr >/dev/null 2>&1 || warn "chattr not found — files will not be locked as immutable/append-only."
command -v dig >/dev/null 2>&1 || warn "dig not found — BLOCK_IPS=1 IP resolution will be skipped."

# ---------- unlock files if re-running ----------
mkdir -p "$CONF_DIR"
chattr -i "$ENFORCER" "$CLI" "$CONF" "$SVC" "$TMR" "$PATH_UNIT" 2>/dev/null || true
chattr -a "$BLOCKLIST" "$ADULT_LIST" "$TIMED" 2>/dev/null || true

# ---------- 2. config + blocklist ----------
step "[2/7] Setting up configuration files in $CONF_DIR..."
[[ -f $BLOCKLIST ]] || cat > "$BLOCKLIST" <<'BL_EOF'
# Permanent blocks — ALWAYS active 24/7, every day (append-only via chattr +a).
# Removed when siteblock is uninstalled. For adult sites that persist forever
# even after uninstall, use 'sudo siteblock adult <domain>' (adult.txt).
# One domain per line, no http://, no www.
# Careful: matching is by substring in the TLS handshake, so short domains
# (<=2 char label, e.g. x.com) auto-use exact TLS-SNI + subdomain matching.
BL_EOF

[[ -f $ADULT_LIST ]] || cat > "$ADULT_LIST" <<'AD_EOF'
# Adult permanent blocks — ALWAYS active 24/7, every day (append-only via chattr +a).
# Domains added via 'sudo siteblock adult <domain>' are ALSO persisted forever in
# /etc/hosts (# BEGIN siteblock-permanent) and browser policies even if siteblock
# is uninstalled. One domain per line, no http://, no www.
AD_EOF
chmod 644 "$BLOCKLIST" "$ADULT_LIST" 2>/dev/null || true

[[ -f $TIMED ]] || : > "$TIMED"
[[ -f $SCHEDULES ]] || cat > "$SCHEDULES" <<'SCH_EOF'
# Recurring blocks: <domain> <days> <HH:MM-HH:MM> (local time)
# Examples:
#   youtube.com mon-fri 09:00-17:00
#   reddit.com daily 22:00-06:00
# Permanent domains in blocklist.txt are always blocked 24/7 regardless of schedules.
SCH_EOF

[[ -f $SNI_SKIP ]] || cat > "$SNI_SKIP" <<'SNI_EOF'
# Names that must NOT be used as a loose substring in the firewall, because
# they appear inside unrelated domains (x.com is inside netflix.com).
# They are blocked with an exact TLS-SNI match plus subdomain matching instead.
x.com
SNI_EOF

if [[ ! -f $DOH_IPS || $REFRESH_DOH -eq 1 ]]; then
  doh_tmp=$(mktemp "$DOH_IPS.XXXXXX") || { err "Cannot write to $DOH_IPS"; exit 1; }
  cat > "$doh_tmp" <<'DOH_EOF'
# Public DoH/DoT resolver IPs/CIDRs blocked for non-DNS_UID users on TCP 443.
# One IPv4/IPv6 address or CIDR range per line. Comments start with '#'.
# Cloudflare
1.1.1.1
1.0.0.1
2606:4700:4700::1111
2606:4700:4700::1001
# Google
8.8.8.8
8.8.4.4
2001:4860:4860::8888
2001:4860:4860::8844
# Quad9
9.9.9.9
149.112.112.112
2620:fe::fe
2620:fe::9
# AdGuard
94.140.14.14
94.140.15.15
2a10:50c0::ad1:ff
2a10:50c0::ad2:ff
# OpenDNS
208.67.222.222
208.67.220.220
2620:119:35::35
2620:119:53::53
# CleanBrowsing Security
185.228.168.9
185.228.169.9
2a0d:2a00:1::2
2a0d:2a00:2::2
# Control D (full /24 and /48 ranges cover all p0/p1/p2/freedns/dns endpoints)
76.76.2.0/24
76.76.10.0/24
2606:1a40::/48
2606:1a40:1::/48
DOH_EOF
  chmod 644 "$doh_tmp"
  mv -f "$doh_tmp" "$DOH_IPS"
  [[ $REFRESH_DOH -eq 1 ]] && ok "Refreshed $DOH_IPS."
fi
chmod 644 "$TIMED" "$SCHEDULES" "$SNI_SKIP" "$DOH_IPS"

if [[ ! -f $CONF ]]; then
  cat > "$CONF" <<'CONF_EOF'
# BLOCK_IPS=1 also blocks the IPs the domains resolve to.
# Leave at 0 for sites behind shared CDNs (Cloudflare etc.) or you will
# break unrelated websites.
BLOCK_IPS=0
RESOLVER=1.1.1.1
# Firewall owner exemption for local DNS daemon (0 = root/NextDNS default).
# Set to a dedicated numeric UID if you run NextDNS under a non-root user
# (if so, also set RESOLVER=127.0.0.53 for systemd-resolved or 127.0.0.1).
DNS_UID=0
CONF_EOF
else
  info "Keeping existing $CONF"
fi
ok "Config files ready."

# ---------- 3. enforcer ----------
step "[3/7] Installing enforcer and CLI..."
cat > "$ENFORCER" <<'ENFORCER_EOF'
#!/usr/bin/env bash
# Re-applies all blocking layers. Triggered by siteblock.path, siteblock-expiry.timer,
# CLI commands, and the 15-minute fallback siteblock.timer.
#
# Four block sources:
#   blocklist.txt  permanent, append-only (ALWAYS blocked 24/7; removed on uninstall).
#   adult.txt      adult permanent, append-only (24/7 AND persists forever in /etc/hosts + browser policies after uninstall).
#   timed.txt      temporary, any non-permanent site: "domain <expiry-epoch> [locked]".
#   schedules.txt  recurring, any non-permanent site: "domain <days> <HH:MM-HH:MM>".
#
# Options:
#   --force        Rebuild firewall rules and /etc/hosts even if state hash is unchanged
set -uo pipefail

BLOCKLIST=/etc/siteblock/blocklist.txt
ADULT_FILE=/etc/siteblock/adult.txt
TIMED=/etc/siteblock/timed.txt
SCHEDULES=/etc/siteblock/schedules.txt
SNI_SKIP_FILE=/etc/siteblock/sni-skip.txt
DOH_IPS_FILE=/etc/siteblock/doh-ips.txt
CONF=/etc/siteblock/siteblock.conf
LOCK=/run/siteblock.lock
STATE=/run/siteblock.state
PREV_DOMAINS=/run/siteblock.domains
DOMAIN_RE='^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'
BLOCK_IPS=0
RESOLVER=1.1.1.1
DNS_UID=0
FORCE=0
[[ ${1:-} == "--force" ]] && FORCE=1
[[ -r $CONF ]] && . "$CONF"
[[ $DNS_UID =~ ^[0-9]+$ ]] || DNS_UID=0

# Load public DoH/DoT resolver IPs/CIDRs from doh-ips.txt (with built-in fallback).
DOH_V4=()
DOH_V6=()
if [[ -r $DOH_IPS_FILE ]]; then
  while IFS= read -r line || [[ -n ${line:-} ]]; do
    line=${line%%#*}
    line=${line//[[:space:]]/}
    [[ -z $line ]] && continue
    if [[ $line == *:* ]]; then DOH_V6+=("$line"); else DOH_V4+=("$line"); fi
  done < "$DOH_IPS_FILE"
fi
if ((${#DOH_V4[@]} == 0)); then
  DOH_V4=(1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112
          94.140.14.14 94.140.15.15 208.67.222.222 208.67.220.220
          185.228.168.9 185.228.169.9 76.76.2.0/24 76.76.10.0/24)
fi
if ((${#DOH_V6[@]} == 0)); then
  DOH_V6=(2606:4700:4700::1111 2606:4700:4700::1001 2001:4860:4860::8888
          2001:4860:4860::8844 2620:fe::fe 2620:fe::9
          2a10:50c0::ad1:ff 2a10:50c0::ad2:ff 2620:119:35::35 2620:119:53::53
          2a0d:2a00:1::2 2a0d:2a00:2::2 2606:1a40::/48 2606:1a40:1::/48)
fi

modprobe xt_string 2>/dev/null || true
CONNBYTES_OPT=""
if modprobe xt_connbytes 2>/dev/null || grep -qw connbytes /proc/net/ip_tables_matches 2>/dev/null; then
  CONNBYTES_OPT="-m connbytes --connbytes 0:3 --connbytes-dir original --connbytes-mode packets "
fi

read_list() {  # $1 = file -> normalized valid domains, one per line
  [[ -r $1 ]] || return 0
  tr 'A-Z' 'a-z' < "$1" | sed 's/#.*//; s/[[:space:]]//g' | grep -E "$DOMAIN_RE" || true
}

mapfile -t SNI_SKIP < <(read_list "$SNI_SKIP_FILE")
mapfile -t ADULT_DOMAINS < <(read_list "$ADULT_FILE")
mapfile -t PERM_DOMAINS < <(
  {
    read_list "$BLOCKLIST"
    ((${#ADULT_DOMAINS[@]})) && printf '%s\n' "${ADULT_DOMAINS[@]}"
  } | sort -u
)

is_sni_skip() {  # explicit sni-skip.txt entry, or short first label (<=2 chars, e.g. x.com, fb.com)
  local needle=$1 x first=${1%%.*}
  (( ${#first} <= 2 )) && return 0
  for x in "${SNI_SKIP[@]}"; do [[ $x == "$needle" ]] && return 0; done
  return 1
}

is_permanent() {  # permanent if it equals, or is a subdomain of, a blocklist entry
  local d=$1 p
  for p in "${PERM_DOMAINS[@]}"; do
    [[ $d == "$p" || $d == *".$p" ]] && return 0
  done
  return 1
}

sni_hex() {  # RFC 6066 TLS SNI HostName: name_type(0x00) + 2-byte big-endian len + ASCII name
  local d=$1 i len=${#1} out
  printf -v out '00 %02x %02x' $((len / 256)) $((len % 256))
  for ((i = 0; i < len; i++)); do
    printf -v out '%s %02x' "$out" "'${d:i:1}"
  done
  printf '%s\n' "$out"
}

day_num() {
  case "${1,,}" in
    mon|1) echo 1 ;; tue|2) echo 2 ;; wed|3) echo 3 ;; thu|4) echo 4 ;;
    fri|5) echo 5 ;; sat|6) echo 6 ;; sun|7) echo 7 ;; *) return 1 ;;
  esac
}

day_matches() {  # $1 = days spec (daily|mon-fri|mon,wed,fri), $2 = dow (1..7)
  local spec=${1,,} dow=$2 part a b
  [[ $spec == "daily" || $spec == "everyday" || $spec == "all" || $spec == "*" ]] && return 0
  IFS=',' read -ra _parts <<< "$spec"
  for part in "${_parts[@]}"; do
    if [[ $part == *-* ]]; then
      a=$(day_num "${part%-*}") || continue
      b=$(day_num "${part#*-}") || continue
      if (( a <= b )); then
        (( dow >= a && dow <= b )) && return 0
      else
        (( dow >= a || dow <= b )) && return 0
      fi
    else
      a=$(day_num "$part") || continue
      (( dow == a )) && return 0
    fi
  done
  return 1
}

hhmm_to_int() {  # "08:30" -> 830
  [[ $1 =~ ^([0-1][0-9]|2[0-3]):([0-5][0-9])$ ]] || return 1
  echo $(( 10#${BASH_REMATCH[1]} * 100 + 10#${BASH_REMATCH[2]} ))
}

schedule_active_now() {  # $1 = days, $2 = HH:MM-HH:MM, $3 = now_dow(1..7), $4 = now_hm(0..2359)
  local days=$1 win=$2 dow=$3 hm=$4 s e prev_dow
  [[ $win == *-* ]] || return 1
  s=$(hhmm_to_int "${win%-*}") || return 1
  e=$(hhmm_to_int "${win#*-}") || return 1
  prev_dow=$(( (dow + 5) % 7 + 1 ))
  if (( s <= e )); then
    day_matches "$days" "$dow" && (( hm >= s && hm < e ))
  else
    { day_matches "$days" "$dow" && (( hm >= s )); } || { day_matches "$days" "$prev_dow" && (( hm < e )); }
  fi
}

next_schedule_ts() {  # $1 = days, $2 = HH:MM-HH:MM, $3 = now_epoch -> prints nearest future epoch
  local days=$1 win=$2 now_ep=$3 s_str=${2%-*} e_str=${2#*-} s e off d_str dow prev_dow ts best=0
  s=$(hhmm_to_int "$s_str") || return 0
  e=$(hhmm_to_int "$e_str") || return 0
  for off in 0 1 2 3 4 5 6 7; do
    read -r d_str dow < <(date -d "+${off} days" '+%Y-%m-%d %u')
    prev_dow=$(( (dow + 5) % 7 + 1 ))
    if day_matches "$days" "$dow"; then
      ts=$(date -d "$d_str $s_str" +%s 2>/dev/null || echo 0)
      if (( ts > now_ep && (best == 0 || ts < best) )); then best=$ts; fi
    fi
    if (( s <= e )); then
      day_matches "$days" "$dow" || continue
    else
      day_matches "$days" "$prev_dow" || continue
    fi
    ts=$(date -d "$d_str $e_str" +%s 2>/dev/null || echo 0)
    if (( ts > now_ep && (best == 0 || ts < best) )); then best=$ts; fi
    (( best > 0 )) && break
  done
  (( best > 0 )) && echo "$best"
}

schedule_next_event() {  # $1 = next epoch (0 = clear transient timer)
  local ts=${1:-0}
  command -v systemd-run >/dev/null 2>&1 || return 0
  systemctl is-system-running >/dev/null 2>&1 || [[ -d /run/systemd/system ]] || return 0
  if (( ts > 0 )); then
    systemd-run --unit=siteblock-expiry --on-calendar="@$ts" --timer-property=AccuracySec=1s \
      --replace --quiet /usr/local/sbin/siteblock-enforce 2>/dev/null || true
  else
    systemctl stop siteblock-expiry.timer 2>/dev/null || true
  fi
}

now=$(date +%s)
next_event=0
track_event() {
  local ts=${1:-0}
  (( ts > now && (next_event == 0 || ts < next_event) )) && next_event=$ts
}

# ---------- temporary (time-limited) blocks ----------
timed_domains=()
if [[ -f $TIMED ]]; then
  exec 9>"$LOCK" 2>/dev/null || true
  locked=0
  flock -w 5 9 2>/dev/null && locked=1
  tmp=""
  if (( locked )); then
    tmp=$(mktemp "$TIMED.XXXXXX" 2>/dev/null) || tmp=""
  fi
  while read -r dom exp lock_flag _ || [[ -n ${dom:-} ]]; do
    dom=${dom%$'\r'}
    exp=${exp%$'\r'}
    lock_flag=${lock_flag%$'\r'}
    [[ -z ${dom:-} || ${dom:0:1} == '#' ]] && continue
    dom=${dom,,}
    [[ $dom =~ $DOMAIN_RE && $exp =~ ^[0-9]+$ ]] || continue
    (( exp > now )) || continue
    # Permanent blocks stay in blocklist.txt 24/7; never duplicate or downgrade them.
    is_permanent "$dom" && continue
    timed_domains+=("$dom")
    track_event "$exp"
    if [[ -n $tmp ]]; then
      if [[ $lock_flag == "locked" ]]; then
        printf '%s %s locked\n' "$dom" "$exp" >> "$tmp"
      else
        printf '%s %s\n' "$dom" "$exp" >> "$tmp"
      fi
    fi
  done < "$TIMED"
  if [[ -n $tmp ]]; then
    if ! cmp -s "$tmp" "$TIMED"; then
      chmod 644 "$tmp" 2>/dev/null || true
      mv -f "$tmp" "$TIMED"
    else
      rm -f "$tmp"
    fi
  fi
  exec 9>&- 2>/dev/null || true
fi

# ---------- recurring scheduled blocks (non-permanent only) ----------
sched_domains=()
if [[ -r $SCHEDULES ]]; then
  read -r now_dow now_hm < <(date '+%u %H%M')
  now_hm=$((10#$now_hm))
  while read -r dom days win _ || [[ -n ${dom:-} ]]; do
    dom=${dom%$'\r'}
    days=${days%$'\r'}
    win=${win%$'\r'}
    [[ -z ${dom:-} || ${dom:0:1} == '#' ]] && continue
    dom=${dom,,}
    [[ $dom =~ $DOMAIN_RE && -n ${days:-} && -n ${win:-} ]] || continue
    # Permanent blocks are always blocked every day regardless of schedules.
    is_permanent "$dom" && continue
    if schedule_active_now "$days" "$win" "$now_dow" "$now_hm"; then
      sched_domains+=("$dom")
    fi
    nts=$(next_schedule_ts "$days" "$win" "$now")
    [[ -n ${nts:-} ]] && track_event "$nts"
  done < "$SCHEDULES"
fi

mapfile -t DOMAINS < <(
  {
    ((${#PERM_DOMAINS[@]})) && printf '%s\n' "${PERM_DOMAINS[@]}"
    ((${#timed_domains[@]})) && printf '%s\n' "${timed_domains[@]}"
    ((${#sched_domains[@]})) && printf '%s\n' "${sched_domains[@]}"
  } | sort -u
)

# Skip DNS lookups, iptables-restore, and /etc/hosts writes when nothing changed.
state_key=$(
  {
    printf 'v6|%s|%s|%s|%s\n' "$DNS_UID" "$BLOCK_IPS" "$RESOLVER" "$CONNBYTES_OPT"
    printf 'DOH4:%s\n' "${DOH_V4[*]-}"
    printf 'DOH6:%s\n' "${DOH_V6[*]-}"
    printf 'SKIP:%s\n' "${SNI_SKIP[*]-}"
    printf 'PERM:%s\n' "${PERM_DOMAINS[*]-}"
    printf 'ADULT:%s\n' "${ADULT_DOMAINS[*]-}"
    ((${#DOMAINS[@]})) && printf '%s\n' "${DOMAINS[@]}"
  } | { sha256sum 2>/dev/null || cksum; }
)
if (( FORCE == 0 )) && [[ -r $STATE && $(cat "$STATE") == "$state_key" ]]; then
  v4_ok=0; v6_ok=1; hosts_ok=0; adult_hosts_ok=1
  iptables -C OUTPUT -j SITEBLOCK >/dev/null 2>&1 && v4_ok=1
  if command -v ip6tables >/dev/null 2>&1 && ip6tables -S SITEBLOCK >/dev/null 2>&1; then
    ip6tables -C OUTPUT -j SITEBLOCK >/dev/null 2>&1 || v6_ok=0
  fi
  grep -q '^# BEGIN siteblock$' /etc/hosts 2>/dev/null && hosts_ok=1
  if ((${#ADULT_DOMAINS[@]})); then
    grep -q '^# BEGIN siteblock-permanent$' /etc/hosts 2>/dev/null || adult_hosts_ok=0
  fi
  if (( v4_ok && v6_ok && hosts_ok && adult_hosts_ok )); then
    schedule_next_event "$next_event"
    exit 0
  fi
fi

dig_resolver() {  # Omit @server when DNS_UID != 0 so dig uses /etc/resolv.conf (127.0.0.53 or 127.0.0.1).
  if (( DNS_UID != 0 )) && [[ $RESOLVER != 127.* && $RESOLVER != "::1" ]]; then
    return 0
  fi
  echo "$RESOLVER"
}

is_routable_ip() {
  [[ -n $1 && $1 != "0.0.0.0" && $1 != 127.* && $1 != "::" && $1 != "::1" ]]
}

resolve() {  # $1 = A|AAAA, $2 = regex for valid answers
  command -v dig >/dev/null 2>&1 || return 0
  local d ip target
  local -a dig_args=(+short +time=2 +tries=1)
  target=$(dig_resolver)
  [[ -n $target ]] && dig_args+=("@$target")
  for d in "${DOMAINS[@]}"; do
    dig "${dig_args[@]}" "$d" "$1" "www.$d" "$1" 2>/dev/null
  done | grep -E "$2" | sort -u | while IFS= read -r ip; do
    is_routable_ip "$ip" && printf '%s\n' "$ip"
  done || true
}

# Best-effort teardown of already-open TCP sockets for newly activated domains.
kill_conns() {
  command -v ss >/dev/null 2>&1 && command -v dig >/dev/null 2>&1 || return 0
  local d ip target
  local -a ips=() dig_args=(+short +time=2 +tries=1)
  target=$(dig_resolver)
  [[ -n $target ]] && dig_args+=("@$target")
  for d in "$@"; do
    mapfile -t ips < <(
      {
        dig "${dig_args[@]}" "$d" A "www.$d" A 2>/dev/null | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$'
        dig "${dig_args[@]}" "$d" AAAA "www.$d" AAAA 2>/dev/null | grep -E '^[0-9a-f:]+:[0-9a-f:]*$'
      } | sort -u || true
    )
    for ip in "${ips[@]}"; do
      is_routable_ip "$ip" && ss -K dst "$ip" >/dev/null 2>&1 || true
    done
  done
}

build_rules() {  # $1 = 4 | 6
  local fam=$1 ip d port hx
  local -a doh ips=()
  if [[ $fam == 4 ]]; then
    doh=("${DOH_V4[@]}")
    [[ $BLOCK_IPS == 1 ]] && mapfile -t ips < <(resolve A '^([0-9]{1,3}\.){3}[0-9]{1,3}$')
  else
    doh=("${DOH_V6[@]}")
    [[ $BLOCK_IPS == 1 ]] && mapfile -t ips < <(resolve AAAA '^[0-9a-f:]+:[0-9a-f:]*$')
  fi

  echo "*filter"
  echo ":SITEBLOCK - [0:0]"
  echo "-A SITEBLOCK -m owner --uid-owner $DNS_UID -j RETURN"
  echo "-A SITEBLOCK -o lo -j RETURN"
  # Force DNS through the local resolver only
  echo "-A SITEBLOCK -p udp --dport 53 -j REJECT"
  echo "-A SITEBLOCK -p tcp --dport 53 -j REJECT --reject-with tcp-reset"
  # Block DNS-over-TLS and QUIC (QUIC hides the SNI, so force TCP fallback)
  echo "-A SITEBLOCK -p udp --dport 853 -j REJECT"
  echo "-A SITEBLOCK -p tcp --dport 853 -j REJECT --reject-with tcp-reset"
  echo "-A SITEBLOCK -p udp --dport 443 -j REJECT"
  # Block known DoH servers
  for ip in "${doh[@]}"; do
    echo "-A SITEBLOCK -d $ip -p tcp --dport 443 -j REJECT --reject-with tcp-reset"
  done
  # Block domains by name inside the first 3 outbound packets (TLS SNI / HTTP Host).
  # Short domains and sni-skip.txt entries use exact RFC 6066 SNI + leading-dot
  # subdomain matching so x.com doesn't hit unrelated domains (netflix.com, fedex.com).
  for d in "${DOMAINS[@]}"; do
    if is_sni_skip "$d"; then
      hx=$(sni_hex "$d")
      echo "-A SITEBLOCK -p tcp --dport 443 ${CONNBYTES_OPT}-m string --hex-string \"|$hx|\" --algo bm -j REJECT --reject-with tcp-reset"
      echo "-A SITEBLOCK -p tcp --dport 443 ${CONNBYTES_OPT}-m string --string \".$d\" --algo bm --icase -j REJECT --reject-with tcp-reset"
      echo "-A SITEBLOCK -p tcp --dport 80 ${CONNBYTES_OPT}-m string --string \"Host: $d\" --algo bm --icase -j REJECT --reject-with tcp-reset"
      echo "-A SITEBLOCK -p tcp --dport 80 ${CONNBYTES_OPT}-m string --string \".$d\" --algo bm --icase -j REJECT --reject-with tcp-reset"
    else
      for port in 443 80; do
        echo "-A SITEBLOCK -p tcp --dport $port ${CONNBYTES_OPT}-m string --string $d --algo bm --icase -j REJECT --reject-with tcp-reset"
      done
    fi
  done
  # Optional: block resolved IPs
  for ip in "${ips[@]}"; do
    [[ -n $ip ]] && echo "-A SITEBLOCK -d $ip -j REJECT"
  done
  echo "COMMIT"
}

apply_fw() {  # $1 = iptables bin, $2 = restore bin, $3 = 4|6
  command -v "$1" >/dev/null 2>&1 || return 0
  if ! "$1" -N SITEBLOCK 2>/dev/null && ! "$1" -S SITEBLOCK >/dev/null 2>&1; then
    return 0
  fi
  "$1" -C OUTPUT -j SITEBLOCK 2>/dev/null || "$1" -I OUTPUT 1 -j SITEBLOCK
  local rules
  rules=$(build_rules "$3")
  if ! printf '%s\n' "$rules" | "$2" --noflush 2>/dev/null; then
    if [[ -n $CONNBYTES_OPT ]]; then
      rules=${rules//"$CONNBYTES_OPT"/}
      CONNBYTES_OPT=""
      connbytes_fallback=1
      if printf '%s\n' "$rules" | "$2" --noflush; then
        return 0
      fi
    fi
    echo "siteblock-enforce: $2 failed (is xt_string available?)" >&2
    return 1
  fi
}

update_hosts() {
  local hosts_file=${1:-/etc/hosts}
  [[ -r $hosts_file ]] || return 1
  local new d
  local -a existing_perm=() perm_all=() temp_only=()
  local -A perm_seen=()
  new=$(mktemp) || return 1

  # Preserve valid domains already inside # BEGIN siteblock-permanent so
  # adult blocks survive even if adult.txt is later cleared or siteblock is removed.
  mapfile -t existing_perm < <(
    awk '
      /^# BEGIN siteblock-permanent$/ { inblk=1; buf=""; next }
      inblk {
        if (/^# END siteblock-permanent$/) { printf "%s", buf; inblk=0; buf=""; next }
        buf=buf $0 ORS
        next
      }
    ' "$hosts_file" | awk '$1=="0.0.0.0" || $1=="::" { d=tolower($2); sub(/^www\./, "", d); if (d != "") print d }' | sort -u
  )

  mapfile -t perm_all < <(
    {
      ((${#ADULT_DOMAINS[@]})) && printf '%s\n' "${ADULT_DOMAINS[@]}"
      for d in "${existing_perm[@]}"; do
        [[ $d =~ $DOMAIN_RE ]] && printf '%s\n' "$d"
      done
    } | sort -u
  )

  for d in "${perm_all[@]}"; do
    [[ -n $d ]] && perm_seen["$d"]=1
  done
  for d in "${DOMAINS[@]}"; do
    [[ -n $d && -z ${perm_seen["$d"]+x} ]] && temp_only+=("$d")
  done

  # Only drop complete BEGIN/END blocks; preserve lines if END is missing.
  awk '
    /^# BEGIN siteblock-permanent$/ && !inblk { inblk=1; end_re="^# END siteblock-permanent$"; buf=$0 ORS; next }
    /^# BEGIN siteblock$/           && !inblk { inblk=1; end_re="^# END siteblock$"; buf=$0 ORS; next }
    inblk {
      buf=buf $0 ORS
      if ($0 ~ end_re) { inblk=0; end_re=""; buf="" }
      next
    }
    { print }
    END { if (inblk) printf "%s", buf }
  ' "$hosts_file" > "$new"

  {
    if ((${#perm_all[@]})); then
      echo "# BEGIN siteblock-permanent"
      for d in "${perm_all[@]}"; do
        echo "0.0.0.0 $d"; echo "0.0.0.0 www.$d"
        echo ":: $d";      echo ":: www.$d"
      done
      echo "# END siteblock-permanent"
    fi
    echo "# BEGIN siteblock"
    for d in "${temp_only[@]}"; do
      echo "0.0.0.0 $d"; echo "0.0.0.0 www.$d"
      echo ":: $d";      echo ":: www.$d"
    done
    echo "# END siteblock"
  } >> "$new"

  if ! cmp -s "$new" "$hosts_file"; then
    chattr -i "$hosts_file" 2>/dev/null || true
    cat "$new" > "$hosts_file"
  fi
  chattr +i "$hosts_file" 2>/dev/null || true
  rm -f "$new"
}

# Additively merge permanent blocks into a browser policy JSON file (1000-entry browser cap).
#   Chromium: URLBlocklist = ["example.com", ...] in separate siteblock-permanent.json
#   Firefox:  policies.WebsiteFilter.Block = ["*://*.example.com/*", ...] in policies.json
merge_perm_policy_json() {  # $1 = file, $2 = firefox|chromium, remaining = domains
  local file=$1 kind=$2 dir tmp rc=0
  shift 2
  local -a new_doms=("$@")
  ((${#new_doms[@]})) || return 0
  dir=$(dirname "$file")
  mkdir -p "$dir" 2>/dev/null || return 1
  tmp=$(mktemp "$file.XXXXXX" 2>/dev/null) || return 1

  if command -v python3 >/dev/null 2>&1; then
    python3 - "$file" "$kind" "${new_doms[@]}" > "$tmp" <<'PY_EOF' || rc=$?
import json, os, sys

path, kind = sys.argv[1], sys.argv[2]
domains = sorted({d.strip().lower() for d in sys.argv[3:] if d.strip()})
CAP = 1000

data = {}
if os.path.isfile(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        if isinstance(loaded, dict):
            data = loaded
    except Exception:
        data = {}

if kind == "firefox":
    pol = data.get("policies")
    if not isinstance(pol, dict):
        pol = {}
        data["policies"] = pol
    wf = pol.get("WebsiteFilter")
    if not isinstance(wf, dict):
        wf = {}
        pol["WebsiteFilter"] = wf
    existing_raw = wf.get("Block")
    existing = [x for x in existing_raw if isinstance(x, str) and x.strip()] if isinstance(existing_raw, list) else []
    wanted = [f"*://*.{d}/*" for d in domains]
    label = "policies.WebsiteFilter.Block"
else:
    existing_raw = data.get("URLBlocklist")
    existing = [x for x in existing_raw if isinstance(x, str) and x.strip()] if isinstance(existing_raw, list) else []
    wanted = domains
    label = "URLBlocklist"

merged = []
seen = set()
for item in existing:
    key = item.lower()
    if key not in seen:
        seen.add(key)
        merged.append(item)
omitted = 0
for item in wanted:
    key = item.lower()
    if key in seen:
        continue
    if len(merged) >= CAP:
        omitted += 1
        continue
    seen.add(key)
    merged.append(item)

if omitted:
    sys.stderr.write(f"siteblock-enforce: warning: {path} {label} reached {CAP}-entry limit; {omitted} entries omitted\n")

if kind == "firefox":
    data["policies"]["WebsiteFilter"]["Block"] = merged
else:
    data["URLBlocklist"] = merged

print(json.dumps(data, indent=2))
PY_EOF
  elif command -v jq >/dev/null 2>&1; then
    local items_json count_filter jq_filter omitted
    local -a jq_in_args=(-n)
    [[ -f $file ]] && jq_in_args=("$file")
    items_json=$(printf '%s\n' "${new_doms[@]}" | jq -R -s 'split("\n") | map(ascii_downcase | select(length > 0)) | unique')
    if [[ $kind == "firefox" ]]; then
      items_json=$(printf '%s' "$items_json" | jq 'map("*://*." + . + "/*")')
      count_filter='(if (.policies | type) == "object" and (.policies.WebsiteFilter | type) == "object" and (.policies.WebsiteFilter.Block | type) == "array" then (.policies.WebsiteFilter.Block | map(select(type == "string" and length > 0))) else [] end)'
    else
      count_filter='(if (.URLBlocklist | type) == "array" then (.URLBlocklist | map(select(type == "string" and length > 0))) else [] end)'
    fi
    omitted=$(jq -r --argjson items "$items_json" "$count_filter as \$e | (reduce (\$e + \$items)[] as \$x ({seen:{}, n:0}; (\$x | ascii_downcase) as \$k | if .seen[\$k] then . else .seen[\$k]=true | .n += 1 end) | .n) - 1000" "${jq_in_args[@]}" 2>/dev/null || echo 0)
    if [[ $omitted =~ ^[0-9]+$ ]] && (( omitted > 0 )); then
      echo "siteblock-enforce: warning: $file reached 1000-entry limit; $omitted entries omitted" >&2
    fi
    jq_filter='
      def dedup_cap($existing; $items):
        (reduce ($existing + $items)[] as $x ({seen:{}, out:[]};
          ($x | ascii_downcase) as $k |
          if .seen[$k] then . else .seen[$k]=true | .out += [$x] end
        ) | .out)[:1000];
      if $kind == "firefox" then
        .policies = ((if (.policies | type) == "object" then .policies else {} end)
          | .WebsiteFilter = ((if (.WebsiteFilter | type) == "object" then .WebsiteFilter else {} end)
            | .Block = dedup_cap((if (.Block | type) == "array" then (.Block | map(select(type == "string" and length > 0))) else [] end); $items)))
      else
        .URLBlocklist = dedup_cap((if (.URLBlocklist | type) == "array" then (.URLBlocklist | map(select(type == "string" and length > 0))) else [] end); $items)
      end
    '
    jq --arg kind "$kind" --argjson items "$items_json" "$jq_filter" "${jq_in_args[@]}" > "$tmp" || rc=$?
  else
    rm -f "$tmp"
    echo "siteblock-enforce: warning: install python3 or jq to persist permanent blocks in $file" >&2
    return 0
  fi

  if (( rc != 0 )) || [[ ! -s $tmp ]]; then
    rm -f "$tmp"
    echo "siteblock-enforce: warning: failed to update permanent browser policy $file" >&2
    return 1
  fi

  if [[ -f $file ]] && cmp -s "$tmp" "$file"; then
    rm -f "$tmp"
  else
    chmod 644 "$tmp" 2>/dev/null || true
    chattr -i "$file" 2>/dev/null || true
    if ! mv -f "$tmp" "$file"; then
      rm -f "$tmp"
      chattr +i "$file" 2>/dev/null || true
      return 1
    fi
  fi
  chattr +i "$file" 2>/dev/null || true
  return 0
}

update_browser_policies() {
  ((${#ADULT_DOMAINS[@]})) || return 0
  local ok=0 dir app arch branch
  merge_perm_policy_json /etc/firefox/policies/policies.json firefox "${ADULT_DOMAINS[@]}" || ok=1
  if command -v librewolf >/dev/null 2>&1 || [[ -d /etc/librewolf ]]; then
    merge_perm_policy_json /etc/librewolf/policies/policies.json firefox "${ADULT_DOMAINS[@]}" || ok=1
  fi
  for dir in /etc/opt/chrome/policies/managed /etc/chromium/policies/managed /etc/brave/policies/managed; do
    merge_perm_policy_json "$dir/siteblock-permanent.json" chromium "${ADULT_DOMAINS[@]}" || ok=1
  done
  if command -v microsoft-edge >/dev/null 2>&1 || [[ -d /etc/opt/edge ]]; then
    merge_perm_policy_json /etc/opt/edge/policies/managed/siteblock-permanent.json chromium "${ADULT_DOMAINS[@]}" || ok=1
  fi
  if command -v vivaldi >/dev/null 2>&1 || [[ -d /etc/vivaldi ]]; then
    merge_perm_policy_json /etc/vivaldi/policies/managed/siteblock-permanent.json chromium "${ADULT_DOMAINS[@]}" || ok=1
  fi
  if [[ -d /var/snap/chromium/current ]]; then
    merge_perm_policy_json /var/snap/chromium/current/policies/managed/siteblock-permanent.json chromium "${ADULT_DOMAINS[@]}" || ok=1
  fi
  if command -v flatpak >/dev/null 2>&1; then
    while read -r app arch branch; do
      [[ $app == "org.mozilla.firefox" && -n ${arch:-} && -n ${branch:-} ]] || continue
      merge_perm_policy_json "/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/$arch/$branch/policies/policies.json" firefox "${ADULT_DOMAINS[@]}" || ok=1
    done < <(flatpak list --app --columns=application,arch,branch 2>/dev/null || true)
  fi
  return "$ok"
}

connbytes_fallback=0
fw_ok=1
apply_fw iptables  iptables-restore  4 || fw_ok=0
apply_fw ip6tables ip6tables-restore 6 || fw_ok=0
hosts_ok=1
update_hosts || hosts_ok=0
bpol_ok=1
update_browser_policies || bpol_ok=0
schedule_next_event "$next_event"

if (( fw_ok && hosts_ok )); then
  if [[ -r $PREV_DOMAINS ]] && ((${#DOMAINS[@]})); then
    mapfile -t new_domains < <(comm -13 <(sort -u "$PREV_DOMAINS") <(printf '%s\n' "${DOMAINS[@]}"))
    if ((${#new_domains[@]})); then
      kill_conns "${new_domains[@]}"
    fi
  fi
  if ((${#DOMAINS[@]})); then
    printf '%s\n' "${DOMAINS[@]}" > "$PREV_DOMAINS" 2>/dev/null || true
  else
    : > "$PREV_DOMAINS" 2>/dev/null || true
  fi
  if (( ! connbytes_fallback && bpol_ok )); then
    printf '%s\n' "$state_key" > "$STATE" 2>/dev/null || true
  fi
fi
ENFORCER_EOF

# ---------- 4. CLI helper ----------
cat > "$CLI" <<'CLI_EOF'
#!/usr/bin/env bash
set -uo pipefail

BL=/etc/siteblock/blocklist.txt
ADULT=/etc/siteblock/adult.txt
TIMED=/etc/siteblock/timed.txt
SCHEDULES=/etc/siteblock/schedules.txt
LOCK=/run/siteblock.lock
ENFORCE=/usr/local/sbin/siteblock-enforce
DOMAIN_RE='^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'
SITEBLOCK_VERSION="1.1.0"
UPDATE_URL="https://raw.githubusercontent.com/shubh2207/siteblock/main/siteblock-install.sh"

# ---------- formatting helpers (disabled if not a TTY or NO_COLOR is set) ----------
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_RED=$'\033[31m'
  C_CYAN=$'\033[36m'
else
  C_RESET="" C_BOLD="" C_GREEN="" C_YELLOW="" C_RED="" C_CYAN=""
fi

info() { printf '%s[i]%s %s\n' "$C_CYAN" "$C_RESET" "$*"; }
ok()   { printf '%s[OK]%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn() { printf '%s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$*"; }
err()  { printf '%s[ERROR]%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; }

normalize() {
  local s=${1,,}
  s=${s//[[:space:]]/}
  printf '%s\n' "$s" \
    | sed -E 's#^[a-z][a-z0-9+.-]*://##; s#^[^/@]*@##; s#[/?#].*##; s/:[0-9]*$//; s/^www\.//; s/\.$//'
}

valid_domain() {
  [[ $1 =~ $DOMAIN_RE ]]
}

valid_days() {
  local spec=${1,,} part a b
  [[ $spec == "daily" || $spec == "everyday" || $spec == "all" || $spec == "*" ]] && return 0
  IFS=',' read -ra _p <<< "$spec"
  ((${#_p[@]})) || return 1
  for part in "${_p[@]}"; do
    if [[ $part == *-* ]]; then
      a=${part%-*}; b=${part#*-}
      [[ $a =~ ^(mon|tue|wed|thu|fri|sat|sun|[1-7])$ && $b =~ ^(mon|tue|wed|thu|fri|sat|sun|[1-7])$ ]] || return 1
    else
      [[ $part =~ ^(mon|tue|wed|thu|fri|sat|sun|[1-7])$ ]] || return 1
    fi
  done
  return 0
}

valid_window() {
  [[ $1 =~ ^([0-1][0-9]|2[0-3]):[0-5][0-9]-([0-1][0-9]|2[0-3]):[0-5][0-9]$ ]]
}

# A domain is "permanent" if it is, or is a subdomain of, a blocklist or adult list entry.
is_permanent() {
  local d=$1 f p
  for f in "$BL" "${ADULT:-}"; do
    [[ -n $f && -r $f ]] || continue
    while IFS= read -r p || [[ -n ${p:-} ]]; do
      p=${p%%#*}
      p=${p//[[:space:]]/}
      p=${p,,}
      [[ -z $p ]] && continue
      [[ $d == "$p" || $d == *".$p" ]] && return 0
    done < "$f"
  done
  return 1
}

# Print a duration in seconds. Accepts "6h", "30m", "2d", "1h30m", "6 hours",
# "90" (seconds). Returns non-zero on bad input.
parse_duration() {
  local s=${1,,} total=0 num unit
  s=${s//[[:space:]]/}
  s=${s//hours/h};   s=${s//hour/h}
  s=${s//minutes/m}; s=${s//minute/m}; s=${s//mins/m}; s=${s//min/m}
  s=${s//days/d};    s=${s//day/d}
  s=${s//seconds/s}; s=${s//second/s}; s=${s//secs/s}; s=${s//sec/s}
  [[ -n $s ]] || return 1
  if [[ $s =~ ^[0-9]+$ ]]; then echo "$((10#$s))"; return 0; fi
  while [[ -n $s ]]; do
    if [[ $s =~ ^([0-9]+)([smhd])(.*)$ ]]; then
      num=${BASH_REMATCH[1]}; unit=${BASH_REMATCH[2]}; s=${BASH_REMATCH[3]}
      case $unit in
        s) total=$((total + 10#$num)) ;;
        m) total=$((total + 10#$num * 60)) ;;
        h) total=$((total + 10#$num * 3600)) ;;
        d) total=$((total + 10#$num * 86400)) ;;
      esac
    else
      return 1
    fi
  done
  echo "$total"
}

fmt_secs() {
  local t=$1 d h m s out=""
  (( t < 0 )) && t=0
  d=$((t / 86400)); h=$(((t % 86400) / 3600))
  m=$(((t % 3600) / 60)); s=$((t % 60))
  (( d > 0 )) && out+="${d}d "
  (( h > 0 )) && out+="${h}h "
  (( m > 0 )) && out+="${m}m "
  if (( s > 0 )) || [[ -z $out ]]; then out+="${s}s"; fi
  printf '%s\n' "${out% }"
}

ask_yes_no() {
  local prompt=$1 default=${2:-n} hint reply
  [[ $default == "y" ]] && hint="[Y/n]" || hint="[y/N]"
  while true; do
    read -r -p "$prompt $hint " reply || return 1
    reply=${reply,,}
    [[ -z $reply ]] && { [[ $default == "y" ]]; return; }
    case "$reply" in
      y|yes) return 0 ;;
      n|no)  return 1 ;;
      *)     echo "Please type y or n." ;;
    esac
  done
}

require_root() {
  local hint=${1:-}
  hint=${hint% }
  if [[ $EUID -ne 0 ]]; then
    err "This command needs administrator (root) privileges."
    [[ -n $hint ]] && echo "Try: sudo siteblock $hint" >&2
    exit 1
  fi
}

# Atomically update $TIMED under lock.
#   timed_update add <domain> <exp> [locked]
#   timed_update rm  <domain>...      (prints removed domains, or LOCKED:<domain>)
timed_update() {
  local mode=$1 tmp
  shift
  tmp=$(mktemp "$TIMED.XXXXXX") || return 1
  exec 9>"$LOCK" || { rm -f "$tmp"; return 1; }
  if ! flock -w 5 9 2>/dev/null; then
    exec 9>&-
    rm -f "$tmp"
    err "Timed blocklist is busy (could not acquire lock). Please try again."
    return 1
  fi

  : > "$tmp"
  if [[ $mode == "add" ]]; then
    local d=$1 exp=$2 lock_flag=${3:-}
    [[ -f $TIMED ]] && awk -v d="$d" 'tolower($1) != d' "$TIMED" > "$tmp"
    if [[ $lock_flag == "locked" ]]; then
      printf '%s %s locked\n' "$d" "$exp" >> "$tmp"
    else
      printf '%s %s\n' "$d" "$exp" >> "$tmp"
    fi
  else
    if [[ -f $TIMED ]]; then
      local now
      now=$(date +%s)
      awk -v targets=" $* " -v out="$tmp" -v now="$now" '
        BEGIN { n = split(targets, a, " "); for (i = 1; i <= n; i++) if (a[i] != "") want[a[i]] = 1 }
        {
          sub(/\r$/, "")
          k = tolower($1)
          if (k in want) {
            exp_ts = $2 + 0
            if ($3 == "locked" && exp_ts > now) {
              locked[k] = 1
              print > out
            } else {
              seen[k] = 1
            }
            next
          }
          print > out
        }
        END {
          for (k in seen) print k
          for (k in locked) print "LOCKED:" k
        }
      ' "$TIMED"
    fi
  fi

  if ! chmod 644 "$tmp" 2>/dev/null || ! mv -f "$tmp" "$TIMED"; then
    exec 9>&-
    rm -f "$tmp"
    return 1
  fi
  exec 9>&-
}

cmd_help() {
  cat <<EOF
${C_BOLD}siteblock${C_RESET} — block websites permanently, on a timer, or on a schedule

${C_BOLD}Usage:${C_RESET}
  sudo siteblock block [--lock|--extend|--force] [domain] [duration]
                                             Temporarily block ANY non-permanent website
  sudo siteblock unblock [domain]...         Remove an unlocked temporary block early
  sudo siteblock add [domain]...             Permanently block website(s) (24/7; removed on uninstall)
  sudo siteblock adult [domain]...           Ban adult site(s) forever (persists after uninstall)
  siteblock adult list                       List adult sites persisted after uninstall
  sudo siteblock schedule add <domain> <days> <HH:MM-HH:MM>
                                             Add a recurring scheduled block
  sudo siteblock schedule rm <domain>...     Remove a recurring scheduled block
  siteblock schedule [list]                  List recurring scheduled blocks
  siteblock timed                            List active temporary blocks
  siteblock list                             List permanent blocks (both blocklist & adult)
  siteblock status                           Show overall blocker status
  sudo siteblock update [--refresh-doh|--force]
                                             Update siteblock (keeps lists & NextDNS)
  siteblock version                          Show installed siteblock version
  siteblock help                             Show this help message

${C_BOLD}Examples:${C_RESET}
  sudo siteblock block youtube.com 6h          Block YouTube for 6 hours
  sudo siteblock block --lock youtube.com 6h   Block YouTube (cannot unblock early)
  sudo siteblock block --extend youtube.com 2h Add 2h to an active block
  sudo siteblock schedule add reddit.com mon-fri 09:00-17:00
  sudo siteblock unblock youtube.com           Lift an unlocked temporary block
  sudo siteblock add example.com               Permanent 24/7 block (removed on uninstall)
  sudo siteblock adult badsite.com             Ban adult site forever (survives uninstall)

${C_BOLD}Tip:${C_RESET} Leave out arguments (e.g. 'sudo siteblock block') for guided prompts.
${C_BOLD}Duration formats:${C_RESET} 30m, 6h, 2d, 1h30m, "6 hours", or seconds (e.g. 90).
${C_BOLD}Note:${C_RESET} Permanent blocks (both 'add' and 'adult') are ALWAYS active 24/7 and cannot be timed, scheduled, or unblocked. Only 'adult' entries are written to # BEGIN siteblock-permanent and browser policies so they persist forever after uninstall.
EOF
}

warn_short_domain() {
  local d=$1 first=${1%%.*}
  if (( ${#first} <= 2 )); then
    info "Short domain '$d' will automatically use exact SNI + subdomain matching."
  elif (( ${#first} == 3 && ${#d} <= 7 )); then
    warn "Short domain '$d' may match unrelated sites via substring; add it to /etc/siteblock/sni-skip.txt for exact SNI matching."
  fi
}

cmd_add() {
  require_root "add $*"
  local input raw d
  local -a targets=("$@") added=()
  if ((${#targets[@]} == 0)); then
    if [[ -t 0 && -t 1 ]]; then
      info "Permanent blocks are active 24/7 and cannot be removed with the siteblock CLI (removed if siteblock is uninstalled)."
      info "For adult sites that must persist forever even after uninstall, use: sudo siteblock adult"
      read -r -p "Enter domain(s) to permanently block (space-separated, or Enter to cancel): " input || exit 0
      [[ -n ${input// /} ]] || { info "Cancelled."; exit 0; }
      read -r -a targets <<< "$input"
      if ! ask_yes_no "Permanently block: ${targets[*]}?" "n"; then
        info "Cancelled."
        exit 0
      fi
    else
      err "Please specify at least one domain to permanently block."
      echo "Usage: sudo siteblock add <domain>..." >&2
      echo "Example: sudo siteblock add example.com" >&2
      exit 1
    fi
  fi

  local existing="" existing_adult=""
  [[ -r $BL ]] && existing=$(tr 'A-Z' 'a-z' < "$BL" | sed 's/#.*//; s/[[:space:]]//g')
  [[ -r $ADULT ]] && existing_adult=$(tr 'A-Z' 'a-z' < "$ADULT" | sed 's/#.*//; s/[[:space:]]//g')

  for raw in "${targets[@]}"; do
    d=$(normalize "$raw")
    if ! valid_domain "$d"; then
      warn "Skipping invalid domain: $raw (use e.g. example.com)"
      continue
    fi
    if [[ -n $existing_adult ]] && printf '%s\n' "$existing_adult" | grep -qxF "$d"; then
      info "Already permanently blocked (adult, persists after uninstall): $d"
    elif [[ -n $existing ]] && printf '%s\n' "$existing" | grep -qxF "$d"; then
      info "Already permanently blocked: $d"
    else
      echo "$d" >> "$BL"
      existing+=$'\n'"$d"
      ok "Blocked permanently (24/7): $d"
      warn_short_domain "$d"
      added+=("$d")
    fi
  done
  if ((${#added[@]})); then "$ENFORCE" --force; fi
}

cmd_adult() {
  if [[ ${1:-} == "list" || ${1:-} == "ls" ]]; then
    local out=""
    [[ -r $ADULT ]] && out=$(grep -vE '^\s*(#|$)' "$ADULT" || true)
    if [[ -n $out ]]; then
      printf '%s\n' "$out"
    else
      info "No adult sites assigned yet. Try: sudo siteblock adult example.com"
    fi
    return 0
  fi

  require_root "adult $*"
  local input raw d
  local -a targets=("$@") added=()
  if ((${#targets[@]} == 0)); then
    if [[ -t 0 && -t 1 ]]; then
      info "Adult blocks are active 24/7 AND persisted forever in /etc/hosts and browser policies even if siteblock is uninstalled."
      read -r -p "Enter adult domain(s) to ban forever (space-separated, or Enter to cancel): " input || exit 0
      [[ -n ${input// /} ]] || { info "Cancelled."; exit 0; }
      read -r -a targets <<< "$input"
      if ! ask_yes_no "Ban forever (persists after uninstall): ${targets[*]}?" "n"; then
        info "Cancelled."
        exit 0
      fi
    else
      err "Please specify at least one adult domain to ban forever."
      echo "Usage: sudo siteblock adult <domain>... | siteblock adult list" >&2
      echo "Example: sudo siteblock adult example.com" >&2
      exit 1
    fi
  fi

  local existing_adult=""
  [[ -r $ADULT ]] && existing_adult=$(tr 'A-Z' 'a-z' < "$ADULT" | sed 's/#.*//; s/[[:space:]]//g')

  for raw in "${targets[@]}"; do
    d=$(normalize "$raw")
    if ! valid_domain "$d"; then
      warn "Skipping invalid domain: $raw (use e.g. example.com)"
      continue
    fi
    if [[ -n $existing_adult ]] && printf '%s\n' "$existing_adult" | grep -qxF "$d"; then
      info "Already banned forever (adult): $d"
    else
      echo "$d" >> "$ADULT"
      existing_adult+=$'\n'"$d"
      ok "Banned forever (adult — persists after uninstall): $d"
      warn_short_domain "$d"
      added+=("$d")
    fi
  done
  if ((${#added[@]})); then "$ENFORCE" --force; fi
}

cmd_block() {
  require_root "block $*"
  local extend=0 force_shorten=0 lock_block=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --lock)   lock_block=1; shift ;;
      --extend) extend=1; shift ;;
      --force)  force_shorten=1; shift ;;
      --)       shift; break ;;
      *)        break ;;
    esac
  done
  local raw_dom="${1:-}" raw_dur="" d dur now exp existing_exp=0 existing_lock="" lock_flag=""
  (( $# >= 2 )) && { shift; raw_dur="$*"; }

  if [[ -z $raw_dom ]]; then
    if [[ -t 0 && -t 1 ]]; then
      info "Temporarily block any website (auto-unblocks when the timer ends)."
      read -r -p "Which website do you want to block? (e.g. youtube.com): " raw_dom || exit 0
      raw_dom=${raw_dom//[[:space:]]/}
      [[ -n $raw_dom ]] || { info "Cancelled."; exit 0; }
    else
      err "Missing website and duration."
      echo "Usage: sudo siteblock block [--lock|--extend|--force] <domain> <duration>" >&2
      echo "Example: sudo siteblock block youtube.com 6h" >&2
      exit 1
    fi
  fi

  d=$(normalize "$raw_dom")
  if ! valid_domain "$d"; then
    err "Invalid domain: $raw_dom"
    echo "Example: youtube.com or example.com (URLs like https://youtube.com also work)" >&2
    exit 1
  fi
  if is_permanent "$d"; then
    err "$d is permanently blocked (24/7) and cannot be time-limited."
    exit 1
  fi

  if [[ -z $raw_dur ]]; then
    if [[ -t 0 && -t 1 ]]; then
      read -r -p "For how long? (e.g. 30m, 6h, 2d, 1h30m): " raw_dur || exit 0
      [[ -n ${raw_dur// /} ]] || { info "Cancelled."; exit 0; }
    else
      err "Missing duration for $d."
      echo "Usage: sudo siteblock block $d <duration>" >&2
      echo "Example: sudo siteblock block $d 2h" >&2
      exit 1
    fi
  fi

  dur=$(parse_duration "$raw_dur") || {
    err "Invalid duration: $raw_dur"
    echo "Try formats like: 30m, 6h, 2d, 1h30m, \"6 hours\", or seconds." >&2
    exit 1
  }
  (( dur > 0 )) || { err "Duration must be greater than zero."; exit 1; }

  now=$(date +%s)
  if [[ -f $TIMED ]]; then
    read -r existing_exp existing_lock < <(
      awk -v d="$d" 'tolower($1)==d { gsub(/\r/,""); if ($2 ~ /^[0-9]+$/) { e=$2; l=$3 } } END { print e+0, l }' "$TIMED"
    )
    existing_lock=${existing_lock:-}
  fi

  if (( existing_exp > now )) && [[ $existing_lock == "locked" ]]; then
    lock_flag="locked"
  elif (( lock_block )); then
    lock_flag="locked"
  fi

  if (( existing_exp > now && extend )); then
    exp=$(( existing_exp + dur ))
    dur=$(( exp - now ))
  else
    exp=$(( now + dur ))
    if (( existing_exp > exp )); then
      if [[ $existing_lock == "locked" ]]; then
        err "$d is locked until $(date -d "@$existing_exp" '+%Y-%m-%d %H:%M') and cannot be shortened."
        echo "Use --extend to add time." >&2
        exit 1
      fi
      if (( ! force_shorten )); then
        warn "$d is already blocked for $(fmt_secs $((existing_exp - now))) (longer than $(fmt_secs "$dur"))."
        if [[ -t 0 && -t 1 ]]; then
          ask_yes_no "Shorten this block to $(fmt_secs "$dur")?" "n" || { info "Kept existing block."; exit 0; }
        else
          echo "Use --extend to add time, or --force to shorten it." >&2
          exit 1
        fi
      fi
    fi
  fi

  if ! timed_update add "$d" "$exp" "$lock_flag"; then
    err "Failed to record temporary block (is $TIMED writable?)"
    exit 1
  fi
  if [[ $lock_flag == "locked" ]]; then
    ok "Locked block on $d for $(fmt_secs "$dur") (until $(date -d "@$exp" '+%Y-%m-%d %H:%M'), non-cancelable)."
  else
    ok "Blocked $d for $(fmt_secs "$dur") (until $(date -d "@$exp" '+%Y-%m-%d %H:%M'))."
  fi
  warn_short_domain "$d"
  "$ENFORCE" --force
}

cmd_unblock() {
  require_root "unblock $*"
  local input raw d removed
  local -a targets=("$@") valid=()
  if ((${#targets[@]} == 0)); then
    if [[ -t 0 && -t 1 ]]; then
      echo "Active temporary blocks:"
      cmd_timed
      echo
      read -r -p "Enter domain(s) to unblock (space-separated, or Enter to cancel): " input || exit 0
      [[ -n ${input// /} ]] || { info "Cancelled."; exit 0; }
      read -r -a targets <<< "$input"
    else
      err "Please specify at least one domain to unblock."
      echo "Usage: sudo siteblock unblock <domain>..." >&2
      echo "Run 'siteblock timed' to see active temporary blocks." >&2
      exit 1
    fi
  fi

  for raw in "${targets[@]}"; do
    d=$(normalize "$raw")
    if ! valid_domain "$d"; then
      warn "Skipping invalid domain: $raw"
      continue
    fi
    if is_permanent "$d"; then
      err "$d is permanently blocked (24/7) and cannot be unblocked through this tool."
      continue
    fi
    valid+=("$d")
  done
  ((${#valid[@]})) || return 0

  if ! removed=$(timed_update rm "${valid[@]}"); then
    err "Failed to update $TIMED"
    exit 1
  fi

  local changed=0
  for d in "${valid[@]}"; do
    if [[ -n $removed ]] && printf '%s\n' "$removed" | grep -qxF "LOCKED:$d"; then
      err "$d is locked and cannot be unblocked until its timer expires."
    elif [[ -n $removed ]] && printf '%s\n' "$removed" | grep -qxF "$d"; then
      ok "Unblocked: $d"
      changed=$((changed + 1))
    else
      info "No active temporary block found for: $d"
    fi
  done
  (( changed > 0 )) && "$ENFORCE" --force
}

cmd_schedule() {
  local sub=${1:-list}
  shift || true
  case "$sub" in
    list|ls)
      local out=""
      [[ -r $SCHEDULES ]] && out=$(grep -vE '^\s*(#|$)' "$SCHEDULES" || true)
      if [[ -n $out ]]; then
        printf "${C_BOLD}%-28s %-14s %s${C_RESET}\n" "DOMAIN" "DAYS" "WINDOW"
        while read -r s_dom s_days s_win _ || [[ -n ${s_dom:-} ]]; do
          printf '%-28s %-14s %s\n' "$s_dom" "$s_days" "$s_win"
        done <<< "$out"
      else
        info "No recurring schedules yet. Try: sudo siteblock schedule add youtube.com mon-fri 09:00-17:00"
      fi
      ;;
    add)
      require_root "schedule add $*"
      local raw_dom=${1:-} days=${2:-} win=${3:-} d tmp
      days=${days,,}
      if [[ -z $raw_dom || -z $days || -z $win ]]; then
        err "Usage: sudo siteblock schedule add <domain> <days> <HH:MM-HH:MM>"
        echo "Example: sudo siteblock schedule add youtube.com mon-fri 09:00-17:00" >&2
        exit 1
      fi
      d=$(normalize "$raw_dom")
      valid_domain "$d" || { err "Invalid domain: $raw_dom"; exit 1; }
      is_permanent "$d" && { err "$d is permanently blocked (24/7) and does not need a schedule."; exit 1; }
      valid_days "$days" || { err "Invalid days: $days (use e.g. daily, mon-fri, sat,sun)"; exit 1; }
      valid_window "$win" || { err "Invalid time window: $win (use 24h HH:MM-HH:MM, e.g. 09:00-17:00)"; exit 1; }
      tmp=$(mktemp "$SCHEDULES.XXXXXX") || { err "Cannot write to $SCHEDULES"; exit 1; }
      exec 9>"$LOCK" || { rm -f "$tmp"; err "Cannot open lock $LOCK"; exit 1; }
      flock -w 5 9 2>/dev/null || { exec 9>&-; rm -f "$tmp"; err "Schedule file is busy."; exit 1; }
      : > "$tmp"
      [[ -f $SCHEDULES ]] && awk -v d="$d" -v w="$win" '!(tolower($1)==d && $3==w)' "$SCHEDULES" > "$tmp"
      printf '%s %s %s\n' "$d" "$days" "$win" >> "$tmp"
      chmod 644 "$tmp" 2>/dev/null || true
      mv -f "$tmp" "$SCHEDULES"
      exec 9>&-
      ok "Scheduled block: $d ($days $win)"
      warn_short_domain "$d"
      "$ENFORCE" --force
      ;;
    rm|remove|del)
      require_root "schedule rm $*"
      (( $# > 0 )) || { err "Usage: sudo siteblock schedule rm <domain>..."; exit 1; }
      local raw d tmp changed=0
      local -a targets=()
      for raw in "$@"; do
        d=$(normalize "$raw")
        valid_domain "$d" || { warn "Skipping invalid domain: $raw"; continue; }
        is_permanent "$d" && { err "$d is permanently blocked (24/7) and cannot be removed."; continue; }
        targets+=("$d")
      done
      ((${#targets[@]})) || return 0
      tmp=$(mktemp "$SCHEDULES.XXXXXX") || { err "Cannot write to $SCHEDULES"; exit 1; }
      exec 9>"$LOCK" || { rm -f "$tmp"; err "Cannot open lock $LOCK"; exit 1; }
      flock -w 5 9 2>/dev/null || { exec 9>&-; rm -f "$tmp"; err "Schedule file is busy."; exit 1; }
      : > "$tmp"
      if [[ -f $SCHEDULES ]]; then
        removed=$(awk -v targets=" ${targets[*]} " -v out="$tmp" '
          BEGIN { n = split(targets, a, " "); for (i = 1; i <= n; i++) if (a[i] != "") want[a[i]] = 1 }
          { k = tolower($1); if (k in want) { seen[k] = 1; next } print > out }
          END { for (k in seen) print k }
        ' "$SCHEDULES")
      fi
      chmod 644 "$tmp" 2>/dev/null || true
      mv -f "$tmp" "$SCHEDULES"
      exec 9>&-
      for d in "${targets[@]}"; do
        if [[ -n ${removed:-} ]] && printf '%s\n' "$removed" | grep -qxF "$d"; then
          ok "Removed schedule(s) for: $d"
          changed=$((changed + 1))
        else
          info "No schedule found for: $d"
        fi
      done
      (( changed > 0 )) && "$ENFORCE" --force
      ;;
    *)
      err "Unknown schedule command: $sub (use list, add, or rm)"
      exit 1
      ;;
  esac
}

cmd_timed() {
  local now exp rem dom lock_flag locked_label count=0
  now=$(date +%s)
  if [[ -f $TIMED ]]; then
    while read -r dom exp lock_flag _ || [[ -n ${dom:-} ]]; do
      dom=${dom%$'\r'}
      exp=${exp%$'\r'}
      lock_flag=${lock_flag%$'\r'}
      [[ -z ${dom:-} || ${dom:0:1} == '#' ]] && continue
      [[ $exp =~ ^[0-9]+$ ]] || continue
      rem=$(( exp - now ))
      (( rem > 0 )) || continue
      locked_label="no"
      [[ $lock_flag == "locked" ]] && locked_label="yes"
      if (( count == 0 )); then
        printf "${C_BOLD}%-28s %-12s %-18s %s${C_RESET}\n" "DOMAIN" "TIME LEFT" "UNTIL" "LOCKED"
      fi
      printf '%-28s %-12s %-18s %s\n' "$dom" "$(fmt_secs "$rem")" "$(date -d "@$exp" '+%Y-%m-%d %H:%M')" "$locked_label"
      count=$((count + 1))
    done < "$TIMED"
  fi
  if (( count == 0 )); then
    info "No active temporary blocks. Try: sudo siteblock block youtube.com 1h"
  fi
}

cmd_list() {
  local out="" adult_out=""
  [[ -r $BL ]] && out=$(grep -vE '^\s*(#|$)' "$BL" || true)
  [[ -r $ADULT ]] && adult_out=$(grep -vE '^\s*(#|$)' "$ADULT" || true)
  if [[ -z $out && -z $adult_out ]]; then
    info "No permanent blocks yet. Try: sudo siteblock add example.com or sudo siteblock adult badsite.com"
    return 0
  fi
  if [[ -n $out ]]; then
    printf '%s\n' "$out"
  fi
  if [[ -n $adult_out ]]; then
    [[ -n $out ]] && echo
    printf '%sAdult (persists after uninstall):%s\n' "$C_BOLD" "$C_RESET"
    printf '%s\n' "$adult_out"
  fi
}

cmd_status() {
  printf '%s=== siteblock status ===%s\n\n' "$C_BOLD" "$C_RESET"

  if systemctl is-active --quiet siteblock.path 2>/dev/null; then
    ok "Watcher:  siteblock.path is active (instant reload on file edits)"
  else
    warn "Watcher:  siteblock.path is NOT active (check: systemctl status siteblock.path)"
  fi
  if systemctl is-active --quiet siteblock.timer 2>/dev/null; then
    ok "Timer:    siteblock.timer is active (15m fallback check)"
  else
    warn "Timer:    siteblock.timer is NOT active (check: systemctl status siteblock.timer)"
  fi
  if systemctl is-active --quiet siteblock-expiry.timer 2>/dev/null; then
    local next_run
    next_run=$(systemctl show siteblock-expiry.timer -p NextElapseUSecRealtime --value 2>/dev/null || true)
    [[ -n $next_run ]] && info "Next event: $next_run (siteblock-expiry.timer)"
  fi

  local perm_count=0 adult_count=0 sched_count=0
  [[ -r $BL ]] && perm_count=$(grep -cvE '^\s*(#|$)' "$BL" 2>/dev/null || true)
  [[ -r $ADULT ]] && adult_count=$(grep -cvE '^\s*(#|$)' "$ADULT" 2>/dev/null || true)
  [[ -r $SCHEDULES ]] && sched_count=$(grep -cvE '^\s*(#|$)' "$SCHEDULES" 2>/dev/null || true)
  info "Permanent blocks: $perm_count (24/7, removed on uninstall; run 'siteblock list')"
  info "Adult blocks:     $adult_count (24/7, persists after uninstall; run 'siteblock adult list')"
  info "Schedules:        $sched_count (run 'siteblock schedule list')"

  if command -v nextdns >/dev/null 2>&1; then
    local nd_state
    nd_state=$(nextdns status 2>/dev/null | head -n1 || true)
    if [[ $nd_state == *running* ]]; then
      ok "NextDNS:  $nd_state"
    else
      warn "NextDNS:  ${nd_state:-not running} (check: nextdns status)"
    fi
  else
    warn "NextDNS:  not installed"
  fi

  if grep -q '^# BEGIN siteblock$' /etc/hosts 2>/dev/null; then
    ok "Hosts:    /etc/hosts block section is active"
  else
    warn "Hosts:    /etc/hosts block section is missing (run: sudo $ENFORCE --force)"
  fi
  if grep -q '^# BEGIN siteblock-permanent$' /etc/hosts 2>/dev/null; then
    local perm_hosts_count
    perm_hosts_count=$(awk '/^# BEGIN siteblock-permanent$/{f=1;next}/^# END siteblock-permanent$/{f=0;next}f && $1=="0.0.0.0" && $2!~/^www\./{n++}END{print n+0}' /etc/hosts 2>/dev/null || echo 0)
    ok "Hosts+:   # BEGIN siteblock-permanent active ($perm_hosts_count persisted domain(s), kept on uninstall)"
  fi
  local ppol_count=0 ppol_f
  for ppol_f in \
    /etc/opt/chrome/policies/managed/siteblock-permanent.json \
    /etc/chromium/policies/managed/siteblock-permanent.json \
    /etc/brave/policies/managed/siteblock-permanent.json \
    /etc/opt/edge/policies/managed/siteblock-permanent.json \
    /etc/vivaldi/policies/managed/siteblock-permanent.json \
    /var/snap/chromium/current/policies/managed/siteblock-permanent.json; do
    [[ -f $ppol_f ]] && ppol_count=$((ppol_count + 1))
  done
  if (( ppol_count > 0 )) || grep -q '"WebsiteFilter"' /etc/firefox/policies/policies.json 2>/dev/null; then
    local ff_state="none"
    grep -q '"WebsiteFilter"' /etc/firefox/policies/policies.json 2>/dev/null && ff_state="WebsiteFilter"
    ok "Policies: $ppol_count Chromium permanent file(s), Firefox: $ff_state (kept on uninstall)"
  fi

  if (( EUID == 0 )); then
    if iptables -S SITEBLOCK >/dev/null 2>&1; then
      ok "Firewall: IPv4 SITEBLOCK chain is active"
    else
      warn "Firewall: IPv4 SITEBLOCK chain is NOT loaded (run: sudo $ENFORCE --force)"
    fi
    if command -v ip6tables >/dev/null 2>&1; then
      if ip6tables -S SITEBLOCK >/dev/null 2>&1; then
        ok "Firewall: IPv6 SITEBLOCK chain is active"
      else
        warn "Firewall: IPv6 SITEBLOCK chain is NOT loaded (run: sudo $ENFORCE --force)"
      fi
    fi
  else
    info "Firewall: run 'sudo siteblock status' to check iptables/ip6tables rules"
  fi

  echo
  printf '%sTemporary blocks:%s\n' "$C_BOLD" "$C_RESET"
  cmd_timed
}

validate_installer() {  # $1 = downloaded installer path
  head -n 1 "$1" | grep -q '^#!/usr/bin/env bash$' \
    && grep -q '^# siteblock-install\.sh$' "$1" \
    && bash -n "$1" 2>/dev/null
}

cmd_version() {
  echo "siteblock v$SITEBLOCK_VERSION"
}

cmd_update() {
  local force=0 refresh_doh=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -f|--force)    force=1; shift ;;
      --refresh-doh) refresh_doh=1; shift ;;
      -h|--help)
        echo "Usage: sudo siteblock update [--refresh-doh] [--force]"
        echo "  --refresh-doh  Overwrite /etc/siteblock/doh-ips.txt with the latest built-in list"
        echo "  --force        Reinstall even if already on the latest version"
        exit 0
        ;;
      *)
        err "Unknown option for update: $1"
        echo "Usage: sudo siteblock update [--refresh-doh] [--force]" >&2
        exit 1
        ;;
    esac
  done

  local hint="update"
  (( refresh_doh )) && hint+=" --refresh-doh"
  (( force )) && hint+=" --force"
  require_root "$hint"
  command -v curl >/dev/null 2>&1 || { err "curl is required to update."; exit 1; }

  local tmp rc=0 new_ver=""
  local -a args=(--upgrade)
  tmp=$(mktemp) || { err "Failed to create temporary file."; exit 1; }
  trap 'rm -f "${tmp:-}"' EXIT

  info "Downloading latest siteblock installer..."
  if ! curl -fsSL "$UPDATE_URL" -o "$tmp"; then
    err "Failed to download update from $UPDATE_URL"
    exit 1
  fi

  # Guard against captive portals, wrong scripts, or truncated downloads.
  if ! validate_installer "$tmp"; then
    err "Downloaded file failed validation; aborting update."
    exit 1
  fi

  new_ver=$(sed -n 's/^SITEBLOCK_VERSION="\([^"]*\)"$/\1/p' "$tmp" | head -n 1 || true)
  if [[ -n $new_ver ]]; then
    if [[ $new_ver == "$SITEBLOCK_VERSION" && $force -eq 0 && $refresh_doh -eq 0 ]]; then
      info "Already up to date (v$SITEBLOCK_VERSION). Use --force to reinstall."
      exit 0
    elif [[ $new_ver == "$SITEBLOCK_VERSION" ]]; then
      info "Reinstalling siteblock v$SITEBLOCK_VERSION..."
    else
      info "Updating siteblock: v$SITEBLOCK_VERSION -> v$new_ver..."
    fi
  else
    info "Updating siteblock (current: v$SITEBLOCK_VERSION)..."
  fi

  (( refresh_doh )) && args+=(--refresh-doh)
  bash "$tmp" "${args[@]}" || rc=$?
  rm -f "$tmp"
  trap - EXIT
  # Exit immediately so Bash never reads further lines from the overwritten script.
  exit "$rc"
}

case "${1:-help}" in
  add)                  shift; cmd_add "$@" ;;
  adult)                shift; cmd_adult "$@" ;;
  block|temp)           shift; cmd_block "$@" ;;
  unblock|rm)           shift; cmd_unblock "$@" ;;
  schedule|sched)       shift; cmd_schedule "$@" ;;
  update|upgrade)       shift; cmd_update "$@" ;;
  list|ls)              cmd_list ;;
  timed|active)         cmd_timed ;;
  status)               cmd_status ;;
  version|-v|--version) cmd_version ;;
  help|-h|--help)       cmd_help ;;
  *)
    err "Unknown command: $1"
    echo "Run 'siteblock help' to see available commands." >&2
    exit 1
    ;;
esac
CLI_EOF

chmod 755 "$ENFORCER" "$CLI"
ok "Installed $ENFORCER and $CLI."

# ---------- 5. systemd ----------
step "[4/7] Installing event-driven systemd units (path watcher + 15m fallback timer)..."
cat > "$SVC" <<'SVC_EOF'
[Unit]
Description=siteblock enforcer
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/siteblock-enforce
SVC_EOF

cat > "$PATH_UNIT" <<'PATH_EOF'
[Unit]
Description=Watch siteblock lists for immediate updates

[Path]
PathChanged=/etc/siteblock/blocklist.txt
PathChanged=/etc/siteblock/adult.txt
PathChanged=/etc/siteblock/timed.txt
PathChanged=/etc/siteblock/schedules.txt
PathChanged=/etc/siteblock/sni-skip.txt
PathChanged=/etc/siteblock/doh-ips.txt
PathChanged=/etc/siteblock/siteblock.conf
Unit=siteblock.service

[Install]
WantedBy=multi-user.target
PATH_EOF

cat > "$TMR" <<'TMR_EOF'
[Unit]
Description=Periodic siteblock drift and tamper fallback check

[Timer]
OnBootSec=10s
OnUnitActiveSec=15min
AccuracySec=5s

[Install]
WantedBy=timers.target
TMR_EOF
ok "Systemd units written."

# ---------- 6. browser DoH & ECH policies + NextDNS ----------
merge_policy_json() {  # $1 = file, $2 = firefox|chromium
  local file=$1 kind=$2 dir tmp was_locked=0
  dir=$(dirname "$file")
  mkdir -p "$dir"
  tmp=$(mktemp "$file.XXXXXX") || return 1
  if [[ -f $file ]]; then
    if command -v lsattr >/dev/null 2>&1 && lsattr -d "$file" 2>/dev/null | awk '{print $1}' | grep -q 'i'; then
      was_locked=1
    fi
    if command -v python3 >/dev/null 2>&1; then
      if python3 - "$file" "$kind" > "$tmp" 2>/dev/null <<'PY_EOF'
import json, sys
path, kind = sys.argv[1], sys.argv[2]
try:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        data = {}
except Exception:
    data = {}
if kind == "firefox":
    pol = data.setdefault("policies", {})
    if not isinstance(pol, dict):
        pol = {}
        data["policies"] = pol
    pol["DNSOverHTTPS"] = {"Enabled": False, "Locked": True}
    pol["DisableEncryptedClientHello"] = True
else:
    data["DnsOverHttpsMode"] = "off"
    data["EncryptedClientHelloEnabled"] = False
print(json.dumps(data, indent=2))
PY_EOF
      then
        chmod 644 "$tmp"
        chattr -i "$file" 2>/dev/null || true
        mv -f "$tmp" "$file"
        (( was_locked )) && { chattr +i "$file" 2>/dev/null || true; }
        ok "Merged policy into $file"
        return 0
      fi
    elif command -v jq >/dev/null 2>&1; then
      local expr
      if [[ $kind == "firefox" ]]; then
        expr='.policies = ((.policies // {}) + {"DNSOverHTTPS":{"Enabled":false,"Locked":true},"DisableEncryptedClientHello":true})'
      else
        expr='. + {"DnsOverHttpsMode":"off","EncryptedClientHelloEnabled":false}'
      fi
      if jq "$expr" "$file" > "$tmp" 2>/dev/null; then
        chmod 644 "$tmp"
        chattr -i "$file" 2>/dev/null || true
        mv -f "$tmp" "$file"
        (( was_locked )) && { chattr +i "$file" 2>/dev/null || true; }
        ok "Merged policy into $file"
        return 0
      fi
    fi
    rm -f "$tmp"
    warn "Could not merge into existing $file (install python3 or jq); leaving untouched."
    return 0
  fi
  if [[ $kind == "firefox" ]]; then
    printf '%s\n' '{"policies":{"DNSOverHTTPS":{"Enabled":false,"Locked":true},"DisableEncryptedClientHello":true}}' > "$tmp"
  else
    printf '%s\n' '{"DnsOverHttpsMode":"off","EncryptedClientHelloEnabled":false}' > "$tmp"
  fi
  chmod 644 "$tmp" && mv -f "$tmp" "$file"
  ok "Wrote $file"
}

if [[ $UPGRADE -eq 0 ]]; then
  step "[5/7] Disabling DNS-over-HTTPS and ECH in browsers (merging existing policies)..."
  merge_policy_json /etc/firefox/policies/policies.json firefox
  if command -v librewolf >/dev/null 2>&1 || [[ -d /etc/librewolf ]]; then
    merge_policy_json /etc/librewolf/policies/policies.json firefox
  fi
  for dir in /etc/opt/chrome/policies/managed /etc/chromium/policies/managed /etc/brave/policies/managed; do
    merge_policy_json "$dir/siteblock.json" chromium
  done
  if command -v microsoft-edge >/dev/null 2>&1 || [[ -d /etc/opt/edge ]]; then
    merge_policy_json /etc/opt/edge/policies/managed/siteblock.json chromium
  fi
  if command -v vivaldi >/dev/null 2>&1 || [[ -d /etc/vivaldi ]]; then
    merge_policy_json /etc/vivaldi/policies/managed/siteblock.json chromium
  fi
  # Snap Chromium (Snap Firefox reads /etc/firefox/policies/policies.json)
  if [[ -d /var/snap/chromium/current ]]; then
    merge_policy_json /var/snap/chromium/current/policies/managed/siteblock.json chromium
  fi
  # Flatpak browser policies (best effort)
  if command -v flatpak >/dev/null 2>&1; then
    while read -r app arch branch; do
      [[ -n ${app:-} && -n ${arch:-} && -n ${branch:-} ]] || continue
      case "$app" in
        org.mozilla.firefox)
          merge_policy_json "/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/$arch/$branch/policies/policies.json" firefox
          ;;
        com.google.Chrome)
          flatpak override --system --filesystem=/etc/opt/chrome/policies/managed:ro "$app" 2>/dev/null || true
          ;;
        org.chromium.Chromium)
          flatpak override --system --filesystem=/etc/chromium/policies/managed:ro "$app" 2>/dev/null || true
          ;;
        com.brave.Browser)
          flatpak override --system --filesystem=/etc/brave/policies/managed:ro "$app" 2>/dev/null || true
          ;;
        com.microsoft.Edge)
          merge_policy_json /etc/opt/edge/policies/managed/siteblock.json chromium
          flatpak override --system --filesystem=/etc/opt/edge/policies/managed:ro "$app" 2>/dev/null || true
          ;;
        com.vivaldi.Vivaldi)
          merge_policy_json /etc/vivaldi/policies/managed/siteblock.json chromium
          flatpak override --system --filesystem=/etc/vivaldi/policies/managed:ro "$app" 2>/dev/null || true
          ;;
      esac
    done < <(flatpak list --app --columns=application,arch,branch 2>/dev/null || true)
  fi

  step "[6/7] Installing and configuring NextDNS (profile: $PROFILE)..."
  if ! command -v nextdns >/dev/null 2>&1; then
    nd_script=$(mktemp) || { err "Failed to create temp file for NextDNS installer."; exit 1; }
    if ! curl -fsSL https://nextdns.io/install -o "$nd_script"; then
      rm -f "$nd_script"
      err "Failed to download the NextDNS installer."
      echo "Check your internet connection and try again." >&2
      exit 1
    fi
    if ! sh "$nd_script"; then
      rm -f "$nd_script"
      err "Failed to install the NextDNS client."
      exit 1
    fi
    rm -f "$nd_script"
  else
    info "NextDNS client already installed."
  fi
  if nextdns install -profile "$PROFILE" -report-client-info -auto-activate; then
    ok "NextDNS configured with profile $PROFILE."
  else
    err "Failed to configure NextDNS with profile $PROFILE."
    echo "Double-check your profile ID at https://nextdns.io and re-run the installer." >&2
    exit 1
  fi
fi

# ---------- 7. activate + lock ----------
step "[7/7] Activating rules and locking system files..."
systemctl daemon-reload
systemctl enable --now siteblock.path siteblock.timer
"$ENFORCER" --force || warn "Enforcer reported a warning while applying rules."

chattr +i "$ENFORCER" "$CLI" "$CONF" "$SVC" "$TMR" "$PATH_UNIT" 2>/dev/null || true
chattr +a "$BLOCKLIST" "$ADULT_LIST" 2>/dev/null || true

# ---------- verify installation ----------
echo
info "Verifying installation..."
if systemctl is-active --quiet siteblock.path; then
  ok "siteblock.path watcher is active."
else
  warn "siteblock.path watcher is not active. Check with: systemctl status siteblock.path"
fi
if systemctl is-active --quiet siteblock.timer; then
  ok "siteblock.timer fallback check is active."
else
  warn "siteblock.timer is not active. Check with: systemctl status siteblock.timer"
fi

if iptables -S SITEBLOCK >/dev/null 2>&1; then
  ok "Firewall chain SITEBLOCK is loaded."
else
  warn "Firewall chain SITEBLOCK was not found. Check with: sudo iptables -S SITEBLOCK"
fi

if grep -q '^# BEGIN siteblock$' /etc/hosts 2>/dev/null; then
  ok "/etc/hosts section is active."
else
  warn "/etc/hosts section was not found."
fi

# ---------- optional guided first-time blocks ----------
if [[ $UPGRADE -eq 0 && $INTERACTIVE -eq 1 && $IS_REINSTALL -eq 0 ]]; then
  echo
  printf '%sOptional quick start%s (press Enter to skip any step)\n' "$C_BOLD" "$C_RESET"
  echo

  info "Adult blocks persist forever in /etc/hosts and browser policies even if siteblock is uninstalled."
  prompt_read perm_input "Add adult domain(s) to ban forever now? (space-separated, or Enter to skip): " || true
  if [[ -n ${perm_input// /} ]]; then
    read -r -a perm_domains <<< "$perm_input"
    if ask_yes_no "Ban forever (persists after uninstall): ${perm_domains[*]}?" "n"; then
      "$CLI" adult "${perm_domains[@]}" || warn "Could not add all domains."
    else
      info "Skipped adult blocks."
    fi
  fi

  echo
  info "Time-limited blocks work for ANY website (except permanently blocked ones)."
  prompt_read temp_input "Try a temporary block now? (e.g. youtube.com 1h, or Enter to skip): " || true
  if [[ -n ${temp_input// /} ]]; then
    read -r temp_dom temp_dur <<< "$temp_input"
    if [[ -n ${temp_dom:-} && -n ${temp_dur:-} ]]; then
      "$CLI" block "$temp_dom" "$temp_dur" || warn "Could not add temporary block."
    else
      warn "Expected '<domain> <duration>' (e.g. youtube.com 1h). Skipping — you can run 'sudo siteblock block' later."
    fi
  fi
fi

# ---------- final summary ----------
printf '\n%s========================================%s\n' "$C_GREEN" "$C_RESET"
if [[ $UPGRADE -eq 1 ]]; then
  printf '%s   siteblock has been upgraded!%s\n' "$C_BOLD" "$C_RESET"
else
  printf '%s   siteblock is installed and active!%s\n' "$C_BOLD" "$C_RESET"
fi
printf '%s========================================%s\n\n' "$C_GREEN" "$C_RESET"

cat <<EOF
Quick start commands:
  sudo siteblock block youtube.com 6h     Block ANY site temporarily (e.g. 30m, 6h, 2d)
  sudo siteblock block                    Interactive mode (guided prompts)
  sudo siteblock unblock youtube.com      Lift a temporary block early
  sudo siteblock add example.com          Block a site permanently (24/7; removed on uninstall)
  sudo siteblock adult badsite.com        Ban adult site forever (persists after uninstall)
  siteblock adult list                    Show adult sites persisted after uninstall
  siteblock timed                         Show active temporary blocks & time remaining
  siteblock list                          Show permanent blocks (blocklist & adult)
  siteblock status                        Check timer, temp blocks, and firewall status
  siteblock help                          Show all commands and examples

Files & tips:
  - Timed blocklist:    $TIMED (any non-permanent website)
  - Permanent list:     $BLOCKLIST (append-only; removed on uninstall)
  - Adult list:         $ADULT_LIST (append-only; persists after uninstall)
  - Use a non-sudo account day to day — anyone with root/sudo can undo these rules.
  - Restart your browser so DNS-over-HTTPS policies take effect.
EOF
}

main "$@"
